#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::unused_async_trait_impl)]

use std::sync::{Arc, Mutex};

use auth_chad_api_key::ApiKeys;
use auth_chad_axum::{
    ApiKey, Auth, By, ConnectedApp, External, FirstParty, FreshLogin, Hooks, InPerson, Mail, Refusal, Refused,
    ViewMode, carry_over_session,
};
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::policy::Policy;
use auth_chad_core::rows::{DeviceKind, User};
use auth_chad_core::{
    Authenticated, Clock as _, Config, Draws as _, Reader as _, SignupMode, Store as _, Stored, UnixTime, UserId, Write,
};
use auth_chad_dpop::{Target, prove};
use auth_chad_jose::{Header, KeySet, sign};
use auth_chad_keys::SigningKey;
use auth_chad_provider::{Provider, Scope};
use auth_chad_session::CheckedOldSession;
use auth_chad_testing::{FakeClock, ISSUER, MemStore, ORIGIN, RP_ID, SeqDraws, SoftAuthenticator, World};
use axum::Router;
use axum::body::Body;
use axum::http::request::Parts;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::{get, post};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

async fn error_of(res: axum::response::Response) -> String {
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice::<Value>(&bytes).unwrap()["error"].as_str().unwrap_or_default().into()
}

const MCP: &str = "https://api.example.com/mcp";
const DOC: &str = "https://app.example.org/client.json";

#[derive(Clone, Default)]
struct App {
    mails: Arc<Mutex<Vec<String>>>,
    view: Arc<std::sync::atomic::AtomicU8>,
    /// The provider's next answer.
    id_token: Arc<Mutex<Option<String>>>,
    /// The address that the last approval came from.
    approved_from: Arc<Mutex<Option<String>>>,
}

fn idp() -> SigningKey {
    SigningKey::es256(&[77; 32]).unwrap()
}

impl Hooks<MemStore> for App {
    async fn may_invite(&self, _: &MemStore, who: &Authenticated, _: auth_chad_core::Tenant) -> bool {
        who.is_first_party()
    }

    async fn may_approve(&self, _: &Authenticated, scope: &str, _: &str) -> bool {
        scope != "forbidden"
    }

    async fn commit_signup(
        &self,
        store: &MemStore,
        _: &auth_chad_signup::Created,
        app: &Value,
        writes: Vec<auth_chad_core::Write>,
    ) -> Result<(), Refusal> {
        if app["block"] == true {
            return Err(auth_chad_core::Code::InvalidRequest.into());
        }
        Ok(auth_chad_core::Store::commit(store, writes).await?)
    }

    fn valid_names(&self, _: Option<&str>, display_name: &str) -> bool {
        !display_name.contains('!')
    }

    async fn invite_data(
        &self,
        _: &MemStore,
        _: &Authenticated,
        _: auth_chad_core::Tenant,
        asked: &str,
    ) -> Option<String> {
        (asked != "admin").then(|| asked.into())
    }

    async fn may_request_device(&self, scope: &str, _: &str) -> bool {
        scope != "never"
    }

    fn device_kind(&self, scope: &str, _: &str, asked: DeviceKind) -> Option<DeviceKind> {
        match (scope, asked) {
            ("machine", _) => Some(DeviceKind::Machine),
            (_, DeviceKind::Machine) => None,
            _ => Some(DeviceKind::User),
        }
    }

    async fn commit_approve(
        &self,
        store: &MemStore,
        by: By<'_>,
        _: &auth_chad_core::rows::DeviceRequest,
        _: DeviceKind,
        app: &Value,
        writes: Vec<auth_chad_core::Write>,
    ) -> Result<(), Refusal> {
        if app["refuse"] == true {
            return Err(auth_chad_core::Code::InvalidRequest.into());
        }
        if app["busy"] == true {
            return Err(Refusal::App(StatusCode::CONFLICT, "rotation_required"));
        }
        *self.approved_from.lock().unwrap() = by.ip.map(str::to_owned);
        Ok(auth_chad_core::Store::commit(store, writes).await?)
    }

    async fn commit_revoke(
        &self,
        store: &MemStore,
        _: By<'_>,
        device: &auth_chad_core::rows::Device,
        writes: Vec<auth_chad_core::Write>,
    ) -> Result<(), Refusal> {
        if device.kind == DeviceKind::Machine {
            return Err(auth_chad_core::Code::Forbidden.into());
        }
        Ok(auth_chad_core::Store::commit(store, writes).await?)
    }

    async fn commit_rename(
        &self,
        store: &MemStore,
        _: By<'_>,
        device: &auth_chad_core::rows::Device,
        writes: Vec<auth_chad_core::Write>,
    ) -> Result<(), Refusal> {
        if device.kind == DeviceKind::Machine {
            return Err(auth_chad_core::Code::Forbidden.into());
        }
        Ok(auth_chad_core::Store::commit(store, writes).await?)
    }

    async fn may_create_key(&self, _: &Authenticated, scopes: &[&str]) -> bool {
        scopes != ["staff"]
    }

    async fn notice_address(&self, store: &MemStore, user: UserId, _: Option<&str>) -> Option<String> {
        let found = store.get::<User>(&[auth_chad_core::row::Field::store(user)]).await.ok()??;
        found.row.identifier.map(|name| format!("{name}@example.com"))
    }

    async fn verified_address(&self, store: &MemStore, address: &str) -> Option<UserId> {
        let name = address.strip_suffix("@example.com")?;
        Some(store.find_by::<User>("identifier", auth_chad_core::Value::Text(name.into())).await.ok()?.pop()?.row.id)
    }

    async fn may_view(&self, _: &Authenticated, user: UserId) -> Option<ViewMode> {
        match self.view.load(std::sync::atomic::Ordering::Relaxed) {
            0 => None,
            1 => Some(ViewMode::ReadOnly),
            _ => (user != UserId([0; 16])).then_some(ViewMode::Write),
        }
    }

    async fn may_recover(&self, who: &Authenticated, user: UserId) -> bool {
        who.user() != Ok(user)
    }

    async fn send(&self, mail: Mail<'_>) -> bool {
        let text = match mail {
            Mail::Link { to, token } => format!("link {to} {token}"),
            Mail::Notice { to, ready_at } => format!("notice {to} {}", ready_at.0),
            Mail::App { kind, to, data } => format!("{kind} {to} {data}"),
            Mail::Code { to, purpose, code, minutes } => format!("code {purpose} {to} {code} {minutes}"),
            Mail::SignIn { to, token, code, minutes } => format!("sign_in {to} {token} {code} {minutes}"),
            Mail::Confirm { to, action, about, code, minutes } => {
                format!("confirm {to} {action} {code} {minutes} {about:?}")
            }
            Mail::Known { to, purpose } => format!("known {purpose} {to}"),
            Mail::Changed { to, new } => format!("changed {to} {new}"),
            Mail::Passkey { to, added } => format!("passkey {to} {added}"),
            Mail::Identity { to, issuer, added } => format!("identity {to} {issuer} {added}"),
            Mail::Password { to, change } => format!("password {to} {change}"),
            Mail::Totp { to, added } => format!("totp {to} {added}"),
            Mail::TotpFailed { to } => format!("totp failed {to}"),
        };
        self.mails.lock().unwrap().push(text);
        true
    }

    async fn exchange(&self, provider: &External, form: &[(&'static str, String)]) -> Option<String> {
        let value = |name| form.iter().find(|(k, _)| *k == name).map(|(_, v)| v.as_str());
        assert_eq!(value("redirect_uri"), Some("https://api.example.com/auth/external/company/callback"));
        assert_eq!((value("code"), provider.id.as_str()), (Some("c0de"), "company"));
        self.id_token.lock().unwrap().take()
    }

    async fn provider_keys(&self, _: &External) -> Option<KeySet> {
        Some(KeySet { keys: vec![idp().public().jwk().named("k1")] })
    }

    async fn fetch_client(&self, url: &str) -> Option<String> {
        (url == DOC).then(|| {
            json!({ "client_id": DOC, "client_name": "App", "redirect_uris": ["https://app.example.org/cb"] })
                .to_string()
        })
    }
}

struct Site {
    router: Router,
    clock: FakeClock,
    draws: SeqDraws,
    app: App,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

fn site_with(edit: impl Fn(Config) -> Config, limit: Option<u32>) -> Site {
    site_of(MemStore::default(), edit, limit, None)
}

fn site_of(store: MemStore, edit: impl Fn(Config) -> Config, limit: Option<u32>, keys: Option<ApiKeys>) -> Site {
    site_full(store, edit, limit, keys, false)
}

fn site_full(
    store: MemStore,
    edit: impl Fn(Config) -> Config,
    limit: Option<u32>,
    keys: Option<ApiKeys>,
    e2ee: bool,
) -> Site {
    site_offering(store, edit, limit, keys, e2ee, false)
}

fn site_offering(
    store: MemStore,
    edit: impl Fn(Config) -> Config,
    limit: Option<u32>,
    keys: Option<ApiKeys>,
    e2ee: bool,
    device_flow: bool,
) -> Site {
    let mut config = edit(Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap());
    config.policy.recovery_key_required = false;
    let (clock, draws) = (FakeClock::default(), SeqDraws::default());
    let scope = |name: &str, write| Scope { name: name.into(), description: name.into(), connected: true, write };
    let provider = Provider {
        scopes: vec![scope("read", false), scope("write", true)],
        audiences: vec![MCP.into()],
        id_token_keys: vec![],
        dynamic_registration: true,
        device_flow,
    };
    let auth = Auth::new(config, &[1; 32], store).unwrap();
    let hooks = App::default();
    let company = External {
        id: "company".into(),
        issuer: "https://idp.example.org".into(),
        client_id: "client".into(),
        authorization_endpoint: "https://idp.example.org/authorize".into(),
        token_endpoint: "https://idp.example.org/token".into(),
        sends_iss: true,
        authoritative_for: vec!["example.org".into()],
        ..External::default()
    };
    let auth = auth.with_external(vec![company], "/welcome");
    let auth = auth
        .with_hooks(hooks.clone())
        .with_sources(clock.clone(), draws.clone())
        .with_provider(provider)
        .with_limit(limit);
    #[cfg(feature = "e2ee")]
    let auth = if e2ee { auth.with_e2ee() } else { auth };
    #[cfg(not(feature = "e2ee"))]
    assert!(!e2ee, "needs the e2ee feature");
    let auth = Arc::new(if let Some(keys) = keys { auth.with_api_keys(keys) } else { auth });
    let app =
        Router::new()
            .route("/hello", get(|w: FirstParty| async move { w.user().unwrap().to_string() }))
            .route("/change", post(|_: FirstParty| async { "changed" }))
            .route("/mine", post(|_: InPerson| async { "mine" }))
            .route("/delete", post(|f: FreshLogin<60>| async move { f.0.user().to_string() }))
            .route(
                "/api",
                post(|k: ApiKey| async move {
                    if k.0.has_scope("read") { k.user().unwrap().to_string() } else { "no".into() }
                }),
            )
            .route("/mcp", post(|a: ConnectedApp| async move { if a.0.has_scope("read") { "data" } else { "no" } }));
    let router = auth.layer(app).merge(auth.router()).merge(auth.oauth_router());
    Site { router, clock, draws, app: hooks }
}

fn site() -> Site {
    site_with(|c| c, None)
}

impl Site {
    async fn send(&self, req: Request<Body>) -> Answer {
        let res = self.router.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        Answer { status, headers, body: serde_json::from_str(&text).unwrap_or(Value::String(text)) }
    }

    async fn call(&self, method: &str, path: &str, cookie: &str, body: Value) -> Answer {
        self.call_from(None, method, path, cookie, body).await
    }

    async fn call_from(&self, ip: Option<[u8; 4]>, method: &str, path: &str, cookie: &str, body: Value) -> Answer {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json");
        let req = if cookie.is_empty() { req } else { req.header("cookie", format!("a=b; {cookie}")) };
        let mut req = req.body(Body::from(body.to_string())).unwrap();
        if let Some(ip) = ip {
            req.extensions_mut().insert(std::net::IpAddr::from(ip));
        }
        self.send(req).await
    }

    async fn nonce(&self) -> String {
        let got = self.send(Request::get("/oauth/jwks").body(Body::empty()).unwrap()).await;
        got.headers["dpop-nonce"].to_str().unwrap().to_owned()
    }

    async fn proof(&self, key: &SigningKey, method: &str, path: &str, token: Option<&str>) -> String {
        let nonce = self.nonce().await;
        let target = Target { method, path, token };
        prove(key, self.clock.now(), &mut self.draws.clone(), ISSUER, target, Some(&nonce)).unwrap()
    }

    async fn form(&self, path: &str, key: Option<&SigningKey>, fields: &[(&str, &str)]) -> Answer {
        let body = fields.iter().map(|(k, v)| format!("{k}={}", percent(v))).collect::<Vec<_>>().join("&");
        let mut req = Request::post(path).header("content-type", "application/x-www-form-urlencoded");
        if let Some(key) = key {
            req = req.header("dpop", self.proof(key, "POST", path, None).await);
        }
        self.send(req.body(Body::from(body)).unwrap()).await
    }
}

fn percent(text: &str) -> String {
    text.bytes()
        .map(|b| if b.is_ascii_alphanumeric() { char::from(b).to_string() } else { format!("%{b:02X}") })
        .collect()
}

fn cookie(a: &Answer) -> String {
    let text = a.headers["set-cookie"].to_str().unwrap();
    text.split(';').next().unwrap().to_owned()
}

fn created(soft: &SoftAuthenticator, options: &Value) -> Value {
    let made = soft.create(&unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap());
    json!({ "ceremony": options["ceremony"], "credential": { "id": b64(&soft.credential_id),
        "client_data_json": b64(&made.client_data_json), "attestation_object": b64(&made.attestation_object) } })
}

fn asserted(soft: &SoftAuthenticator, user: &str, options: &Value, count: u32) -> Value {
    let got = soft.get(&unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap(), count);
    json!({ "ceremony": options["ceremony"], "credential": { "id": b64(&soft.credential_id), "user_handle": user,
        "client_data_json": b64(&got.client_data_json), "authenticator_data": b64(&got.authenticator_data),
        "signature": b64(&got.signature) } })
}

struct Jane {
    soft: SoftAuthenticator,
    user: String,
    cookie: String,
}

async fn join(s: &Site) -> Jane {
    let soft = World::passkey(1);
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "Jane" })).await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    assert_eq!(options.body["algorithms"], json!([-7, -8, -257]));
    let done = s.call("POST", "/auth/signup/finish", "", created(&soft, &options.body)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    Jane { soft, user: done.body["user"].as_str().unwrap().to_owned(), cookie: cookie(&done) }
}

async fn login(s: &Site, j: &Jane, count: u32) -> Answer {
    let options = s.call("POST", "/auth/login/start", "", json!({})).await;
    s.call("POST", "/auth/login/finish", "", asserted(&j.soft, &j.user, &options.body, count)).await
}

#[tokio::test]
async fn signup_login_and_logout_with_a_cookie() {
    let s = site();
    let j = join(&s).await;
    let hello = s.call("GET", "/hello", &j.cookie, json!(null)).await;
    assert_eq!((hello.status, hello.body), (StatusCode::OK, json!(j.user)));
    let back = login(&s, &j, 1).await;
    let set = back.headers["set-cookie"].to_str().unwrap().to_owned();
    assert!(set.starts_with("__Host-session="), "{set}");
    for flag in ["Path=/", "HttpOnly", "Secure", "SameSite=Strict"] {
        assert!(set.contains(flag), "{flag}");
    }
    assert!(!set.contains("Domain") && back.body.get("access_token").is_none());
    assert_eq!(back.headers["cache-control"], "no-store");
    let out = s.call("DELETE", "/auth/session", &cookie(&back), json!(null)).await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert!(out.headers["set-cookie"].to_str().unwrap().contains("Max-Age=0"));
    let gone = s.call("GET", "/hello", &cookie(&back), json!(null)).await;
    assert_eq!((gone.status, &gone.body["error"]), (StatusCode::UNAUTHORIZED, &json!("unauthenticated")));
    assert_eq!(s.call("GET", "/hello", &j.cookie, json!(null)).await.status, StatusCode::OK, "the other session");
}

#[tokio::test]
async fn other_sites_cannot_use_the_cookie() {
    let s = site();
    let j = join(&s).await;
    let post = |headers: &[(&str, &str)]| {
        let mut req = Request::post("/change").header("cookie", &j.cookie);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        req.body(Body::empty()).unwrap()
    };
    let same = ("sec-fetch-site", "same-origin");
    assert_eq!(s.send(post(&[("origin", ORIGIN), same])).await.status, StatusCode::OK);
    assert_eq!(s.send(post(&[("origin", ORIGIN)])).await.status, StatusCode::OK, "an old browser");
    for bad in [
        &[][..],
        &[same],
        &[("origin", "https://evil.example")],
        &[("origin", "null")],
        &[("origin", ORIGIN), ("sec-fetch-site", "cross-site")],
        &[("origin", ORIGIN), ("sec-fetch-site", "none")],
        &[("origin", ORIGIN), ("origin", ORIGIN)],
    ] {
        assert!(!s.send(post(bad)).await.status.is_success(), "{bad:?}");
    }
    let twice = Request::get("/hello").header("cookie", format!("{}; {}", j.cookie, j.cookie));
    assert_eq!(s.send(twice.body(Body::empty()).unwrap()).await.status, StatusCode::UNAUTHORIZED);
    let options = s.call("POST", "/auth/login/start", "", json!({})).await;
    let body = asserted(&j.soft, &j.user, &options.body, 1).to_string();
    let evil = Request::post("/auth/login/finish").header("content-type", "application/json");
    let evil = evil.header("origin", "https://evil.example").body(Body::from(body)).unwrap();
    assert_eq!(s.send(evil).await.status, StatusCode::FORBIDDEN, "login from another page");
}

#[tokio::test]
async fn sensitive_handlers_ask_for_the_passkey_again() {
    let s = site();
    let j = join(&s).await;
    assert_eq!(s.call("POST", "/delete", &j.cookie, json!(null)).await.status, StatusCode::OK);
    s.clock.advance(61);
    let old = s.call("POST", "/delete", &j.cookie, json!(null)).await;
    assert_eq!((old.status, &old.body["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")));
    let options = s.call("POST", "/auth/step-up/start", &j.cookie, json!({ "action": "delete" })).await;
    let mut answer = asserted(&j.soft, &j.user, &options.body, 1);
    answer["action"] = "other".into();
    assert_eq!(s.call("POST", "/auth/step-up/finish", &j.cookie, answer.clone()).await.status, StatusCode::BAD_REQUEST);
    answer["action"] = "delete".into();
    let up = s.call("POST", "/auth/step-up/finish", &j.cookie, answer).await;
    assert_eq!(up.status, StatusCode::NO_CONTENT);
    assert_eq!(s.call("POST", "/delete", &cookie(&up), json!(null)).await.status, StatusCode::OK);
    assert_eq!(s.call("GET", "/hello", &j.cookie, json!(null)).await.status, StatusCode::UNAUTHORIZED, "old value");
}

#[tokio::test]
async fn key_bound_sessions() {
    let s = site();
    let j = join(&s).await;
    let key = SigningKey::es256(&[9; 32]).unwrap();
    let options = s.call("POST", "/auth/login/start", "", json!({})).await;
    let body = asserted(&j.soft, &j.user, &options.body, 1).to_string();
    let path = "/auth/login/finish";
    let req = Request::post(path).header("content-type", "application/json");
    let req = req.header("dpop", s.proof(&key, "POST", path, None).await).body(Body::from(body)).unwrap();
    let got = s.send(req).await;
    assert!(got.headers.get("set-cookie").is_none(), "no cookie for a key-bound session");
    let token = got.body["access_token"].as_str().unwrap().to_owned();
    let with = async |key: &SigningKey, method: &str, path: &str, token: &str| {
        let proof = s.proof(key, method, path, Some(token)).await;
        let req = Request::builder().method(method).uri(path);
        let req = req.header("authorization", format!("DPoP {token}")).header("dpop", proof);
        s.send(req.body(Body::empty()).unwrap()).await
    };
    assert_eq!(with(&key, "GET", "/hello", &token).await.status, StatusCode::OK);
    assert_eq!(with(&key, "POST", "/change", &token).await.status, StatusCode::OK, "no origin needed");
    assert_eq!(with(&SigningKey::ed25519(&[9; 32]), "GET", "/hello", &token).await.status, StatusCode::UNAUTHORIZED);
    let bearer = Request::get("/hello").header("authorization", format!("Bearer {token}"));
    assert_eq!(s.send(bearer.body(Body::empty()).unwrap()).await.status, StatusCode::UNAUTHORIZED);
    let proof = s.proof(&key, "GET", "/hello", Some(&token)).await;
    let twice = || {
        let req = Request::get("/hello").header("authorization", format!("DPoP {token}")).header("dpop", &proof);
        req.body(Body::empty()).unwrap()
    };
    assert_eq!(s.send(twice()).await.status, StatusCode::OK);
    assert_eq!(s.send(twice()).await.status, StatusCode::UNAUTHORIZED, "replay");
    let old = prove(
        &key,
        s.clock.now(),
        &mut s.draws.clone(),
        ISSUER,
        Target { method: "GET", path: "/hello", token: Some(&token) },
        None,
    )
    .unwrap();
    let req = Request::get("/hello").header("authorization", format!("DPoP {token}")).header("dpop", old);
    let got = s.send(req.body(Body::empty()).unwrap()).await;
    assert_eq!(got.body["error"], "use_dpop_nonce");
    assert!(got.headers["www-authenticate"].to_str().unwrap().contains("use_dpop_nonce"));
    let renewed = with(&key, "POST", "/auth/session", &token).await;
    let next = renewed.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(with(&key, "GET", "/hello", &next).await.status, StatusCode::OK);
}

#[tokio::test]
async fn an_old_session_becomes_a_session_of_the_same_client() {
    let store = MemStore::default();
    let user = UserId([7; 16]);
    let row = User {
        id: user,
        identifier: None,
        created: UnixTime(1),
        disabled: false,
        hold_until: None,
        recovered_at: None,
    };
    store.commit(vec![Write::insert(row)]).await.unwrap();
    let (clock, draws) = (FakeClock::default(), SeqDraws::default());
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap().with_carry_over();
    let auth = Auth::new(config, &[1; 32], store).unwrap().with_sources(clock.clone(), draws.clone());
    let auth = Arc::new(auth);
    let (state, ends) = (Arc::clone(&auth), clock.now().plus(1000));
    let carry = move |request: Parts, old: String| {
        let auth = Arc::clone(&state);
        async move {
            let old = CheckedOldSession { user, id: old.as_bytes(), ends };
            let next = carry_over_session(auth.as_ref(), &request, old).await?;
            auth.store().commit(next.writes).await?;
            Ok::<_, Refused>(next.out)
        }
    };
    let app = Router::new()
        .route("/hello", get(|w: FirstParty| async move { w.user().unwrap().to_string() }))
        .route("/carry", post(carry));
    let s = Site {
        router: auth.layer(app).merge(auth.router()).merge(auth.oauth_router()),
        clock,
        draws,
        app: App::default(),
    };

    let page = |origin| Request::post("/carry").header("origin", origin).body(Body::from("1")).unwrap();
    assert_eq!(s.send(page("https://evil.example")).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.send(Request::post("/carry").body(Body::from("1")).unwrap()).await.status, StatusCode::FORBIDDEN);
    let got = s.send(page(ORIGIN)).await;
    assert!(got.headers["set-cookie"].to_str().unwrap().contains("Max-Age=1000"));
    assert!(got.body.get("access_token").is_none());
    assert_eq!(s.call("GET", "/hello", &cookie(&got), json!(null)).await.body, user.to_string());
    assert_eq!(s.send(page(ORIGIN)).await.status, StatusCode::UNAUTHORIZED, "once");

    let key = SigningKey::es256(&[9; 32]).unwrap();
    let native = Request::post("/carry").header("dpop", s.proof(&key, "POST", "/carry", None).await);
    let got = s.send(native.body(Body::from("2")).unwrap()).await;
    assert!(got.headers.get("set-cookie").is_none());
    let token = got.body["access_token"].as_str().unwrap();
    let hello = Request::get("/hello").header("authorization", format!("DPoP {token}"));
    let hello = hello.header("dpop", s.proof(&key, "GET", "/hello", Some(token)).await);
    assert_eq!(s.send(hello.body(Body::empty()).unwrap()).await.body, user.to_string());
    let forged = Request::post("/carry").header("origin", ORIGIN).header("dpop", "x");
    assert_eq!(s.send(forged.body(Body::from("3")).unwrap()).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn passkeys_sessions_and_events() {
    let store = MemStore::default();
    let s = site_offering(store.clone(), |c| c, None, None, false, false);
    let j = join(&s).await;
    let second = World::passkey(2);
    let names = json!({ "user_name": "jane", "display_name": "Jane" });
    let options = s.call("POST", "/auth/passkeys/start", &j.cookie, names).await;
    let add = s.call("POST", "/auth/passkeys", &j.cookie, created(&second, &options.body)).await;
    assert_eq!(add.status, StatusCode::CREATED);
    let list = s.call("GET", "/auth/passkeys", &j.cookie, json!(null)).await;
    assert_eq!(list.body.as_array().unwrap().len(), 2);
    let path = format!("/auth/passkeys/{}", b64(&second.credential_id));
    assert_eq!(s.call("DELETE", &path, &j.cookie, json!(null)).await.status, StatusCode::NO_CONTENT);
    let path = format!("/auth/passkeys/{}", b64(&j.soft.credential_id));
    assert_eq!(s.call("DELETE", &path, &j.cookie, json!(null)).await.status, StatusCode::CONFLICT, "the last one");
    s.clock.advance(901);
    assert_eq!(s.call("DELETE", &path, &j.cookie, json!(null)).await.body["error"], "step_up_required");
    let other = login(&s, &j, 1).await;
    let rows = s.call("GET", "/auth/sessions", &j.cookie, json!(null)).await;
    assert_eq!(rows.body.as_array().unwrap().iter().filter(|r| r["current"] == true).count(), 1);
    assert!(rows.body.as_array().unwrap().iter().all(|r| r["passkey"] == b64(&j.soft.credential_id)), "which one");
    let id = other.body["session"].as_str().unwrap();
    assert_eq!(s.call("DELETE", &format!("/auth/sessions/{id}"), &j.cookie, json!(null)).await.status, 204);
    assert_eq!(s.call("GET", "/hello", &cookie(&other), json!(null)).await.status, StatusCode::UNAUTHORIZED);
    let events = s.call("GET", "/auth/events", &j.cookie, json!(null)).await;
    let mut actions: Vec<&str> =
        events.body.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    actions.sort_unstable();
    assert_eq!(actions, ["login", "logout", "passkey_add", "passkey_remove", "signup"]);
    let user = auth_chad_core::row::Field::store(UserId::parse(&j.user).unwrap());
    store.race(store.get::<User>(&[user]).await.unwrap().unwrap().touch());
    let out = s.call("DELETE", "/auth/sessions", &j.cookie, json!(null)).await;
    assert_eq!(out.status, StatusCode::NO_CONTENT, "also with another change of the account at that moment");
    assert_eq!(s.call("GET", "/hello", &j.cookie, json!(null)).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn invites() {
    let s = site();
    let j = join(&s).await;
    let made = s.call("POST", "/auth/invites", &j.cookie, json!({})).await;
    let token = made.body["token"].as_str().unwrap().to_owned();
    let open = format!("/auth/invites/{token}");
    assert_eq!(s.call("GET", &open, "", json!(null)).await.status, StatusCode::NO_CONTENT);
    let list = s.call("GET", "/auth/invites", &j.cookie, json!(null)).await;
    assert!(!list.body.to_string().contains(&token), "a list does not show the link");
    let id = list.body[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(s.call("DELETE", &format!("/auth/invites/{id}"), &j.cookie, json!(null)).await.status, 204);
    assert_eq!(s.call("GET", &open, "", json!(null)).await.status, StatusCode::NOT_FOUND);
    assert_eq!(s.call("POST", "/auth/invites", "", json!({})).await.status, StatusCode::UNAUTHORIZED);
    let closed = site_with(|c| c.with_policy(Policy::invite_only()), None);
    let got = closed.call("POST", "/auth/signup/start", "", json!({ "display_name": "X" })).await;
    assert_eq!((got.status, &got.body["error"]), (StatusCode::FORBIDDEN, &json!("signup_closed")));
}

#[tokio::test]
async fn a_passkey_change_queues_a_notice_to_the_hook_s_address() {
    use auth_chad_core::rows::Outbox;
    let store = MemStore::default();
    let s = site_of(store.clone(), |c| c, None, None);
    let j = named(&s, 4, "jane").await;
    let anonymous = join(&s).await;
    for (who, seed) in [(&j.cookie, 2), (&anonymous.cookie, 3)] {
        let names = json!({ "user_name": "x", "display_name": "X" });
        let options = s.call("POST", "/auth/passkeys/start", who, names).await;
        let new = World::passkey(seed);
        assert_eq!(s.call("POST", "/auth/passkeys", who, created(&new, &options.body)).await.status, 201);
        let path = format!("/auth/passkeys/{}", b64(&new.credential_id));
        assert_eq!(s.call("DELETE", &path, who, json!(null)).await.status, 204);
    }
    let kind = auth_chad_core::Value::Text(auth_chad_recovery::PASSKEY_CHANGED.into());
    let mut queued = store.find_by::<Outbox>("kind", kind).await.unwrap();
    queued.sort_by_key(|r| r.row.id);
    let queued: Vec<_> = queued.iter().map(|r| (r.row.to.as_str(), r.row.data.as_str())).collect();
    assert_eq!(queued, [("jane@example.com", "added"), ("jane@example.com", "removed")], "none without an address");
}

/// A device that polls while the person decides changes the same row.
#[tokio::test]
async fn a_poll_and_a_decision_at_the_same_moment_both_work() {
    use auth_chad_core::rows::{DeviceRequest, RequestState};
    let store = MemStore::default();
    let s = site_of(store.clone(), |c| c, None, None);
    let j = join(&s).await;
    let key = SigningKey::ed25519(&[33; 32]);
    let ask = async || {
        let asked = s.form("/oauth/device_authorization", Some(&key), &[("device_name", "laptop")]).await;
        let text = |name: &str| asked.body[name].as_str().unwrap().to_owned();
        let hash = auth_chad_core::token_hash(&text("device_code"));
        let row = store.get::<DeviceRequest>(&[auth_chad_core::row::Field::store(hash)]).await.unwrap().unwrap();
        (text("user_code"), text("device_code"), row)
    };
    let polls = |row: &Stored<DeviceRequest>, count: u64| {
        for n in 0..count {
            let polled = DeviceRequest { last_poll: Some(auth_chad_core::UnixTime(n)), ..row.row.clone() };
            store.race(Stored { row: row.row.clone(), version: row.version + n }.replace(polled));
        }
    };
    let poll = async |code: &str| {
        let fields = [("grant_type", auth_chad_device_grant()), ("device_code", code)];
        s.form("/oauth/token", Some(&key), &fields).await.body
    };
    let decide = async |code: &str, what: &str| {
        s.call("POST", &format!("/auth/device/{code}/{what}"), &j.cookie, json!({})).await.status
    };

    let (code, device_code, row) = ask().await;
    polls(&row, 2);
    assert_eq!(decide(&code, "approve").await, 204, "two polls came first");
    assert!(poll(&device_code).await["access_token"].is_string());

    let (code, device_code, row) = ask().await;
    polls(&row, 2);
    assert_eq!(decide(&code, "deny").await, 204);
    assert_eq!(poll(&device_code).await["error"], "access_denied");

    let (_, device_code, row) = ask().await;
    store.race(row.replace(DeviceRequest { state: RequestState::Denied, ..row.row.clone() }));
    assert_eq!(poll(&device_code).await["error"], "authorization_pending", "the decision came first");
    assert_eq!(poll(&device_code).await["error"], "access_denied", "the next poll sees it");

    let (code, _, row) = ask().await;
    store.race(row.replace(DeviceRequest { state: RequestState::Denied, ..row.row.clone() }));
    assert_eq!(decide(&code, "approve").await, StatusCode::CONFLICT, "another decision is not undone");
}

#[tokio::test]
async fn devices() {
    let s = site();
    let j = join(&s).await;
    let key = SigningKey::ed25519(&[33; 32]);
    let asked =
        s.form("/oauth/device_authorization", Some(&key), &[("device_name", "laptop"), ("scope", "user")]).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let code = asked.body["user_code"].as_str().unwrap().to_owned();
    assert_eq!(asked.body["verification_uri"], format!("{ORIGIN}/device"));
    let device_code = asked.body["device_code"].as_str().unwrap().to_owned();
    let grant = auth_chad_device_grant();
    let poll =
        async || s.form("/oauth/token", Some(&key), &[("grant_type", grant), ("device_code", &device_code)]).await;
    assert_eq!(poll().await.body["error"], "authorization_pending");
    assert_eq!(poll().await.body["error"], "slow_down");
    let page = s.call("GET", &format!("/auth/device/{code}"), &j.cookie, json!(null)).await;
    assert_eq!((&page.body["name"], page.body["fingerprint"].as_str().unwrap().len()), (&json!("laptop"), 24));
    assert_eq!(page.body["public_key"], auth_chad_keys::canonical(&key.public()), "for a fingerprint of its own");
    let approve = format!("/auth/device/{code}/approve");
    s.clock.advance(901);
    assert_eq!(s.call("POST", &approve, &j.cookie, json!({})).await.status, StatusCode::UNAUTHORIZED, "not fresh");
    let asked =
        s.form("/oauth/device_authorization", Some(&key), &[("device_name", "x"), ("scope", "forbidden")]).await;
    let code = asked.body["user_code"].as_str().unwrap().to_owned();
    let fresh = cookie(&login(&s, &j, 1).await);
    let approve = format!("/auth/device/{code}/approve");
    assert_eq!(
        s.call("POST", &approve, &fresh, json!({})).await.status,
        StatusCode::FORBIDDEN,
        "the application said no"
    );
    let page = s.call("GET", &format!("/auth/device/{code}"), &fresh, json!(null)).await;
    assert_eq!(page.status, StatusCode::FORBIDDEN, "nor may see it");
    let deny = s.call("POST", &format!("/auth/device/{code}/deny"), &fresh, json!({})).await;
    assert_eq!(deny.status, StatusCode::FORBIDDEN, "nor deny it");
    let never = s.form("/oauth/device_authorization", Some(&key), &[("device_name", "n"), ("scope", "never")]).await;
    assert_eq!((never.status, &never.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_scope")));
    let asked = s.form("/oauth/device_authorization", Some(&key), &[("device_name", "d")]).await;
    let code = asked.body["user_code"].as_str().unwrap().to_owned();
    let approve = format!("/auth/device/{code}/approve");
    let refused = s.call("POST", &approve, &fresh, json!({ "app": { "refuse": true } })).await;
    assert_eq!(refused.status, StatusCode::BAD_REQUEST, "the application refused the commit");
    let busy = s.call("POST", &approve, &fresh, json!({ "app": { "busy": true } })).await;
    assert_eq!((busy.status, &busy.body["error"]), (StatusCode::CONFLICT, &json!("rotation_required")), "its own code");
    let machine = s.call("POST", &approve, &fresh, json!({ "machine": true })).await;
    assert_eq!(machine.status, StatusCode::FORBIDDEN, "this scope gives no machine");
    assert_eq!(s.call("POST", &format!("/auth/device/{code}/deny"), &fresh, json!({})).await.status, 204);
    let other = SigningKey::ed25519(&[33; 32]);
    let asked =
        s.form("/oauth/device_authorization", Some(&other), &[("device_name", "m"), ("scope", "machine")]).await;
    let code = asked.body["user_code"].as_str().unwrap().to_owned();
    let path = format!("/auth/device/{code}/approve");
    assert_eq!(s.call_from(Some([192, 0, 2, 8]), "POST", &path, &fresh, json!({})).await.status, 204);
    assert_eq!(s.app.approved_from.lock().unwrap().as_deref(), Some("192.0.2.8"), "the hook sees the address");
    let machines = s.call("GET", "/auth/devices?kind=machine", &fresh, json!(null)).await;
    assert_eq!(machines.body.as_array().unwrap().len(), 1, "the scope made it a machine");
    let machine_id = machines.body[0]["id"].as_str().unwrap().to_owned();
    let revoke = s.call("DELETE", &format!("/auth/devices/{machine_id}"), &fresh, json!(null)).await;
    assert_eq!(revoke.status, StatusCode::FORBIDDEN, "the application keeps machines");
    let rename = s.call("PATCH", &format!("/auth/devices/{machine_id}"), &fresh, json!({ "name": "ci" })).await;
    assert_eq!(rename.status, StatusCode::FORBIDDEN, "the application names its machines itself");
    let asked = s.form("/oauth/device_authorization", Some(&key), &[("device_name", "y")]).await;
    let code = asked.body["user_code"].as_str().unwrap().to_owned();
    let device_code = asked.body["device_code"].as_str().unwrap().to_owned();
    assert_eq!(s.call("POST", &format!("/auth/device/{code}/approve"), &fresh, json!({})).await.status, 204);
    let got = s.form("/oauth/token", Some(&key), &[("grant_type", grant), ("device_code", &device_code)]).await;
    let token = got.body["access_token"].as_str().unwrap().to_owned();
    let proof = s.proof(&key, "GET", "/hello", Some(&token)).await;
    let req = Request::get("/hello").header("authorization", format!("DPoP {token}")).header("dpop", proof);
    assert_eq!(s.send(req.body(Body::empty()).unwrap()).await.status, StatusCode::OK);
    let rows = s.call("GET", "/auth/devices?kind=user", &fresh, json!(null)).await;
    assert_eq!(rows.body.as_array().unwrap().len(), 1);
    assert_eq!(rows.body[0]["public_key"], auth_chad_keys::canonical(&key.public()));
    assert_eq!(rows.body[0]["data"], "");
    let id = rows.body[0]["id"].as_str().unwrap().to_owned();
    let rename = async |id: &str, body: Value| s.call("PATCH", &format!("/auth/devices/{id}"), &j.cookie, body).await;
    assert_eq!(rename(&id, json!({ "name": "work laptop" })).await.status, 204, "no fresh login, as for a revoke");
    let rows = s.call("GET", "/auth/devices?kind=user", &fresh, json!(null)).await;
    assert_eq!(rows.body[0]["name"], "work laptop");
    for bad in [json!({ "name": "" }), json!({ "name": "a\u{7}b" }), json!({ "name": "x".repeat(65) })] {
        let got = rename(&id, bad.clone()).await;
        assert_eq!((got.status, &got.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_request")), "{bad}");
    }
    let bob = named(&s, 3, "bob").await;
    let theirs = s.call("PATCH", &format!("/auth/devices/{id}"), &bob.cookie, json!({ "name": "mine" })).await;
    assert_eq!((theirs.status, &theirs.body["error"]), (StatusCode::NOT_FOUND, &json!("not_found")), "another account");
    let rows = s.call("GET", "/auth/devices?kind=user", &fresh, json!(null)).await;
    assert_eq!(rows.body[0]["name"], "work laptop", "unchanged");
    assert_eq!(rename("AAAAAAAAAAAAAAAAAAAAAA", json!({ "name": "n" })).await.status, StatusCode::NOT_FOUND);
    assert_eq!(rename("nope", json!({ "name": "n" })).await.status, StatusCode::NOT_FOUND);
    assert_eq!(s.call("DELETE", &format!("/auth/devices/{id}"), &fresh, json!(null)).await.status, 204);
    assert_eq!(rename(&id, json!({ "name": "back" })).await.status, StatusCode::NOT_FOUND, "a revoked device");
    let proof = s.proof(&key, "GET", "/hello", Some(&token)).await;
    let req = Request::get("/hello").header("authorization", format!("DPoP {token}")).header("dpop", proof);
    assert_eq!(s.send(req.body(Body::empty()).unwrap()).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(s.form("/oauth/device_authorization", None, &[("device_name", "z")]).await.status, 400);
}

const fn auth_chad_device_grant() -> &'static str {
    "urn:ietf:params:oauth:grant-type:device_code"
}

#[tokio::test]
async fn a_connected_app_finds_its_way_from_the_api() {
    let s = site();
    let j = join(&s).await;
    let get = async |path: &str| s.send(Request::get(path).body(Body::empty()).unwrap()).await;
    let refused = s.send(Request::post("/mcp").body(Body::empty()).unwrap()).await;
    let challenge = refused.headers["www-authenticate"].to_str().unwrap();
    let at = challenge.split("resource_metadata=\"").nth(1).unwrap().trim_end_matches('"');
    assert_eq!(at, "https://api.example.com/.well-known/oauth-protected-resource/mcp");
    let api = get("/.well-known/oauth-protected-resource/mcp").await;
    assert_eq!((&api.body["resource"], &api.body["authorization_servers"][0]), (&json!(MCP), &json!(ISSUER)));
    let meta = get("/.well-known/oauth-authorization-server").await;
    assert_eq!(meta.headers["access-control-allow-origin"], "*");
    assert_eq!(meta.body["client_id_metadata_document_supported"], true);
    let verifier = "v".repeat(43);
    let challenge = b64(&auth_chad_core::crypto::sha256(verifier.as_bytes()));
    let url = |client: &str, redirect: &str| {
        format!(
            "/oauth/authorize?response_type=code&client_id={}&redirect_uri={}&scope=read&state=s&code_challenge={challenge}&code_challenge_method=S256&resource={}",
            percent(client),
            percent(redirect),
            percent(MCP)
        )
    };
    let cb = "https://app.example.org/cb";
    assert_eq!(get(&url("https://unknown.example/x.json", cb)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(get(&url(DOC, "https://evil.example/cb")).await.status, StatusCode::BAD_REQUEST);
    let sent = get(&url(DOC, cb)).await;
    assert_eq!(sent.status, StatusCode::SEE_OTHER, "{}", sent.body);
    let to = sent.headers["location"].to_str().unwrap();
    let id = to.strip_prefix("/consent?request=").unwrap().to_owned();
    let shown = s.call("GET", &format!("/auth/consent/{id}"), &j.cookie, json!(null)).await;
    assert_eq!((&shown.body["client_name"], &shown.body["redirect_uri"]), (&json!("App"), &json!(cb)));
    assert_eq!(s.call("GET", &format!("/auth/consent/{id}"), "", json!(null)).await.status, 401);
    let yes = s.call("POST", &format!("/auth/consent/{id}"), &j.cookie, json!({ "allow": true })).await;
    let back = yes.body["redirect"].as_str().unwrap();
    let code = back.split("code=").nth(1).unwrap().split('&').next().unwrap();
    let fields = [
        ("grant_type", "authorization_code"),
        ("client_id", DOC),
        ("code", code),
        ("code_verifier", &verifier),
        ("redirect_uri", cb),
    ];
    let got = s.form("/oauth/token", None, &fields).await;
    assert_eq!((got.status, &got.body["token_type"]), (StatusCode::OK, &json!("Bearer")), "{}", got.body);
    let token = got.body["access_token"].as_str().unwrap().to_owned();
    let mcp = |token: &str| {
        Request::post("/mcp").header("authorization", format!("Bearer {token}")).body(Body::empty()).unwrap()
    };
    assert_eq!(s.send(mcp(&token)).await.body, json!("data"));
    let as_key = s.send(with_key("POST", "/api", &token)).await;
    assert_eq!(as_key.status, StatusCode::FORBIDDEN, "a connected app is no API key");
    assert_eq!(as_key.headers["www-authenticate"], r#"Bearer error="insufficient_scope""#);
    let hello = Request::get("/hello").header("authorization", format!("Bearer {token}"));
    assert_eq!(s.send(hello.body(Body::empty()).unwrap()).await.status, 401, "never first-party");
    let cookie_as_app = Request::post("/mcp").header("cookie", &j.cookie).body(Body::empty()).unwrap();
    assert_eq!(s.send(cookie_as_app).await.status, 401);
    let refresh = got.body["refresh_token"].as_str().unwrap().to_owned();
    let again = [("grant_type", "refresh_token"), ("client_id", DOC), ("refresh_token", &refresh)];
    assert_eq!(s.form("/oauth/token", None, &again).await.status, StatusCode::OK);
    assert_eq!(s.form("/oauth/token", None, &again).await.body["error"], "invalid_grant");
    assert_eq!(s.send(mcp(&token)).await.status, 401, "reuse ended the grant");
    assert_eq!(s.call("GET", "/auth/apps", &j.cookie, json!(null)).await.body, json!([]));
    let body = json!({ "redirect_uris": ["http://127.0.0.1/cb"], "client_name": "CLI" }).to_string();
    let made = s.send(Request::post("/oauth/register").body(Body::from(body)).unwrap()).await;
    assert_eq!((made.status, &made.body["token_endpoint_auth_method"]), (StatusCode::CREATED, &json!("none")));
    let client = made.body["client_id"].as_str().unwrap();
    assert_eq!(get(&url(client, "http://127.0.0.1:5050/cb")).await.status, StatusCode::SEE_OTHER);
    let sent = get(&url(DOC, cb)).await;
    let id = sent.headers["location"].to_str().unwrap().strip_prefix("/consent?request=").unwrap();
    let yes = s.call("POST", &format!("/auth/consent/{id}"), &j.cookie, json!({ "allow": true })).await;
    let back = yes.body["redirect"].as_str().unwrap();
    let code = back.split("code=").nth(1).unwrap().split('&').next().unwrap();
    let fields = [fields[0], fields[1], ("code", code), fields[3], fields[4]];
    let got = s.form("/oauth/token", None, &fields).await;
    let refresh = got.body["refresh_token"].as_str().unwrap();
    s.clock.advance(25 * 3600);
    let again = [("grant_type", "refresh_token"), ("client_id", DOC), ("refresh_token", refresh)];
    let next = s.form("/oauth/token", None, &again).await;
    assert_eq!(next.status, StatusCode::OK, "reads the old client document again");
}

async fn registered(s: &Site) -> Answer {
    let body = json!({ "redirect_uris": ["http://127.0.0.1/cb"], "client_name": "Agent" }).to_string();
    s.send(Request::post("/oauth/register").body(Body::from(body)).unwrap()).await
}

#[tokio::test]
async fn an_app_without_a_browser_connects_with_a_code() {
    use auth_chad_core::rows::AuthCode;
    let store = MemStore::default();
    let s = site_offering(store.clone(), |c| c, None, None, false, true);
    let j = join(&s).await;
    let grant = auth_chad_device_grant();
    let meta = s.send(Request::get("/.well-known/oauth-authorization-server").body(Body::empty()).unwrap()).await;
    assert_eq!(meta.body["device_authorization_endpoint"], format!("{ISSUER}/oauth/device_authorization"));
    let made = registered(&s).await;
    assert_eq!(made.body["grant_types"], json!(["authorization_code", "refresh_token", grant]));
    let body = json!({ "grant_types": [grant], "client_name": "Agent" }).to_string();
    let made = s.send(Request::post("/oauth/register").body(Body::from(body)).unwrap()).await;
    assert_eq!((made.status, &made.body["redirect_uris"]), (StatusCode::CREATED, &json!([])), "{}", made.body);
    assert_eq!(
        (&made.body["grant_types"], &made.body["response_types"]),
        (&json!(["refresh_token", grant]), &json!([]))
    );
    let client = made.body["client_id"].as_str().unwrap().to_owned();
    let start = async || {
        let fields = [("client_id", client.as_str()), ("scope", "read"), ("resource", MCP)];
        let asked = s.form("/oauth/device_authorization", None, &fields).await;
        assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
        let text = |name: &str| asked.body[name].as_str().unwrap().to_owned();
        let page = format!("{ORIGIN}/connect");
        assert_eq!(text("verification_uri"), page);
        assert_eq!(text("verification_uri_complete"), format!("{page}?user_code={}", text("user_code")));
        (text("device_code"), text("user_code"))
    };
    let poll = async |key: Option<&SigningKey>, code: &str| {
        let fields = [("grant_type", grant), ("client_id", client.as_str()), ("device_code", code)];
        s.form("/oauth/token", key, &fields).await
    };
    let choose = async |code: &str, allow: bool| {
        s.call("POST", &format!("/auth/consent/device/{code}"), &j.cookie, json!({ "allow": allow })).await.status
    };

    let taken = async |key: &str| {
        let write = auth_chad_core::shared::place(&store, key, s.clock.now(), 3600, 30).await.unwrap().unwrap();
        store.race(write);
    };
    taken("app_device_ip.-").await;
    let (device_code, code) = start().await;
    let pending = poll(None, &device_code).await;
    assert_eq!((pending.status, &pending.body["error"]), (StatusCode::BAD_REQUEST, &json!("authorization_pending")));
    assert_eq!(poll(None, &device_code).await.body["error"], "slow_down");
    let path = format!("/auth/consent/device/{code}");
    assert_eq!(s.call("GET", &path, "", json!(null)).await.status, StatusCode::UNAUTHORIZED);
    taken(&format!("app_user_code.{}", j.user)).await;
    let shown = s.call("GET", &path, &j.cookie, json!(null)).await.body;
    assert_eq!((&shown["client_name"], &shown["client_id"]), (&json!("Agent"), &json!(client)));
    assert_eq!((&shown["user_code"], &shown["scopes"][0]["name"]), (&json!(code), &json!("read")));
    assert!(shown.get("redirect_uri").is_none(), "it proves nothing here");
    for (action, body) in [("", json!(null)), ("/approve", json!({})), ("/deny", json!({}))] {
        let method = if action.is_empty() { "GET" } else { "POST" };
        let own = s.call(method, &format!("/auth/device/{code}{action}"), &j.cookie, body).await;
        assert_eq!(own.status, StatusCode::NOT_FOUND, "not a device of the application");
    }
    taken(&format!("app_user_code.{}", j.user)).await;
    assert_eq!(choose(&code, true).await, StatusCode::NO_CONTENT);

    let hash = auth_chad_core::token_hash(&device_code);
    let row = store.get::<AuthCode>(&[auth_chad_core::row::Field::store(hash)]).await.unwrap().unwrap();
    store.race(row.touch());
    assert_eq!(poll(None, &device_code).await.body["error"], "authorization_pending", "another poll at that moment");
    let got = poll(None, &device_code).await.body;
    assert_eq!((&got["token_type"], got["refresh_token"].is_string()), (&json!("Bearer"), true), "{got}");
    assert!(got.get("device_id").is_none());
    let bearer = |path: &str| {
        let token = format!("Bearer {}", got["access_token"].as_str().unwrap());
        Request::post(path).header("authorization", token).body(Body::empty()).unwrap()
    };
    assert_eq!(s.send(bearer("/mcp")).await.body, json!("data"));
    assert_eq!(s.send(bearer("/change")).await.status, StatusCode::UNAUTHORIZED, "never first-party");
    let apps = s.call("GET", "/auth/apps", &j.cookie, json!(null)).await.body;
    assert_eq!((&apps[0]["client"], &apps[0]["client_name"]), (&json!(client), &json!("Agent")));
    let end = format!("/auth/apps/{}", apps[0]["id"].as_str().unwrap());
    assert_eq!(s.call("DELETE", &end, &j.cookie, json!(null)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(s.send(bearer("/mcp")).await.status, StatusCode::UNAUTHORIZED);

    let (device_code, code) = start().await;
    assert_eq!(choose(&code, false).await, StatusCode::NO_CONTENT);
    assert_eq!(poll(None, &device_code).await.body["error"], "access_denied");

    let key = SigningKey::es256(&[34; 32]).unwrap();
    let (device_code, code) = start().await;
    assert_eq!(choose(&code, true).await, StatusCode::NO_CONTENT);
    assert_eq!(poll(Some(&key), &device_code).await.body["token_type"], "DPoP", "an app can offer a key");

    let fields = [("device_name", "laptop"), ("client_id", client.as_str())];
    let own = s.form("/oauth/device_authorization", Some(&key), &fields).await.body;
    assert!(own["device_id"].is_string(), "a proof means a device of the application");
    let (device_code, code) = (own["device_code"].as_str().unwrap(), own["user_code"].as_str().unwrap());
    assert_eq!(choose(code, true).await, StatusCode::NOT_FOUND);
    assert_eq!(poll(None, device_code).await.body["error"], "invalid_grant");
    let yes = s.call("POST", &format!("/auth/device/{code}/approve"), &j.cookie, json!({})).await;
    assert_eq!(yes.status, StatusCode::NO_CONTENT);
    assert!(poll(Some(&key), device_code).await.body["device_id"].is_string());
}

#[tokio::test]
async fn the_device_flow_of_apps_is_off_by_default() {
    let s = site();
    let j = join(&s).await;
    let meta = s.send(Request::get("/.well-known/oauth-authorization-server").body(Body::empty()).unwrap()).await;
    assert!(meta.body.get("device_authorization_endpoint").is_none());
    let made = registered(&s).await;
    assert_eq!(made.body["grant_types"], json!(["authorization_code", "refresh_token"]));
    let client = made.body["client_id"].as_str().unwrap();
    let fields = [("client_id", client), ("scope", "read"), ("resource", MCP)];
    let asked = s.form("/oauth/device_authorization", None, &fields).await;
    assert_eq!((asked.status, &asked.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_request")));
    let fields = [("grant_type", auth_chad_device_grant()), ("client_id", client), ("device_code", "x")];
    assert_eq!(s.form("/oauth/token", None, &fields).await.body["error"], "invalid_dpop_proof");
    let page = s.call("GET", "/auth/consent/device/BBBB-BBBB", &j.cookie, json!(null)).await;
    assert_eq!(page.status, StatusCode::NOT_FOUND);
}

/// Each reading is a millisecond later than the one before. The first is the last millisecond of a second.
struct EndOfSecond(std::sync::atomic::AtomicU64);

impl auth_chad_core::Clock for EndOfSecond {
    fn now(&self) -> auth_chad_core::UnixTime {
        self.now_millis().0
    }

    fn now_millis(&self) -> (auth_chad_core::UnixTime, u16) {
        let at = self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        (auth_chad_core::UnixTime(at / 1000), u16::try_from(at % 1000).unwrap())
    }
}

#[test]
fn the_time_of_a_request_is_one_reading_of_the_clock() {
    use auth_chad_axum::Service;
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let clock = EndOfSecond(1_800_000_000_999.into());
    let auth = Auth::new(config, &[1; 32], MemStore::default()).unwrap().with_sources(clock, SeqDraws::default());
    let times = [(); 3].map(|()| {
        let p = auth.auth();
        (p.now.0, p.millis)
    });
    assert_eq!(times, [(1_800_000_000, 999), (1_800_000_001, 0), (1_800_000_001, 1)]);
}

#[tokio::test]
async fn limits_and_bad_requests() {
    let s = site_with(|c| c, Some(3));
    for n in 0..5 {
        let got = s.call("POST", "/auth/login/start", "", json!({})).await;
        assert_eq!(got.status.is_success(), n < 3, "{n}");
    }
    let s = site();
    for (path, body) in [("/auth/login/finish", "{}"), ("/auth/signup/start", "x"), ("/oauth/token", "")] {
        let req = Request::post(path).header("content-type", "application/json").header("origin", ORIGIN);
        let got = s.send(req.body(Body::from(body)).unwrap()).await;
        assert!(got.status.is_client_error(), "{path} {}", got.status);
    }
    let bad = [("grant_type", "password"), ("username", "x")];
    assert_eq!(s.form("/oauth/token", None, &bad).await.body["error"], "unsupported_grant_type");
    let js = s.send(Request::get("/auth/auth-chad.js").body(Body::empty()).unwrap()).await;
    assert!(js.headers["content-type"].to_str().unwrap().starts_with("text/javascript"));
    let mldsa = s.send(Request::get("/auth/mldsa65.js").body(Body::empty()).unwrap()).await;
    assert!(mldsa.headers["content-type"].to_str().unwrap().starts_with("text/javascript"));
    assert!(UserId::parse("x").is_none());
}

#[tokio::test]
async fn the_caller_is_found_once_for_every_layer() {
    let s = site();
    let j = join(&s).await;
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let bare = Arc::new(Auth::new(config, &[1; 32], MemStore::default()).unwrap());
    let routes = || {
        Router::new()
            .route("/me", get(|_: FirstParty| async { "in" }))
            .route("/page", get(|w: Option<FirstParty>| async move { if w.is_some() { "user" } else { "visitor" } }))
    };
    let ask = |router: Router, path: &str, cookie: &str| {
        let req = Request::get(path.to_owned()).header("cookie", cookie.to_owned()).body(Body::empty()).unwrap();
        async move { router.oneshot(req).await.unwrap() }
    };
    let forgot = ask(routes(), "/me", &j.cookie).await;
    assert_eq!(forgot.status(), StatusCode::SERVICE_UNAVAILABLE, "no layer: nobody enters");
    assert_eq!(ask(routes(), "/page", &j.cookie).await.status(), StatusCode::SERVICE_UNAVAILABLE);
    let twice = bare.layer(bare.layer(routes()));
    let text = |r: axum::response::Response| async { r.into_body().collect().await.unwrap().to_bytes() };
    assert_eq!(text(ask(twice.clone(), "/page", "").await).await, "visitor");
    assert_eq!(text(ask(twice.clone(), "/page", "__Host-session=old").await).await, "visitor", "a stale cookie");
    assert_eq!(ask(twice, "/me", "__Host-session=old").await.status(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_key_caller_gets_a_nonce_from_any_route_and_renews() {
    let s = site();
    let key = SigningKey::ed25519(&[8; 32]);
    let soft = World::passkey(1);
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "Jane" })).await;
    let proof = s.proof(&key, "POST", "/auth/signup/finish", None).await;
    let req = Request::post("/auth/signup/finish").header("content-type", "application/json").header("dpop", proof);
    let done = s.send(req.body(Body::from(created(&soft, &options.body).to_string())).unwrap()).await;
    let token = done.body["access_token"].as_str().unwrap().to_owned();
    let with = |method: &str, path: &str, token: &str, proof: String| {
        let req = Request::builder().method(method).uri(path).header("authorization", format!("DPoP {token}"));
        req.header("dpop", proof).body(Body::empty()).unwrap()
    };
    let proof = s.proof(&key, "GET", "/hello", Some(&token)).await;
    assert_eq!(s.send(with("GET", "/hello", &token, proof.clone())).await.status, StatusCode::OK);
    let again = s.send(with("GET", "/hello", &token, proof)).await;
    assert_eq!((again.status, again.headers.contains_key("dpop-nonce")), (StatusCode::UNAUTHORIZED, true), "replay");
    let proof = s.proof(&key, "POST", "/auth/session", Some(&token)).await;
    let next = s.send(with("POST", "/auth/session", &token, proof)).await;
    assert_eq!(next.status, StatusCode::OK, "{}", next.body);
    let token = next.body["access_token"].as_str().unwrap().to_owned();
    let proof = s.proof(&key, "GET", "/hello", Some(&token)).await;
    assert_eq!(s.send(with("GET", "/hello", &token, proof)).await.status, StatusCode::OK);
}

async fn named(s: &Site, seed: u8, name: &str) -> Jane {
    let soft = World::passkey(seed);
    let body = json!({ "display_name": name, "identifier": name });
    let options = s.call("POST", "/auth/signup/start", "", body).await;
    let done = s.call("POST", "/auth/signup/finish", "", created(&soft, &options.body)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    Jane { soft, user: done.body["user"].as_str().unwrap().to_owned(), cookie: cookie(&done) }
}

async fn mails(s: &Site, count: usize) -> Vec<String> {
    for _ in 0..200 {
        let found = s.app.mails.lock().unwrap().clone();
        if found.len() >= count {
            return found;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    s.app.mails.lock().unwrap().clone()
}

async fn use_link(s: &Site, token: &str, seed: u8) -> (SoftAuthenticator, Answer) {
    let soft = World::passkey(seed);
    let body = json!({ "token": token, "user_name": "jane", "display_name": "Jane" });
    let options = s.call("POST", "/auth/recovery/link/start", "", body).await;
    if options.status != StatusCode::OK {
        return (soft, options);
    }
    let done = s.call("POST", "/auth/recovery/link/finish", "", created(&soft, &options.body)).await;
    (soft, done)
}

#[tokio::test]
async fn recovery_by_email() {
    let s = site_with(Config::with_email_recovery, None);
    let j = named(&s, 1, "jane").await;
    for address in ["nobody@example.com", "jane@example.com", "jane@example.com"] {
        let got = s.call("POST", "/auth/recovery/email", "", json!({ "address": address })).await;
        assert_eq!((got.status, got.body), (StatusCode::ACCEPTED, json!("")), "the same answer");
    }
    let sent = mails(&s, 2).await;
    assert_eq!(sent.len(), 2, "one link and one notice: {sent:?}");
    let token = sent.iter().find_map(|m| m.strip_prefix("link jane@example.com ")).unwrap().to_owned();
    let seen = s.call("GET", "/auth/recovery", &j.cookie, json!(null)).await.body;
    assert_eq!((&seen["ready_at"], &seen["has_key"]), (&json!(s.clock.now().0 + 86_400), &json!(false)));
    assert_eq!(use_link(&s, &token, 2).await.1.body["error"], "authorization_pending");
    s.clock.advance(86_400);
    let (_, done) = use_link(&s, &token, 2).await;
    assert_eq!((done.status, &done.body["user"]), (StatusCode::OK, &json!(j.user)));
    let next = cookie(&done);
    assert_eq!(s.call("GET", "/hello", &next, json!(null)).await.status, StatusCode::OK);
    assert_eq!(s.call("GET", "/hello", &j.cookie, json!(null)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(use_link(&s, &token, 3).await.1.status, StatusCode::NOT_FOUND, "once");
    let refused = s.call("POST", "/auth/recovery/undo", &next, json!({})).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "the new passkey cannot keep the account for itself");
    let mine = cookie(&login(&s, &j, 1).await);
    assert!(s.call("GET", "/auth/recovery", &mine, json!(null)).await.body["hold_until"].is_u64());
    assert_eq!(s.call("POST", "/auth/recovery/undo", &mine, json!({})).await.status, StatusCode::NO_CONTENT);
    assert_eq!(s.call("GET", "/hello", &next, json!(null)).await.status, StatusCode::UNAUTHORIZED);
    s.call("POST", "/auth/recovery/email", "", json!({ "address": "jane@example.com" })).await;
    assert_eq!(mails(&s, 4).await.len(), 4);
    assert_eq!(s.call("POST", "/auth/recovery/cancel", &mine, json!({})).await.status, StatusCode::NO_CONTENT);
    s.clock.advance(86_400);
    let token =
        mails(&s, 4).await.iter().rev().find_map(|m| m.strip_prefix("link jane@example.com ")).unwrap().to_owned();
    assert_eq!(use_link(&s, &token, 4).await.1.status, StatusCode::NOT_FOUND, "cancelled");
    let off = site().call("POST", "/auth/recovery/email", "", json!({ "address": "jane@example.com" })).await;
    assert_eq!(off.status, StatusCode::FORBIDDEN, "off by default");
}

#[tokio::test]
async fn recovery_with_a_key_or_an_owner() {
    let s = site();
    let j = named(&s, 1, "jane").await;
    let key = auth_chad_recovery::recovery_signer("test/v1", &[5; 32]).unwrap();
    let jwk = serde_json::to_value(key.public().jwk()).unwrap();
    let set = s.call("PUT", "/auth/recovery/key", &j.cookie, json!({ "verifier": jwk["x"] })).await;
    assert_eq!(set.status, StatusCode::NO_CONTENT, "{}", set.body);
    s.clock.advance(901);
    let late = s.call("PUT", "/auth/recovery/key", &j.cookie, json!({ "verifier": jwk["x"] })).await;
    assert_eq!(late.body["error"], "step_up_required");
    let start = async |name: &str| {
        s.call("POST", "/auth/recovery/key/start", "", json!({ "identifier": name, "display_name": "J" })).await.body
    };
    let shape = |v: &Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    let (known, unknown) = (start("jane").await, start("nobody").await);
    assert_eq!(shape(&known), shape(&unknown));
    let finish = async |options: &Value, seed: u8, signer: &SigningKey| {
        let soft = World::passkey(seed);
        let challenge = unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap();
        let user = UserId::parse(options["user_id"].as_str().unwrap()).unwrap();
        let message = auth_chad_recovery::recovery_message("test/v1", &challenge, user);
        let mut body = created(&soft, options);
        body["signature"] = json!(b64(&signer.sign(&message).unwrap()));
        s.call("POST", "/auth/recovery/key/finish", "", body).await
    };
    assert_eq!(finish(&unknown, 8, &key).await.status, StatusCode::FORBIDDEN);
    let other = auth_chad_recovery::recovery_signer("test/v1", &[6; 32]).unwrap();
    assert_eq!(finish(&known, 8, &other).await.status, StatusCode::FORBIDDEN);
    let done = finish(&known, 2, &key).await;
    assert_eq!((done.status, &done.body["user"]), (StatusCode::OK, &json!(j.user)), "{}", done.body);

    let bob = named(&s, 3, "bob").await;
    let ask =
        async |cookie: &str, user: &str| s.call("POST", "/auth/recovery/owner", cookie, json!({ "user": user })).await;
    assert_eq!(ask(&bob.cookie, &bob.user).await.status, StatusCode::FORBIDDEN);
    let token = ask(&bob.cookie, &j.user).await.body["token"].as_str().unwrap().to_owned();
    let (_, done) = use_link(&s, &token, 4).await;
    assert_eq!((done.status, &done.body["user"]), (StatusCode::OK, &json!(j.user)));
}

#[tokio::test]
async fn the_recovery_key_verifier_becomes_composite_over_http() {
    let s = site();
    let j = named(&s, 1, "jane").await;
    let ed25519 = auth_chad_recovery::recovery_signer("test/v1", &[5; 32]).unwrap();
    let mldsa = auth_chad_recovery::recovery_mldsa_signer("test/v1", &[5; 32]).unwrap();
    let x = serde_json::to_value(ed25519.public().jwk()).unwrap()["x"].clone();
    let set = s.call("PUT", "/auth/recovery/key", &j.cookie, json!({ "verifier": x })).await;
    assert_eq!(set.status, StatusCode::NO_CONTENT, "an older client's verifier: {}", set.body);
    let status = s.call("GET", "/auth/recovery", &j.cookie, json!(null)).await.body;
    assert_eq!((&status["has_key"], &status["key_composite"]), (&json!(true), &json!(false)));
    let sign = |message: &[u8]| {
        let signature = mldsa.sign(message, &mut auth_chad_testing::SeqDraws::default()).unwrap();
        json!({
            "signature": b64(&ed25519.sign(message).unwrap()),
            "verifier_mldsa": b64(&mldsa.public().to_bytes()),
            "signature_mldsa": b64(&signature),
        })
    };
    let started = s.call("POST", "/auth/recovery/key/upgrade/start", &j.cookie, json!({})).await.body;
    assert_eq!(started["user"], json!(j.user));
    let challenge = unb64_array::<32>(started["challenge"].as_str().unwrap()).unwrap();
    let mut body = sign(&auth_chad_recovery::upgrade_message("test/v1", &challenge, UserId::parse(&j.user).unwrap()));
    body["ceremony"] = started["ceremony"].clone();
    let half = json!({ "ceremony": body["ceremony"], "signature": body["signature"], "verifier_mldsa": body["verifier_mldsa"] });
    let refused = s.call("POST", "/auth/recovery/key/upgrade/finish", &j.cookie, half).await;
    assert_eq!(refused.body["error"], "invalid_request", "both parts of the composite or neither");
    let done = s.call("POST", "/auth/recovery/key/upgrade/finish", &j.cookie, body).await;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
    let status = s.call("GET", "/auth/recovery", &j.cookie, json!(null)).await.body;
    assert_eq!(status["key_composite"], json!(true));

    let options =
        s.call("POST", "/auth/recovery/key/start", "", json!({ "identifier": "jane", "display_name": "J" })).await.body;
    let challenge = unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap();
    let message = auth_chad_recovery::recovery_message("test/v1", &challenge, UserId::parse(&j.user).unwrap());
    let soft = World::passkey(2);
    let mut body = created(&soft, &options);
    body["signature"] = json!(b64(&ed25519.sign(&message).unwrap()));
    let alone = s.call("POST", "/auth/recovery/key/finish", "", body.clone()).await;
    assert_eq!(alone.status, StatusCode::FORBIDDEN, "Ed25519 alone no longer opens the account");
    let options =
        s.call("POST", "/auth/recovery/key/start", "", json!({ "identifier": "jane", "display_name": "J" })).await.body;
    let challenge = unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap();
    let message = auth_chad_recovery::recovery_message("test/v1", &challenge, UserId::parse(&j.user).unwrap());
    let mut body = created(&soft, &options);
    for (k, v) in sign(&message).as_object().unwrap() {
        body[k] = v.clone();
    }
    let back = s.call("POST", "/auth/recovery/key/finish", "", body).await;
    assert_eq!((back.status, &back.body["user"]), (StatusCode::OK, &json!(j.user)), "{}", back.body);
}

struct Trip {
    back: Answer,
    cookie: String,
}

fn param(url: &str, name: &str) -> String {
    url.split(['?', '&']).find_map(|p| p.strip_prefix(&format!("{name}="))).unwrap().to_owned()
}

/// Goes to the provider and comes back.
async fn trip(s: &Site, purpose: &str, subject: &str, query: impl Fn(&str) -> String) -> Trip {
    let go = s.call("POST", "/auth/external/company/start", "", json!({ "purpose": purpose })).await;
    assert_eq!(go.status, StatusCode::OK, "{}", go.body);
    let set = go.headers["set-cookie"].to_str().unwrap().to_owned();
    assert!(set.starts_with("__Host-external=") && set.contains("SameSite=Lax") && set.contains("HttpOnly"), "{set}");
    let url = go.body["redirect"].as_str().unwrap();
    let now = s.clock.now().0;
    let claims = json!({ "iss": "https://idp.example.org", "sub": subject, "aud": "client", "iat": now,
        "exp": now + 300, "nonce": param(url, "nonce"), "email": "jane@example.org", "email_verified": true });
    let text = sign(&idp(), &Header::new(&idp(), "JWT").with_kid("k1"), &claims).unwrap();
    *s.app.id_token.lock().unwrap() = Some(text);
    let path = format!("/auth/external/company/callback?{}", query(&param(url, "state")));
    let req = Request::get(path).header("cookie", cookie(&go)).header("sec-fetch-site", "cross-site");
    let back = s.send(req.body(Body::empty()).unwrap()).await;
    let cookie = cookie(&back);
    Trip { back, cookie }
}

fn good(state: &str) -> String {
    format!("code=c0de&state={state}&iss=https%3A%2F%2Fidp.example.org")
}

#[tokio::test]
async fn another_provider_gives_permission_and_never_a_login() {
    let open = |c: Config| {
        let policy = Policy { signup: vec![SignupMode::External], ..c.policy.clone() };
        c.with_policy(policy)
    };
    let s = site_with(open, None);
    let closed = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "J" })).await;
    assert_eq!(closed.body["error"], "signup_closed");
    let body = json!({ "display_name": "J", "external": true });
    assert_eq!(s.call("POST", "/auth/signup/start", "", body.clone()).await.body["error"], "ceremony_invalid");
    let t = trip(&s, "signup", "s1", good).await;
    assert_eq!(t.back.headers["location"], "/welcome?purpose=signup");
    assert!(!t.back.headers["set-cookie"].to_str().unwrap().contains("session="), "no session");
    let options = s.call("POST", "/auth/signup/start", &t.cookie, body.clone()).await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let soft = World::passkey(1);
    let done = s.call("POST", "/auth/signup/finish", "", created(&soft, &options.body)).await;
    let mine = cookie(&done);
    let rows = s.call("GET", "/auth/external", &mine, json!(null)).await.body;
    assert_eq!((&rows[0]["provider"], &rows[0]["email"]), (&json!("company"), &json!("jane@example.org")));
    assert_eq!(s.call("POST", "/auth/signup/start", &t.cookie, body).await.body["error"], "taken");
    let wrong = s.call("POST", "/auth/external/link", &format!("{mine}; {}", t.cookie), json!({})).await;
    assert_eq!(wrong.body["error"], "ceremony_invalid", "a signup trip cannot link");

    let t = trip(&s, "link", "s2", good).await;
    let both = format!("{mine}; {}", t.cookie);
    assert_eq!(s.call("POST", "/auth/external/link", &both, json!({})).await.status, StatusCode::NO_CONTENT);
    assert_eq!(s.call("POST", "/auth/external/link", &both, json!({})).await.status, StatusCode::CONFLICT, "once");
    let gone = json!({ "issuer": "https://idp.example.org", "subject": "s2" });
    assert_eq!(s.call("POST", "/auth/external/unlink", &mine, gone).await.status, StatusCode::NO_CONTENT);

    for (name, query) in [
        ("state", "code=c0de&state=x&iss=https%3A%2F%2Fidp.example.org".to_owned()),
        ("error", "error=access_denied".to_owned()),
    ] {
        let t = trip(&s, "link", "s3", |_| query.clone()).await;
        let to = t.back.headers["location"].to_str().unwrap();
        assert!(to.starts_with("/welcome?error="), "{name}: {to}");
    }
    let other = trip(&s, "link", "s3", |state| format!("code=c0de&state={state}&iss=https%3A%2F%2Fevil.example")).await;
    assert_eq!(other.back.headers["location"], "/welcome?error=external_identity_refused");
    assert_eq!(s.call("POST", "/auth/external/unknown/start", "", json!({ "purpose": "link" })).await.status, 404);
    let bad = Request::post("/auth/external/company/start").header("content-type", "application/json");
    let bad = bad.header("origin", "https://evil.example").body(Body::from(r#"{"purpose":"link"}"#)).unwrap();
    assert_eq!(s.send(bad).await.status, StatusCode::FORBIDDEN, "another site cannot start a trip");
}

#[tokio::test]
async fn a_policy_that_needs_a_company_login() {
    let s = site_with(
        |c| {
            let policy = Policy {
                signup: vec![SignupMode::External],
                external: vec!["https://idp.example.org".into()],
                ..c.policy
            };
            c.with_policy(policy)
        },
        None,
    );
    let t = trip(&s, "signup", "s1", good).await;
    let body = json!({ "display_name": "J", "external": true });
    let options = s.call("POST", "/auth/signup/start", &t.cookie, body).await;
    let soft = World::passkey(1);
    let done = s.call("POST", "/auth/signup/finish", "", created(&soft, &options.body)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let j = Jane { soft, user: done.body["user"].as_str().unwrap().to_owned(), cookie: cookie(&done) };
    s.clock.advance(86_401);
    assert_eq!(login(&s, &j, 1).await.body["error"], "external_identity_refused");
    let t = trip(&s, "refresh", "s1", good).await;
    assert_eq!(t.back.headers["location"], "/welcome?purpose=refresh");
    assert_eq!(login(&s, &j, 2).await.status, StatusCode::OK);
    let t = trip(&s, "refresh", "stranger", good).await;
    assert_eq!(t.back.headers["location"], "/welcome?error=external_identity_refused");
}

fn view_cookie(a: &Answer) -> String {
    let all = a.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap());
    all.into_iter().find(|c| c.starts_with("__Host-view=")).unwrap().split(';').next().unwrap().to_owned()
}

fn allow(s: &Site, mode: u8) {
    s.app.view.store(mode, std::sync::atomic::Ordering::Relaxed);
}

#[tokio::test]
async fn a_view_changes_no_account() {
    let s = site();
    let (jane, admin) = (named(&s, 1, "jane").await, named(&s, 2, "admin").await);
    let ask = async || s.call("POST", "/auth/view", &admin.cookie, json!({ "user": jane.user })).await;
    assert_eq!(ask().await.status, StatusCode::FORBIDDEN, "nobody may, by default");
    allow(&s, 2);
    let own = s.call("POST", "/auth/view", &admin.cookie, json!({ "user": admin.user })).await;
    assert_eq!(own.status, StatusCode::FORBIDDEN);
    let nobody = s.call("POST", "/auth/view", &admin.cookie, json!({ "user": b64(&[9; 16]) })).await;
    assert_eq!(nobody.status, StatusCode::NOT_FOUND);
    let got = ask().await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.body);
    assert!(got.body.get("access_token").is_none());
    let both = format!("{}; {}", admin.cookie, view_cookie(&got));
    assert_eq!(s.call("GET", "/hello", &both, json!(null)).await.body, json!(jane.user));
    assert_eq!(s.call("POST", "/change", &both, json!({})).await.body, "changed");
    let me = s.call("GET", "/auth/session", &both, json!(null)).await.body;
    assert_eq!(me["view"], json!({ "by": admin.user, "read_only": false }));
    assert_eq!(me["proved_at"], json!(null));
    assert_eq!(me.get("method"), Some(&json!(null)), "always in the answer");
    for (method, path, body) in [
        ("POST", "/mine", json!({})),
        ("POST", "/delete", json!({})),
        ("POST", "/auth/view", json!({ "user": jane.user })),
        ("POST", "/auth/step-up/start", json!({ "action": "x" })),
        ("GET", "/auth/sessions", json!(null)),
        ("DELETE", "/auth/sessions", json!(null)),
        ("DELETE", "/auth/session", json!(null)),
        ("GET", "/auth/passkeys", json!(null)),
        ("POST", "/auth/passkeys/start", json!({ "user_name": "a", "display_name": "a" })),
        ("POST", "/auth/invites", json!({})),
        ("GET", "/auth/events", json!(null)),
        ("GET", "/auth/devices", json!(null)),
        ("PATCH", "/auth/devices/x", json!({ "name": "x" })),
        ("GET", "/auth/apps", json!(null)),
        ("GET", "/auth/recovery", json!(null)),
        ("POST", "/auth/recovery/cancel", json!({})),
        ("PUT", "/auth/recovery/key", json!({ "verifier": "x" })),
        ("GET", "/auth/external", json!(null)),
        ("GET", "/auth/consent/x", json!(null)),
        ("POST", "/auth/consent/device/x", json!({ "allow": true })),
    ] {
        let refused = s.call(method, path, &both, body).await;
        assert_eq!(
            (refused.status, &refused.body["error"]),
            (StatusCode::FORBIDDEN, &json!("not_while_viewing")),
            "{path}"
        );
    }
    let alone = s.call("GET", "/hello", &view_cookie(&got), json!(null)).await;
    assert_eq!(alone.status, StatusCode::UNAUTHORIZED, "only with the person's own session");
    let as_own = view_cookie(&got).replace("__Host-view", "__Host-session");
    assert_eq!(s.call("GET", "/hello", &as_own, json!(null)).await.status, StatusCode::UNAUTHORIZED);
    let others = format!("{}; {}", jane.cookie, view_cookie(&got));
    assert_eq!(s.call("GET", "/hello", &others, json!(null)).await.body["error"], "view_ended");

    let rows = s.call("GET", "/auth/sessions", &jane.cookie, json!(null)).await.body;
    let seen = rows.as_array().unwrap().iter().find(|r| r["view"] == true).unwrap();
    assert_eq!(seen.get("method"), Some(&json!(null)), "always in the answer");
    let events = s.call("GET", "/auth/events", &jane.cookie, json!(null)).await.body;
    let viewed = events.as_array().unwrap().iter().find(|e| e["action"] == "viewed").unwrap();
    assert_eq!(viewed["target"], json!(admin.user), "the user sees who");
    let path = format!("/auth/sessions/{}", seen["id"].as_str().unwrap());
    assert_eq!(s.call("DELETE", &path, &jane.cookie, json!(null)).await.status, StatusCode::NO_CONTENT);
    let ended = s.call("POST", "/change", &both, json!({})).await;
    assert_eq!(
        (ended.status, &ended.body["error"]),
        (StatusCode::FORBIDDEN, &json!("view_ended")),
        "never as the admin"
    );
    let back = s.call("DELETE", "/auth/view", &both, json!(null)).await;
    assert_eq!(back.status, StatusCode::NO_CONTENT);
    assert!(back.headers["set-cookie"].to_str().unwrap().starts_with("__Host-view=;"));
    assert_eq!(s.call("GET", "/hello", &admin.cookie, json!(null)).await.body, json!(admin.user));
}

#[tokio::test]
async fn a_view_ends() {
    let s = site();
    let (jane, admin) = (named(&s, 1, "jane").await, named(&s, 2, "admin").await);
    allow(&s, 1);
    let start = async |cookie: &str| {
        let got = s.call("POST", "/auth/view", cookie, json!({ "user": jane.user })).await;
        assert_eq!(got.status, StatusCode::OK, "{}", got.body);
        format!("{cookie}; {}", view_cookie(&got))
    };
    let both = start(&admin.cookie).await;
    assert_eq!(s.call("GET", "/hello", &both, json!(null)).await.body, json!(jane.user));
    assert_eq!(s.call("POST", "/change", &both, json!({})).await.body["error"], "not_while_viewing", "read-only");
    let cross = Request::delete("/auth/view").header("cookie", &both).header("origin", "https://evil.example");
    assert_eq!(s.send(cross.body(Body::empty()).unwrap()).await.status, StatusCode::FORBIDDEN);
    assert_eq!(s.call("DELETE", "/auth/view", &both, json!(null)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(s.call("GET", "/hello", &both, json!(null)).await.body["error"], "view_ended");

    let both = start(&admin.cookie).await;
    s.clock.advance(901);
    let late = s.call("POST", "/auth/view", &admin.cookie, json!({ "user": jane.user })).await;
    assert_eq!(late.body["error"], "step_up_required");
    s.clock.advance(2698);
    assert_eq!(s.call("GET", "/hello", &both, json!(null)).await.status, StatusCode::OK);
    s.clock.advance(1);
    assert_eq!(s.call("GET", "/hello", &both, json!(null)).await.body["error"], "view_ended", "after an hour");

    let own = cookie(&login(&s, &admin, 1).await);
    let both = start(&own).await;
    assert_eq!(s.call("DELETE", "/auth/session", &own, json!(null)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(s.call("GET", "/hello", &both, json!(null)).await.status, StatusCode::UNAUTHORIZED, "with the login");
}

#[tokio::test]
async fn a_view_with_a_key() {
    let s = site();
    let jane = named(&s, 1, "jane").await;
    allow(&s, 1);
    let (key, soft) = (SigningKey::ed25519(&[8; 32]), World::passkey(3));
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "Admin" })).await;
    let proof = s.proof(&key, "POST", "/auth/signup/finish", None).await;
    let req = Request::post("/auth/signup/finish").header("content-type", "application/json").header("dpop", proof);
    let done = s.send(req.body(Body::from(created(&soft, &options.body).to_string())).unwrap()).await;
    let token = done.body["access_token"].as_str().unwrap().to_owned();
    let send = async |method: &str, path: &str, token: &str, body: Value| {
        let proof = s.proof(&key, method, path, Some(token)).await;
        let req = Request::builder().method(method).uri(path).header("authorization", format!("DPoP {token}"));
        let req = req.header("dpop", proof).header("content-type", "application/json");
        s.send(req.body(Body::from(body.to_string())).unwrap()).await
    };
    let got = send("POST", "/auth/view", &token, json!({ "user": jane.user })).await;
    let view = got.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(send("GET", "/hello", &view, json!(null)).await.body, json!(jane.user));
    assert_eq!(send("POST", "/change", &view, json!({})).await.body["error"], "not_while_viewing");
    assert_eq!(send("GET", "/hello", &token, json!(null)).await.body, done.body["user"], "the own token still works");
    assert_eq!(send("DELETE", "/auth/view", &view, json!(null)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(send("GET", "/hello", &view, json!(null)).await.status, StatusCode::UNAUTHORIZED);
}

fn site_with_keys(store: &MemStore, scopes: &[&str]) -> Site {
    site_of(store.clone(), |c| c, None, Some(ApiKeys::new("test_", scopes).unwrap()))
}

fn with_key(method: &str, path: &str, secret: &str) -> Request<Body> {
    let req = Request::builder().method(method).uri(path).header("authorization", format!("Bearer {secret}"));
    req.header("content-type", "application/json").body(Body::from("{}")).unwrap()
}

#[tokio::test]
async fn api_keys_reach_only_their_routes() {
    let s = site_with_keys(&MemStore::default(), &["read", "staff"]);
    let j = join(&s).await;
    let body = json!({ "name": "sync", "scopes": ["read"], "lifetime": 3600 });
    let made = s.call("POST", "/auth/keys", &j.cookie, body.clone()).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    assert_eq!(made.headers["cache-control"], "no-store");
    let secret = made.body["secret"].as_str().unwrap().to_owned();
    let got = s.send(with_key("POST", "/api", &secret)).await;
    assert_eq!((got.status, got.body), (StatusCode::OK, json!(j.user)));
    let listed = s.call("GET", "/auth/keys", &j.cookie, json!(null)).await;
    assert_eq!(listed.body[0]["id"], made.body["id"]);
    assert!(listed.body[0]["last_used"].is_u64() && !listed.body.to_string().contains(&secret));

    for (method, path) in [
        ("GET", "/hello"),
        ("POST", "/change"),
        ("POST", "/mine"),
        ("POST", "/delete"),
        ("POST", "/mcp"),
        ("GET", "/auth/session"),
        ("DELETE", "/auth/session"),
        ("GET", "/auth/sessions"),
        ("DELETE", "/auth/sessions"),
        ("GET", "/auth/passkeys"),
        ("POST", "/auth/passkeys/start"),
        ("GET", "/auth/keys"),
        ("POST", "/auth/keys"),
        ("GET", "/auth/events"),
        ("GET", "/auth/devices"),
        ("PATCH", "/auth/devices/x"),
        ("GET", "/auth/apps"),
        ("GET", "/auth/recovery"),
        ("POST", "/auth/view"),
        ("POST", "/auth/step-up/start"),
    ] {
        let got = s.send(with_key(method, path, &secret)).await;
        assert!(matches!(got.status.as_u16(), 401 | 403), "{method} {path}: {}", got.status);
    }
    let dpop = Request::post("/api").header("authorization", format!("DPoP {secret}")).body(Body::empty()).unwrap();
    assert_eq!(s.send(dpop).await.status, StatusCode::UNAUTHORIZED);
    let in_url = Request::post(format!("/api?access_token={secret}")).body(Body::empty()).unwrap();
    assert_eq!(s.send(in_url).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(s.call("POST", "/api", &j.cookie, json!(null)).await.status, StatusCode::UNAUTHORIZED, "a cookie");
    let both = Request::post("/api").header("cookie", &j.cookie).header("authorization", "Bearer test_x");
    assert_eq!(s.send(both.body(Body::empty()).unwrap()).await.status, StatusCode::UNAUTHORIZED);

    let path = format!("/auth/keys/{}", made.body["id"].as_str().unwrap());
    assert_eq!(s.call("DELETE", &path, &j.cookie, json!(null)).await.status, StatusCode::NO_CONTENT);
    let gone = s.send(with_key("POST", "/api", &secret)).await;
    assert_eq!(
        (gone.status, &gone.headers["www-authenticate"]),
        (StatusCode::UNAUTHORIZED, &"Bearer".parse().unwrap())
    );
    assert_eq!(s.call("DELETE", &path, &j.cookie, json!(null)).await.status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn making_an_api_key_needs_permission_and_a_recent_passkey() {
    let body = |scope: &str, lifetime: u64| json!({ "name": "sync", "scopes": [scope], "lifetime": lifetime });
    let off = site();
    let j = join(&off).await;
    assert_eq!(off.call("POST", "/auth/keys", &j.cookie, body("read", 60)).await.status, StatusCode::NOT_FOUND);

    let s = site_with_keys(&MemStore::default(), &["read", "staff"]);
    let j = join(&s).await;
    let make = async |scope: &str, lifetime| {
        let got = s.call("POST", "/auth/keys", &j.cookie, body(scope, lifetime)).await;
        (got.status.as_u16(), got.body["error"].as_str().unwrap_or_default().to_owned())
    };
    assert_eq!(make("staff", 60).await, (403, "forbidden".into()));
    assert_eq!(make("other", 60).await, (400, "invalid_scope".into()));
    assert_eq!(make("read", 91 * 24 * 3600).await, (400, "invalid_request".into()));
    let no_end = s.call("POST", "/auth/keys", &j.cookie, json!({ "name": "sync", "scopes": ["read"] })).await;
    assert!(no_end.status.is_client_error());
    s.clock.advance(901);
    assert_eq!(make("read", 60).await, (401, "step_up_required".into()));
    assert_eq!(s.call("GET", "/auth/keys", &j.cookie, json!(null)).await.body, json!([]));
}

#[tokio::test]
async fn turning_api_keys_off_ends_them() {
    let store = MemStore::default();
    let on = site_with_keys(&store, &["read"]);
    let j = join(&on).await;
    let body = json!({ "name": "a", "scopes": ["read"], "lifetime": 60 });
    let made = on.call("POST", "/auth/keys", &j.cookie, body).await;
    let secret = made.body["secret"].as_str().unwrap();
    assert_eq!(on.send(with_key("POST", "/api", secret)).await.status, StatusCode::OK);
    let off = site_of(store.clone(), |c| c, None, None);
    assert_eq!(off.call("GET", "/hello", &j.cookie, json!(null)).await.status, StatusCode::OK, "the same people");
    assert_eq!(off.send(with_key("POST", "/api", secret)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(off.call("GET", "/auth/keys", &j.cookie, json!(null)).await.body[0]["name"], "a", "and can be ended");
    let other = site_with_keys(&store, &["write"]);
    assert_eq!(other.send(with_key("POST", "/api", secret)).await.body, json!("no"), "a scope that is gone");
}

#[tokio::test]
async fn two_servers_share_limits_proof_marks_and_work() {
    let store = MemStore::default();
    let (a, b) = (site_of(store.clone(), |c| c, Some(3), None), site_of(store.clone(), |c| c, Some(3), None));
    for _ in 0..1000 {
        b.draws.clone().bytes::<1>("another random source");
    }
    for n in 0..6 {
        let server = if n % 2 == 0 { &a } else { &b };
        let got = server.call("POST", "/auth/login/start", "", json!({})).await;
        assert_eq!(got.status.is_success(), n < 3, "one limit for both servers: {n}");
    }
    a.clock.advance(60);
    b.clock.advance(60);
    let key = SigningKey::ed25519(&[5; 32]);
    let text = a.proof(&key, "POST", "/oauth/token", None).await;
    let fields = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Adevice_code&device_code=x";
    let send = |site: &Site| {
        let req = Request::post("/oauth/token")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("dpop", text.clone())
            .body(Body::from(fields))
            .unwrap();
        let router = site.router.clone();
        async move { router.oneshot(req).await.unwrap().into_body().collect().await.unwrap().to_bytes() }
    };
    let first: Value = serde_json::from_slice(&send(&a).await).unwrap();
    assert_ne!(first["error"], "invalid_dpop_proof", "{first}");
    let again: Value = serde_json::from_slice(&send(&b).await).unwrap();
    assert_eq!(again["error"], "invalid_dpop_proof", "the other server knows the proof");
    assert!(store.count("limits") > 0 && store.count("used") > 0);
    a.clock.advance(3600);
    let auth = Auth::new(Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap(), &[1; 32], store.clone())
        .unwrap()
        .with_sources(a.clock.clone(), SeqDraws::default());
    let worked = auth_chad_axum::work(&auth).await.unwrap();
    assert!(worked.pruned > 0);
    assert_eq!((store.count("limits"), store.count("used")), (0, 0), "the worker cleans up");
}

#[tokio::test]
async fn the_client_address_comes_from_the_outer_proxy() {
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let auth = Arc::new(Auth::new(config, &[1; 32], MemStore::default()).unwrap().with_limit(Some(1)).with_proxies(1));
    let router: Router = auth.router();
    let start = |forwarded: &str| {
        let req = Request::post("/auth/login/start")
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json")
            .header("x-forwarded-for", forwarded)
            .body(Body::from("{}"))
            .unwrap();
        let router = router.clone();
        async move { router.oneshot(req).await.unwrap().status() }
    };
    assert!(start("192.0.2.1").await.is_success());
    assert_eq!(start("192.0.2.1").await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(start("198.51.100.9, 192.0.2.1").await, StatusCode::TOO_MANY_REQUESTS, "a client cannot add entries");
    assert!(start("192.0.2.2").await.is_success(), "another client");
    assert_eq!(start("192.0.2.2:4711").await, StatusCode::TOO_MANY_REQUESTS, "a port is not another client");
    assert!(start("[2001:db8::1]:443").await.is_success());
    assert_eq!(start("2001:db8::1").await, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn limits_count_an_ipv6_client_by_its_64_prefix_and_need_a_configured_address() {
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let auth = Auth::new(config, &[1; 32], MemStore::default()).unwrap().with_limit(Some(1));
    let auth = Arc::new(auth.with_client_ip_header("x-real-ip").unwrap());
    let router: Router = auth.router();
    let start = |values: &[&str]| {
        let mut req = Request::post("/auth/login/start")
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json");
        for v in values {
            req = req.header("x-real-ip", *v);
        }
        let router = router.clone();
        let req = req.body(Body::from("{}")).unwrap();
        async move {
            let res = router.oneshot(req).await.unwrap();
            let status = res.status();
            (status, if status.is_success() { String::new() } else { error_of(res).await })
        }
    };
    assert!(start(&["2001:db8:1:2::1"]).await.0.is_success());
    assert_eq!(start(&["2001:db8:1:2:ffff::9"]).await.0, StatusCode::TOO_MANY_REQUESTS, "one /64");
    assert!(start(&["2001:db8:1:3::1"]).await.0.is_success(), "another /64");
    assert!(start(&["192.0.2.1"]).await.0.is_success());
    assert_eq!(start(&["192.0.2.1"]).await.0, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(start(&[]).await, (StatusCode::BAD_REQUEST, "client_ip_missing".into()), "no shared bucket");
    assert_eq!(start(&["198.51.100.1, 192.0.2.7"]).await.1, "client_ip_missing", "a list is not trusted");
    assert_eq!(start(&["198.51.100.1", "192.0.2.7"]).await.1, "client_ip_missing");
    assert!(
        Auth::new(Config::new("t/v1", ISSUER, RP_ID, "E", &[ORIGIN]).unwrap(), &[1; 32], MemStore::default())
            .unwrap()
            .with_client_ip_header("bad header")
            .is_err()
    );
}

#[tokio::test]
async fn behind_proxies_a_request_without_their_entry_is_refused() {
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let auth = Arc::new(Auth::new(config, &[1; 32], MemStore::default()).unwrap().with_limit(Some(5)).with_proxies(1));
    let router: Router = auth.router();
    let req = Request::post("/auth/login/start")
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/json")
        .body(Body::from("{}"))
        .unwrap();
    let res = router.oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::BAD_REQUEST);
    assert_eq!(error_of(res).await, "client_ip_missing");
}

#[tokio::test]
async fn the_tables_of_a_used_feature_must_be_there() {
    let config = || Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let plain = Auth::new(config(), &[1; 32], MemStore::without_features()).unwrap();
    assert_eq!(plain.features(), Vec::new());
    assert_eq!(plain.check_tables().await, Ok(()));
    let host = || auth_chad_axum::Tenancy::Host { parent: "example.com".into() };
    let tenants = Auth::new(config(), &[1; 32], MemStore::without_features()).unwrap().with_tenancy(host());
    assert_eq!(tenants.check_tables().await, Err(auth_chad_axum::TablesMissing("tenants")));
    let ready = Auth::new(config(), &[1; 32], MemStore::default()).unwrap().with_tenancy(host());
    assert_eq!(ready.check_tables().await, Ok(()));
}

fn sealed(unlock: u8, kid: &str, method: auth_chad_e2ee::Method) -> Value {
    let context = auth_chad_e2ee::Context { namespace: "test/v1", user: "u", kid, method };
    let envelope = auth_chad_e2ee::seal(&mut SeqDraws::default(), &[unlock; 32], context, &[9; 64]).unwrap();
    serde_json::to_value(envelope).unwrap()
}

#[cfg(feature = "e2ee")]
#[tokio::test]
async fn end_to_end_encryption_keeps_the_envelopes_with_the_passkeys() {
    use auth_chad_e2ee::Method::{Prf, Recovery};
    let s = site_full(MemStore::default(), Config::with_email_recovery, None, None, true);
    let soft = World::passkey(1);
    let start = json!({ "display_name": "jane", "identifier": "jane" });
    let options = s.call("POST", "/auth/signup/start", "", start.clone()).await;
    let plain = s.call("POST", "/auth/signup/finish", "", created(&soft, &options.body)).await;
    assert_eq!(plain.body["error"], "invalid_request", "the envelopes are required");
    let key = auth_chad_recovery::recovery_signer("test/v1", &[5; 32]).unwrap();
    let verifier = serde_json::to_value(key.public().jwk()).unwrap()["x"].clone();
    let first = sealed(1, "a", Prf);
    let recovery = sealed(2, "recovery", Recovery);
    let options = s.call("POST", "/auth/signup/start", "", start).await;
    let mut body = created(&soft, &options.body);
    body["e2ee"] = json!({ "envelope": first, "recovery_envelope": recovery, "recovery_verifier": verifier });
    let done = s.call("POST", "/auth/signup/finish", "", body).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let j = Jane { soft, user: done.body["user"].as_str().unwrap().to_owned(), cookie: cookie(&done) };
    let back = login(&s, &j, 1).await;
    assert_eq!(back.body["envelope"], first, "login gives the envelope of the passkey");

    let second = World::passkey(2);
    let names = json!({ "user_name": "jane", "display_name": "Jane" });
    let options = s.call("POST", "/auth/passkeys/start", &j.cookie, names.clone()).await;
    let bare = s.call("POST", "/auth/passkeys", &j.cookie, created(&second, &options.body)).await;
    assert_eq!(bare.body["error"], "invalid_request");
    let options = s.call("POST", "/auth/passkeys/start", &j.cookie, names).await;
    let mut body = created(&second, &options.body);
    body["envelope"] = sealed(3, "b", Prf);
    assert_eq!(s.call("POST", "/auth/passkeys", &j.cookie, body).await.status, StatusCode::CREATED);
    let path = format!("/auth/passkeys/{}", b64(&second.credential_id));
    assert_eq!(s.call("DELETE", &path, &j.cookie, json!(null)).await.status, StatusCode::NO_CONTENT);

    let ask = async |name: &str| {
        s.call("POST", "/auth/recovery/key/start", "", json!({ "identifier": name, "display_name": "J" })).await.body
    };
    assert_eq!(ask("jane").await["envelope"], recovery);
    let (nobody, again) = (ask("nobody").await, ask("nobody").await);
    assert_eq!(nobody["envelope"], again["envelope"], "the same decoy each time");
    assert_ne!(nobody["envelope"], recovery);
    assert_eq!(nobody["envelope"].as_object().unwrap().len(), 4);

    let options = ask("jane").await;
    let challenge = unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap();
    let message = auth_chad_recovery::recovery_message("test/v1", &challenge, UserId::parse(&j.user).unwrap());
    let third = World::passkey(4);
    let mut body = created(&third, &options);
    body["signature"] = json!(b64(&key.sign(&message).unwrap()));
    body["envelope"] = sealed(4, "c", Prf);
    let recovered = s.call("POST", "/auth/recovery/key/finish", "", body).await;
    assert_eq!(recovered.status, StatusCode::OK, "{}", recovered.body);

    let refused = s.call("POST", "/auth/recovery/email", "", json!({ "address": "jane@example.com" })).await;
    assert_eq!(refused.status, StatusCode::FORBIDDEN, "email recovery cannot restore the key");
    let link = json!({ "token": "x", "user_name": "j", "display_name": "J" });
    assert_eq!(s.call("POST", "/auth/recovery/link/start", "", link).await.status, StatusCode::FORBIDDEN);
    let fresh = cookie(&recovered);
    let set = s.call("PUT", "/auth/recovery/key", &fresh, json!({ "verifier": verifier })).await;
    assert_ne!(set.status, StatusCode::NO_CONTENT, "a new recovery key needs its envelope");
}

#[tokio::test]
async fn without_end_to_end_encryption_envelopes_are_refused() {
    let s = site();
    let soft = World::passkey(1);
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "jane" })).await;
    let mut body = created(&soft, &options.body);
    let envelope = sealed(1, "a", auth_chad_e2ee::Method::Prf);
    let verifier = b64(&[1; 32]);
    body["e2ee"] = json!({ "envelope": envelope, "recovery_envelope": envelope, "recovery_verifier": verifier });
    let done = s.call("POST", "/auth/signup/finish", "", body).await;
    assert_eq!((done.status, &done.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_request")));

    let j = join(&s).await;
    let key = SigningKey::ed25519(&[33; 32]);
    let fields = [("device_name", "laptop"), ("scope", "user"), ("enc_key", &b64(&[7; 32]))];
    let asked = s.form("/oauth/device_authorization", Some(&key), &fields).await;
    assert_eq!((asked.status, &asked.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_request")));
    let asked = s.form("/oauth/device_authorization", Some(&key), &[("device_name", "laptop")]).await;
    let code = asked.body["user_code"].as_str().unwrap().to_owned();
    let page = s.call("GET", &format!("/auth/device/{code}"), &j.cookie, json!(null)).await;
    assert!(page.body.get("enc_key").is_none());
    let approve = format!("/auth/device/{code}/approve");
    let sealed = json!({ "enc": b64(&[1; 32]), "ciphertext": b64(&[2; 64]), "tag": b64(&[3; 16]) });
    let refused = s.call("POST", &approve, &j.cookie, json!({ "envelope": sealed })).await;
    assert_eq!((refused.status, &refused.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_request")));
    assert_eq!(s.call("POST", &approve, &j.cookie, json!({})).await.status, StatusCode::NO_CONTENT);
}

#[cfg(feature = "e2ee")]
#[tokio::test]
async fn an_approved_user_device_gets_the_identity_key_sealed_to_it() {
    use auth_chad_core::rows::Envelope;
    use auth_chad_e2ee::{DeviceContext, DeviceEnvelope, DeviceKey, DeviceSuite, open_on_device, seal_to_device};
    let store = MemStore::default();
    let s = site_full(store.clone(), |c| c, None, None, true);
    let soft = World::passkey(1);
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "Jane" })).await;
    let mut body = created(&soft, &options.body);
    body["e2ee"] = json!({ "envelope": sealed(1, "a", auth_chad_e2ee::Method::Prf) });
    let done = s.call("POST", "/auth/signup/finish", "", body).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let (user, fresh) = (done.body["user"].as_str().unwrap().to_owned(), cookie(&done));

    let key = SigningKey::ed25519(&[33; 32]);
    let enc = DeviceKey::from_bytes(DeviceSuite::XWing, [21; 32]);
    let public = enc.public().unwrap();
    let text = b64(&public);
    let bad = [("device_name", "laptop"), ("enc_key", "AAAA")];
    assert_eq!(s.form("/oauth/device_authorization", Some(&key), &bad).await.body["error"], "invalid_request");
    for bad in
        [&[("enc_key", text.as_str())][..], &[("enc_suite", "xwing")], &[("enc_key", &text), ("enc_suite", "kyber")]]
    {
        let fields = [&[("device_name", "laptop")][..], bad].concat();
        let got = s.form("/oauth/device_authorization", Some(&key), &fields).await;
        assert_eq!(got.body["error"], "invalid_request", "{bad:?}: no suite is x25519, a suite needs a key");
    }
    let fields = [("device_name", "laptop"), ("scope", "user"), ("enc_key", &text), ("enc_suite", "xwing")];
    let asked = s.form("/oauth/device_authorization", Some(&key), &fields).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let code = asked.body["user_code"].as_str().unwrap().to_owned();
    let device = auth_chad_core::DeviceId::parse(asked.body["device_id"].as_str().unwrap()).unwrap();
    let page = s.call("GET", &format!("/auth/device/{code}"), &fresh, json!(null)).await;
    assert_eq!((&page.body["enc_key"], &page.body["enc_suite"]), (&json!(text), &json!("xwing")));
    assert_eq!(page.body["again"], false);
    let both = auth_chad_device::fingerprint_of(&key.public(), Some(&public));
    assert_eq!(page.body["fingerprint"], both, "the person compares both keys");

    let approve = format!("/auth/device/{code}/approve");
    let bare = s.call("POST", &approve, &fresh, json!({})).await;
    assert_eq!(bare.body["error"], "invalid_request", "a user device with an encryption key needs its envelope");
    let context = DeviceContext { namespace: "test/v1", user: &user, device };
    let x25519 = DeviceKey::from_bytes(DeviceSuite::X25519, [21; 32]).public().unwrap();
    let old = seal_to_device(&mut SeqDraws::default(), DeviceSuite::X25519, &x25519, context, &[9; 64]).unwrap();
    let crossed = s.call("POST", &approve, &fresh, json!({ "envelope": old })).await;
    assert_eq!(crossed.body["error"], "invalid_request", "the envelope has the suite of the device's key");
    let envelope = seal_to_device(&mut SeqDraws::default(), DeviceSuite::XWing, &public, context, &[9; 64]).unwrap();
    let as_machine = s.call("POST", &approve, &fresh, json!({ "machine": true, "envelope": envelope })).await;
    assert_eq!(as_machine.status, StatusCode::FORBIDDEN, "this scope gives no machine");
    assert_eq!(s.call("POST", &approve, &fresh, json!({ "envelope": envelope })).await.status, 204);

    let device_code = asked.body["device_code"].as_str().unwrap().to_owned();
    s.clock.advance(5);
    let grant = [("grant_type", auth_chad_device_grant()), ("device_code", device_code.as_str())];
    let got = s.form("/oauth/token", Some(&key), &grant).await;
    assert_eq!((got.status, &got.body["user"]), (StatusCode::OK, &json!(user)), "{}", got.body);
    assert_eq!(got.body["envelope"]["suite"], "xwing");
    let delivered: DeviceEnvelope = serde_json::from_value(got.body["envelope"].clone()).unwrap();
    assert_eq!(*open_on_device(&enc, context, &delivered).unwrap(), [9; 64], "the device opens it");

    let machine_key = SigningKey::ed25519(&[34; 32]);
    let fields = [("device_name", "ci"), ("scope", "machine"), ("enc_key", &text), ("enc_suite", "xwing")];
    let asked = s.form("/oauth/device_authorization", Some(&machine_key), &fields).await;
    let path = format!("/auth/device/{}/approve", asked.body["user_code"].as_str().unwrap());
    let sealed = s.call("POST", &path, &fresh, json!({ "envelope": envelope })).await;
    assert_eq!(sealed.body["error"], "invalid_request", "a machine never holds the identity key");
    assert_eq!(s.call("POST", &path, &fresh, json!({})).await.status, 204);
    let grant =
        [("grant_type", auth_chad_device_grant()), ("device_code", asked.body["device_code"].as_str().unwrap())];
    let got = s.form("/oauth/token", Some(&machine_key), &grant).await;
    assert!(got.body.get("envelope").is_none() && got.body.get("user").is_none(), "{}", got.body);

    let kid = Envelope::device_kid(device);
    let owner = auth_chad_core::row::Field::store(UserId::parse(&user).unwrap());
    let rows = async || {
        let mine = store.find_by::<Envelope>("user", owner.clone()).await.unwrap();
        mine.into_iter().map(|e| e.row.kid).collect::<Vec<_>>()
    };
    assert!(rows().await.contains(&kid));
    let revoke = s.call("DELETE", &format!("/auth/devices/{device}"), &fresh, json!(null)).await;
    assert_eq!(revoke.status, StatusCode::NO_CONTENT);
    assert!(!rows().await.contains(&kid), "revoking the device deletes its envelope");
}

/// An e2ee site, Jane signed up, and her session with a fresh login.
#[cfg(feature = "e2ee")]
async fn e2ee_site(store: &MemStore, policy: Option<Policy>) -> (Site, String, String) {
    let s = site_full(
        store.clone(),
        |c| match policy.clone() {
            Some(p) => c.with_policy(p),
            None => c,
        },
        None,
        None,
        true,
    );
    let soft = World::passkey(1);
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "Jane" })).await;
    let mut body = created(&soft, &options.body);
    body["e2ee"] = json!({ "envelope": sealed(1, "a", auth_chad_e2ee::Method::Prf) });
    let done = s.call("POST", "/auth/signup/finish", "", body).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    (s, done.body["user"].as_str().unwrap().to_owned(), cookie(&done))
}

/// Asks, approves with an envelope sealed by `seal`, and polls. The token answer.
#[cfg(feature = "e2ee")]
async fn sealed_device(
    s: &Site,
    fresh: &str,
    key: &SigningKey,
    fields: &[(&str, &str)],
    seal: impl Fn(auth_chad_core::DeviceId) -> Value,
) -> (auth_chad_core::DeviceId, Value, Answer) {
    let asked = s.form("/oauth/device_authorization", Some(key), fields).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let code = asked.body["user_code"].as_str().unwrap().to_owned();
    let device = auth_chad_core::DeviceId::parse(asked.body["device_id"].as_str().unwrap()).unwrap();
    let page = s.call("GET", &format!("/auth/device/{code}"), fresh, json!(null)).await;
    let approved =
        s.call("POST", &format!("/auth/device/{code}/approve"), fresh, json!({ "envelope": seal(device) })).await;
    assert_eq!(approved.status, StatusCode::NO_CONTENT, "{}", approved.body);
    s.clock.advance(5);
    let grant =
        [("grant_type", auth_chad_device_grant()), ("device_code", asked.body["device_code"].as_str().unwrap())];
    let got = s.form("/oauth/token", Some(key), &grant).await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.body);
    (device, page.body, got)
}

#[cfg(feature = "e2ee")]
#[tokio::test]
async fn an_old_x25519_device_works_and_moves_to_xwing_when_approved_again() {
    use auth_chad_core::rows::Envelope;
    use auth_chad_e2ee::{DeviceContext, DeviceEnvelope, DeviceKey, DeviceSuite, open_on_device, seal_to_device};
    let store = MemStore::default();
    let (s, user, fresh) = e2ee_site(&store, None).await;
    let key = SigningKey::ed25519(&[35; 32]);
    let old = DeviceKey::from_bytes(DeviceSuite::X25519, [22; 32]);
    let old_public = b64(&old.public().unwrap());
    let fields = [("device_name", "laptop"), ("scope", "user"), ("enc_key", old_public.as_str())];
    let seal_old = |device| {
        let context = DeviceContext { namespace: "test/v1", user: &user, device };
        let e =
            seal_to_device(&mut SeqDraws::default(), DeviceSuite::X25519, &old.public().unwrap(), context, &[9; 64]);
        let mut json = serde_json::to_value(e.unwrap()).unwrap();
        json.as_object_mut().unwrap().remove("suite");
        json
    };
    let (device, page, got) = sealed_device(&s, &fresh, &key, &fields, seal_old).await;
    assert_eq!(page["enc_suite"], "x25519", "a client from before the suites");
    assert_eq!(got.body["envelope"]["suite"], "x25519");
    let context = DeviceContext { namespace: "test/v1", user: &user, device };
    let delivered: DeviceEnvelope = serde_json::from_value(got.body["envelope"].clone()).unwrap();
    assert_eq!(*open_on_device(&old, context, &delivered).unwrap(), [9; 64]);

    let new = DeviceKey::from_bytes(DeviceSuite::XWing, [23; 32]);
    let new_public = b64(&new.public().unwrap());
    let id = device.to_string();
    let again = [
        ("device_name", "laptop"),
        ("scope", "user"),
        ("enc_key", new_public.as_str()),
        ("enc_suite", "xwing"),
        ("device_id", id.as_str()),
    ];
    let other = SigningKey::ed25519(&[36; 32]);
    let stolen = s.form("/oauth/device_authorization", Some(&other), &again).await;
    assert_eq!(stolen.body["error"], "invalid_request", "only the device's own key asks again");
    let seal_new = |device| {
        let context = DeviceContext { namespace: "test/v1", user: &user, device };
        let e = seal_to_device(&mut SeqDraws::default(), DeviceSuite::XWing, &new.public().unwrap(), context, &[9; 64]);
        serde_json::to_value(e.unwrap()).unwrap()
    };
    let (same, page, got) = sealed_device(&s, &fresh, &key, &again, seal_new).await;
    assert_eq!((same, &page["again"], &page["enc_suite"]), (device, &json!(true), &json!("xwing")));
    assert_eq!(got.body["envelope"]["suite"], "xwing");
    let delivered: DeviceEnvelope = serde_json::from_value(got.body["envelope"].clone()).unwrap();
    assert_eq!(*open_on_device(&new, context, &delivered).unwrap(), [9; 64]);
    assert!(open_on_device(&old, context, &delivered).is_err());
    let owner = auth_chad_core::row::Field::store(UserId::parse(&user).unwrap());
    let mine = store.find_by::<Envelope>("user", owner).await.unwrap();
    let devices: Vec<_> = mine.iter().filter(|e| e.row.method == "device").collect();
    assert_eq!(devices.len(), 1, "the x25519 envelope is gone");
    assert_eq!(devices[0].row.suite, Some(DeviceSuite::XWing));
    let events = s.call("GET", "/auth/events", &fresh, json!(null)).await.body;
    let on_device = |action: &str| {
        let hit = |e: &&Value| e["action"] == action && e["target"] == json!(id);
        events.as_array().unwrap().iter().filter(hit).count()
    };
    assert_eq!(
        (on_device("device_approve"), on_device("device_approve_again")),
        (1, 1),
        "the move records device_approve_again and no second device_approve"
    );
}

#[cfg(feature = "e2ee")]
#[tokio::test]
async fn after_the_end_dates_x25519_requests_are_refused_and_envelopes_left_out() {
    use auth_chad_e2ee::{DeviceContext, DeviceKey, DeviceSuite, seal_to_device};
    let start = FakeClock::default().now().0;
    let policy = Policy {
        recovery_key_required: false,
        x25519_requests_until: Some(auth_chad_core::UnixTime(start + 100)),
        x25519_envelopes_until: Some(auth_chad_core::UnixTime(start + 200)),
        ..Policy::default()
    };
    let store = MemStore::default();
    let (s, user, fresh) = e2ee_site(&store, Some(policy)).await;
    let key = SigningKey::ed25519(&[37; 32]);
    let old = DeviceKey::from_bytes(DeviceSuite::X25519, [24; 32]);
    let public = b64(&old.public().unwrap());
    let fields = [("device_name", "laptop"), ("scope", "user"), ("enc_key", public.as_str())];
    let seal = |device| {
        let context = DeviceContext { namespace: "test/v1", user: &user, device };
        let e =
            seal_to_device(&mut SeqDraws::default(), DeviceSuite::X25519, &old.public().unwrap(), context, &[9; 64]);
        serde_json::to_value(e.unwrap()).unwrap()
    };
    let (device, _, got) = sealed_device(&s, &fresh, &key, &fields, seal).await;
    assert_eq!(got.body["envelope"]["suite"], "x25519", "before the end date");
    s.clock.advance(100);
    let late = s.form("/oauth/device_authorization", Some(&key), &fields).await;
    assert_eq!(late.body["error"], "invalid_request", "no new x25519 device");
    s.clock.advance(100);
    let url = format!("{ISSUER}/oauth/token");
    let text = auth_chad_dpop::assertion(&key, s.clock.now(), &mut s.draws.clone(), &device.to_string(), &url).unwrap();
    let got = s
        .form("/oauth/token", Some(&key), &[("grant_type", auth_chad_device::JWT_BEARER_GRANT), ("assertion", &text)])
        .await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.body);
    assert!(got.body.get("envelope").is_none(), "the x25519 envelope is left out: {}", got.body);
}

#[tokio::test]
async fn the_application_checks_names_invites_and_its_own_signup_data() {
    let s = site();
    let j = join(&s).await;
    let bad = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "a!" })).await;
    assert_eq!(bad.body["error"], "invalid_request");
    let admin = s.call("POST", "/auth/invites", &j.cookie, json!({ "data": "admin" })).await;
    assert_eq!(admin.status, StatusCode::FORBIDDEN, "the hook keeps admin invites");
    let made = s.call("POST", "/auth/invites", &j.cookie, json!({ "data": "team" })).await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    let list = s.call("GET", "/auth/invites", &j.cookie, json!(null)).await;
    assert_eq!(list.body[0]["data"], "team");
    let soft = World::passkey(7);
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "kim" })).await;
    let mut body = created(&soft, &options.body);
    body["app"] = json!({ "block": true });
    let blocked = s.call("POST", "/auth/signup/finish", "", body).await;
    assert_eq!(blocked.body["error"], "invalid_request", "the application refused the signup");
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "kim" })).await;
    let mut body = created(&soft, &options.body);
    body["app"] = json!({ "block": false });
    assert_eq!(s.call("POST", "/auth/signup/finish", "", body).await.status, StatusCode::OK);
}

#[tokio::test]
async fn events_of_logged_in_calls_have_the_address() {
    let s = site();
    let j = join(&s).await;
    let mut req = Request::delete("/auth/session")
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("cookie", j.cookie.clone())
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(std::net::IpAddr::from([192, 0, 2, 7]));
    assert_eq!(s.send(req).await.status, StatusCode::NO_CONTENT);
    let back = cookie(&login(&s, &j, 1).await);
    let events = s.call("GET", "/auth/events", &back, json!(null)).await;
    let logout = events.body.as_array().unwrap().iter().find(|e| e["action"] == "logout").unwrap().clone();
    assert_eq!(logout["ip"], "192.0.2.7");
    assert!(logout.as_object().unwrap().contains_key("device"));
}

#[tokio::test]
async fn pages_on_listed_origins_get_cors_and_others_do_not() {
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let config = config.with_email_links(auth_chad_core::EmailLinks::default());
    let auth = Auth::new(config, &[1; 32], MemStore::default()).unwrap().with_web_origins(&["https://web.example.com"]);
    let auth = Arc::new(auth.with_email_identity().with_external(vec![External::google("google-web")], "/welcome"));
    let router: Router = auth.router();
    let ask = |origin: &'static str| {
        let req = Request::builder()
            .method("OPTIONS")
            .uri("/auth/session")
            .header("origin", origin)
            .header("access-control-request-method", "POST")
            .body(Body::empty())
            .unwrap();
        let router = router.clone();
        async move { router.oneshot(req).await.unwrap() }
    };
    let ok = ask("https://web.example.com").await;
    assert_eq!(ok.status(), StatusCode::NO_CONTENT);
    assert_eq!(ok.headers()["access-control-allow-origin"], "https://web.example.com");
    let names = ok.headers().get_all("access-control-allow-headers").iter().map(|v| v.to_str().unwrap());
    let names: Vec<&str> = names.flat_map(|v| v.split(", ")).collect();
    assert_eq!(names, ["authorization", "content-type", "dpop", "if-match", "email-proof", "external-proof"]);
    assert!(ok.headers().get("access-control-allow-credentials").is_none(), "never cookies");
    let other = ask("https://evil.example.net").await;
    assert!(other.headers().get("access-control-allow-origin").is_none());
}

#[tokio::test]
async fn without_addresses_events_have_none() {
    let mut config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    config.policy.recovery_key_required = false;
    let store = MemStore::default();
    let auth = Arc::new(Auth::new(config, &[1; 32], store.clone()).unwrap().without_addresses());
    let router: Router = auth.router();
    let soft = World::passkey(1);
    let call = |path: &'static str, body: Value| {
        let mut req = Request::post(path)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        req.extensions_mut().insert(std::net::IpAddr::from([192, 0, 2, 8]));
        let router = router.clone();
        async move {
            let res = router.oneshot(req).await.unwrap();
            serde_json::from_slice::<Value>(&res.into_body().collect().await.unwrap().to_bytes()).unwrap()
        }
    };
    let options = call("/auth/signup/start", json!({ "display_name": "jane" })).await;
    call("/auth/signup/finish", created(&soft, &options)).await;
    let events = store.find::<auth_chad_core::rows::Event>(auth_chad_core::store::Query {
        table: <auth_chad_core::rows::Event as auth_chad_core::Row>::TABLE,
        column: "tenant",
        value: auth_chad_core::row::Field::store(auth_chad_core::Tenant::ROOT),
        descending: false,
        after: None,
        limit: 10,
    });
    let events = events.await.unwrap();
    assert!(!events.is_empty() && events.iter().all(|e| e.row.ip.is_none()));
}

#[tokio::test]
async fn a_key_bound_realm_asks_for_the_proof_at_login() {
    let s = site_with(|c| c.with_policy(Policy { key_bound: true, ..Policy::default() }), None);
    let soft = World::passkey(1);
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "jane" })).await;
    let done = s.call("POST", "/auth/signup/finish", "", created(&soft, &options.body)).await;
    assert_eq!(done.body["error"], "invalid_dpop_proof");
}

#[tokio::test]
async fn review_fixes_names_kinds_and_passkeys_from_before_the_mode() {
    let s = site();
    let j = named(&s, 1, "jane").await;
    let bad =
        s.call("POST", "/auth/recovery/key/start", "", json!({ "identifier": "jane", "display_name": "x!" })).await;
    assert_eq!(bad.body["error"], "invalid_request", "names are checked on every way to a new passkey");
    let typo = s.call("GET", "/auth/devices?kind=machines", &j.cookie, json!(null)).await;
    assert_eq!(typo.status, StatusCode::BAD_REQUEST);
}

#[cfg(feature = "e2ee")]
#[tokio::test]
async fn a_passkey_from_before_the_mode_logs_in_without_an_envelope() {
    let store = MemStore::default();
    let before = site_of(store.clone(), |c| c, None, None);
    let kim = named(&before, 2, "kim").await;
    let after = site_full(store, |c| c, None, None, true);
    let back = login(&after, &kim, 1).await;
    assert_eq!(back.status, StatusCode::OK, "{}", back.body);
    assert!(back.body.get("envelope").is_none(), "a passkey from before the mode logs in without an envelope");
}
