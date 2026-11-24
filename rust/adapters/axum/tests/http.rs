#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::unused_async_trait_impl)]

use std::sync::Arc;

use auth_chad_axum::{Auth, ConnectedApp, FirstParty, FreshLogin, Hooks};
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::policy::Policy;
use auth_chad_core::{Authenticated, Clock as _, Config, UserId};
use auth_chad_dpop::{Target, prove};
use auth_chad_keys::SigningKey;
use auth_chad_provider::{Provider, Scope};
use auth_chad_testing::{FakeClock, ISSUER, MemStore, ORIGIN, RP_ID, SeqDraws, SoftAuthenticator, World};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::{get, post};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const MCP: &str = "https://api.example.com/mcp";
const DOC: &str = "https://app.example.org/client.json";

#[derive(Clone)]
struct App;

impl Hooks<MemStore> for App {
    async fn may_invite(&self, who: &Authenticated) -> bool {
        who.is_first_party()
    }

    async fn may_approve(&self, _: &Authenticated, scope: &str, _: &str) -> bool {
        scope != "forbidden"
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
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

fn site_with(edit: impl Fn(Config) -> Config, limit: Option<u32>) -> Site {
    let config = edit(Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap());
    let (clock, draws) = (FakeClock::default(), SeqDraws::default());
    let scope = |name: &str, write| Scope { name: name.into(), description: name.into(), connected: true, write };
    let provider = Provider {
        scopes: vec![scope("read", false), scope("write", true)],
        audiences: vec![MCP.into()],
        id_token_keys: vec![],
        dynamic_registration: true,
    };
    let auth = Auth::new(config, &[1; 32], MemStore::default()).unwrap();
    let auth =
        auth.with_hooks(App).with_sources(clock.clone(), draws.clone()).with_provider(provider).with_limit(limit);
    let auth = Arc::new(auth);
    let app = Router::new()
        .route("/hello", get(|w: FirstParty| async move { w.user().unwrap().to_string() }))
        .route("/change", post(|_: FirstParty| async { "changed" }))
        .route("/delete", post(|f: FreshLogin<60>| async move { f.0.user().to_string() }))
        .route("/mcp", post(|a: ConnectedApp| async move { if a.0.has_scope("read") { "data" } else { "no" } }));
    let router = auth.layer(app).merge(auth.router()).merge(auth.oauth_router());
    Site { router, clock, draws }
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
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json");
        let req = if cookie.is_empty() { req } else { req.header("cookie", format!("a=b; {cookie}")) };
        self.send(req.body(Body::from(body.to_string())).unwrap()).await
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
async fn passkeys_sessions_and_events() {
    let s = site();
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
    let id = other.body["session"].as_str().unwrap();
    assert_eq!(s.call("DELETE", &format!("/auth/sessions/{id}"), &j.cookie, json!(null)).await.status, 204);
    assert_eq!(s.call("GET", "/hello", &cookie(&other), json!(null)).await.status, StatusCode::UNAUTHORIZED);
    let events = s.call("GET", "/auth/events", &j.cookie, json!(null)).await;
    let mut actions: Vec<&str> =
        events.body.as_array().unwrap().iter().map(|e| e["action"].as_str().unwrap()).collect();
    actions.sort_unstable();
    assert_eq!(actions, ["login", "logout", "passkey_add", "passkey_remove", "signup"]);
    assert_eq!(s.call("DELETE", "/auth/sessions", &j.cookie, json!(null)).await.status, StatusCode::NO_CONTENT);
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
    assert_eq!(s.call("POST", &format!("/auth/device/{code}/deny"), &fresh, json!({})).await.status, 204);
    let asked = s.form("/oauth/device_authorization", Some(&key), &[("device_name", "y")]).await;
    let code = asked.body["user_code"].as_str().unwrap().to_owned();
    let device_code = asked.body["device_code"].as_str().unwrap().to_owned();
    assert_eq!(s.call("POST", &format!("/auth/device/{code}/approve"), &fresh, json!({})).await.status, 204);
    let got = s.form("/oauth/token", Some(&key), &[("grant_type", grant), ("device_code", &device_code)]).await;
    let token = got.body["access_token"].as_str().unwrap().to_owned();
    let proof = s.proof(&key, "GET", "/hello", Some(&token)).await;
    let req = Request::get("/hello").header("authorization", format!("DPoP {token}")).header("dpop", proof);
    assert_eq!(s.send(req.body(Body::empty()).unwrap()).await.status, StatusCode::OK);
    let rows = s.call("GET", "/auth/devices", &fresh, json!(null)).await;
    let id = rows.body[0]["id"].as_str().unwrap().to_owned();
    assert_eq!(s.call("DELETE", &format!("/auth/devices/{id}"), &fresh, json!(null)).await.status, 204);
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
