//! Sign-in with other providers over HTTP (spec 20). The provider is a key in this file: nothing contacts a real one.
#![allow(
    clippy::unwrap_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::type_complexity,
    clippy::unused_async_trait_impl
)]

mod program;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use auth_chad_axum::{
    Auth, EventKind, External, ExternalEvents, ExternalSignedIn, Hooks, Mail, ProviderEvent, Refusal, Service as _,
    Tokens,
};
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::policy::Policy;
use auth_chad_core::row::Field as _;
use auth_chad_core::rows::User;
use auth_chad_core::{
    Clock as _, Config, EmailLinks, ProviderSignIn, Reader as _, SignupMode, Store as _, UserId, Write,
};
use auth_chad_dpop::Target;
use auth_chad_jose::{Header, KeySet, sign};
use auth_chad_keys::SigningKey;
use auth_chad_testing::{FakeClock, ISSUER, MemStore, ORIGIN, RP_ID, SeqDraws, SoftAuthenticator, World};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const APPLE: &str = "https://appleid.apple.com";
const GOOGLE: &str = "https://accounts.google.com";
const APP: &str = "com.example.app";
const ON: ProviderSignIn = ProviderSignIn {
    new_accounts: true,
    with_passkey: false,
    delete_account: true,
    link_by_email: false,
    approve_access: false,
};

#[derive(Clone)]
struct App {
    answer: Arc<Mutex<Option<String>>>,
    forms: Arc<Mutex<Vec<BTreeMap<String, String>>>>,
    revoked: Arc<Mutex<Vec<(String, BTreeMap<String, String>)>>>,
    signed_in: Arc<Mutex<Vec<(Option<String>, Option<String>, bool)>>>,
    events: Arc<Mutex<Vec<EventKind>>>,
    mails: Arc<Mutex<Vec<String>>>,
    fetches: Arc<AtomicU32>,
    key: Arc<Mutex<u8>>,
    fetch: Arc<Mutex<Fetch>>,
    go_on: Arc<tokio::sync::Notify>,
    /// What the worker did, in order.
    sent: Arc<Mutex<Vec<String>>>,
    /// The providers whose revocation fails.
    down: Arc<Mutex<Vec<&'static str>>>,
    revocation: Arc<Mutex<Revocation>>,
    clock: FakeClock,
}

/// What the hook `revoke_token` does for a provider that is not down.
#[derive(Clone, Copy, Default)]
enum Revocation {
    #[default]
    Answers,
    TakesSeconds(u64),
    NeverReturns,
}

/// What the hook `provider_keys` does.
#[derive(Clone, Copy, Default)]
enum Fetch {
    #[default]
    Answers,
    Waits,
    NeverReturns,
    Panics,
}

fn idp(seed: u8) -> SigningKey {
    SigningKey::es256(&[seed; 32]).unwrap()
}

impl Hooks<MemStore> for App {
    async fn tokens(&self, _: &External, form: &[(&'static str, String)]) -> Option<Tokens> {
        self.forms.lock().unwrap().push(form.iter().map(|(k, v)| ((*k).to_owned(), v.clone())).collect());
        let id_token = self.answer.lock().unwrap().take();
        Some(Tokens { id_token, revocable: Some("r3fresh".to_owned().into()) })
    }

    async fn provider_keys(&self, _: &External) -> Option<KeySet> {
        self.fetches.fetch_add(1, Ordering::Relaxed);
        tokio::task::yield_now().await;
        let fetch = *self.fetch.lock().unwrap();
        match fetch {
            Fetch::Answers => {}
            Fetch::Waits => self.go_on.notified().await,
            Fetch::NeverReturns => std::future::pending().await,
            Fetch::Panics => panic!("a hook with a bug"),
        }
        let seed = *self.key.lock().unwrap();
        Some(KeySet { keys: vec![idp(seed).public().jwk().named(&seed.to_string())] })
    }

    async fn revoke_token(&self, p: &External, form: &[(&'static str, zeroize::Zeroizing<String>)]) -> bool {
        let form = form.iter().map(|(k, v)| ((*k).to_owned(), v.to_string())).collect();
        self.sent.lock().unwrap().push(format!("revoke {}", p.id));
        self.revoked.lock().unwrap().push((p.id.clone(), form));
        let revocation = *self.revocation.lock().unwrap();
        match revocation {
            Revocation::Answers => {}
            Revocation::TakesSeconds(secs) => self.clock.advance(secs),
            Revocation::NeverReturns => std::future::pending().await,
        }
        !self.down.lock().unwrap().contains(&p.id.as_str())
    }

    async fn commit_external_sign_in(
        &self,
        store: &MemStore,
        signed_in: &ExternalSignedIn,
        app: &Value,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        if signed_in.created && app["have_account"] == true {
            return Err(Refusal::App(StatusCode::CONFLICT, "prove_your_account"));
        }
        store.commit(writes).await?;
        let who = &signed_in.identity;
        let address = who.claimed_email().map(|c| c.address.clone());
        self.signed_in.lock().unwrap().push((address, who.untrusted_name().map(Into::into), signed_in.created));
        Ok(())
    }

    async fn commit_external_event(
        &self,
        store: &MemStore,
        _: UserId,
        event: &ProviderEvent,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        store.commit(writes).await?;
        self.events.lock().unwrap().push(event.kind());
        Ok(())
    }

    async fn notice_address(&self, _: &MemStore, _: UserId, _: Option<&str>) -> Option<String> {
        Some("jane@example.com".into())
    }

    async fn send(&self, mail: Mail<'_>) -> bool {
        self.sent.lock().unwrap().push("mail".into());
        self.mails.lock().unwrap().push(match mail {
            Mail::Identity { to, issuer, added } => format!("identity {to} {issuer} {added}"),
            Mail::Confirm { code, .. } => format!("confirm {code}"),
            Mail::SignIn { to, token, code, .. } => format!("sign_in {to} {token} {code}"),
            Mail::App { kind, .. } => format!("app {kind}"),
            _ => "other".into(),
        });
        true
    }
}

struct Site {
    router: Router,
    auth: Arc<Auth<MemStore, App, FakeClock, SeqDraws>>,
    clock: FakeClock,
    store: MemStore,
    app: App,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn cookies(&self) -> Vec<&str> {
        self.headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap()).collect()
    }

    fn cookie(&self, name: &str) -> String {
        let start = format!("{name}=");
        let found = self.cookies().into_iter().find(|c| c.starts_with(&start));
        found.unwrap_or_else(|| panic!("no {name}: {:?}", self.body)).split(';').next().unwrap().to_owned()
    }

    fn error(&self) -> (StatusCode, &str) {
        (self.status, self.body["error"].as_str().unwrap_or_default())
    }
}

fn config() -> Config {
    let policy = Policy { signup: vec![SignupMode::External, SignupMode::Open], ..Policy::default() };
    let mut config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap().with_policy(policy);
    config.policy.recovery_key_required = false;
    config
}

fn both() -> Config {
    config().with_provider_sign_in(APPLE, ON).with_provider_sign_in(GOOGLE, ON)
}

fn site(config: Config) -> Site {
    site_with(config, false)
}

fn site_with(config: Config, e2ee: bool) -> Site {
    site_full(config, e2ee, false)
}

fn site_full(config: Config, e2ee: bool, email: bool) -> Site {
    let (clock, store) = (FakeClock::default(), MemStore::default());
    let app = App {
        answer: Arc::default(),
        forms: Arc::default(),
        revoked: Arc::default(),
        signed_in: Arc::default(),
        events: Arc::default(),
        mails: Arc::default(),
        fetches: Arc::default(),
        key: Arc::new(Mutex::new(7)),
        fetch: Arc::default(),
        go_on: Arc::default(),
        sent: Arc::default(),
        down: Arc::default(),
        revocation: Arc::default(),
        clock: clock.clone(),
    };
    let apple = External {
        native_client_ids: vec![APP.into()],
        events: ExternalEvents::Apple,
        ..External::apple("com.example.web")
    };
    let auth = Auth::new(config, &[1; 32], store.clone())
        .unwrap()
        .with_external(vec![apple, External::google("google-web")], "/welcome")
        .with_hooks(app.clone())
        .with_sources(clock.clone(), SeqDraws::default())
        .with_limit(None)
        .with_account_deletion();
    #[cfg(feature = "e2ee")]
    let auth = if e2ee { auth.with_e2ee() } else { auth };
    #[cfg(not(feature = "e2ee"))]
    assert!(!e2ee, "needs the e2ee feature");
    let auth = Arc::new(if email { auth.with_email_identity() } else { auth });
    let routes = Router::new()
        .route("/close", axum::routing::post(async |_: auth_chad_axum::Confirmed<CloseShop>| "closed"))
        .route("/strict", axum::routing::post(async |_: auth_chad_axum::FreshLogin<900>| "strict"));
    let router = auth.layer(routes).merge(auth.router());
    Site { router, auth, clock, store, app }
}

struct CloseShop;

impl auth_chad_axum::Action for CloseShop {
    const NAME: &'static str = "close_shop";
}

impl Site {
    async fn send(&self, req: Request<Body>) -> Answer {
        let res = self.router.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        Answer { status, headers, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null) }
    }

    async fn call(&self, method: &str, path: &str, cookie: &str, body: Value) -> Answer {
        self.call_with(method, path, cookie, &[], body).await
    }

    async fn call_with(&self, method: &str, path: &str, cookie: &str, headers: &[(&str, &str)], body: Value) -> Answer {
        let req = Request::builder().method(method).uri(path).header("content-type", "application/json");
        let mut req = req.header("origin", ORIGIN).header("cookie", cookie);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        self.send(req.body(Body::from(body.to_string())).unwrap()).await
    }

    fn id_token(&self, issuer: &str, aud: &str, nonce: &str, subject: &str) -> String {
        let (now, seed) = (self.clock.now().0, *self.app.key.lock().unwrap());
        let claims = json!({ "iss": issuer, "sub": subject, "aud": aud, "iat": now, "exp": now + 300, "nonce": nonce,
            "email": "jane@example.com", "email_verified": true });
        sign(&idp(seed), &Header::new(&idp(seed), "JWT").with_kid(&seed.to_string()), &claims).unwrap()
    }

    /// The ID token of the exchange of a native code: a provider can leave the nonce out.
    fn exchanged(&self, issuer: &str, aud: &str, subject: &str) -> String {
        let (now, seed) = (self.clock.now().0, *self.app.key.lock().unwrap());
        let claims = json!({ "iss": issuer, "sub": subject, "aud": aud, "iat": now, "exp": now + 300 });
        sign(&idp(seed), &Header::new(&idp(seed), "JWT").with_kid(&seed.to_string()), &claims).unwrap()
    }

    /// Starts at the provider, and answers the cookie and the state.
    async fn go(&self, provider: &str, cookie: &str, body: Value, subject: &str) -> (Answer, String) {
        let go = self.call("POST", &format!("/auth/external/{provider}/start"), cookie, body).await;
        assert_eq!(go.status, StatusCode::OK, "{}", go.body);
        let url = go.body["redirect"].as_str().unwrap();
        let (issuer, aud) = if provider == "apple" { (APPLE, "com.example.web") } else { (GOOGLE, "google-web") };
        *self.app.answer.lock().unwrap() = Some(self.id_token(issuer, aud, &param(url, "nonce"), subject));
        let state = param(url, "state");
        (go, state)
    }

    /// The form post of Apple's page: from another site, and without the cookies that are not `SameSite=None`.
    async fn post_back(&self, cookie: &str, state: &str, more: &str) -> Answer {
        let req = Request::post("/auth/external/apple/callback")
            .header("content-type", "application/x-www-form-urlencoded")
            .header("origin", APPLE)
            .header("sec-fetch-site", "cross-site")
            .header("cookie", cookie);
        self.send(req.body(Body::from(format!("code=c0de&state={state}{more}"))).unwrap()).await
    }

    /// A whole login at the provider. Answers the cookie with the checked identity.
    async fn trip(&self, provider: &str, session: &str, body: Value, subject: &str) -> String {
        let (go, state) = self.go(provider, session, body, subject).await;
        let back = if provider == "apple" {
            self.post_back(&go.cookie("__Host-external-post"), &state, "").await
        } else {
            let iss = "https%3A%2F%2Faccounts.google.com";
            let path = format!("/auth/external/google/callback?code=c0de&state={state}&iss={iss}");
            self.send(
                Request::get(path)
                    .header("cookie", go.cookies()[0].split(';').next().unwrap())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
        };
        let to = back.headers["location"].to_str().unwrap().to_owned();
        assert!(to.starts_with("/welcome?purpose="), "{to}");
        back.cookie(if to.ends_with("=confirm") { "__Host-external-proof" } else { "__Host-external" })
    }

    async fn sign_in(&self, provider: &str, subject: &str) -> String {
        let identity = self.trip(provider, "", json!({ "purpose": "sign_in" }), subject).await;
        let done = self.call("POST", "/auth/sign-in/external", &identity, json!({})).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        done.cookie("__Host-session")
    }

    /// The cookies of a request whose action a new login confirms.
    async fn confirm(&self, provider: &str, session: &str, action: &str, subject: &str) -> String {
        let identity = self.trip(provider, session, json!({ "purpose": "confirm", "action": action }), subject).await;
        format!("{session}; {identity}")
    }

    async fn live(&self, session: &str) -> bool {
        self.call("GET", "/auth/session", session, json!(null)).await.status == StatusCode::OK
    }

    async fn deliver(&self) {
        auth_chad_axum::work(self.auth.as_ref()).await.unwrap();
    }
}

const BY_COOKIE: &[(&str, &str)] = &[("external-proof", "cookie")];

fn param(url: &str, name: &str) -> String {
    url.split(['?', '&']).find_map(|p| p.strip_prefix(&format!("{name}="))).unwrap().to_owned()
}

fn asserted(soft: &SoftAuthenticator, user: &str, options: &Value) -> Value {
    let got = soft.get(&unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap(), 1);
    json!({ "ceremony": options["ceremony"], "credential": { "id": b64(&soft.credential_id), "user_handle": user,
        "client_data_json": b64(&got.client_data_json), "authenticator_data": b64(&got.authenticator_data),
        "signature": b64(&got.signature) } })
}

fn created(soft: &SoftAuthenticator, options: &Value) -> Value {
    let made = soft.create(&unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap());
    json!({ "ceremony": options["ceremony"], "credential": { "id": b64(&soft.credential_id),
        "client_data_json": b64(&made.client_data_json), "attestation_object": b64(&made.attestation_object) } })
}

async fn join(s: &Site) -> String {
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "Jane" })).await;
    let done = s.call("POST", "/auth/signup/finish", "", created(&World::passkey(1), &options.body)).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    done.cookie("__Host-session")
}

#[tokio::test]
async fn a_provider_signs_nobody_in_by_default_and_with_e2ee() {
    let mut sites = vec![site(config())];
    if cfg!(feature = "e2ee") {
        sites.push(site_with(both(), true));
    }
    for s in sites {
        let sign_in = json!({ "purpose": "sign_in" });
        let start = s.call("POST", "/auth/external/google/start", "", sign_in.clone()).await;
        assert_eq!(start.error(), (StatusCode::NOT_FOUND, "not_found"));
        let finish = s.call("POST", "/auth/sign-in/external", "", json!({})).await;
        assert_eq!(finish.error(), (StatusCode::NOT_FOUND, "not_found"));
        assert_eq!(s.store.count("sessions") + s.store.count("users"), 0);
    }
    let one = site(config().with_provider_sign_in(APPLE, ON));
    let start = one.call("POST", "/auth/external/google/start", "", json!({ "purpose": "sign_in" })).await;
    assert_eq!(start.error(), (StatusCode::NOT_FOUND, "not_found"), "each provider has its own switch");
    let nothing = one.call("POST", "/auth/external/google/events", "", json!({})).await;
    assert_eq!(nothing.status, StatusCode::NOT_FOUND);
    let no_form = one.call("POST", "/auth/external/google/nonce", "", json!({ "purpose": "link" })).await;
    assert_eq!(no_form.status, StatusCode::UNAUTHORIZED, "a native login needs a key");
}

#[tokio::test]
async fn a_redirect_signs_a_person_in_after_the_page_asks() {
    let s = site(both());
    let (go, state) = s.go("google", "", json!({ "purpose": "sign_in" }), "g1").await;
    assert!(go.cookies()[0].contains("SameSite=Lax"));
    let path = format!("/auth/external/google/callback?code=c0de&state={state}&iss=https%3A%2F%2Faccounts.google.com");
    let get = |cookie: &str| Request::get(&path).header("cookie", cookie).body(Body::empty()).unwrap();
    let strange = s.send(get("")).await;
    assert_eq!(strange.headers["location"], "/welcome?error=ceremony_invalid", "another browser");
    let back = s.send(get(&go.cookie("__Host-external"))).await;
    assert_eq!(back.headers["location"], "/welcome?purpose=sign_in");
    assert!(back.cookies().iter().all(|c| !c.contains("session=")), "the callback opens no session");
    assert_eq!(s.store.count("users"), 0);
    let identity = back.cookie("__Host-external");
    let evil = Request::post("/auth/sign-in/external")
        .header("content-type", "application/json")
        .header("origin", "https://evil.example")
        .header("cookie", &identity);
    let evil = s.send(evil.body(Body::from("{}")).unwrap()).await;
    assert_eq!(evil.error(), (StatusCode::FORBIDDEN, "forbidden"), "only the application's page");
    let done = s.call("POST", "/auth/sign-in/external", &identity, json!({})).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.cookies().iter().any(|c| c.starts_with("__Host-external=;")), "the identity is used up");
    let again = s.call("POST", "/auth/sign-in/external", &identity, json!({})).await;
    assert_eq!(again.status, StatusCode::CONFLICT, "once");
    let session = done.cookie("__Host-session");
    let me = s.call("GET", "/auth/session", &session, json!(null)).await;
    assert_eq!((&me.body["method"], &me.body["proved_at"]), (&json!("external"), &json!(null)));
    let rows = s.call("GET", "/auth/sessions", &session, json!(null)).await.body;
    assert_eq!((&rows[0]["method"], &rows[0]["provider"]), (&json!("external"), &json!("google")));
    assert_eq!(rows[0].get("passkey"), None, "the identity is no passkey");
    let strict = s.call("POST", "/strict", &session, json!({})).await;
    assert_eq!(strict.error(), (StatusCode::UNAUTHORIZED, "step_up_required"));
    let names = json!({ "user_name": "jane", "display_name": "Jane" });
    let add = s.call("POST", "/auth/passkeys/start", &session, names).await;
    assert_eq!(add.error(), (StatusCode::UNAUTHORIZED, "step_up_required"), "a session alone adds no passkey");
}

#[tokio::test]
async fn a_form_post_works_from_the_other_site_with_the_cookie_of_this_browser_only() {
    let s = site(both());
    let (go, state) = s.go("apple", "", json!({ "purpose": "sign_in" }), "a1").await;
    let set = go.cookies()[0].to_owned();
    for flag in ["__Host-external-post=", "SameSite=None", "Secure", "HttpOnly", "Path=/"] {
        assert!(set.contains(flag), "{flag}: {set}");
    }
    let post = go.cookie("__Host-external-post");
    for (why, cookie, state) in [
        ("no cookie", "", state.as_str()),
        ("the wrong cookie", &post.replace("-post", ""), &state),
        ("login CSRF: the state of someone else", &post, "x"),
    ] {
        let back = s.post_back(cookie, state, "").await;
        assert!(back.headers["location"].to_str().unwrap().starts_with("/welcome?error="), "{why}");
    }
    let by_get = Request::get(format!("/auth/external/apple/callback?code=c0de&state={state}"));
    let by_get = s.send(by_get.header("cookie", &post).body(Body::empty()).unwrap()).await;
    assert_eq!(by_get.headers["location"], "/welcome?error=ceremony_invalid", "the code stays out of addresses");
    let user = "&user=%7B%22name%22%3A%7B%22firstName%22%3A%22Jane%22%2C%22lastName%22%3A%22%3Cb%3E%0ADoe%22%7D%2C%22email%22%3A%22eve%40example.org%22%7D";
    let user = user.replace("%0A", "%5Cn");
    let back = s.post_back(&post, &state, &user).await;
    assert_eq!(
        (back.status, &back.headers["location"]),
        (StatusCode::SEE_OTHER, &"/welcome?purpose=sign_in".parse().unwrap())
    );
    let identity = back.cookie("__Host-external");
    assert!(back.cookies().iter().any(|c| c.starts_with("__Host-external=") && c.contains("SameSite=Lax")));
    assert!(back.cookies().iter().any(|c| c.starts_with("__Host-external-post=;")), "used up");
    assert!(back.cookies().iter().all(|c| !c.contains("session=")), "another site's post opens no session");
    let done = s.call("POST", "/auth/sign-in/external", &identity, json!({})).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let seen = s.app.signed_in.lock().unwrap().clone();
    assert_eq!(seen, [(Some("jane@example.com".into()), Some("Jane <b> Doe".into()), true)], "the signed address");
    let form = s.app.forms.lock().unwrap().pop().unwrap();
    assert_eq!(form["code_verifier"].len(), 43);
    assert_eq!(form["redirect_uri"], "https://api.example.com/auth/external/apple/callback");
    let other = Request::post("/auth/external/google/callback")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(Body::from("code=c&state=x"));
    assert_eq!(s.send(other.unwrap()).await.status, StatusCode::NOT_FOUND, "only a provider that posts");
}

#[tokio::test]
async fn a_refused_sign_in_can_be_linked_to_the_account_that_the_person_proves() {
    let s = site(both());
    let owner = join(&s).await;
    let identity = s.trip("google", "", json!({ "purpose": "sign_in" }), "g1").await;
    let body = json!({ "app": { "have_account": true } });
    let refused = s.call("POST", "/auth/sign-in/external", &identity, body).await;
    assert_eq!(refused.error(), (StatusCode::CONFLICT, "prove_your_account"));
    assert_eq!(s.store.count("users"), 1, "nothing is committed");
    let cookies = format!("{owner}; {identity}");
    let alone = s.call("POST", "/auth/external/link", &identity, json!({})).await;
    assert_eq!(alone.status, StatusCode::UNAUTHORIZED, "the login proves no other account");
    let linked = s.call("POST", "/auth/external/link", &cookies, json!({})).await;
    assert_eq!(linked.status, StatusCode::NO_CONTENT, "{}", linked.body);
    s.deliver().await;
    assert_eq!(*s.app.mails.lock().unwrap(), [format!("identity jane@example.com {GOOGLE} true")]);
    let identity = s.trip("google", "", json!({ "purpose": "sign_in" }), "g1").await;
    let closed = s.call("POST", "/auth/sign-in/external", &identity, json!({})).await;
    assert_eq!(closed.error(), (StatusCode::FORBIDDEN, "passkey_required"));
    let rows = s.call("GET", "/auth/external", &owner, json!(null)).await.body;
    assert_eq!((&rows[0]["provider"], &rows[0]["signs_in"]), (&json!("google"), &json!(true)));
    s.clock.advance(16 * 60);
    let identity = s.trip("apple", "", json!({ "purpose": "link" }), "a1").await;
    let late = s.call("POST", "/auth/external/link", &format!("{owner}; {identity}"), json!({})).await;
    assert_eq!(late.error(), (StatusCode::UNAUTHORIZED, "step_up_required"), "a fresh passkey");
}

#[tokio::test]
async fn a_new_login_confirms_one_action_once() {
    let s = site(both());
    let session = s.sign_in("apple", "a1").await;
    let close = async |cookies: &str| s.call_with("POST", "/close", cookies, BY_COOKIE, json!({})).await;
    let start = json!({ "purpose": "confirm", "action": "close_shop" });
    let nobody = s.call("POST", "/auth/external/apple/start", "", start.clone()).await;
    assert_eq!(nobody.error(), (StatusCode::UNAUTHORIZED, "unauthenticated"));
    let asked = s.call("POST", "/auth/external/apple/start", &session, start).await;
    assert_eq!(asked.body["proves"], true);
    let cookies = s.confirm("apple", &session, "close_shop", "a1").await;
    let without = s.call("POST", "/close", &cookies, json!({})).await;
    assert_eq!(without.error(), (StatusCode::UNAUTHORIZED, "step_up_required"), "the cookie alone does nothing");
    assert_eq!(close(&cookies).await.status, StatusCode::OK);
    assert_eq!(close(&cookies).await.status, StatusCode::CONFLICT, "once");
    let cookies = s.confirm("apple", &session, "other", "a1").await;
    assert_eq!(close(&cookies).await.error(), (StatusCode::UNAUTHORIZED, "step_up_required"), "another action");
    let cookies = s.confirm("apple", &session, "close_shop", "a2").await;
    let strange = close(&cookies).await;
    assert_eq!(strange.error(), (StatusCode::BAD_REQUEST, "external_identity_refused"), "another identity");
    let cookies = s.confirm("apple", &session, "close_shop", "a1").await;
    let strict = s.call_with("POST", "/strict", &cookies, BY_COOKIE, json!({})).await;
    assert_eq!(strict.error(), (StatusCode::UNAUTHORIZED, "step_up_required"), "it is no fresh passkey");
    let signed = s.trip("apple", "", json!({ "purpose": "sign_in" }), "a1").await;
    assert_eq!(
        close(&format!("{session}; {signed}")).await.error().1,
        "ceremony_invalid",
        "a sign-in confirms nothing"
    );
}

#[tokio::test]
async fn a_deletion_revokes_the_token_of_the_login_that_confirmed_it() {
    let s = site(both());
    let session = s.sign_in("apple", "a1").await;
    assert_eq!(s.store.count("outbox"), 0, "a sign-in stores no token");
    let cookies = s.confirm("apple", &session, "delete_account", "a1").await;
    let unconfirmed = s.call_with("POST", "/auth/me/delete", &cookies, BY_COOKIE, json!({ "confirm": "x" })).await;
    assert_eq!(unconfirmed.error().1, "unconfirmed");
    s.deliver().await;
    assert!(s.app.revoked.lock().unwrap().is_empty(), "no deletion, no revocation");
    let cookies = s.confirm("apple", &session, "delete_account", "a1").await;
    let done = s.call_with("POST", "/auth/me/delete", &cookies, BY_COOKIE, json!({ "confirm": "delete" })).await;
    assert_eq!((done.status, s.store.count("users")), (StatusCode::NO_CONTENT, 0), "{}", done.body);
    s.deliver().await;
    let form = BTreeMap::from([("client_id", "com.example.web"), ("token", "r3fresh")]);
    let form = form.into_iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
    assert_eq!(*s.app.revoked.lock().unwrap(), [("apple".to_owned(), form)]);
    assert!(s.app.mails.lock().unwrap().is_empty(), "the application never sees the token as a mail");
    assert_eq!(s.store.count("outbox"), 0);

    let owner = join(&s).await;
    let identity = s.trip("apple", "", json!({ "purpose": "link" }), "a1").await;
    s.call("POST", "/auth/external/link", &format!("{owner}; {identity}"), json!({})).await;
    let start = json!({ "purpose": "confirm", "action": "delete_account" });
    assert_eq!(s.call("POST", "/auth/external/apple/start", &owner, start).await.body["proves"], false);
    let bad = s.call_with("POST", "/auth/me/delete", &owner, BY_COOKIE, json!({ "confirm": "delete" })).await;
    assert_eq!(bad.error().1, "ceremony_invalid", "the client wants a revocation and has no login");
    let cookies = s.confirm("apple", &owner, "delete_account", "a1").await;
    let done = s.call_with("POST", "/auth/me/delete", &cookies, BY_COOKIE, json!({ "confirm": "delete" })).await;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
    s.deliver().await;
    assert_eq!(s.app.revoked.lock().unwrap().len(), 2, "with a passkey too");
}

#[tokio::test]
async fn the_last_identity_stays_and_unlinking_ends_its_sessions() {
    let s = site(both());
    let session = s.sign_in("apple", "a1").await;
    let unlink = |issuer: &str, subject: &str| json!({ "issuer": issuer, "subject": subject });
    let cookies = s.confirm("apple", &session, "unlink_identity", "a1").await;
    let last = s.call_with("POST", "/auth/external/unlink", &cookies, BY_COOKIE, unlink(APPLE, "a1")).await;
    assert_eq!(last.error(), (StatusCode::CONFLICT, "last_sign_in"));
    let google = s.trip("google", "", json!({ "purpose": "link" }), "g1").await;
    let link = async |cookies: String| {
        let headers = if cookies.contains("external-proof=") { BY_COOKIE } else { &[] };
        s.call_with("POST", "/auth/external/link", &cookies, headers, json!({})).await
    };
    assert_eq!(link(format!("{session}; {google}")).await.error().1, "step_up_required", "the session alone");
    let cookies = s.confirm("apple", &session, "link_identity", "a1").await;
    let linked = link(format!("{cookies}; {google}")).await;
    assert_eq!(linked.status, StatusCode::NO_CONTENT, "{}", linked.body);
    let other = s.sign_in("google", "g1").await;
    let cookies = s.confirm("google", &other, "unlink_identity", "g1").await;
    let gone = s.call_with("POST", "/auth/external/unlink", &cookies, BY_COOKIE, unlink(APPLE, "a1")).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    assert!(!s.live(&session).await && s.live(&other).await);
}

#[tokio::test]
async fn a_person_can_hold_the_identity_to_link_and_the_proof_at_once() {
    let s = site(both());
    let session = s.sign_in("google", "g1").await;
    let ask = |purpose: &str| json!({ "purpose": purpose, "action": "link_identity" });
    // Both logins are at a provider that redirects, and both wait at the same time.
    let (link, link_state) = s.go("google", "", ask("link"), "g2").await;
    let (proof, proof_state) = s.go("google", &session, ask("confirm"), "g1").await;
    let waiting = format!("{}; {}", link.cookie("__Host-external"), proof.cookie("__Host-external-proof"));
    let back = async |state: &str| {
        let iss = "https%3A%2F%2Faccounts.google.com";
        let path = format!("/auth/external/google/callback?code=c0de&state={state}&iss={iss}");
        s.send(Request::get(path).header("cookie", &waiting).body(Body::empty()).unwrap()).await
    };
    let proof = back(&proof_state).await;
    assert_eq!(proof.headers["location"], "/welcome?purpose=confirm");
    let nonce = param(link.body["redirect"].as_str().unwrap(), "nonce");
    *s.app.answer.lock().unwrap() = Some(s.id_token(GOOGLE, "google-web", &nonce, "g2"));
    let link = back(&link_state).await;
    assert_eq!(link.headers["location"], "/welcome?purpose=link");
    let cookies = format!("{session}; {}; {}", link.cookie("__Host-external"), proof.cookie("__Host-external-proof"));
    let done = s.call_with("POST", "/auth/external/link", &cookies, BY_COOKIE, json!({})).await;
    assert_eq!((done.status, s.store.count("identities")), (StatusCode::NO_CONTENT, 2), "{}", done.body);
}

struct Phone<'a> {
    s: &'a Site,
    key: SigningKey,
}

impl Phone<'_> {
    async fn send(&self, path: &str, token: Option<&str>, headers: &[(&str, &str)], body: Value) -> Answer {
        let nonce = auth_chad_dpop::nonce(&keys(), self.s.clock.now()).unwrap();
        let target = Target { method: "POST", path, token };
        let mut draws = auth_chad_axum::OsDraws;
        let proof = auth_chad_dpop::prove(&self.key, self.s.clock.now(), &mut draws, ISSUER, target, Some(&nonce));
        let mut req = Request::post(path).header("content-type", "application/json").header("dpop", proof.unwrap());
        if let Some(token) = token {
            req = req.header("authorization", format!("DPoP {token}"));
        }
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        self.s.send(req.body(Body::from(body.to_string())).unwrap()).await
    }

    /// Until the checked identity. `more` goes into the last request.
    async fn identity(&self, token: Option<&str>, ask: Value, subject: &str, more: Value) -> Answer {
        let start = self.send("/auth/external/apple/nonce", token, &[], ask).await;
        assert_eq!(start.status, StatusCode::OK, "{}", start.body);
        let id_token = self.s.id_token(APPLE, APP, start.body["nonce"].as_str().unwrap(), subject);
        let mut body = more;
        body["state"] = start.body["state"].clone();
        body["id_token"] = id_token.into();
        self.send("/auth/external/apple/token", token, &[], body).await
    }
}

fn keys() -> auth_chad_core::Keys {
    auth_chad_core::Keys::new(&[1; 32], "test/v1").unwrap()
}

#[tokio::test]
async fn a_native_app_signs_in_confirms_and_revokes_with_its_key() {
    let s = site(both());
    let (phone, thief) = (Phone { s: &s, key: SigningKey::ed25519(&[5; 32]) }, Phone { s: &s, key: idp(9) });
    let got = phone.identity(None, json!({ "purpose": "sign_in" }), "a1", json!({ "name": "Jane", "code": "c" })).await;
    let identity = got.body["identity"].clone();
    assert!(s.app.forms.lock().unwrap().is_empty(), "a sign-in needs no token");
    let body = json!({ "identity": identity });
    let stolen = thief.send("/auth/sign-in/external", None, &[], body.clone()).await;
    assert_eq!(stolen.error().1, "ceremony_invalid", "another key");
    let page = s.call("POST", "/auth/sign-in/external", "", body.clone()).await;
    assert_eq!(page.error().1, "invalid_dpop_proof", "a page cannot use it");
    let as_cookie = format!("__Host-external={}", identity.as_str().unwrap());
    let page = s.call("POST", "/auth/sign-in/external", &as_cookie, json!({})).await;
    assert_eq!(page.error().1, "ceremony_invalid", "also not in the cookie");
    let done = phone.send("/auth/sign-in/external", None, &[], body).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    let token = done.body["access_token"].as_str().unwrap();
    assert_eq!(s.app.signed_in.lock().unwrap()[0].1.as_deref(), Some("Jane"));

    let ask = json!({ "purpose": "confirm", "action": "delete_account" });
    *s.app.answer.lock().unwrap() = Some(s.exchanged(APPLE, APP, "a1"));
    let got = phone.identity(Some(token), ask, "a1", json!({ "code": "native-c0de" })).await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.body);
    let form = s.app.forms.lock().unwrap().pop().unwrap();
    assert_eq!((form["client_id"].as_str(), form["code"].as_str()), (APP, "native-c0de"));
    let proof = got.body["identity"].as_str().unwrap();
    let done =
        phone.send("/auth/me/delete", Some(token), &[("external-proof", proof)], json!({ "confirm": "delete" })).await;
    assert_eq!((done.status, s.store.count("users")), (StatusCode::NO_CONTENT, 0), "{}", done.body);
    s.deliver().await;
    assert_eq!(s.app.revoked.lock().unwrap()[0].1["client_id"], APP, "the client that got the token");
    let refused = phone.send("/auth/external/apple/nonce", None, &[], json!({ "purpose": "signup" })).await;
    assert_eq!(refused.error().1, "invalid_request");
    let off = phone.send("/auth/external/google/nonce", None, &[], json!({ "purpose": "sign_in" })).await;
    assert_eq!(off.error(), (StatusCode::NOT_FOUND, "not_found"), "no client ID of an app");
}

#[tokio::test]
async fn a_person_without_a_passkey_links_with_a_proof_and_unlinks_the_first_identity() {
    let s = site(both());
    let phone = Phone { s: &s, key: SigningKey::ed25519(&[5; 32]) };
    let got = phone.identity(None, json!({ "purpose": "sign_in" }), "a1", json!({})).await;
    let done = phone.send("/auth/sign-in/external", None, &[], json!({ "identity": got.body["identity"] })).await;
    let token = done.body["access_token"].as_str().unwrap();
    let proof = async |action: &str, subject: &str| {
        let ask = json!({ "purpose": "confirm", "action": action });
        *s.app.answer.lock().unwrap() = Some(s.exchanged(APPLE, APP, subject));
        let got = phone.identity(Some(token), ask, subject, json!({ "code": "c" })).await;
        got.body["identity"].as_str().unwrap().to_owned()
    };
    let second = phone.identity(Some(token), json!({ "purpose": "link" }), "a2", json!({})).await;
    let body = json!({ "identity": second.body["identity"] });
    let bare = phone.send("/auth/external/link", Some(token), &[], body.clone()).await;
    assert_eq!(bare.error().1, "step_up_required");
    let right = proof("link_identity", "a1").await;
    let linked = phone.send("/auth/external/link", Some(token), &[("external-proof", &right)], body).await;
    assert_eq!(linked.status, StatusCode::NO_CONTENT, "{}", linked.body);

    let off = json!({ "issuer": APPLE, "subject": "a1" });
    let by_other = proof("unlink_identity", "a2").await;
    let other = s.sign_in("apple", "a2").await;
    let done = phone.send("/auth/external/unlink", Some(token), &[("external-proof", &by_other)], off).await;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
    s.deliver().await;
    assert!(s.app.revoked.lock().unwrap().is_empty(), "the token of the identity that stays is not revoked");
    assert_eq!(s.app.mails.lock().unwrap().last().unwrap(), &format!("identity jane@example.com {APPLE} false"));
    let gone =
        phone.send("/auth/external/apple/nonce", Some(token), &[], json!({ "purpose": "confirm", "action": "a" }));
    assert_eq!(gone.await.error().1, "unauthenticated", "the session of the identity that went");
    assert!(s.live(&other).await, "the session of the one that stays");
}

#[tokio::test]
async fn a_person_adds_the_first_passkey_after_a_new_login() {
    let s = site(both());
    let (session, other) = (s.sign_in("apple", "a1").await, s.sign_in("apple", "a1").await);
    let cookies = s.confirm("apple", &session, "add_passkey", "a1").await;
    let names = json!({ "user_name": "jane", "display_name": "Jane" });
    let options = s.call_with("POST", "/auth/passkeys/start", &cookies, BY_COOKIE, names).await;
    assert_eq!((options.status, &options.body["recovery_key"]), (StatusCode::OK, &json!(false)), "{}", options.body);
    let added = s.call("POST", "/auth/passkeys", &session, created(&World::passkey(4), &options.body)).await;
    assert_eq!(added.status, StatusCode::OK, "{}", added.body);
    let next = added.cookie("__Host-session");
    assert_eq!(s.call("GET", "/auth/session", &next, json!(null)).await.body["method"], "passkey");
    assert!(!s.live(&session).await && !s.live(&other).await);
    assert_eq!(s.call("POST", "/strict", &next, json!({})).await.status, StatusCode::OK);
}

#[tokio::test]
async fn an_address_with_email_links_needs_the_emailed_proof() {
    let s = site_full(both().with_email_links(EmailLinks::default()), false, true);
    let session = s.sign_in("apple", "a1").await;
    let start = json!({ "purpose": "confirm", "action": "close_shop" });
    let proves =
        async || s.call("POST", "/auth/external/apple/start", &session, start.clone()).await.body["proves"].clone();
    assert_eq!(proves().await, true, "no address");
    let cookies = s.confirm("apple", &session, "close_shop", "a1").await;
    let id = s.call("GET", "/auth/session", &session, json!(null)).await.body["user"].as_str().unwrap().to_owned();
    let user = s.store.get::<User>(&[UserId::parse(&id).unwrap().store()]).await.unwrap().unwrap();
    let next = User { identifier: Some("jane@example.com".into()), ..user.row.clone() };
    s.store.commit(vec![user.replace(next)]).await.unwrap();
    assert_eq!(proves().await, false);
    let weak = s.call_with("POST", "/close", &cookies, BY_COOKIE, json!({})).await;
    assert_eq!(weak.error(), (StatusCode::UNAUTHORIZED, "step_up_required"), "the address came since");
    let asked = s.call("POST", "/auth/confirm/email", &session, json!({ "action": "close_shop" })).await;
    s.deliver().await;
    let code = s.app.mails.lock().unwrap().last().unwrap().strip_prefix("confirm ").unwrap().to_owned();
    let proof = format!("{}:{code}", asked.body["state"].as_str().unwrap());
    let done = s.call_with("POST", "/close", &session, &[("email-proof", &proof)], json!({})).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
}

async fn notify(s: &Site, kind: &str, subject: &str, id: &str, seed: u8, kid: &str) -> Answer {
    let now = s.clock.now().0;
    let events = json!({ "type": kind, "sub": subject, "event_time": now * 1000 }).to_string();
    let claims = json!({ "iss": APPLE, "aud": APP, "iat": now, "jti": id, "events": events });
    let payload = sign(&idp(seed), &Header::new(&idp(seed), "JWT").with_kid(kid), &claims).unwrap();
    let req = Request::post("/auth/external/apple/events").header("content-type", "application/json");
    s.send(req.body(Body::from(json!({ "payload": payload }).to_string())).unwrap()).await
}

#[tokio::test]
async fn a_notification_ends_the_sessions_of_the_identity() {
    let s = site(both());
    let (gone, stays) = (s.sign_in("apple", "a1").await, s.sign_in("apple", "a2").await);
    let forged = notify(&s, "consent-revoked", "a1", "1", 8, "7").await;
    assert_eq!(forged.error().1, "external_identity_refused");
    assert!(s.live(&gone).await);
    assert_eq!(notify(&s, "consent-revoked", "a1", "1", 7, "7").await.status, StatusCode::OK);
    assert_eq!(notify(&s, "consent-revoked", "a1", "1", 7, "7").await.status, StatusCode::OK, "a replay is no error");
    assert!(!s.live(&gone).await && s.live(&stays).await);
    assert_eq!(notify(&s, "email-disabled", "a2", "2", 7, "7").await.status, StatusCode::OK);
    assert_eq!(notify(&s, "consent-revoked", "nobody", "3", 7, "7").await.status, StatusCode::OK);
    assert_eq!(notify(&s, "something-new", "a2", "4", 7, "7").await.status, StatusCode::OK);
    assert_eq!(*s.app.events.lock().unwrap(), [EventKind::ConsentRevoked, EventKind::EmailDisabled]);
    s.clock.advance(120);
    assert!(s.live(&s.sign_in("apple", "a1").await).await, "a new consent");
}

#[tokio::test]
async fn strange_keys_do_not_make_the_server_fetch_without_limit() {
    let first = site(both());
    for answer in futures((0..5).map(|_| notify(&first, "consent-revoked", "a1", "1", 7, "7"))).await {
        assert_eq!(answer.status, StatusCode::OK, "the others wait for the fetch");
    }
    assert_eq!(first.app.fetches.load(Ordering::Relaxed), 1);
    let s = site(both());
    let fetches = || s.app.fetches.load(Ordering::Relaxed);
    let all = (0..10).map(|n| notify(&s, "consent-revoked", "a1", "1", 7, if n == 0 { "7" } else { "strange" }));
    for answer in futures(all).await {
        assert!(answer.status == StatusCode::OK || answer.error().1 == "external_identity_refused");
    }
    assert_eq!(fetches(), 1, "one fetch for all of them");
    s.clock.advance(59);
    notify(&s, "consent-revoked", "a1", "1", 7, "strange").await;
    assert_eq!(fetches(), 1);
    s.sign_in("apple", "a1").await;
    assert_eq!(fetches(), 1, "the known key needs none");
    s.clock.advance(1);
    *s.app.key.lock().unwrap() = 8;
    s.sign_in("apple", "a1").await;
    assert_eq!(fetches(), 2, "a new key works after at most a minute");
    s.sign_in("google", "g1").await;
    assert_eq!(fetches(), 3, "each provider has its own keys");
    let (go, _) = s.go("apple", "", json!({ "purpose": "sign_in" }), "a1").await;
    s.clock.advance(3600);
    let req = s.post_back(&go.cookie("__Host-external-post"), "x", "").await;
    assert!(req.headers["location"].to_str().unwrap().contains("error="));
    assert_eq!(fetches(), 3, "a wrong answer ends before the fetch");
}

async fn futures<F: Future>(all: impl Iterator<Item = F>) -> Vec<F::Output> {
    let mut all: Vec<_> = all.map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = all.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        for (f, o) in all.iter_mut().zip(&mut out).filter(|(_, o)| o.is_none()) {
            if let std::task::Poll::Ready(v) = f.as_mut().poll(cx) {
                *o = Some(v);
            }
        }
        if out.iter().all(Option::is_some) { std::task::Poll::Ready(()) } else { std::task::Poll::Pending }
    })
    .await;
    out.into_iter().flatten().collect()
}

/// Polls until the hook runs, and then drops the request, as a server does when the client closes the connection.
async fn leave_during_the_fetch(s: &Site, kid: &str) {
    let before = s.app.fetches.load(Ordering::Relaxed);
    let mut request = Box::pin(notify(s, "consent-revoked", "a1", "1", 7, kid));
    while s.app.fetches.load(Ordering::Relaxed) == before {
        let early = std::future::poll_fn(|cx| std::task::Poll::Ready(request.as_mut().poll(cx).is_ready())).await;
        assert!(!early, "the request waits for the fetch");
        tokio::task::yield_now().await;
    }
}

#[tokio::test]
async fn a_client_that_goes_away_does_not_stop_the_fetch_of_the_keys() {
    let s = site(both());
    *s.app.fetch.lock().unwrap() = Fetch::Waits;
    leave_during_the_fetch(&s, "strange").await;
    s.app.go_on.notify_one();
    s.sign_in("apple", "a1").await;
    assert_eq!(s.app.fetches.load(Ordering::Relaxed), 1, "the honest login uses the keys of that fetch, at once");
}

#[tokio::test(start_paused = true)]
async fn a_hook_that_panics_or_never_returns_does_not_hold_the_keys_for_ever() {
    for fetch in [Fetch::Panics, Fetch::NeverReturns] {
        let s = site(both());
        *s.app.fetch.lock().unwrap() = fetch;
        let failed = notify(&s, "consent-revoked", "a1", "1", 7, "7");
        let failed = tokio::time::timeout(std::time::Duration::from_secs(11), failed).await.unwrap();
        assert_eq!(failed.error().1, "external_identity_refused");
        *s.app.fetch.lock().unwrap() = Fetch::Answers;
        s.clock.advance(59);
        notify(&s, "consent-revoked", "a1", "1", 7, "7").await;
        assert_eq!(s.app.fetches.load(Ordering::Relaxed), 1, "still one in a minute");
        s.clock.advance(1);
        s.sign_in("apple", "a1").await;
        assert_eq!(s.app.fetches.load(Ordering::Relaxed), 2);
    }
}

#[tokio::test]
async fn the_end_of_a_session_takes_back_the_logins_that_wait() {
    let s = site(both());
    for (method, path) in [("DELETE", "/auth/session"), ("DELETE", "/auth/sessions"), ("POST", "/auth/me/delete")] {
        let session = s.sign_in("apple", "a1").await;
        let cookies = s.confirm("apple", &session, "delete_account", "a1").await;
        let gone = s.call_with(method, path, &cookies, BY_COOKIE, json!({ "confirm": "delete" })).await;
        assert_eq!(gone.status, StatusCode::NO_CONTENT, "{path}: {}", gone.body);
        for name in ["__Host-external=;", "__Host-external-proof=;", "__Host-external-post=;"] {
            let cleared = gone.cookies().iter().any(|c| c.starts_with(name) && c.contains("Max-Age=0"));
            assert!(cleared, "{path} {name} {:?}", gone.cookies());
        }
    }
}

#[tokio::test]
async fn an_identity_to_link_belongs_to_the_session_that_started() {
    let s = site(both());
    let (one, two) = (s.sign_in("apple", "a1").await, s.sign_in("apple", "a2").await);
    let identity = s.trip("google", &one, json!({ "purpose": "link" }), "g1").await;
    let link = async |session: &str, subject: &str| {
        let cookies = s.confirm("apple", session, "link_identity", subject).await;
        s.call_with("POST", "/auth/external/link", &format!("{cookies}; {identity}"), BY_COOKIE, json!({})).await
    };
    assert_eq!(link(&two, "a2").await.error().1, "ceremony_invalid", "another account");
    let again = s.sign_in("apple", "a1").await;
    assert_eq!(link(&again, "a1").await.error().1, "ceremony_invalid", "another session");
    let done = link(&one, "a1").await;
    assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
}

#[tokio::test]
async fn the_code_of_another_person_gives_no_token_to_revoke() {
    let s = site(both());
    let phone = Phone { s: &s, key: SigningKey::ed25519(&[5; 32]) };
    let forged = {
        let now = s.clock.now().0;
        let claims = json!({ "iss": APPLE, "sub": "a1", "aud": APP, "iat": now, "exp": now + 300 });
        sign(&idp(8), &Header::new(&idp(8), "JWT").with_kid("7"), &claims).unwrap()
    };
    for (why, id_token, revoked) in [
        ("another person", Some(s.exchanged(APPLE, APP, "a2")), 0),
        ("another client", Some(s.exchanged(APPLE, "com.example.web", "a1")), 0),
        ("another issuer", Some(s.exchanged(GOOGLE, APP, "a1")), 0),
        ("another key", Some(forged), 0),
        ("no ID token", None, 0),
        ("the same person, without a nonce", Some(s.exchanged(APPLE, APP, "a1")), 1),
    ] {
        let got = phone.identity(None, json!({ "purpose": "sign_in" }), "a1", json!({})).await;
        let done = phone.send("/auth/sign-in/external", None, &[], json!({ "identity": got.body["identity"] })).await;
        let token = done.body["access_token"].as_str().unwrap();
        *s.app.answer.lock().unwrap() = id_token;
        let ask = json!({ "purpose": "confirm", "action": "delete_account" });
        let got = phone.identity(Some(token), ask, "a1", json!({ "code": "c" })).await;
        let proof = got.body["identity"].as_str().unwrap();
        let body = json!({ "confirm": "delete" });
        let done = phone.send("/auth/me/delete", Some(token), &[("external-proof", proof)], body).await;
        assert_eq!(done.status, StatusCode::NO_CONTENT, "{why}: the deletion still works");
        s.deliver().await;
        assert_eq!(s.app.revoked.lock().unwrap().len(), revoked, "{why}");
    }
}

/// People whose accounts are deleted, so that a token of each waits for its revocation.
async fn leave(s: &Site, provider: &str, people: u32) {
    for n in 0..people {
        let subject = format!("{provider}-{n}");
        let session = s.sign_in(provider, &subject).await;
        let cookies = s.confirm(provider, &session, "delete_account", &subject).await;
        let gone = s.call_with("POST", "/auth/me/delete", &cookies, BY_COOKIE, json!({ "confirm": "delete" })).await;
        assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    }
}

#[tokio::test]
async fn mails_go_before_revocations_and_a_provider_that_is_down_does_not_delay_another() {
    let s = site(both());
    leave(&s, "apple", 3).await;
    leave(&s, "google", 2).await;
    let mail = || {
        let p = s.auth.auth();
        let ctx = p.ctx(auth_chad_core::Tenant::ROOT, None);
        auth_chad_core::outbox::queue(&ctx, &mut p.draws(), "news", "user@example.com", "x".into())
    };
    let sent = || std::mem::take(&mut *s.app.sent.lock().unwrap());
    s.store.commit(vec![mail()]).await.unwrap();
    s.app.down.lock().unwrap().push("apple");
    auth_chad_axum::deliver(s.auth.as_ref()).await.unwrap();
    assert_eq!(sent(), ["mail"], "a request that sends its mail waits for no provider");
    s.store.commit(vec![mail()]).await.unwrap();
    s.deliver().await;
    assert_eq!(sent(), ["mail", "revoke apple", "revoke google", "revoke google"], "one try for the one that is down");
    s.app.down.lock().unwrap().clear();
    s.deliver().await;
    assert_eq!(sent(), ["revoke apple", "revoke apple"], "the others, without a wait");
    s.clock.advance(61);
    s.deliver().await;
    assert_eq!((sent(), s.store.count("outbox")), (vec!["revoke apple".to_owned()], 0), "and the one that failed");
}

#[tokio::test(start_paused = true)]
async fn a_pass_of_revocations_has_a_limit_for_its_time() {
    let s = site(both());
    leave(&s, "apple", 5).await;
    let tries = || std::mem::take(&mut *s.app.sent.lock().unwrap()).len();
    *s.app.revocation.lock().unwrap() = Revocation::TakesSeconds(9);
    s.deliver().await;
    assert_eq!((tries(), s.store.count("outbox")), (3, 2), "none starts after 20 seconds");
    *s.app.revocation.lock().unwrap() = Revocation::NeverReturns;
    tokio::time::timeout(std::time::Duration::from_secs(11), s.deliver()).await.expect("one hook has 10 seconds");
    assert_eq!((tries(), s.store.count("outbox")), (1, 2));
}

#[tokio::test]
async fn the_end_of_the_own_session_by_its_id_clears_the_cookies() {
    let s = site(both());
    let (own, other) = (s.sign_in("apple", "a1").await, s.sign_in("apple", "a1").await);
    let id = async |session: &str| {
        let rows = s.call("GET", "/auth/sessions", session, json!(null)).await.body;
        let current = rows.as_array().unwrap().iter().find(|r| r["current"] == true).unwrap();
        format!("/auth/sessions/{}", current["id"].as_str().unwrap())
    };
    let (own_id, other_id) = (id(&own).await, id(&other).await);
    let done = s.call("DELETE", &other_id, &own, json!(null)).await;
    assert_eq!((done.status, done.cookies().len()), (StatusCode::NO_CONTENT, 0), "another session clears nothing");
    assert!(s.live(&own).await && !s.live(&other).await);
    let done = s.call("DELETE", &own_id, &own, json!(null)).await;
    assert_eq!(done.status, StatusCode::NO_CONTENT);
    for name in ["__Host-session=;", "__Host-external=;", "__Host-external-proof=;", "__Host-external-post=;"] {
        let cleared = done.cookies().iter().any(|c| c.starts_with(name) && c.contains("Max-Age=0"));
        assert!(cleared, "{name} {:?}", done.cookies());
    }
    assert!(!s.live(&own).await);
}

/// The way out in the recipe.
#[tokio::test]
async fn a_provider_that_the_first_passkey_unlinked_comes_back_after_the_new_account_is_gone() {
    let s = site(both());
    let session = s.sign_in("apple", "a1").await;
    let google = s.trip("google", &session, json!({ "purpose": "link" }), "g1").await;
    let cookies = s.confirm("apple", &session, "link_identity", "a1").await;
    s.call_with("POST", "/auth/external/link", &format!("{cookies}; {google}"), BY_COOKIE, json!({})).await;
    let cookies = s.confirm("apple", &session, "add_passkey", "a1").await;
    let names = json!({ "user_name": "jane", "display_name": "Jane" });
    let options = s.call_with("POST", "/auth/passkeys/start", &cookies, BY_COOKIE, names).await;
    let added = s.call("POST", "/auth/passkeys", &session, created(&World::passkey(4), &options.body)).await;
    let first = added.cookie("__Host-session");
    let rows = s.call("GET", "/auth/external", &first, json!(null)).await.body;
    assert_eq!((rows.as_array().unwrap().len(), &rows[0]["provider"]), (1, &json!("apple")));

    let second = s.sign_in("google", "g1").await;
    assert_eq!(s.store.count("users"), 2, "a new, empty account");
    let link = async || {
        let google = s.trip("google", &first, json!({ "purpose": "link" }), "g1").await;
        s.call("POST", "/auth/external/link", &format!("{first}; {google}"), json!({})).await
    };
    assert_eq!(link().await.error().1, "taken");
    let cookies = s.confirm("google", &second, "unlink_identity", "g1").await;
    let only = json!({ "issuer": GOOGLE, "subject": "g1" });
    let only = s.call_with("POST", "/auth/external/unlink", &cookies, BY_COOKIE, only).await;
    assert_eq!(only.error().1, "last_sign_in");
    let cookies = s.confirm("google", &second, "delete_account", "g1").await;
    let gone = s.call_with("POST", "/auth/me/delete", &cookies, BY_COOKIE, json!({ "confirm": "delete" })).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT, "{}", gone.body);
    assert_eq!(link().await.status, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn each_pass_of_the_outbox_has_a_limit() {
    let s = site(both());
    let queue = |kind: &str| {
        let p = s.auth.auth();
        let ctx = p.ctx(auth_chad_core::Tenant::ROOT, None);
        auth_chad_core::outbox::queue(&ctx, &mut p.draws(), kind, "user@example.com", "x".into())
    };
    for (kind, limit) in [("news", 200), (auth_chad_oidc::EXTERNAL_REVOKE, 20)] {
        s.store.commit((0..=limit).map(|_| queue(kind)).collect()).await.unwrap();
        s.deliver().await;
        assert_eq!(s.store.count("outbox"), 1, "{kind}: the next call continues");
        s.deliver().await;
        assert_eq!(s.store.count("outbox"), 0, "{kind}");
    }
}

/// An application with the default `commit_external_sign_in`.
struct Plain(App, Arc<Mutex<Vec<String>>>);

impl Hooks<MemStore> for Plain {
    async fn tokens(&self, p: &External, form: &[(&'static str, String)]) -> Option<Tokens> {
        self.0.tokens(p, form).await
    }

    async fn provider_keys(&self, p: &External) -> Option<KeySet> {
        self.0.provider_keys(p).await
    }

    fn valid_names(&self, _: Option<&str>, display_name: &str) -> bool {
        !display_name.contains('<')
    }

    async fn commit_signup(
        &self,
        store: &MemStore,
        created: &auth_chad_signup::Created,
        _: &Value,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        self.1.lock().unwrap().push(created.display_name.clone());
        Ok(store.commit(writes).await?)
    }
}

#[tokio::test]
async fn a_name_that_the_application_refuses_becomes_empty() {
    let mut s = site(both());
    let names = Arc::<Mutex<Vec<String>>>::default();
    let auth = Auth::new(both(), &[1; 32], s.store.clone())
        .unwrap()
        .with_external(vec![External::apple("com.example.web")], "/welcome")
        .with_hooks(Plain(s.app.clone(), Arc::clone(&names)))
        .with_sources(s.clock.clone(), SeqDraws::default())
        .with_limit(None);
    s.router = Arc::new(auth).router();
    for (subject, name) in [("a1", "Jane"), ("a2", "%3Cb%3E")] {
        let (go, state) = s.go("apple", "", json!({ "purpose": "sign_in" }), subject).await;
        let user = format!("&user=%7B%22name%22%3A%7B%22firstName%22%3A%22{name}%22%7D%7D");
        let back = s.post_back(&go.cookie("__Host-external-post"), &state, &user).await;
        let done = s.call("POST", "/auth/sign-in/external", &back.cookie("__Host-external"), json!({})).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    }
    assert_eq!(*names.lock().unwrap(), ["Jane", ""]);
}

const JANE: &str = "jane@example.com";

/// Email links, and logins that can wait for one. The provider makes no accounts.
fn waiting_site(new_accounts: bool, with_passkey: bool) -> Site {
    let on = ProviderSignIn { link_by_email: true, with_passkey, ..ProviderSignIn::default() };
    let links = EmailLinks { new_accounts, with_passkey, ..EmailLinks::default() };
    let mut config = config().with_email_links(links);
    config.policy.signup.push(SignupMode::App);
    site_full(config.with_provider_sign_in(APPLE, on).with_provider_sign_in(GOOGLE, on), false, true)
}

struct Mailed {
    state: String,
    token: String,
    code: String,
    /// The login that waits: a cookie in a browser, a text in a native app.
    waits: String,
}

impl Site {
    async fn mail(&self) -> (String, String) {
        for _ in 0..1000 {
            let mail = self.app.mails.lock().unwrap().extract_if(.., |m| m.starts_with("sign_in ")).next();
            if let Some(mail) = mail {
                let mut parts = mail.split(' ').skip(2).map(str::to_owned);
                return (parts.next().unwrap(), parts.next().unwrap());
            }
            tokio::task::yield_now().await;
        }
        panic!("no mail");
    }

    /// A login at the provider that finds no account, and its name for the person.
    async fn unknown(&self, provider: &str, subject: &str) -> (String, String) {
        let identity = self.trip(provider, "", json!({ "purpose": "sign_in" }), subject).await;
        let refused = self.call("POST", "/auth/sign-in/external", &identity, json!({})).await;
        assert_eq!(refused.error(), (StatusCode::FORBIDDEN, "signup_closed"));
        let row = self.call("GET", "/auth/external/waiting", &identity, json!(null)).await.body;
        assert_eq!((&row["provider"], &row["email"]), (&json!(provider), &json!(JANE)));
        (identity, row["link"].as_str().unwrap().to_owned())
    }

    async fn ask_to_link(&self, cookies: &str, link: &str, address: &str) -> Mailed {
        let body = json!({ "address": address, "link": link });
        let asked = self.call("POST", "/auth/sign-in/email", cookies, body).await;
        assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
        let (token, code) = self.mail().await;
        let state = asked.body["state"].as_str().unwrap().to_owned();
        Mailed { state, token, code, waits: asked.cookie("__Host-external") }
    }

    async fn finish(&self, cookies: &str, body: Value) -> Answer {
        let done = self.call("POST", "/auth/sign-in/email/finish", cookies, body).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        done
    }

    /// An account of this address, opened with a mail alone.
    async fn member(&self, address: &str) -> Answer {
        let asked = self.call("POST", "/auth/sign-in/email", "", json!({ "address": address })).await;
        let (token, _) = self.mail().await;
        self.finish("", json!({ "token": token, "state": asked.body["state"] })).await
    }
}

fn dropped(answer: &Answer) -> bool {
    answer.cookies().iter().any(|c| c.starts_with("__Host-external=;"))
}

#[tokio::test]
async fn one_mail_links_the_login_that_waits_and_the_next_sign_in_needs_none() {
    let s = waiting_site(true, false);
    let owner = s.member("other@example.org").await.body["user"].clone();
    let (identity, link) = s.unknown("apple", "a1").await;
    let mailed = s.ask_to_link(&identity, &link, "other@example.org").await;
    let early = s.call("POST", "/auth/sign-in/external", &mailed.waits, json!({})).await;
    assert_eq!(early.error().1, "ceremony_invalid", "a login that waits signs nobody in");
    let old = json!({ "address": JANE, "link": link });
    let old = s.call("POST", "/auth/sign-in/email", &identity, old).await;
    assert_eq!(old.error().1, "ceremony_invalid", "the login from before is used up");
    s.clock.advance(9 * 60);
    let body = json!({ "token": mailed.token, "state": mailed.state, "link": link });
    let done = s.finish(&mailed.waits, body).await;
    assert_eq!((&done.body["user"], &done.body["link"]), (&owner, &json!("linked")), "the mailbox decides");
    assert!(dropped(&done));
    s.deliver().await;
    assert_eq!(*s.app.mails.lock().unwrap(), [format!("identity {JANE} {APPLE} true")], "one notice, no second mail");
    let events = s.call("GET", "/auth/events", &done.cookie("__Host-session"), json!(null)).await.body;
    assert!(events.as_array().unwrap().iter().any(|e| e["action"] == "identity_link"), "{events}");
    let session = s.sign_in("apple", "a1").await;
    assert_eq!(s.call("GET", "/auth/session", &session, json!(null)).await.body["user"], owner);
}

/// The main threat: an attacker leaves a login of their own in the browser of a victim. If the victim's sign-in linked it,
/// the attacker would have the account.
#[tokio::test]
async fn a_login_that_an_attacker_left_in_the_browser_is_not_linked() {
    let s = waiting_site(true, false);
    s.member(JANE).await;
    let opens_nothing = async || {
        assert_eq!(s.store.count("identities"), 0);
        s.unknown("google", "attacker").await;
    };

    // The victim uses the form for an email link, as always. That alone takes the login back.
    let (left, _) = s.unknown("google", "attacker").await;
    let asked = s.call("POST", "/auth/sign-in/email", &left, json!({ "address": JANE })).await;
    assert!(dropped(&asked));
    let (token, _) = s.mail().await;
    let link = s.call("GET", "/auth/external/waiting", &left, json!(null)).await.body["link"].clone();
    let body = json!({ "token": token, "state": asked.body["state"], "link": link });
    let done = s.finish(&left, body).await;
    assert_eq!(done.body["link"], "ceremony_invalid", "also if the browser still has it and the page asks for it");
    opens_nothing().await;

    // The attacker also asks for the mail to the victim, who then signs in and does not agree.
    s.clock.advance(61);
    let (left, link) = s.unknown("google", "attacker").await;
    let mailed = s.ask_to_link(&left, &link, JANE).await;
    // The victim asks on another device, and types the code here.
    let elsewhere = s.call("POST", "/auth/sign-in/email", "", json!({ "address": JANE })).await;
    let (_, code) = s.mail().await;
    let body = json!({ "state": elsewhere.body["state"], "code": code, "link": link });
    let done = s.finish(&mailed.waits, body).await;
    assert_eq!(done.body["link"], "ceremony_invalid", "the mail was not asked for with this login");
    opens_nothing().await;
    let done = s.finish(&mailed.waits, json!({ "token": mailed.token, "state": mailed.state })).await;
    assert!(done.body.get("link").is_none() && dropped(&done), "nothing is linked without the person's word");
    opens_nothing().await;

    // The victim agrees to their own login, and the one in the browser is another one by then.
    s.clock.advance(61);
    let (own, shown) = s.unknown("google", "jane").await;
    let mailed = s.ask_to_link(&own, &shown, JANE).await;
    s.clock.advance(61);
    let (left, link) = s.unknown("google", "attacker").await;
    let other = s.ask_to_link(&left, &link, JANE).await;
    for mail in [&mailed, &other] {
        let body = json!({ "token": mail.token, "state": mail.state, "link": shown });
        assert_eq!(s.finish(&other.waits, body).await.body["link"], "ceremony_invalid");
    }
    opens_nothing().await;
}

#[tokio::test]
async fn another_browser_signs_in_and_links_nothing() {
    let s = waiting_site(true, false);
    s.member(JANE).await;
    let (identity, link) = s.unknown("google", "g1").await;
    let mailed = s.ask_to_link(&identity, &link, JANE).await;
    assert_eq!(s.call("GET", "/auth/external/waiting", "", json!(null)).await.body, json!(null));
    let there = s.finish("", json!({ "token": mailed.token, "address": JANE, "link": link })).await;
    assert_eq!((&there.body["link"], s.store.count("identities")), (&json!("ceremony_invalid"), 0));

    // The first browser still has the login. A new mail is enough, until the longest wait is over.
    let late = json!({ "state": mailed.state, "code": mailed.code, "link": link });
    let late = s.call("POST", "/auth/sign-in/email/finish", &mailed.waits, late).await;
    assert_eq!(late.error().1, "ceremony_invalid", "the mail is used up");
    let mut waits = mailed.waits;
    for _ in 0..3 {
        s.clock.advance(9 * 60);
        waits = s.ask_to_link(&waits, &link, JANE).await.waits;
    }
    s.clock.advance(4 * 60);
    let over = s.call("POST", "/auth/sign-in/email", &waits, json!({ "address": JANE, "link": link })).await;
    assert_eq!(over.error().1, "ceremony_invalid", "31 minutes");

    let (identity, link) = s.unknown("google", "g1").await;
    let evil = Request::post("/auth/sign-in/email")
        .header("content-type", "application/json")
        .header("origin", "https://evil.example")
        .header("cookie", &identity)
        .body(Body::from(json!({ "address": JANE, "link": link }).to_string()));
    assert_eq!(s.send(evil.unwrap()).await.status, StatusCode::FORBIDDEN);
    let mailed = s.ask_to_link(&identity, &link, JANE).await;
    s.clock.advance(5 * 60);
    let done = s.finish(&mailed.waits, json!({ "state": mailed.state, "code": mailed.code, "link": link })).await;
    assert_eq!(done.body["link"], "linked", "the code, in the first browser");
    let out = s.call("DELETE", "/auth/session", &done.cookie("__Host-session"), json!(null)).await;
    assert!(dropped(&out), "a logout takes a login back");
}

#[tokio::test]
async fn a_login_that_cannot_be_linked_does_not_stop_the_sign_in() {
    let s = waiting_site(true, false);
    let (first, link) = s.unknown("google", "g1").await;
    let mailed = s.ask_to_link(&first, &link, JANE).await;
    let (second, _) = s.unknown("google", "g1").await;
    let faster = s.ask_to_link(&second, &link, "bob@example.com").await;
    let body = |m: &Mailed, link: &str| json!({ "token": m.token, "state": m.state, "link": link });
    let bob = s.finish(&faster.waits, body(&faster, &link)).await;
    assert_eq!((&bob.body["link"], s.store.count("users")), (&json!("linked"), 1), "a new account of the mailbox");
    let jane = s.finish(&mailed.waits, body(&mailed, &link)).await;
    assert_eq!((&jane.body["link"], s.store.count("users")), (&json!("taken"), 2));

    for (subject, rows) in [("g2", 2), ("g3", 3)] {
        s.clock.advance(61);
        let (identity, link) = s.unknown("google", subject).await;
        let mailed = s.ask_to_link(&identity, &link, JANE).await;
        let done = s.finish(&mailed.waits, body(&mailed, &link)).await;
        assert_eq!((&done.body["link"], s.store.count("identities")), (&json!("linked"), rows), "two of one issuer");
    }
}

#[tokio::test]
async fn an_account_with_a_passkey_links_after_the_passkey_and_a_passkey_login_takes_the_login_back() {
    for with_passkey in [true, false] {
        let s = waiting_site(false, with_passkey);
        let owner = join(&s).await;
        let id = s.call("GET", "/auth/session", &owner, json!(null)).await.body["user"].clone();
        let handle = id.as_str().unwrap().to_owned();
        let id: UserId = serde_json::from_value(id).unwrap();
        let user = s.store.get::<User>(&[id.store()]).await.unwrap().unwrap();
        let named = User { identifier: Some(JANE.into()), ..user.row.clone() };
        s.store.commit(vec![user.replace(named)]).await.unwrap();
        let (identity, link) = s.unknown("google", "g1").await;
        if !with_passkey {
            // This person gets a mail without a link, and logs in with the passkey. That takes the login back.
            let body = json!({ "address": JANE, "link": link });
            let waits = s.call("POST", "/auth/sign-in/email", &identity, body).await.cookie("__Host-external");
            let options = s.call("POST", "/auth/login/start", &waits, json!({})).await;
            let assertion = asserted(&World::passkey(1), &handle, &options.body);
            let login = s.call("POST", "/auth/login/finish", &waits, assertion).await;
            assert!(login.status == StatusCode::OK && dropped(&login), "{}", login.body);
            // The login at the provider again, now to link it, in the session that the passkey opened.
            let session = login.cookie("__Host-session");
            let again = s.trip("google", &session, json!({ "purpose": "link" }), "g1").await;
            let linked = s.call("POST", "/auth/external/link", &format!("{session}; {again}"), json!({})).await;
            assert_eq!((linked.status, s.store.count("identities")), (StatusCode::NO_CONTENT, 1), "{}", linked.body);
            continue;
        }
        let waits = {
            let mailed = s.ask_to_link(&identity, &link, JANE).await;
            let body = json!({ "token": mailed.token, "state": mailed.state, "link": link });
            let done = s.finish(&mailed.waits, body).await;
            assert_eq!(done.body["link"], "step_up_required", "the mailbox alone adds no way in");
            assert!(!dropped(&done), "the login waits for the passkey");
            let session = done.cookie("__Host-session");
            let bare = format!("{session}; {}", mailed.waits);
            let bare = s.call("POST", "/auth/external/link", &bare, json!({ "link": link })).await;
            assert_eq!(bare.error().1, "step_up_required");
            mailed.waits
        };
        assert_eq!(s.store.count("identities"), 0);
        let cookies = format!("{owner}; {waits}");
        let unnamed = s.call("POST", "/auth/external/link", &cookies, json!({})).await;
        assert_eq!(unnamed.error().1, "ceremony_invalid", "the page names the login that it showed");
        let linked = s.call("POST", "/auth/external/link", &cookies, json!({ "link": link })).await;
        assert_eq!((linked.status, s.store.count("identities")), (StatusCode::NO_CONTENT, 1), "{}", linked.body);
    }
}

#[tokio::test]
async fn a_native_app_links_with_the_key_that_logged_in() {
    let s = waiting_site(true, false);
    let (phone, thief) = (Phone { s: &s, key: SigningKey::ed25519(&[5; 32]) }, Phone { s: &s, key: idp(9) });
    let got = phone.identity(None, json!({ "purpose": "sign_in" }), "a1", json!({})).await;
    let ask = json!({ "address": JANE, "identity": got.body["identity"] });
    for (who, stolen) in [
        ("another key", thief.send("/auth/sign-in/email", None, &[], ask.clone()).await),
        ("no key", s.call("POST", "/auth/sign-in/email", "", ask.clone()).await),
    ] {
        assert!(!stolen.status.is_success(), "{who}");
    }
    let asked = phone.send("/auth/sign-in/email", None, &[], ask).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let (_, code) = s.mail().await;
    let body = json!({ "state": asked.body["state"], "code": code, "identity": asked.body["identity"] });
    let done = phone.send("/auth/sign-in/email/finish", None, &[], body).await;
    assert_eq!((&done.body["link"], done.cookies().len()), (&json!("linked"), 0), "{}", done.body);
    let got = phone.identity(None, json!({ "purpose": "sign_in" }), "a1", json!({})).await;
    let again = phone.send("/auth/sign-in/external", None, &[], json!({ "identity": got.body["identity"] })).await;
    assert_eq!(again.body["user"], done.body["user"], "no mail the next time");

    let got = phone.identity(None, json!({ "purpose": "sign_in" }), "a2", json!({})).await;
    s.clock.advance(61);
    let asked =
        phone.send("/auth/sign-in/email", None, &[], json!({ "address": JANE, "identity": got.body["identity"] }));
    let asked = asked.await;
    let (_, code) = s.mail().await;
    let body = json!({ "state": asked.body["state"], "code": code, "identity": asked.body["identity"] });
    let other = thief.send("/auth/sign-in/email/finish", None, &[], body).await;
    assert_eq!((&other.body["link"], s.store.count("identities")), (&json!("ceremony_invalid"), 1), "{}", other.body);
}

#[tokio::test]
async fn no_login_waits_for_a_mail_by_default() {
    let s = site_full(both().with_email_links(EmailLinks { new_accounts: true, ..EmailLinks::default() }), false, true);
    let identity = s.trip("google", "", json!({ "purpose": "sign_in" }), "g1").await;
    let row = s.call("GET", "/auth/external/waiting", &identity, json!(null)).await;
    assert_eq!(row.error(), (StatusCode::NOT_FOUND, "not_found"));
    let named = json!({ "address": JANE, "link": b64(&[0; 32]) });
    let named = s.call("POST", "/auth/sign-in/email", &identity, named).await;
    assert_eq!(named.error(), (StatusCode::NOT_FOUND, "not_found"));
    let plain = s.call("POST", "/auth/sign-in/email", &identity, json!({ "address": JANE })).await;
    assert!(plain.status == StatusCode::OK && plain.cookies().is_empty(), "the login stays for external/link");
}

#[tokio::test]
async fn a_request_that_names_the_login_badly_signs_in_and_says_why() {
    let s = waiting_site(true, false);
    for (login, code) in [
        (json!({ "identity": "x" }), "invalid_dpop_proof"),
        (json!({ "identity": "x", "link": "x" }), "invalid_request"),
    ] {
        let (identity, link) = s.unknown("google", "g1").await;
        let mailed = s.ask_to_link(&identity, &link, JANE).await;
        let mut body = json!({ "token": mailed.token, "state": mailed.state });
        body.as_object_mut().unwrap().extend(login.as_object().unwrap().clone());
        let done = s.finish(&mailed.waits, body).await;
        assert_eq!((&done.body["link"], s.store.count("identities")), (&json!(code), 0));
        s.clock.advance(61);
    }
}

#[tokio::test]
async fn a_new_login_approves_a_machine_and_never_a_user_device() {
    let on = ProviderSignIn { approve_access: true, ..ON };
    let s = site(config().with_provider_sign_in(GOOGLE, on).with_machine_proofs());
    let session = s.sign_in("google", "jane").await;
    s.clock.advance(auth_chad_core::owner::SIGN_IN_APPROVES_SECS + 1);
    let code = program::ask(&s.auth.oauth_router(), auth_chad_core::Clock::now(&s.clock), 40).await;
    let page = format!("/auth/device/{code}");
    let shown = s.call("GET", &format!("{page}?machine=true"), &session, json!(null)).await.body;
    assert_eq!((&shown["kind"], &shown["needs_fresh"]), (&json!("machine"), &json!(true)));
    let action = auth_chad_core::proof::machine_action(&code, shown["fingerprint"].as_str().unwrap()).unwrap();
    let cookies = s.confirm("google", &session, &action, "jane").await;
    let approve = async |body: Value| s.call_with("POST", &format!("{page}/approve"), &cookies, BY_COOKIE, body).await;
    let refused = approve(json!({})).await;
    assert_eq!(refused.body["error"], "step_up_required", "a user device needs a passkey");
    let made = approve(json!({ "machine": true })).await;
    assert_eq!(made.status, StatusCode::NO_CONTENT, "{}", made.body);
}
