//! Sign-in with a password over HTTP (spec 22).
#![cfg(feature = "password")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod program;

use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use auth_chad_axum::{Auth, Hooks};
use auth_chad_core::{Code, Config, PasswordSignIn, SignupMode};
use auth_chad_testing::{FakeClock, ISSUER, MemStore, ORIGIN, RP_ID, SeqDraws};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const RIGHT: &str = "correct horse battery staple";

/// Counts the checks of new passwords: the hash of a signup comes right after it.
#[derive(Clone, Default)]
struct App {
    checked: Arc<AtomicUsize>,
}

impl Hooks<MemStore> for App {
    fn password_allowed(&self, _: Option<&str>, password: &str) -> impl Future<Output = bool> + Send {
        self.checked.fetch_add(1, Ordering::SeqCst);
        std::future::ready(password != "password password password")
    }
}

const CLIENT: Option<IpAddr> = Some(IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)));

struct Site {
    router: Router,
    store: MemStore,
    checked: Arc<AtomicUsize>,
    #[cfg_attr(not(feature = "totp"), allow(dead_code))]
    clock: FakeClock,
}

fn site(passwords: Option<PasswordSignIn>) -> Router {
    site_with(passwords, None).router
}

fn site_with(passwords: Option<PasswordSignIn>, hashes: Option<usize>) -> Site {
    site_around(passwords, hashes, Router::new())
}

/// The site with the application's own `routes` in [`Auth::layer`].
fn site_around(passwords: Option<PasswordSignIn>, hashes: Option<usize>, routes: Router) -> Site {
    site_of(passwords, hashes, routes, |c| c)
}

/// [`site_around`] with a last change of the configuration.
fn site_of(
    passwords: Option<PasswordSignIn>,
    hashes: Option<usize>,
    routes: Router,
    edit: impl FnOnce(Config) -> Config,
) -> Site {
    let mut config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    config.policy.recovery_key_required = false;
    config.policy.signup = vec![SignupMode::Open];
    let config = match passwords {
        Some(settings) => config.with_password_sign_in(settings),
        None => config,
    };
    let (store, app, clock) = (MemStore::default(), App::default(), FakeClock::default());
    let auth = Auth::new(edit(config), &[1; 32], store.clone()).unwrap();
    let auth = auth.with_hooks(app.clone()).with_sources(clock.clone(), SeqDraws::default()).with_limit(None);
    let auth = Arc::new(match hashes {
        Some(n) => auth.with_password_hashes(n),
        None => auth,
    });
    let router = auth.layer(routes).merge(auth.router()).merge(auth.oauth_router());
    Site { router, store, checked: app.checked, clock }
}

/// The status, the body, and the `name=value` of every cookie that it sets, joined as a request sends them back.
async fn call(router: &Router, method: &str, path: &str, cookie: &str, body: Value) -> (StatusCode, Value, String) {
    let (status, body, set, _) = call_from(router, CLIENT, method, path, cookie, &body.to_string()).await;
    let pairs = set.iter().map(|c| c.split(';').next().unwrap()).filter(|c| !c.ends_with('='));
    (status, body, pairs.collect::<Vec<_>>().join("; "))
}

/// [`call`] from `client`, with a body as text, and the whole `Set-Cookie` values and the headers.
async fn call_from(
    router: &Router,
    client: Option<IpAddr>,
    method: &str,
    path: &str,
    cookie: &str,
    body: &str,
) -> (StatusCode, Value, Vec<String>, axum::http::HeaderMap) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/json");
    let req = if cookie.is_empty() { req } else { req.header("cookie", cookie) };
    let mut req = req.body(Body::from(body.to_owned())).unwrap();
    if let Some(ip) = client {
        req.extensions_mut().insert(ip);
    }
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let headers = res.headers().clone();
    let set = headers.get_all("set-cookie").iter().map(|v| v.to_str().unwrap().to_owned()).collect();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body, set, headers)
}

fn open() -> PasswordSignIn {
    PasswordSignIn { new_accounts: true, ..PasswordSignIn::default() }
}

#[tokio::test]
async fn the_routes_are_not_found_while_passwords_are_off() {
    let s = site_with(None, None);
    let body = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": RIGHT }).to_string();
    for (method, path) in [
        ("POST", "/auth/sign-in/password"),
        ("POST", "/auth/signup/password"),
        ("POST", "/auth/confirm/password"),
        ("GET", "/auth/me/password"),
        ("PUT", "/auth/me/password"),
        ("DELETE", "/auth/me/password"),
    ] {
        for body in [body.as_str(), "not json"] {
            let (status, _, set, _) = call_from(&s.router, CLIENT, method, path, "", body).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{method} {path} {body}");
            assert_eq!(set, Vec::<String>::new());
        }
    }
    assert_eq!(s.store.count("limits"), 0, "nothing is written");
}

#[tokio::test]
async fn without_a_client_address_the_routes_are_a_setup_error() {
    let s = site_with(Some(open()), None);
    let (_, _, cookie) = call(&s.router, "POST", "/auth/signup/password", "", signup("jane")).await;
    let before = (s.store.count("limits"), s.checked.load(Ordering::SeqCst));
    for (path, body, cookie) in [
        ("/auth/sign-in/password", json!({ "identifier": "jane", "password": RIGHT }), ""),
        ("/auth/sign-in/password", json!({ "identifier": "nobody", "password": RIGHT }), ""),
        ("/auth/signup/password", signup("john"), ""),
        ("/auth/confirm/password", json!({ "action": "set_password", "password": RIGHT }), cookie.as_str()),
    ] {
        let (status, got, _, _) = call_from(&s.router, None, "POST", path, cookie, &body.to_string()).await;
        assert_eq!(
            (status, &got["error"]),
            (StatusCode::SERVICE_UNAVAILABLE, &json!(Code::Backend.as_str())),
            "{path} {body}"
        );
    }
    assert_eq!((s.store.count("limits"), s.checked.load(Ordering::SeqCst)), before, "no count and no hash");
}

fn signup(identifier: &str) -> Value {
    json!({ "identifier": identifier, "display_name": "Jane Doe", "password": RIGHT })
}

#[tokio::test]
async fn a_signup_checks_and_counts_before_its_hash() {
    let s = site_with(Some(PasswordSignIn::default()), None);
    let (status, got, _) = call(&s.router, "POST", "/auth/signup/password", "", signup("jane")).await;
    assert_eq!((status, &got["error"]), (StatusCode::FORBIDDEN, &json!("signup_closed")), "{got}");
    assert_eq!(s.checked.load(Ordering::SeqCst), 0, "new accounts off: no check of the password, no hash");
    let s = site_with(Some(open()), None);
    let short = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": "too short" });
    for _ in 0..40 {
        let (_, got, _) = call(&s.router, "POST", "/auth/signup/password", "", short.clone()).await;
        assert_eq!(got["error"], json!("weak_password"));
    }
    assert_eq!(s.store.count("limits"), 0, "a weak password uses no place of the count");
    for n in 0..30 {
        let (_, got, _) = call(&s.router, "POST", "/auth/signup/password", "", signup("jane")).await;
        assert_eq!(got["error"].is_null(), n == 0, "then taken: {got}");
    }
    let checked = s.checked.load(Ordering::SeqCst);
    let (status, got, _) = call(&s.router, "POST", "/auth/signup/password", "", signup("john")).await;
    assert_eq!((status, &got["error"]), (StatusCode::TOO_MANY_REQUESTS, &json!("rate_limited")));
    assert_eq!(s.checked.load(Ordering::SeqCst), checked, "the 31st try of the hour: no check and no hash");
}

#[tokio::test]
async fn a_device_that_signed_in_before_is_not_blocked() {
    let s = site_with(Some(open()), None);
    call(&s.router, "POST", "/auth/signup/password", "", signup("jane")).await;
    call(&s.router, "POST", "/auth/signup/password", "", signup("john")).await;
    let right = json!({ "identifier": "jane", "password": RIGHT }).to_string();
    let (status, _, set, _) = call_from(&s.router, CLIENT, "POST", "/auth/sign-in/password", "", &right).await;
    assert_eq!(status, StatusCode::OK);
    let device = set.iter().find(|c| c.starts_with("__Secure-password-device=")).unwrap();
    for part in ["Path=/auth;", "HttpOnly", "SameSite=Strict", "Secure"] {
        assert!(device.contains(part), "{device}: {part}");
    }
    let device = device.split(';').next().unwrap().to_owned();
    let john = json!({ "identifier": "john", "password": RIGHT }).to_string();
    let (_, _, john_set, _) = call_from(&s.router, CLIENT, "POST", "/auth/sign-in/password", "", &john).await;
    let john_device = john_set[0].split(';').next().unwrap().to_owned();
    let wrong = json!({ "identifier": "jane", "password": "correct horse battery stapler" });
    let attacker = Some(IpAddr::V4(std::net::Ipv4Addr::new(198, 51, 100, 7)));
    for _ in 1..10 {
        let (status, _, _, _) =
            call_from(&s.router, attacker, "POST", "/auth/sign-in/password", "", &wrong.to_string()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }
    let (status, got, _, _) = call_from(&s.router, CLIENT, "POST", "/auth/sign-in/password", "", &right).await;
    assert_eq!((status, &got["error"]), (StatusCode::TOO_MANY_REQUESTS, &json!("rate_limited")), "a new device");
    let (status, _, _, _) = call_from(&s.router, CLIENT, "POST", "/auth/sign-in/password", &john_device, &right).await;
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "a device token of another identifier is ignored");
    let (status, got, _, _) = call_from(&s.router, CLIENT, "POST", "/auth/sign-in/password", &device, &right).await;
    assert_eq!(status, StatusCode::OK, "the known device: {got}");
    let token = device.split_once('=').unwrap().1;
    let body = json!({ "identifier": "jane", "password": RIGHT, "device_token": token }).to_string();
    let (status, _, _, _) = call_from(&s.router, CLIENT, "POST", "/auth/sign-in/password", "", &body).await;
    assert_eq!(status, StatusCode::OK, "the token in the body, as a client with a key sends it");
}

#[tokio::test]
async fn signup_sign_in_and_one_code_for_every_refusal() {
    let s = site(Some(open()));
    let weak = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": "too short" });
    let (status, got, _) = call(&s, "POST", "/auth/signup/password", "", weak).await;
    assert_eq!((status, &got["error"]), (StatusCode::BAD_REQUEST, &json!("weak_password")));
    let refused = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": "password password password" });
    let (_, got, _) = call(&s, "POST", "/auth/signup/password", "", refused).await;
    assert_eq!(got["error"], json!("weak_password"), "the hook refuses it");
    let body = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": RIGHT });
    let (status, got, cookie) = call(&s, "POST", "/auth/signup/password", "", body).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    assert!(cookie.starts_with("__Host-session="));
    let (status, me, _) = call(&s, "GET", "/auth/me/password", &cookie, json!(null)).await;
    assert_eq!(status, StatusCode::OK, "{me}");
    assert!(me["changed"].is_number());

    let (status, _, cookie) =
        call(&s, "POST", "/auth/sign-in/password", "", json!({ "identifier": "jane", "password": RIGHT })).await;
    assert_eq!(status, StatusCode::OK);
    let (_, me, _) = call(&s, "GET", "/auth/session", &cookie, json!(null)).await;
    assert_eq!(me["method"], json!("password"));
    for (identifier, password) in [("jane", "correct horse battery stapler"), ("nobody", RIGHT)] {
        let (status, got, set) =
            call(&s, "POST", "/auth/sign-in/password", "", json!({ "identifier": identifier, "password": password }))
                .await;
        assert_eq!((status, &got["error"]), (StatusCode::BAD_REQUEST, &json!("wrong_credentials")), "{identifier}");
        assert_eq!(set, "");
    }
    let long: String = std::iter::repeat_n('a', 257).collect();
    let (_, got, _) =
        call(&s, "POST", "/auth/sign-in/password", "", json!({ "identifier": "jane", "password": long })).await;
    assert_eq!(got["error"], json!("invalid_request"));
}

#[tokio::test]
async fn a_password_proof_in_its_header_confirms_a_change() {
    let s = site(Some(open()));
    let body = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": RIGHT });
    let (_, _, cookie) = call(&s, "POST", "/auth/signup/password", "", body).await;
    let new = json!({ "password": "a new and longer passphrase" });
    let (status, got, _) = call(&s, "PUT", "/auth/me/password", &cookie, new.clone()).await;
    assert_eq!((status, &got["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")), "{got}");
    let ask = json!({ "action": "set_password", "password": RIGHT });
    let (status, got, _) = call(&s, "POST", "/auth/confirm/password", &cookie, ask).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    let proof = got["proof"].as_str().unwrap().to_owned();
    let req = Request::put("/auth/me/password")
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/json")
        .header("cookie", &cookie)
        .header("password-proof", &proof)
        .body(Body::from(new.to_string()))
        .unwrap();
    let mut req = req;
    req.extensions_mut().insert(CLIENT.unwrap());
    let res = s.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let old = json!({ "identifier": "jane", "password": RIGHT });
    let (_, got, _) = call(&s, "POST", "/auth/sign-in/password", "", old).await;
    assert_eq!(got["error"], json!("wrong_credentials"));
    let new = json!({ "identifier": "jane", "password": "a new and longer passphrase" });
    assert_eq!(call(&s, "POST", "/auth/sign-in/password", "", new).await.0, StatusCode::OK);
}

#[tokio::test]
async fn a_password_proof_approves_a_machine_and_never_a_user_device() {
    let passwords = PasswordSignIn { approve_access: true, ..open() };
    let s = site_of(Some(passwords), None, Router::new(), Config::with_machine_proofs);
    let body = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": RIGHT });
    let (_, _, cookie) = call(&s.router, "POST", "/auth/signup/password", "", body).await;
    s.clock.advance(auth_chad_core::owner::SIGN_IN_APPROVES_SECS + 1);
    let code = program::ask(&s.router, auth_chad_core::Clock::now(&s.clock), 40).await;
    let page = format!("/auth/device/{code}");
    let (_, shown, _) = call(&s.router, "GET", &page, &cookie, json!(null)).await;
    let action = auth_chad_core::proof::machine_action(&code, shown["fingerprint"].as_str().unwrap()).unwrap();
    let ask = json!({ "action": action, "password": RIGHT });
    let (_, got, _) = call(&s.router, "POST", "/auth/confirm/password", &cookie, ask).await;
    let approve = async |body: Value| {
        let req = Request::post(format!("{page}/approve"))
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json")
            .header("cookie", &cookie)
            .header("password-proof", got["proof"].as_str().unwrap())
            .body(Body::from(body.to_string()));
        s.router.clone().oneshot(req.unwrap()).await.unwrap().status()
    };
    assert_eq!(approve(json!({})).await, StatusCode::UNAUTHORIZED, "a user device needs a passkey");
    assert_eq!(approve(json!({ "machine": true })).await, StatusCode::NO_CONTENT);
}

struct CloseShop;

impl auth_chad_axum::Action for CloseShop {
    const NAME: &'static str = "close_shop";
}

/// Holds a request until the other request of the pair arrives, so that both checked the proof before either uses it.
struct Gate;

impl<S: Sync> axum::extract::FromRequestParts<S> for Gate {
    type Rejection = StatusCode;

    async fn from_request_parts(parts: &mut axum::http::request::Parts, _: &S) -> Result<Self, StatusCode> {
        if let Some(both) = parts.extensions.get::<Arc<tokio::sync::Barrier>>().cloned() {
            both.wait().await;
        }
        Ok(Self)
    }
}

async fn with_proof(
    router: &Router,
    path: &str,
    cookie: &str,
    proof: &str,
    both: Option<&Arc<tokio::sync::Barrier>>,
) -> StatusCode {
    let mut req = Request::post(path)
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("cookie", cookie)
        .header("password-proof", proof)
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(CLIENT.unwrap());
    if let Some(both) = both {
        req.extensions_mut().insert(Arc::clone(both));
    }
    router.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn around_the_apps_routes_a_path_without_a_route_uses_up_no_password_proof() {
    let routes = Router::new()
        .route("/close", axum::routing::post(async |_: Gate, _: auth_chad_axum::Confirmed<CloseShop>| "closed"));
    let app = site_around(Some(open()), None, routes).router;
    let body = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": RIGHT });
    let (_, _, cookie) = call(&app, "POST", "/auth/signup/password", "", body).await;
    let proof = async || {
        let ask = json!({ "action": "close_shop", "password": RIGHT });
        let (status, got, _) = call(&app, "POST", "/auth/confirm/password", &cookie, ask).await;
        assert_eq!(status, StatusCode::OK, "{got}");
        got["proof"].as_str().unwrap().to_owned()
    };
    let first = proof().await;
    for path in ["/nowhere", "/close/more"] {
        assert_eq!(with_proof(&app, path, &cookie, &first, None).await, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(with_proof(&app, "/close", &cookie, &first, None).await, StatusCode::OK, "still unused");
    assert_eq!(with_proof(&app, "/close", &cookie, &first, None).await, StatusCode::BAD_REQUEST, "once");

    let second = proof().await;
    let both = Arc::new(tokio::sync::Barrier::new(2));
    let (a, b) = tokio::join!(
        with_proof(&app, "/close", &cookie, &second, Some(&both)),
        with_proof(&app, "/close", &cookie, &second, Some(&both))
    );
    let mut got = [a, b];
    got.sort();
    assert_eq!(got, [StatusCode::OK, StatusCode::BAD_REQUEST], "two at once: one uses it");
}

/// A request with one more header, such as a proof.
#[cfg(feature = "totp")]
async fn call_with(
    router: &Router,
    method: &str,
    path: &str,
    cookie: &str,
    header: (&str, &str),
    body: Value,
) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/json")
        .header("cookie", cookie)
        .header(header.0, header.1)
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(CLIENT.unwrap());
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[cfg(feature = "totp")]
fn totp_code(clock: &FakeClock, secret: &[u8]) -> String {
    use auth_chad_core::Clock as _;
    let digits = auth_chad_totp::code(secret, auth_chad_totp::step(clock.now())).unwrap();
    String::from_utf8(digits.to_vec()).unwrap()
}

#[cfg(feature = "totp")]
#[tokio::test]
async fn the_totp_routes_are_not_found_while_totp_is_off() {
    let s = site(Some(open()));
    let body = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": RIGHT });
    let (_, _, cookie) = call(&s, "POST", "/auth/signup/password", "", body).await;
    let (status, _, _) = call(&s, "POST", "/auth/sign-in/totp", "", json!({ "state": "x", "code": "123456" })).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    for method in ["GET", "POST", "PUT", "DELETE"] {
        assert_eq!(call(&s, method, "/auth/me/totp", &cookie, json!({})).await.0, StatusCode::NOT_FOUND, "{method}");
    }
}

#[cfg(feature = "totp")]
#[tokio::test]
async fn totp_after_a_password_opens_a_second_factor_session() {
    let admin = Router::new().route("/admin", axum::routing::get(async |_: auth_chad_axum::SecondFactor| "admin"));
    let s = site_of(Some(open()), None, admin, |c| c.with_totp(auth_chad_core::Totp::default()));
    let app = &s.router;
    let body = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": RIGHT });
    let (_, _, cookie) = call(app, "POST", "/auth/signup/password", "", body).await;
    let (status, got, _) = call(app, "GET", "/admin", &cookie, Value::Null).await;
    assert_eq!((status, &got["error"]), (StatusCode::FORBIDDEN, &json!("second_factor_required")));

    let (status, got, _) = call(app, "POST", "/auth/me/totp", &cookie, Value::Null).await;
    assert_eq!((status, &got["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")), "it needs a proof");
    let ask = json!({ "action": "set_totp", "password": RIGHT });
    let (_, got, _) = call(app, "POST", "/auth/confirm/password", &cookie, ask).await;
    let proof = got["proof"].as_str().unwrap().to_owned();
    let (status, got) = call_with(app, "POST", "/auth/me/totp", &cookie, ("password-proof", &proof), json!({})).await;
    assert_eq!(status, StatusCode::CREATED, "{got}");
    assert!(got["uri"].as_str().unwrap().starts_with("otpauth://totp/Example:jane?secret="));
    let secret = auth_chad_totp::unbase32(got["secret"].as_str().unwrap()).unwrap();
    let (status, got, _) = call(app, "PUT", "/auth/me/totp", &cookie, json!({ "code": "000000" })).await;
    assert_eq!((status, &got["error"]), (StatusCode::BAD_REQUEST, &json!("wrong_totp")));
    let right = json!({ "code": totp_code(&s.clock, &secret) });
    let (status, got, replaced) = call(app, "PUT", "/auth/me/totp", &cookie, right).await;
    assert_eq!(status, StatusCode::OK, "the password session is replaced: {got}");
    assert_eq!(call(app, "GET", "/auth/session", &cookie, Value::Null).await.0, StatusCode::UNAUTHORIZED, "it ended");
    let (_, me, _) = call(app, "GET", "/auth/session", &replaced, Value::Null).await;
    assert_eq!(me["method"], json!("password_totp"));
    assert_eq!(call(app, "GET", "/admin", &replaced, Value::Null).await.0, StatusCode::OK, "a second factor now");
    let (_, got, _) = call(app, "GET", "/auth/me/totp", &replaced, Value::Null).await;
    assert!(got["confirmed"].is_number(), "{got}");

    let sign_in = json!({ "identifier": "jane", "password": RIGHT });
    let (status, got, set) = call(app, "POST", "/auth/sign-in/password", "", sign_in).await;
    assert_eq!((status, &got["totp_required"]), (StatusCode::OK, &json!(true)), "{got}");
    assert!(got["session"].is_null() && got["access_token"].is_null(), "no session yet: {got}");
    assert!(set.contains("password-device=") && set.contains("totp-state=") && !set.contains("session="), "{set}");
    let state = got["state"].as_str().unwrap().to_owned();
    let used = json!({ "state": state, "code": totp_code(&s.clock, &secret) });
    let (status, got, _) = call(app, "POST", "/auth/sign-in/totp", "", used.clone()).await;
    assert_eq!((status, &got["error"]), (StatusCode::BAD_REQUEST, &json!("ceremony_invalid")), "not this browser");
    let (status, got, _) = call(app, "POST", "/auth/sign-in/totp", &set, used).await;
    assert_eq!((status, &got["error"]), (StatusCode::BAD_REQUEST, &json!("wrong_totp")), "its step confirmed it");
    s.clock.advance(auth_chad_totp::STEP_SECS);
    let next = json!({ "state": state, "code": totp_code(&s.clock, &secret) });
    let (status, got, totp_cookie) = call(app, "POST", "/auth/sign-in/totp", &set, next.clone()).await;
    assert_eq!(status, StatusCode::OK, "{got}");
    let (_, me, _) = call(app, "GET", "/auth/session", &totp_cookie, Value::Null).await;
    assert_eq!(me["method"], json!("password_totp"));
    assert_eq!(call(app, "GET", "/admin", &totp_cookie, Value::Null).await.0, StatusCode::OK);
    let (status, got, _) = call(app, "POST", "/auth/sign-in/totp", &set, next).await;
    assert_eq!((status, &got["error"]), (StatusCode::BAD_REQUEST, &json!("ceremony_invalid")), "once");
    let wrong = json!({ "identifier": "jane", "password": "not the password at all" });
    let (_, got, _) = call(app, "POST", "/auth/sign-in/password", "", wrong).await;
    assert_eq!(got, json!({ "error": "wrong_credentials" }), "a wrong password, as for any account");
}

/// A site with TOTP, and the cookie and the secret of an account with a confirmed TOTP.
#[cfg(feature = "totp")]
async fn with_totp(required: bool) -> (Site, String, Vec<u8>) {
    let s = site_of(Some(open()), None, Router::new(), |c| c.with_totp(auth_chad_core::Totp { required }));
    let app = &s.router;
    let body = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": RIGHT });
    let (_, _, cookie) = call(app, "POST", "/auth/signup/password", "", body).await;
    let ask = json!({ "action": "set_totp", "password": RIGHT });
    let (_, got, _) = call(app, "POST", "/auth/confirm/password", &cookie, ask).await;
    let proof = got["proof"].as_str().unwrap().to_owned();
    let (_, got) = call_with(app, "POST", "/auth/me/totp", &cookie, ("password-proof", &proof), json!({})).await;
    let secret = auth_chad_totp::unbase32(got["secret"].as_str().unwrap()).unwrap().to_vec();
    let right = json!({ "code": totp_code(&s.clock, &secret) });
    let (status, _, replaced) = call(app, "PUT", "/auth/me/totp", &cookie, right).await;
    assert_eq!(status, StatusCode::OK);
    s.clock.advance(auth_chad_totp::STEP_SECS);
    (s, replaced, secret)
}

/// The state of the second step, after the right password, and the cookies of the browser.
#[cfg(feature = "totp")]
async fn second_step(s: &Site) -> (String, String) {
    let sign_in = json!({ "identifier": "jane", "password": RIGHT });
    let (_, got, set) = call(&s.router, "POST", "/auth/sign-in/password", "", sign_in).await;
    (got["state"].as_str().unwrap().to_owned(), set)
}

#[cfg(feature = "totp")]
#[tokio::test]
async fn a_password_session_says_that_totp_is_missing_while_it_is_required() {
    let s = site_of(Some(open()), None, Router::new(), |c| c.with_totp(auth_chad_core::Totp { required: true }));
    let body = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": RIGHT });
    let (_, _, cookie) = call(&s.router, "POST", "/auth/signup/password", "", body).await;
    let (_, me, _) = call(&s.router, "GET", "/auth/session", &cookie, Value::Null).await;
    assert_eq!(me["totp_missing"], json!(true), "{me}");

    let (s, cookie, _) = with_totp(true).await;
    let (_, me, _) = call(&s.router, "GET", "/auth/session", &cookie, Value::Null).await;
    assert!(me.get("totp_missing").is_none(), "confirmed: {me}");
    let (s, cookie, _) = with_totp(false).await;
    drop(cookie);
    let body = json!({ "identifier": "john", "display_name": "John Doe", "password": RIGHT });
    let (_, _, john) = call(&s.router, "POST", "/auth/signup/password", "", body).await;
    let (_, me, _) = call(&s.router, "GET", "/auth/session", &john, Value::Null).await;
    assert!(me.get("totp_missing").is_none(), "not required: {me}");
}

#[cfg(feature = "totp")]
#[tokio::test]
async fn the_second_step_decides_again_after_a_conflict() {
    use auth_chad_core::Reader as _;
    use auth_chad_core::row::Field as _;
    let (s, cookie, secret) = with_totp(false).await;
    let (_, me, _) = call(&s.router, "GET", "/auth/session", &cookie, Value::Null).await;
    let id: auth_chad_core::UserId = serde_json::from_value(me["user"].clone()).unwrap();

    // A change of the account at the same moment, which has nothing to do with the code: a session all the same.
    let (state, set) = second_step(&s).await;
    let user = s.store.get::<auth_chad_core::rows::User>(&[id.store()]).await.unwrap().unwrap();
    s.store.race(user.replace(user.row.clone()));
    let typed = json!({ "state": state, "code": totp_code(&s.clock, &secret) });
    let (status, got, _) = call(&s.router, "POST", "/auth/sign-in/totp", &set, typed.clone()).await;
    assert_eq!(status, StatusCode::OK, "{got}");

    // The same code at the same moment in another state: the other use commits first, and this one sees its step.
    s.clock.advance(auth_chad_totp::STEP_SECS);
    let (state, set) = second_step(&s).await;
    let found = s.store.get::<auth_chad_core::rows::Totp>(&[id.store()]).await.unwrap().unwrap();
    let used = auth_chad_totp::step(auth_chad_core::Clock::now(&s.clock));
    s.store.race(found.replace(auth_chad_core::rows::Totp { last_step: Some(used), ..found.row.clone() }));
    let typed = json!({ "state": state, "code": totp_code(&s.clock, &secret) });
    let (status, got, _) = call(&s.router, "POST", "/auth/sign-in/totp", &set, typed).await;
    assert_eq!((status, &got["error"]), (StatusCode::BAD_REQUEST, &json!("wrong_totp")), "{got}");
}

#[cfg(not(feature = "totp"))]
#[test]
fn totp_without_its_feature_does_not_start() {
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let config = config.with_password_sign_in(open()).with_totp(auth_chad_core::Totp::default());
    let got = Auth::new(config, &[1; 32], MemStore::default()).err().map(auth_chad_core::Error::code);
    assert_eq!(got, Some(Code::InvalidRequest), "an account with TOTP would sign in without its code");
}
