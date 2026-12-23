//! Sign-in with a password over HTTP (spec 22).
#![cfg(feature = "password")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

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
}

fn site(passwords: Option<PasswordSignIn>) -> Router {
    site_with(passwords, None).router
}

fn site_with(passwords: Option<PasswordSignIn>, hashes: Option<usize>) -> Site {
    let mut config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    config.policy.recovery_key_required = false;
    config.policy.signup = vec![SignupMode::Open];
    let config = match passwords {
        Some(settings) => config.with_password_sign_in(settings),
        None => config,
    };
    let (store, app) = (MemStore::default(), App::default());
    let auth = Auth::new(config, &[1; 32], store.clone()).unwrap();
    let auth = auth.with_hooks(app.clone()).with_sources(FakeClock::default(), SeqDraws::default()).with_limit(None);
    let auth = Arc::new(match hashes {
        Some(n) => auth.with_password_hashes(n),
        None => auth,
    });
    Site { router: auth.layer(Router::new()).merge(auth.router()), store, checked: app.checked }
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
