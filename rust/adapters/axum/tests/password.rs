//! Sign-in with a password over HTTP (spec 22).
#![cfg(feature = "password")]
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Arc;

use auth_chad_axum::{Auth, Hooks};
use auth_chad_core::{Config, PasswordSignIn, SignupMode};
use auth_chad_testing::{FakeClock, ISSUER, MemStore, ORIGIN, RP_ID, SeqDraws};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const RIGHT: &str = "correct horse battery staple";

#[derive(Clone, Default)]
struct App;

impl Hooks<MemStore> for App {
    fn password_allowed(&self, _: Option<&str>, password: &str) -> impl Future<Output = bool> + Send {
        std::future::ready(password != "password password password")
    }
}

fn site(passwords: Option<PasswordSignIn>) -> Router {
    let mut config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    config.policy.recovery_key_required = false;
    config.policy.signup = vec![SignupMode::Open];
    let config = match passwords {
        Some(settings) => config.with_password_sign_in(settings),
        None => config,
    };
    let auth = Auth::new(config, &[1; 32], MemStore::default()).unwrap();
    let auth = Arc::new(auth.with_hooks(App).with_sources(FakeClock::default(), SeqDraws::default()));
    auth.layer(Router::new()).merge(auth.router())
}

async fn call(router: &Router, method: &str, path: &str, cookie: &str, body: Value) -> (StatusCode, Value, String) {
    let req = Request::builder()
        .method(method)
        .uri(path)
        .header("origin", ORIGIN)
        .header("sec-fetch-site", "same-origin")
        .header("content-type", "application/json");
    let req = if cookie.is_empty() { req } else { req.header("cookie", cookie) };
    let res = router.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
    let status = res.status();
    let set = res.headers().get("set-cookie").map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned());
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, body, set.unwrap_or_default())
}

fn open() -> PasswordSignIn {
    PasswordSignIn { new_accounts: true, ..PasswordSignIn::default() }
}

#[tokio::test]
async fn the_routes_are_not_found_while_passwords_are_off() {
    let s = site(None);
    let body = json!({ "identifier": "jane", "display_name": "Jane Doe", "password": RIGHT });
    for (method, path) in
        [("POST", "/auth/sign-in/password"), ("POST", "/auth/signup/password"), ("GET", "/auth/me/password")]
    {
        let (status, _, _) = call(&s, method, path, "", body.clone()).await;
        assert!(matches!(status, StatusCode::NOT_FOUND | StatusCode::UNAUTHORIZED), "{path}: {status}");
    }
    let (status, got, _) = call(&s, "POST", "/auth/sign-in/password", "", body).await;
    assert_eq!((status, &got["error"]), (StatusCode::NOT_FOUND, &json!("not_found")));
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
    let res = s.clone().oneshot(req).await.unwrap();
    assert_eq!(res.status(), StatusCode::NO_CONTENT);
    let old = json!({ "identifier": "jane", "password": RIGHT });
    let (_, got, _) = call(&s, "POST", "/auth/sign-in/password", "", old).await;
    assert_eq!(got["error"], json!("wrong_credentials"));
    let new = json!({ "identifier": "jane", "password": "a new and longer passphrase" });
    assert_eq!(call(&s, "POST", "/auth/sign-in/password", "", new).await.0, StatusCode::OK);
}
