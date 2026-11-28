#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::unused_async_trait_impl)]

use std::sync::{Arc, Mutex};

use auth_chad_axum::{Auth, Hooks, Mail};
use auth_chad_core::Config;
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_testing::{FakeClock, ISSUER, MemStore, ORIGIN, RP_ID, SeqDraws, SoftAuthenticator, World};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

#[derive(Clone, Default)]
struct App {
    mails: Arc<Mutex<Vec<String>>>,
}

impl Hooks<MemStore> for App {
    async fn send(&self, mail: Mail<'_>) -> bool {
        let text = match mail {
            Mail::Code { to, purpose, code, minutes } => format!("code {purpose} {to} {code} {minutes}"),
            Mail::Known { to, purpose } => format!("known {purpose} {to}"),
            Mail::Changed { to, new } => format!("changed {to} {new}"),
            Mail::Link { to, .. } | Mail::Notice { to, .. } | Mail::App { to, .. } => format!("other {to}"),
        };
        self.mails.lock().unwrap().push(text);
        true
    }
}

struct Site {
    router: Router,
    auth: Arc<auth_chad_axum::Auth<MemStore, App, FakeClock, SeqDraws>>,
    clock: FakeClock,
    app: App,
    store: MemStore,
    e2ee: bool,
}

fn site(e2ee: bool, email: bool) -> Site {
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let (clock, store, app) = (FakeClock::default(), MemStore::default(), App::default());
    let auth = Auth::new(config, &[1; 32], store.clone())
        .unwrap()
        .with_hooks(app.clone())
        .with_sources(clock.clone(), SeqDraws::default())
        .with_limit(None);
    let auth = if e2ee { auth.with_e2ee() } else { auth };
    let auth = Arc::new(if email { auth.with_email_identity() } else { auth });
    let router = auth.router();
    Site { router, auth, clock, app, store, e2ee }
}

struct Answer {
    status: StatusCode,
    body: Value,
    cookie: Option<String>,
}

impl Site {
    async fn call(&self, method: &str, path: &str, cookie: &str, body: Value) -> Answer {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json");
        let req = if cookie.is_empty() { req } else { req.header("cookie", cookie) };
        let mut req = req.body(Body::from(body.to_string())).unwrap();
        req.extensions_mut().insert(std::net::IpAddr::from([192, 0, 2, 1]));
        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let cookie = res.headers().get("set-cookie").map(|v| v.to_str().unwrap().split(';').next().unwrap().to_owned());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Answer { status, body, cookie }
    }

    async fn mails(&self) -> Vec<String> {
        auth_chad_axum::deliver(self.auth.as_ref()).await.unwrap();
        self.app.mails.lock().unwrap().clone()
    }
}

fn created(soft: &SoftAuthenticator, options: &Value) -> Value {
    let made = soft.create(&unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap());
    json!({ "ceremony": options["ceremony"], "credential": { "id": b64(&soft.credential_id),
        "client_data_json": b64(&made.client_data_json), "attestation_object": b64(&made.attestation_object) } })
}

struct Person {
    cookie: String,
}

async fn join(s: &Site, seed: u8, identifier: &str) -> Person {
    let soft = World::passkey(seed);
    let identifier = Some(identifier).filter(|i| !i.is_empty());
    let body = json!({ "display_name": "Jane", "identifier": identifier });
    let options = s.call("POST", "/auth/signup/start", "", body).await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let mut finish = created(&soft, &options.body);
    if s.e2ee {
        let key = auth_chad_recovery::recovery_signer("test/v1", &[seed; 32]).unwrap();
        let verifier = serde_json::to_value(key.public().jwk()).unwrap()["x"].clone();
        let seal = |unlock: u8, kid: &str, method| {
            let context = auth_chad_e2ee::Context { namespace: "test/v1", user: "u", kid, method };
            let sealed = auth_chad_e2ee::seal(&mut SeqDraws::default(), &[unlock; 32], context, &[9; 64]).unwrap();
            serde_json::to_value(sealed).unwrap()
        };
        let (envelope, recovery) =
            (seal(1, "a", auth_chad_e2ee::Method::Prf), seal(2, "recovery", auth_chad_e2ee::Method::Recovery));
        finish["e2ee"] = json!({ "envelope": envelope, "recovery_envelope": recovery, "recovery_verifier": verifier });
    }
    let done = s.call("POST", "/auth/signup/finish", "", finish).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    Person { cookie: done.cookie.unwrap() }
}

fn last_code(mails: &[String]) -> String {
    mails.iter().rev().find(|m| m.starts_with("code ")).unwrap().split(' ').nth(3).unwrap().into()
}

/// Proves `address` for the account of `cookie` with the mailed code, and answers the last call.
async fn prove(s: &Site, cookie: &str, address: &str) -> Answer {
    let start = s.call("POST", "/auth/me/identifier/start", cookie, json!({ "address": address })).await;
    let code = last_code(&s.mails().await);
    s.call("POST", "/auth/me/identifier", cookie, json!({ "state": start.body["state"], "code": code })).await
}

#[tokio::test]
async fn a_mailed_code_changes_the_identifier_and_tells_the_old_address() {
    let s = site(false, true);
    let jane = join(&s, 1, "").await;
    let bob = join(&s, 2, "").await;
    assert_eq!(prove(&s, &jane.cookie, "jane@example.com").await.body["identifier"], "jane@example.com");
    assert!(!s.mails().await.iter().any(|m| m.starts_with("changed")), "no old address, no notice");
    prove(&s, &bob.cookie, "bob@example.com").await;
    s.clock.advance(60);
    let start = s.call("POST", "/auth/me/identifier/start", &jane.cookie, json!({ "address": "Jane.New@Example.com" }));
    let start = start.await;
    assert_eq!((start.status, &start.body["minutes"]), (StatusCode::OK, &json!(10)));
    let mails = s.mails().await;
    assert!(mails.last().unwrap().starts_with("code identifier Jane.New@example.com "), "{mails:?}");
    let code = last_code(&mails);
    let wrong = if code == "000000" { "000001" } else { "000000" };
    let state = start.body["state"].clone();
    let bad = s.call("POST", "/auth/me/identifier", &jane.cookie, json!({ "state": state, "code": wrong })).await;
    assert_eq!((bad.status, &bad.body["error"]), (StatusCode::BAD_REQUEST, &json!("wrong_code")));
    let used = s.call("POST", "/auth/me/identifier", &jane.cookie, json!({ "state": state, "code": code })).await;
    assert_eq!(used.body["error"], "ceremony_invalid", "a wrong code uses the state up");

    let done = prove(&s, &jane.cookie, "Jane.New@Example.com").await;
    assert_eq!((done.status, &done.body["identifier"]), (StatusCode::OK, &json!("jane.new@example.com")));
    let notice = "changed jane@example.com J\u{2026}@example.com";
    assert_eq!(s.mails().await.last().unwrap(), notice, "the old address hears of it");
    s.clock.advance(60);
    let taken = s.call("POST", "/auth/me/identifier/start", &jane.cookie, json!({ "address": "BOB@example.com" }));
    assert_eq!(taken.await.status, StatusCode::OK, "the same answer for a taken address");
    assert_eq!(s.mails().await.last().unwrap(), "known identifier BOB@example.com");
    assert_eq!(s.store.count("users"), 2);
}

#[tokio::test]
async fn a_stale_session_cannot_change_the_identifier() {
    let s = site(false, true);
    let jane = join(&s, 1, "").await;
    s.clock.advance(16 * 60);
    let body = json!({ "address": "eve@example.com" });
    let start = s.call("POST", "/auth/me/identifier/start", &jane.cookie, body).await;
    assert_eq!((start.status, &start.body["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")));
    let finish = s.call("POST", "/auth/me/identifier", &jane.cookie, json!({ "state": "x.y", "code": "123456" })).await;
    assert_eq!(finish.body["error"], "step_up_required");
}

#[tokio::test]
async fn with_email_identity_a_signup_takes_no_identifier_of_its_own() {
    let s = site(false, true);
    let given = json!({ "display_name": "Eve", "identifier": "Alice@Example.com" });
    let refused = s.call("POST", "/auth/signup/start", "", given).await;
    assert_eq!((refused.status, &refused.body["error"]), (StatusCode::BAD_REQUEST, &json!("invalid_request")));
    join(&s, 1, "").await;
    let plain = site(false, false);
    join(&plain, 1, "alice").await;
}

#[tokio::test]
async fn the_identifier_routes_need_email_identity_and_work_with_e2ee() {
    let off = site(false, false);
    let jane = join(&off, 1, "jane@example.com").await;
    let start = off.call("POST", "/auth/me/identifier/start", &jane.cookie, json!({ "address": "j@example.com" }));
    assert_eq!(start.await.status, StatusCode::NOT_FOUND);
    let e2ee = site(true, true);
    let jane = join(&e2ee, 1, "").await;
    assert_eq!(prove(&e2ee, &jane.cookie, "j@example.com").await.body["identifier"], "j@example.com");
}
