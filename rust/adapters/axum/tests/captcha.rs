//! The application's CAPTCHA before the requests that make an account or send a mail.
#![allow(clippy::unwrap_used, clippy::unused_async_trait_impl)]

use std::net::IpAddr;
use std::sync::{Arc, Mutex};

use auth_chad_axum::{Auth, Captcha, CaptchaFor, Hooks, OpenSignup};
use auth_chad_core::{Config, EmailLinks, SignupMode, UserId};
use auth_chad_testing::{FakeClock, ISSUER, MemStore, ORIGIN, RP_ID, SeqDraws};
use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

type Seen = (CaptchaFor, Option<String>, Option<String>, Option<String>);

#[derive(Clone, Default)]
struct App {
    checks: Arc<Mutex<Vec<Seen>>>,
    looked_up: Arc<Mutex<u32>>,
}

impl Hooks<MemStore> for App {
    async fn captcha(&self, check: Captcha<'_>) -> bool {
        let app = check.headers.get("x-app").map(|v| v.to_str().unwrap().to_owned());
        let seen = (check.request, check.answer.map(Into::into), check.ip.map(Into::into), app);
        self.checks.lock().unwrap().push(seen);
        check.answer == Some("right")
    }

    async fn verified_address(&self, _: &MemStore, _: &str) -> Option<UserId> {
        *self.looked_up.lock().unwrap() += 1;
        None
    }
}

struct Site {
    router: Router,
    store: MemStore,
    app: App,
}

/// `email`: with email identity and its open signup. An account with a typed identifier needs a site without it.
fn site(email: bool) -> Site {
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let links = EmailLinks { new_accounts: true, ..EmailLinks::default() };
    let mut config = config.with_email_links(links).with_email_recovery();
    config.policy.signup = vec![SignupMode::Open, SignupMode::App];
    #[cfg(feature = "password")]
    let config =
        config.with_password_sign_in(auth_chad_core::PasswordSignIn { new_accounts: true, ..Default::default() });
    let (store, app) = (MemStore::default(), App::default());
    let auth = Auth::new(config, &[1; 32], store.clone())
        .unwrap()
        .with_hooks(app.clone())
        .with_sources(FakeClock::default(), SeqDraws::default())
        .without_addresses()
        .with_limit(None);
    let auth = if email { auth.with_open_signup(OpenSignup::default()).unwrap() } else { auth };
    Site { router: Arc::new(auth).router(), store, app }
}

impl Site {
    async fn post(&self, path: &str, body: &Value) -> (StatusCode, Value) {
        let req = Request::builder().method("POST").uri(path).header("origin", ORIGIN).header("x-app", "web");
        let req = req.header("sec-fetch-site", "same-origin").header("content-type", "application/json");
        let mut req = req.body(Body::from(body.to_string())).unwrap();
        req.extensions_mut().insert(IpAddr::from([192, 0, 2, 1]));
        let res = self.router.clone().oneshot(req).await.unwrap();
        let status = res.status();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
    }
}

#[tokio::test]
async fn a_request_without_the_right_answer_does_nothing() {
    let address = json!({ "address": "jane@example.com" });
    let cases = [
        ("/auth/signup/start", CaptchaFor::Signup, json!({ "display_name": "Jane" })),
        ("/auth/signup/code/start", CaptchaFor::SignupCode, address.clone()),
        ("/auth/sign-in/email", CaptchaFor::EmailSignIn, address.clone()),
        ("/auth/recovery/email", CaptchaFor::EmailRecovery, address),
        #[cfg(feature = "password")]
        (
            "/auth/signup/password",
            CaptchaFor::PasswordSignup,
            json!({ "identifier": "jane", "display_name": "Jane", "password": "correct horse battery staple" }),
        ),
    ];
    for (path, request, mut body) in cases {
        let s = site(request != CaptchaFor::PasswordSignup);
        for answer in [None, Some("wrong")] {
            body["captcha"] = json!(answer);
            let (status, refused) = s.post(path, &body).await;
            assert_eq!((status, &refused["error"]), (StatusCode::FORBIDDEN, &json!("captcha_failed")), "{path}");
            let want = (request, answer.map(Into::into), Some("192.0.2.1".into()), Some("web".into()));
            assert_eq!(s.app.checks.lock().unwrap().pop(), Some(want), "{path}");
        }
        tokio::task::yield_now().await;
        for table in ["users", "limits", "outbox", "used"] {
            assert_eq!(s.store.count(table), 0, "{path}: {table}");
        }
        assert_eq!(*s.app.looked_up.lock().unwrap(), 0, "{path}");
        body["captcha"] = json!("right");
        let (status, done) = s.post(path, &body).await;
        assert!(status.is_success(), "{path}: {status} {done}");
    }
}
