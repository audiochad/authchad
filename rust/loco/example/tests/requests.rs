#![allow(clippy::unwrap_used)]

use auth_chad::core::encoding::{b64, unb64_array};
use auth_chad::dpop::{Target, prove};
use auth_chad::keys::SigningKey;
use auth_chad_testing::{SeqDraws, SoftAuthenticator};
use axum::http::StatusCode;
use example_loco::app::App;
use example_loco::models::{audit, memberships, notes, orgs, users};
use loco_rs::app::AppContext;
use loco_rs::testing::prelude::*;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, PaginatorTrait, QueryFilter, Set};
use serde_json::{Value, json};

const ORIGIN: &str = "http://localhost:5150";

/// The verifier of a recovery key, which the default policy needs in a signup.
fn verifier(options: &Value) -> Value {
    let namespace = options["namespace"].as_str().unwrap();
    let key = auth_chad::recovery::recovery_signer(namespace, &[5; 32]).unwrap();
    serde_json::to_value(key.public().jwk()).unwrap()["x"].clone()
}

fn with_app<F, Fut>(test: F)
where
    F: FnOnce(Site, AppContext) -> Fut,
    Fut: Future<Output = ()>,
{
    assert!(std::env::var_os("AUTH_CHAD_MASTER").is_some(), "see rust/loco/.cargo/config.toml");
    let rt = tokio::runtime::Builder::new_multi_thread().enable_all().build().unwrap();
    rt.block_on(request_with_create_db::<App, _, _>(|server, ctx| test(Site { server }, ctx)));
}

struct Site {
    server: axum_test::TestServer,
}

struct Answer {
    status: StatusCode,
    cookie: Option<String>,
    /// The cookie that binds the state of a TOTP step to this browser.
    totp_state: Option<String>,
    body: Value,
    challenge: String,
}

impl Site {
    async fn call(&self, method: &str, path: &str, cookie: &str, body: Value) -> Answer {
        self.call_with(method, path, cookie, None, body).await
    }

    /// [`Site::call`] with one more header, such as a proof.
    async fn call_with(
        &self,
        method: &str,
        path: &str,
        cookie: &str,
        header: Option<(&'static str, &str)>,
        body: Value,
    ) -> Answer {
        let mut req = self.server.method(method.parse().unwrap(), path);
        req = req.add_header("origin", ORIGIN).add_header("sec-fetch-site", "same-origin");
        if let Some((name, value)) = header {
            req = req.add_header(name, value);
        }
        if !cookie.is_empty() {
            req = req.add_header("cookie", cookie);
        }
        let res = req.json(&body).await;
        let header = |name| res.maybe_header(name).and_then(|v| v.to_str().ok().map(ToOwned::to_owned));
        let text = res.text();
        Answer {
            status: res.status_code(),
            cookie: session_cookie(&res),
            totp_state: set_cookies(&res).find(|pair| pair.starts_with("totp-state=")),
            body: serde_json::from_str(&text).unwrap_or(Value::String(text)),
            challenge: header("www-authenticate").unwrap_or_default(),
        }
    }

    async fn join(&self, seed: u8, name: &str, invite: Option<&str>) -> Answer {
        let soft = SoftAuthenticator::new(seed, "localhost", ORIGIN).unwrap();
        let options =
            self.call("POST", "/auth/signup/start", "", json!({ "display_name": name, "invite": invite })).await;
        assert_eq!(options.status, StatusCode::OK, "{}", options.body);
        let made = soft.create(&unb64_array::<32>(options.body["challenge"].as_str().unwrap()).unwrap());
        let body = json!({ "ceremony": options.body["ceremony"], "credential": { "id": b64(&soft.credential_id),
            "client_data_json": b64(&made.client_data_json), "attestation_object": b64(&made.attestation_object) },
            "recovery_verifier": verifier(&options.body) });
        self.call("POST", "/auth/signup/finish", "", body).await
    }

    async fn org(&self, cookie: &str) -> i64 {
        self.call("GET", "/api/orgs", cookie, Value::Null).await.body[0].as_i64().unwrap()
    }

    /// Proves `address` for the account of `cookie` with the mailed code, and answers the last call.
    async fn prove(&self, ctx: &AppContext, cookie: &str, address: &str) -> Answer {
        let start = self.call("POST", "/auth/me/identifier/start", cookie, json!({ "address": address })).await;
        assert_eq!(start.status, StatusCode::OK, "{}", start.body);
        let body = json!({ "state": start.body["state"], "code": mailed_code(ctx).await });
        self.call("POST", "/auth/me/identifier", cookie, body).await
    }
}

/// The `name=value` pairs of the cookies that a response sets.
fn set_cookies(res: &axum_test::TestResponse) -> impl Iterator<Item = String> {
    let pairs = res.iter_headers_by_name("set-cookie").filter_map(|v| v.to_str().ok()?.split(';').next());
    pairs.map(ToOwned::to_owned).collect::<Vec<_>>().into_iter()
}

/// The `name=value` of the session cookie that a response sets. A password sign-in sets a device cookie too, and a step of
/// TOTP a state cookie.
fn session_cookie(res: &axum_test::TestResponse) -> Option<String> {
    set_cookies(res).find(|pair| !pair.contains("password-device=") && !pair.contains("totp-state="))
}

/// Runs `auth_work`, which sends the mails that wait through Loco's mailer, and reads the code of the last one.
async fn mailed_code(ctx: &AppContext) -> String {
    let mut tasks = loco_rs::task::Tasks::default();
    <App as loco_rs::app::Hooks>::register_tasks(&mut tasks);
    tasks.run(ctx, "auth_work", &loco_rs::task::Vars::default()).await.unwrap();
    let messages = ctx.mailer.as_ref().unwrap().deliveries().messages;
    let last = messages.last().unwrap();
    let at = last.find("Your code is ").unwrap() + "Your code is ".len();
    last.get(at..at + 6).unwrap().to_owned()
}

/// Makes the last passkey use of every session older than 15 minutes.
async fn stale(ctx: &AppContext) {
    let sql = "UPDATE auth_sessions SET proved_at = proved_at - 1000";
    sea_orm::ConnectionTrait::execute_unprepared(&ctx.db, sql).await.unwrap();
}

async fn auth_users(ctx: &AppContext) -> usize {
    let backend = sea_orm::ConnectionTrait::get_database_backend(&ctx.db);
    let rows = sea_orm::Statement::from_string(backend, "SELECT 1 FROM auth_users");
    sea_orm::ConnectionTrait::query_all_raw(&ctx.db, rows).await.unwrap().len()
}

async fn email_of(ctx: &AppContext, name: &str) -> Option<String> {
    users::Entity::find().filter(users::Column::Name.eq(name)).one(&ctx.db).await.unwrap().unwrap().email
}

#[test]
fn signup_makes_the_users_row_in_the_same_transaction() {
    with_app(|s, ctx| async move {
        let jane = s.join(1, "Jane", None).await;
        assert_eq!(jane.status, StatusCode::OK, "{}", jane.body);
        let cookie = jane.cookie.unwrap();
        assert_eq!(s.call("GET", "/secret", &cookie, Value::Null).await.body, "hello Jane");
        assert_eq!(users::Entity::find().count(&ctx.db).await.unwrap(), 1);
        assert_eq!(s.call("GET", "/greeting", &cookie, Value::Null).await.body, "welcome back");
        assert_eq!(s.call("GET", "/greeting", "", Value::Null).await.body, "hello, visitor");
        let out = s.call("GET", "/secret", "", Value::Null).await;
        assert_eq!((out.status, &out.body["error"]), (StatusCode::UNAUTHORIZED, &json!("unauthenticated")));
        assert!(out.challenge.starts_with("DPoP "), "Loco does not remove the challenge");
        assert_eq!(s.call("POST", "/danger", &cookie, Value::Null).await.status, StatusCode::OK);
        assert_eq!(s.call("DELETE", "/auth/session", &cookie, Value::Null).await.status, StatusCode::NO_CONTENT);
        assert_eq!(s.call("GET", "/secret", &cookie, Value::Null).await.status, StatusCode::UNAUTHORIZED);
    });
}

#[test]
fn a_failed_insert_leaves_no_account() {
    with_app(|s, ctx| async move {
        sea_orm::ConnectionTrait::execute_unprepared(&ctx.db, "DROP TABLE memberships").await.unwrap();
        let jane = s.join(1, "Jane", None).await;
        assert_eq!((jane.status, jane.cookie), (StatusCode::SERVICE_UNAVAILABLE, None));
        assert_eq!(users::Entity::find().count(&ctx.db).await.unwrap(), 0);
        let rows = sea_orm::Statement::from_string(sea_orm::DbBackend::Sqlite, "SELECT 1 FROM auth_users");
        assert!(sea_orm::ConnectionTrait::query_all_raw(&ctx.db, rows).await.unwrap().is_empty());
    });
}

#[test]
fn organizations_are_closed_to_others() {
    with_app(|s, ctx| async move {
        let jane = s.join(1, "Jane", None).await.cookie.unwrap();
        let bob = s.join(2, "Bob", None).await.cookie.unwrap();
        let org = s.org(&jane).await;
        let notes_of = format!("/api/orgs/{org}/notes");
        let note = json!({ "title": "plan" });
        assert_eq!(s.call("POST", &notes_of, &jane, note.clone()).await.status, StatusCode::OK);
        assert_eq!(s.call("GET", &notes_of, &bob, Value::Null).await.status, StatusCode::NOT_FOUND);
        assert_eq!(s.call("GET", &notes_of, "", Value::Null).await.status, StatusCode::UNAUTHORIZED);
        let bob_id =
            users::Entity::find().filter(users::Column::Name.eq("Bob")).one(&ctx.db).await.unwrap().unwrap().id;
        let reader = memberships::ActiveModel {
            org_id: Set(org),
            user_id: Set(bob_id),
            role: Set("reader".into()),
            ..Default::default()
        };
        reader.insert(&ctx.db).await.unwrap();
        assert_eq!(s.call("GET", &notes_of, &bob, Value::Null).await.body[0]["title"], "plan");
        let refused = s.call("POST", &notes_of, &bob, note).await;
        assert_eq!((refused.status, &refused.body["error"]), (StatusCode::FORBIDDEN, &json!("forbidden")));
        let path = format!("/api/orgs/{org}");
        assert_eq!(s.call("DELETE", &path, &bob, Value::Null).await.status, StatusCode::FORBIDDEN);
        assert_eq!(notes::Entity::find().count(&ctx.db).await.unwrap(), 1);
        assert_eq!(s.call("DELETE", &path, &jane, Value::Null).await.status, StatusCode::NO_CONTENT);
        assert_eq!(notes::Entity::find().count(&ctx.db).await.unwrap(), 0);
    });
}

#[test]
fn another_site_cannot_use_the_cookie() {
    with_app(|s, _| async move {
        let jane = s.join(1, "Jane", None).await.cookie.unwrap();
        let org = s.org(&jane).await;
        let req = s.server.post(&format!("/api/orgs/{org}/notes")).add_header("cookie", jane);
        let res = req.add_header("origin", "https://evil.example").json(&json!({ "title": "x" })).await;
        assert_eq!(res.status_code(), StatusCode::FORBIDDEN);
    });
}

#[test]
fn the_audit_middleware_sees_the_caller() {
    with_app(|s, ctx| async move {
        let jane = s.join(1, "Jane", None).await.cookie.unwrap();
        let org = s.org(&jane).await;
        s.call("POST", &format!("/api/orgs/{org}/notes"), &jane, json!({ "title": "x" })).await;
        let rows = audit::Entity::find().all(&ctx.db).await.unwrap();
        let last = rows.last().unwrap();
        assert_eq!((last.action.as_str(), last.status), ("POST /api/orgs/{org}/notes", 200));
        let pid = users::Entity::find().one(&ctx.db).await.unwrap().unwrap().pid;
        assert!(pid.is_some() && last.actor == pid);
        assert!(rows.first().unwrap().actor.is_none(), "the signup itself has no caller yet");
    });
}

#[test]
fn the_address_comes_from_locos_remote_ip() {
    with_app(|s, ctx| async move {
        let req = s.server.post("/auth/signup/start").add_header("x-forwarded-for", "203.0.113.9");
        assert_eq!(req.json(&json!({ "display_name": "Jane" })).await.status_code(), StatusCode::OK);
        let mut status = StatusCode::OK;
        for _ in 0..400 {
            let req = s.server.post("/auth/login/start").add_header("x-forwarded-for", "203.0.113.9");
            status = req.json(&json!({})).await.status_code();
            if status == StatusCode::TOO_MANY_REQUESTS {
                break;
            }
        }
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let other = s.server.post("/auth/login/start").add_header("x-forwarded-for", "203.0.113.10");
        assert_eq!(other.json(&json!({})).await.status_code(), StatusCode::OK, "another address behind the proxy");
        drop(ctx);
    });
}

#[test]
fn locos_middleware_is_around_the_account_routes() {
    with_app(|s, _| async move {
        let res = s.server.get("/auth/auth-chad.js").await;
        assert!(res.maybe_header("x-request-id").is_some() && res.maybe_header("x-powered-by").is_some());
        assert_eq!(s.server.get("/.well-known/oauth-authorization-server").await.status_code(), StatusCode::OK);
        assert_eq!(s.server.get("/_ping").await.status_code(), StatusCode::OK, "Loco's own routes");
    });
}

#[test]
fn a_key_session_works_on_loco_routes() {
    with_app(|s, _| async move {
        let key = SigningKey::es256(&[7; 32]).unwrap();
        let now = || auth_chad::core::Clock::now(&auth_chad::axum::SystemClock);
        let mut draws = SeqDraws::default();
        let nonce = s.server.get("/oauth/jwks").await.header("dpop-nonce").to_str().unwrap().to_owned();
        let mut proof = |method, path, token| {
            prove(&key, now(), &mut draws, ORIGIN, Target { method, path, token }, Some(&nonce)).unwrap()
        };
        let soft = SoftAuthenticator::new(1, "localhost", ORIGIN).unwrap();
        let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "Jane" })).await.body;
        let made = soft.create(&unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap());
        let body = json!({ "ceremony": options["ceremony"], "credential": { "id": b64(&soft.credential_id),
            "client_data_json": b64(&made.client_data_json), "attestation_object": b64(&made.attestation_object) },
            "recovery_verifier": verifier(&options) });
        let req = s.server.post("/auth/signup/finish").add_header("dpop", proof("POST", "/auth/signup/finish", None));
        let done: Value = req.json(&body).await.json();
        let token = done["access_token"].as_str().unwrap();
        let text = proof("GET", "/secret", Some(token));
        let get = || {
            let req = s.server.get("/secret").add_header("authorization", format!("DPoP {token}"));
            req.add_header("dpop", text.clone())
        };
        assert_eq!(get().await.text(), "hello Jane");
        let again = get().await;
        assert_eq!(again.status_code(), StatusCode::UNAUTHORIZED, "a proof works once");
        assert!(again.maybe_header("dpop-nonce").is_some());
        let bearer = s.server.get("/secret").add_header("authorization", format!("Bearer {token}")).await;
        assert_eq!(bearer.status_code(), StatusCode::UNAUTHORIZED);
    });
}

#[test]
fn connected_apps_find_the_authorization_server() {
    with_app(|s, _| async move {
        let refused = s.call("POST", "/mcp", "", Value::Null).await;
        assert_eq!(refused.status, StatusCode::UNAUTHORIZED);
        let want = format!("resource_metadata=\"{ORIGIN}/.well-known/oauth-protected-resource/mcp\"");
        assert!(refused.challenge.contains(&want), "{}", refused.challenge);
        let found = s.call("GET", "/.well-known/oauth-protected-resource/mcp", "", Value::Null).await;
        assert_eq!(found.body["resource"], format!("{ORIGIN}/mcp"));
        let jane = s.join(1, "Jane", None).await.cookie.unwrap();
        assert_eq!(s.call("POST", "/mcp", &jane, Value::Null).await.status, StatusCode::UNAUTHORIZED);
    });
}

#[test]
fn an_account_with_a_password_moves_to_a_passkey() {
    with_app(|s, ctx| async move {
        let old = users::ActiveModel {
            name: Set("Old".into()),
            email: Set(Some("old@example.com".into())),
            password_hash: Set(Some(loco_rs::hash::hash_password("correct horse").unwrap())),
            ..Default::default()
        };
        let old = old.insert(&ctx.db).await.unwrap();
        let ask = |password: &str| json!({ "email": "old@example.com", "password": password });
        assert_eq!(s.call("POST", "/api/legacy/start", "", ask("wrong")).await.status, StatusCode::UNAUTHORIZED);
        let first = s.call("POST", "/api/legacy/start", "", ask("correct horse")).await.body;
        let second = s.call("POST", "/api/legacy/start", "", ask("correct horse")).await.body;
        let moved = s.join(1, "Other name", first["invite"].as_str()).await;
        let cookie = moved.cookie.unwrap();
        assert_eq!(s.call("GET", "/secret", &cookie, Value::Null).await.body, "hello Old");
        let row = users::Entity::find_by_id(old.id).one(&ctx.db).await.unwrap().unwrap();
        assert!(row.pid.is_some() && row.password_hash.is_none());
        let taken = s.join(2, "Thief", second["invite"].as_str()).await;
        assert!(taken.cookie.is_none(), "a second invite for the same row does not take it over");
        assert_eq!(s.call("POST", "/api/legacy/start", "", ask("correct horse")).await.status, 401);
        let open = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "x", "invite": "made up" })).await;
        assert!(!open.status.is_success());
        let bare = users::ActiveModel {
            name: Set("Bare".into()),
            email: Set(Some("bare@example.com".into())),
            password_hash: Set(None),
            ..Default::default()
        };
        bare.insert(&ctx.db).await.unwrap();
        for email in ["bare@example.com", "nobody@example.com"] {
            let ask = json!({ "email": email, "password": "correct horse" });
            assert_eq!(s.call("POST", "/api/legacy/start", "", ask).await.status, 401, "{email}: one answer, one hash");
        }
        let long: String = std::iter::repeat_n('a', 257).collect();
        let long = json!({ "email": "long@example.com", "password": long });
        for _ in 0..=auth_chad::password::PER_IDENTIFIER_PER_HOUR {
            assert_eq!(s.call("POST", "/api/legacy/start", "", long.clone()).await.status, 400, "before any count");
        }
        let many = json!({ "email": "many@example.com", "password": "guess" });
        for _ in 0..auth_chad::password::PER_IDENTIFIER_PER_HOUR {
            assert_eq!(s.call("POST", "/api/legacy/start", "", many.clone()).await.status, 401);
        }
        assert_eq!(s.call("POST", "/api/legacy/start", "", many).await.status, 429, "counted before the hash");
    });
}

#[test]
fn only_the_server_and_the_tasks_need_the_master_key() {
    use loco_rs::app::Hooks;
    with_app(|_, ctx| async move {
        let mut bare = ctx.clone();
        bare.shared_store = std::sync::Arc::default();
        bare.config.settings.as_mut().unwrap()["auth_chad"]["master_env"] = "AUTH_CHAD_NOT_SET".into();
        let bare = App::after_context(bare).await.unwrap();
        for initializer in App::initializers(&bare).await.unwrap() {
            let refused = initializer.before_run(&bare).await.unwrap_err().to_string();
            assert!(refused.contains("AUTH_CHAD_NOT_SET"), "{refused}");
        }
        assert!(App::before_routes(&bare).await.is_err());
        let mut tasks = loco_rs::task::Tasks::default();
        App::register_tasks(&mut tasks);
        assert!(tasks.run(&bare, "auth_work", &loco_rs::task::Vars::default()).await.is_err());
        let one = auth_chad_loco::get::<example_loco::accounts::AppAuth>(&ctx).unwrap();
        let two = auth_chad_loco::get::<example_loco::accounts::AppAuth>(&ctx).unwrap();
        assert!(std::sync::Arc::ptr_eq(&one, &two), "made once: it has the replay guard");
    });
}

#[test]
fn recovery_mails_go_through_locos_mailer() {
    with_app(|s, ctx| async move {
        s.join(1, "Jane", None).await;
        let jane = users::Entity::find().one(&ctx.db).await.unwrap().unwrap();
        let mut jane: users::ActiveModel = jane.into();
        jane.email = Set(Some("jane@example.com".into()));
        jane.update(&ctx.db).await.unwrap();
        let deliveries = || ctx.mailer.as_ref().unwrap().deliveries();
        for address in ["nobody@example.com", "jane@example.com"] {
            let got = s.call("POST", "/auth/recovery/email", "", json!({ "address": address })).await;
            assert_eq!(got.status, StatusCode::ACCEPTED);
        }
        for _ in 0..200 {
            if deliveries().count >= 2 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(deliveries().count, 2, "a link and a notice");
        let mut tasks = loco_rs::task::Tasks::default();
        <App as loco_rs::app::Hooks>::register_tasks(&mut tasks);
        tasks.run(&ctx, "auth_work", &loco_rs::task::Vars::default()).await.unwrap();
        assert_eq!(deliveries().count, 2, "nothing waits");
    });
}

#[test]
fn support_sees_the_application_as_a_user() {
    with_app(|s, ctx| async move {
        let jane = s.join(1, "Jane", None).await.cookie.unwrap();
        let admin = s.join(2, "Admin", None).await.cookie.unwrap();
        let row = |name: &'static str| users::Entity::find().filter(users::Column::Name.eq(name)).one(&ctx.db);
        let (jane_row, admin_row) = (row("Jane").await.unwrap().unwrap(), row("Admin").await.unwrap().unwrap());
        let body = json!({ "user": b64(jane_row.pid.unwrap().as_bytes()) });
        assert_eq!(s.call("POST", "/auth/view", &admin, body.clone()).await.status, StatusCode::FORBIDDEN);
        let mut support: users::ActiveModel = admin_row.clone().into();
        support.support = Set(true);
        support.update(&ctx.db).await.unwrap();
        let got = s.call("POST", "/auth/view", &admin, body).await;
        assert_eq!(got.status, StatusCode::OK, "{}", got.body);
        let both = format!("{admin}; {}", got.cookie.unwrap());
        assert_eq!(s.call("GET", "/secret", &both, Value::Null).await.body, "hello Jane");
        let org = s.org(&both).await;
        assert_eq!(org, s.org(&jane).await);
        s.call("POST", &format!("/api/orgs/{org}/notes"), &both, json!({ "title": "x" })).await;
        let last = audit::Entity::find().all(&ctx.db).await.unwrap().pop().unwrap();
        assert_eq!((last.actor, last.viewer), (jane_row.pid, admin_row.pid), "both people");
        let refused = s.call("DELETE", &format!("/api/orgs/{org}"), &both, Value::Null).await;
        assert_eq!((refused.status, &refused.body["error"]), (StatusCode::FORBIDDEN, &json!("not_while_viewing")));
        assert_eq!(s.call("DELETE", "/auth/view", &both, Value::Null).await.status, StatusCode::NO_CONTENT);
        assert_eq!(s.call("GET", "/secret", &admin, Value::Null).await.body, "hello Admin");
    });
}

#[test]
fn a_mailed_code_changes_the_identifier_and_the_users_row() {
    with_app(|s, ctx| async move {
        let jane = s.join(1, "Jane", None).await.cookie.unwrap();
        let bob = s.join(2, "Bob", None).await.cookie.unwrap();
        let start = s.call("POST", "/auth/me/identifier/start", &jane, json!({ "address": "jane@example.com" })).await;
        let code = mailed_code(&ctx).await;
        let wrong = if code == "000000" { "000001" } else { "000000" };
        let body = json!({ "state": start.body["state"], "code": wrong });
        let bad = s.call("POST", "/auth/me/identifier", &jane, body).await;
        assert_eq!((bad.status, &bad.body["error"]), (StatusCode::BAD_REQUEST, &json!("wrong_code")));
        assert_eq!(email_of(&ctx, "Jane").await, None);

        let done = s.prove(&ctx, &bob, "Bob@Example.com").await;
        assert_eq!(
            (done.status, &done.body["identifier"]),
            (StatusCode::OK, &json!("bob@example.com")),
            "{}",
            done.body
        );
        assert_eq!(email_of(&ctx, "Bob").await.as_deref(), Some("bob@example.com"));
        let export = s.call("GET", "/auth/me/export", &bob, Value::Null).await;
        assert_eq!(export.body["identifier"], "bob@example.com", "authchad's identifier");

        stale(&ctx).await;
        let start = s.call("POST", "/auth/me/identifier/start", &bob, json!({ "address": "b@example.com" })).await;
        assert_eq!((start.status, &start.body["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")));
    });
}

#[test]
fn deleting_an_account_removes_the_rows_of_both_in_one_commit() {
    with_app(|s, ctx| async move {
        let jane = s.join(1, "Jane", None).await.cookie.unwrap();
        let bob = s.join(2, "Bob", None).await.cookie.unwrap();
        let org = s.org(&jane).await;
        s.call("POST", &format!("/api/orgs/{org}/notes"), &jane, json!({ "title": "plan" })).await;
        s.prove(&ctx, &jane, "jane@example.com").await;
        let wrong = s.call("POST", "/auth/me/delete", &jane, json!({ "confirm": "bob@example.com" })).await;
        assert_eq!((wrong.status, &wrong.body["error"]), (StatusCode::BAD_REQUEST, &json!("unconfirmed")));
        let done = s.call("POST", "/auth/me/delete", &jane, json!({ "confirm": " Jane@Example.com " })).await;
        assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
        assert_eq!((auth_users(&ctx).await, users::Entity::find().count(&ctx.db).await.unwrap()), (1, 1));
        assert_eq!(notes::Entity::find().count(&ctx.db).await.unwrap(), 0);
        assert_eq!(orgs::Entity::find().count(&ctx.db).await.unwrap(), 1, "Bob's organization stays");
        assert_eq!(memberships::Entity::find().count(&ctx.db).await.unwrap(), 1);
        assert_eq!(s.call("GET", "/secret", &jane, Value::Null).await.status, StatusCode::UNAUTHORIZED);

        stale(&ctx).await;
        let refused = s.call("POST", "/auth/me/delete", &bob, json!({ "confirm": "delete" })).await;
        assert_eq!((refused.status, &refused.body["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")));
        assert_eq!((auth_users(&ctx).await, users::Entity::find().count(&ctx.db).await.unwrap()), (1, 1));
    });
}

#[test]
fn a_failed_delete_in_the_hook_keeps_every_row() {
    with_app(|s, ctx| async move {
        let jane = s.join(1, "Jane", None).await.cookie.unwrap();
        sea_orm::ConnectionTrait::execute_unprepared(&ctx.db, "DROP TABLE notes").await.unwrap();
        let failed = s.call("POST", "/auth/me/delete", &jane, json!({ "confirm": "delete" })).await;
        assert_eq!(failed.status, StatusCode::SERVICE_UNAVAILABLE, "{}", failed.body);
        assert_eq!((auth_users(&ctx).await, users::Entity::find().count(&ctx.db).await.unwrap()), (1, 1));
        assert_eq!(memberships::Entity::find().count(&ctx.db).await.unwrap(), 1);
        assert_eq!(s.call("GET", "/secret", &jane, Value::Null).await.body, "hello Jane");
    });
}

#[test]
fn an_export_has_authchads_part_and_the_applications_part() {
    with_app(|s, ctx| async move {
        let jane = s.join(1, "Jane", None).await.cookie.unwrap();
        let org = s.org(&jane).await;
        s.call("POST", &format!("/api/orgs/{org}/notes"), &jane, json!({ "title": "plan" })).await;
        s.prove(&ctx, &jane, "jane@example.com").await;
        let got = s.call("GET", "/auth/me/export", &jane, Value::Null).await;
        assert_eq!(got.status, StatusCode::OK, "{}", got.body);
        assert_eq!(got.body["identifier"], "jane@example.com");
        assert_eq!(got.body["app"], json!({ "name": "Jane", "email": "jane@example.com", "notes": ["plan"] }));
        assert_eq!(got.body["passkeys"].as_array().unwrap().len(), 1);
        assert!(got.body["events"].as_array().is_some_and(|e| !e.is_empty()));
        let text = got.body.to_string();
        let token = jane.split_once('=').unwrap().1;
        for secret in ["public_key", "envelope", "verifier", "hash", token] {
            assert!(!text.contains(secret), "{secret} in {text}");
        }
        assert_eq!(s.call("GET", "/auth/me/export", "", Value::Null).await.status, StatusCode::UNAUTHORIZED);
    });
}

fn vars(pairs: &[(&str, &str)]) -> loco_rs::task::Vars {
    loco_rs::task::Vars::from_cli_args(pairs.iter().map(|(k, v)| ((*k).to_owned(), (*v).to_owned())).collect())
}

async fn task(ctx: &AppContext, name: &str, pairs: &[(&str, &str)]) -> loco_rs::Result<()> {
    let mut tasks = loco_rs::task::Tasks::default();
    <App as loco_rs::app::Hooks>::register_tasks(&mut tasks);
    tasks.run(ctx, name, &vars(pairs)).await
}

#[test]
fn operator_tasks_invite_list_disable_and_enable() {
    use auth_chad_loco::tasks::{access, invite, users};
    use example_loco::accounts::AppAuth;
    with_app(|s, ctx| async move {
        let mut tasks = loco_rs::task::Tasks::default();
        <App as loco_rs::app::Hooks>::register_tasks(&mut tasks);
        let names = tasks.names();
        let all = ["auth_work", "auth_chad:invite", "auth_chad:users", "auth_chad:disable", "auth_chad:enable"];
        for name in all.iter().chain(&["auth_chad:doctor", "auth_chad:after_restore", "auth_chad:suites"]) {
            assert!(names.iter().any(|n| n == name), "{name}");
        }
        let jane = [("email", "Jane@Example.org")];
        let made = invite::<AppAuth>(&ctx, &vars(&jane)).await.unwrap();
        assert!(made.contains("http://localhost:5150/signup?invite="), "{made}");
        let token = made.rsplit("invite=").next().unwrap().trim();
        let joined = s.join(1, "Jane", Some(token)).await;
        assert_eq!(joined.status, StatusCode::OK, "{}", joined.body);
        let cookie = joined.cookie.unwrap();
        let used = json!({ "display_name": "Thief", "invite": token });
        assert_ne!(
            s.call("POST", "/auth/signup/start", "", used).await.status,
            StatusCode::OK,
            "one account per invite"
        );
        let listed = users::<AppAuth>(&ctx, &vars(&[])).await.unwrap();
        assert!(listed.contains("  jane@example.org  ") && listed.ends_with("active\n"), "{listed}");
        assert!(!listed.contains(token) && !listed.contains(cookie.split_once('=').unwrap().1));

        let dry = [("email", "jane@example.org"), ("dry_run", "true")];
        let would = access::<AppAuth>(&ctx, &vars(&dry), true).await.unwrap();
        assert!(would.starts_with("would disable jane@example.org"), "{would}");
        assert_eq!(s.call("GET", "/secret", &cookie, Value::Null).await.status, StatusCode::OK);
        task(&ctx, "auth_chad:disable", &[("email", "jane@example.org")]).await.unwrap();
        assert_eq!(s.call("GET", "/secret", &cookie, Value::Null).await.status, StatusCode::UNAUTHORIZED);
        assert!(users::<AppAuth>(&ctx, &vars(&[])).await.unwrap().ends_with("disabled\n"));
        let again = access::<AppAuth>(&ctx, &vars(&[("email", "jane@example.org")]), true).await.unwrap();
        assert_eq!(again, "jane@example.org is already disabled");
        task(&ctx, "auth_chad:enable", &[("email", "jane@example.org")]).await.unwrap();
        assert!(users::<AppAuth>(&ctx, &vars(&[])).await.unwrap().ends_with("active\n"));
        assert!(task(&ctx, "auth_chad:disable", &[("email", "bob@example.org")]).await.is_err());
        assert!(task(&ctx, "auth_chad:invite", &[("email", "not an address")]).await.is_err());
        assert!(task(&ctx, "auth_chad:invite", &[]).await.is_err());
    });
}

#[test]
fn an_invite_by_mail_goes_through_locos_mailer() {
    with_app(|_, ctx| async move {
        task(&ctx, "auth_chad:invite", &[("email", "bob@example.org"), ("mail", "true")]).await.unwrap();
        task(&ctx, "auth_work", &[]).await.unwrap();
        let messages = ctx.mailer.as_ref().unwrap().deliveries().messages;
        let last = messages.last().unwrap();
        assert!(last.contains("bob@example.org") && last.contains("/signup?invite="), "{last}");
    });
}

#[test]
fn the_doctor_task_fails_when_the_site_does_not_answer() {
    with_app(|_, ctx| async move {
        let closed = [("site", "http://127.0.0.1:9"), ("api", "http://127.0.0.1:9")];
        let (text, ok) = auth_chad_loco::tasks::doctor(&ctx, &vars(&closed)).unwrap();
        assert!(!ok && text.contains("FAIL  page answers"), "{text}");
        assert!(task(&ctx, "auth_chad:doctor", &closed).await.is_err());
    });
}

#[test]
fn after_restore_ends_every_session() {
    use auth_chad_loco::tasks::after_restore;
    with_app(|s, ctx| async move {
        let cookie = s.join(1, "Jane", None).await.cookie.unwrap();
        let would = after_restore(&ctx, &vars(&[("dry_run", "true")])).await.unwrap();
        assert!(would.starts_with("would delete:") && would.contains(" 1 sessions"), "{would}");
        assert_eq!(s.call("GET", "/secret", &cookie, Value::Null).await.status, StatusCode::OK);
        task(&ctx, "auth_chad:after_restore", &[]).await.unwrap();
        assert_eq!(s.call("GET", "/secret", &cookie, Value::Null).await.status, StatusCode::UNAUTHORIZED);
        let after = after_restore(&ctx, &vars(&[("dry_run", "false")])).await.unwrap();
        assert_eq!(after, "deleted: 0 tokens, 0 sessions, 0 codes, 0 api_keys");
        assert_eq!(auth_users(&ctx).await, 1, "accounts stay");
        assert!(task(&ctx, "auth_chad:after_restore", &[("dry_run", "yes")]).await.is_err());
        task(&ctx, "auth_chad:after_restore", &[("keep_owner_keys", "true")]).await.unwrap();
        assert!(task(&ctx, "auth_chad:after_restore", &[("keep_owner_keys", "yes")]).await.is_err());
        let rows = auth_chad::sea_orm::Restored { ended: vec![("codes", 1)], kept: vec![("owner_api_keys", 2)] };
        let text = |dry_run| auth_chad_loco::tasks::restore_text(&rows, dry_run);
        assert_eq!(text(false), "deleted: 1 codes; kept: 2 owner_api_keys");
        assert_eq!(text(true), "would delete: 1 codes; would keep: 2 owner_api_keys");
    });
}

#[test]
fn suites_counts_without_rows() {
    use auth_chad_loco::tasks::suites;
    with_app(|s, ctx| async move {
        let before = suites(&ctx, &vars(&[])).await.unwrap();
        assert_eq!(before, "envelopes_x25519\t0\ndevice_requests_x25519\t0\nrecovery_keys_ed25519_only\t0\n");
        s.join(1, "Jane", None).await.cookie.unwrap();
        let after = suites(&ctx, &vars(&[])).await.unwrap();
        assert_eq!(after, "envelopes_x25519\t0\ndevice_requests_x25519\t0\nrecovery_keys_ed25519_only\t1\n");
        task(&ctx, "auth_chad:suites", &[]).await.unwrap();
    });
}

/// Signs in by mail as a person with a row, and without a passkey. Answers the cookie.
async fn by_mail(s: &Site, ctx: &AppContext, name: &str, address: &str) -> String {
    let row = users::ActiveModel { name: Set(name.into()), email: Set(Some(address.into())), ..Default::default() };
    row.insert(&ctx.db).await.unwrap();
    let asked = s.call("POST", "/auth/sign-in/email", "", json!({ "address": address })).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let mail = delivered(ctx, "Or type ").await;
    let body = json!({ "state": asked.body["state"], "code": mail.get(..8).unwrap() });
    let signed_in = s.call("POST", "/auth/sign-in/email/finish", "", body).await;
    assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);
    signed_in.cookie.unwrap()
}

/// Runs `auth_work` until a mail has `before`, and answers its text after `before`.
async fn delivered(ctx: &AppContext, before: &str) -> String {
    let mut tasks = loco_rs::task::Tasks::default();
    <App as loco_rs::app::Hooks>::register_tasks(&mut tasks);
    for _ in 0..200 {
        tasks.run(ctx, "auth_work", &loco_rs::task::Vars::default()).await.unwrap();
        let messages = ctx.mailer.as_ref().unwrap().deliveries().messages;
        if let Some((_, after)) = messages.last().and_then(|m| m.split_once(before)) {
            return after.to_owned();
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    unreachable!("no mail with {before:?}");
}

/// The value of the header `email-proof` for `action`.
async fn emailed_proof(s: &Site, ctx: &AppContext, cookie: &str, action: &str) -> String {
    let asked = s.call("POST", "/auth/confirm/email", cookie, json!({ "action": action })).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let mail = delivered(ctx, "Type ").await;
    let code = mail.split(' ').next().unwrap();
    format!("{}:{code}", asked.body["state"].as_str().unwrap())
}

#[test]
fn a_path_without_a_route_uses_up_no_proof() {
    with_app(|s, ctx| async move {
        let cookie = by_mail(&s, &ctx, "Jane", "jane@example.com").await;
        let proof = emailed_proof(&s, &ctx, &cookie, "approve_report").await;
        let header = Some(("email-proof", proof.as_str()));
        for path in ["/nowhere", "/approve/more", "/api/nowhere", "/auth/nowhere"] {
            let missed = s.call_with("POST", path, &cookie, header, Value::Null).await;
            assert_eq!(missed.status, StatusCode::NOT_FOUND, "{path}");
        }
        let plain = s.call_with("GET", "/secret", &cookie, header, Value::Null).await;
        assert_eq!(plain.body, "hello Jane", "a route that takes no proof");
        let done = s.call_with("POST", "/approve", &cookie, header, Value::Null).await;
        assert_eq!(done.status, StatusCode::OK, "still unused: {}", done.body);
        let again = s.call_with("POST", "/approve", &cookie, header, Value::Null).await;
        assert_eq!((again.status, &again.body["error"]), (StatusCode::BAD_REQUEST, &json!("ceremony_invalid")));

        let proof = emailed_proof(&s, &ctx, &cookie, "approve_report").await;
        let header = Some(("email-proof", proof.as_str()));
        let (a, b) = tokio::join!(
            s.call_with("POST", "/approve", &cookie, header, Value::Null),
            s.call_with("POST", "/approve", &cookie, header, Value::Null)
        );
        let mut got = [a.status, b.status];
        got.sort();
        assert_eq!(got[0], StatusCode::OK, "two at once: one uses it");
        assert!([StatusCode::BAD_REQUEST, StatusCode::CONFLICT].contains(&got[1]), "the other is refused: {got:?}");
    });
}

/// The code of `secret` at `step`, as an authenticator app shows it.
fn totp_code(secret: &[u8], step: u64) -> String {
    String::from_utf8(auth_chad::totp::code(secret, step).unwrap().to_vec()).unwrap()
}

#[test]
fn totp_after_a_password_signs_in_in_two_steps() {
    with_app(|s, ctx| async move {
        const PASSWORD: &str = "correct horse battery staple";
        let step = || auth_chad::totp::step(auth_chad::core::Clock::now(&auth_chad::axum::SystemClock));
        let cookie = by_mail(&s, &ctx, "Jane", "jane@example.com").await;
        let proof = emailed_proof(&s, &ctx, &cookie, "set_password").await;
        let header = Some(("email-proof", proof.as_str()));
        let set = s.call_with("PUT", "/auth/me/password", &cookie, header, json!({ "password": PASSWORD })).await;
        assert_eq!(set.status, StatusCode::NO_CONTENT, "{}", set.body);
        let proof = emailed_proof(&s, &ctx, &cookie, "set_totp").await;
        let header = Some(("email-proof", proof.as_str()));
        let made = s.call_with("POST", "/auth/me/totp", &cookie, header, Value::Null).await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
        let secret = auth_chad::totp::unbase32(made.body["secret"].as_str().unwrap()).unwrap();
        // The step of now confirms it, and the next one signs in: both stay in the window of one step either side.
        let now = step();
        let confirmed = s.call("PUT", "/auth/me/totp", &cookie, json!({ "code": totp_code(&secret, now) })).await;
        assert_eq!(confirmed.status, StatusCode::NO_CONTENT, "{}", confirmed.body);

        let body = json!({ "identifier": "jane@example.com", "password": PASSWORD });
        let first = s.call("POST", "/auth/sign-in/password", "", body).await;
        assert_eq!((first.status, &first.body["totp_required"]), (StatusCode::OK, &json!(true)), "{}", first.body);
        assert!(first.cookie.is_none(), "no session after the password alone");
        let second = json!({ "state": first.body["state"], "code": totp_code(&secret, now + 1) });
        let state = first.totp_state.unwrap();
        let signed_in = s.call("POST", "/auth/sign-in/totp", &state, second).await;
        assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);
        let cookie = signed_in.cookie.unwrap();
        assert_eq!(s.call("GET", "/secret", &cookie, Value::Null).await.body, "hello Jane");
        assert_eq!(s.call("GET", "/auth/session", &cookie, Value::Null).await.body["method"], "password_totp");
    });
}

#[test]
fn a_password_signs_in_and_its_proof_is_used_up_only_at_a_route() {
    with_app(|s, ctx| async move {
        const PASSWORD: &str = "correct horse battery staple";
        let cookie = by_mail(&s, &ctx, "Jane", "jane@example.com").await;
        let proof = emailed_proof(&s, &ctx, &cookie, "set_password").await;
        let header = Some(("email-proof", proof.as_str()));
        let set = s.call_with("PUT", "/auth/me/password", &cookie, header, json!({ "password": PASSWORD })).await;
        assert_eq!(set.status, StatusCode::NO_CONTENT, "{}", set.body);

        let body = json!({ "identifier": "Jane@Example.com", "password": PASSWORD });
        let signed_in = s.call("POST", "/auth/sign-in/password", "", body).await;
        assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);
        let cookie = signed_in.cookie.unwrap();
        assert_eq!(s.call("GET", "/secret", &cookie, Value::Null).await.body, "hello Jane");
        let wrong = json!({ "identifier": "jane@example.com", "password": "not the password at all" });
        let refused = s.call("POST", "/auth/sign-in/password", "", wrong).await;
        assert_eq!(refused.body["error"], "wrong_credentials");

        let ask = json!({ "action": "approve_report", "password": PASSWORD });
        let asked = s.call("POST", "/auth/confirm/password", &cookie, ask).await;
        assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
        let proof = asked.body["proof"].as_str().unwrap().to_owned();
        let header = Some(("password-proof", proof.as_str()));
        for path in ["/nowhere", "/approve/more", "/api/nowhere"] {
            let missed = s.call_with("POST", path, &cookie, header, Value::Null).await;
            assert_eq!(missed.status, StatusCode::NOT_FOUND, "{path}");
        }
        let done = s.call_with("POST", "/approve", &cookie, header, Value::Null).await;
        assert_eq!(done.status, StatusCode::OK, "still unused: {}", done.body);
        let again = s.call_with("POST", "/approve", &cookie, header, Value::Null).await;
        assert_eq!((again.status, &again.body["error"]), (StatusCode::BAD_REQUEST, &json!("ceremony_invalid")));
    });
}

#[test]
fn an_email_link_connects_the_row_from_before() {
    with_app(|s, ctx| async move {
        let old = users::ActiveModel {
            name: Set("Old".into()),
            email: Set(Some("old@example.com".into())),
            password_hash: Set(Some("unused".into())),
            ..Default::default()
        };
        let old = old.insert(&ctx.db).await.unwrap();
        let mut states = Vec::new();
        for address in ["nobody@example.com", "Old@Example.com"] {
            let asked = s.call("POST", "/auth/sign-in/email", "", json!({ "address": address })).await;
            assert_eq!((asked.status, &asked.body["minutes"]), (StatusCode::OK, &json!(10)));
            states.push(asked.body["state"].clone());
        }
        let mut tasks = loco_rs::task::Tasks::default();
        <App as loco_rs::app::Hooks>::register_tasks(&mut tasks);
        let mut messages = Vec::new();
        for _ in 0..200 {
            tasks.run(&ctx, "auth_work", &loco_rs::task::Vars::default()).await.unwrap();
            messages = ctx.mailer.as_ref().unwrap().deliveries().messages;
            if !messages.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(messages.len(), 1, "only a person with a row gets a mail");
        let (_, after) = messages[0].split_once("Or type ").unwrap();
        let body = json!({ "state": states[1], "code": after.get(..8).unwrap() });
        let signed_in = s.call("POST", "/auth/sign-in/email/finish", "", body).await;
        assert_eq!(signed_in.status, StatusCode::OK, "{}", signed_in.body);
        let cookie = signed_in.cookie.unwrap();
        assert_eq!(s.call("GET", "/secret", &cookie, Value::Null).await.body, "hello Old");
        let row = users::Entity::find_by_id(old.id).one(&ctx.db).await.unwrap().unwrap();
        assert!(row.pid.is_some() && row.password_hash.is_none());
        assert_eq!((users::Entity::find().count(&ctx.db).await.unwrap(), auth_users(&ctx).await), (1, 1));
        let strict = s.call("POST", "/danger", &cookie, Value::Null).await;
        assert_eq!(strict.body["error"], "step_up_required");
    });
}
