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
    signed_in: Arc<Mutex<Vec<(String, bool)>>>,
    /// The application's own log, written in the commits of consents and keys.
    activity: Arc<Mutex<Vec<String>>>,
}

impl Hooks<MemStore> for App {
    async fn commit_delete(
        &self,
        store: &MemStore,
        _: auth_chad_axum::By<'_>,
        deleted: &auth_chad_account::Deleted,
        app: &Value,
        writes: Vec<auth_chad_core::Write>,
    ) -> Result<(), auth_chad_axum::Refusal> {
        if app["refuse"] == true {
            return Err(auth_chad_axum::Refusal::App(StatusCode::CONFLICT, "only_owner"));
        }
        assert_eq!(deleted.machines.len(), 0);
        Ok(auth_chad_core::Store::commit(store, writes).await?)
    }

    async fn commit_consent(
        &self,
        store: &MemStore,
        by: auth_chad_axum::By<'_>,
        granted: &auth_chad_provider::Granted,
        writes: Vec<auth_chad_core::Write>,
    ) -> Result<(), auth_chad_axum::Refusal> {
        auth_chad_core::Store::commit(store, writes).await?;
        self.activity.lock().unwrap().push(format!("consent {} {} {:?}", granted.client, granted.scope, by.ip));
        Ok(())
    }

    async fn commit_api_key(
        &self,
        store: &MemStore,
        _: auth_chad_axum::By<'_>,
        key: &auth_chad_axum::NewKey<'_>,
        writes: Vec<auth_chad_core::Write>,
    ) -> Result<(), auth_chad_axum::Refusal> {
        auth_chad_core::Store::commit(store, writes).await?;
        self.activity.lock().unwrap().push(format!("api_key {} {}", key.name, key.scopes.join(" ")));
        Ok(())
    }

    async fn may_manage_keys(
        &self,
        _: &MemStore,
        _: &auth_chad_core::Authenticated,
        _: auth_chad_core::Tenant,
        scopes: &[&str],
    ) -> bool {
        scopes != ["read"]
    }

    async fn commit_tenant_key(
        &self,
        store: &MemStore,
        _: auth_chad_axum::By<'_>,
        tenant: auth_chad_core::Tenant,
        key: &auth_chad_axum::NewKey<'_>,
        writes: Vec<auth_chad_core::Write>,
    ) -> Result<(), auth_chad_axum::Refusal> {
        auth_chad_core::Store::commit(store, writes).await?;
        self.activity.lock().unwrap().push(format!("tenant_key {tenant} {} {}", key.name, key.scopes.join(" ")));
        Ok(())
    }

    async fn may_join(&self, _: &MemStore, address: &auth_chad_core::email::Address) -> bool {
        address.domain() != "example.org"
    }

    async fn commit_sign_in(
        &self,
        store: &MemStore,
        signed_in: &auth_chad_axum::SignedIn,
        app: &Value,
        writes: Vec<auth_chad_core::Write>,
    ) -> Result<(), auth_chad_axum::Refusal> {
        if signed_in.created && app["invite"] != "right" {
            return Err(auth_chad_axum::Refusal::App(StatusCode::FORBIDDEN, "invite_needed"));
        }
        auth_chad_core::Store::commit(store, writes).await?;
        self.signed_in.lock().unwrap().push((signed_in.address.display.clone(), signed_in.created));
        Ok(())
    }

    async fn verified_address(&self, store: &MemStore, address: &str) -> Option<auth_chad_core::UserId> {
        // A second verified address, and an application that compares too loosely.
        let janes = address == "second@example.net" || !address.is_ascii();
        let key = if janes { "jane@example.com".into() } else { auth_chad_core::email::key(address)? };
        auth_chad_email::by_key(store, &key).await.ok()?.map(|u| u.row.id)
    }

    async fn export_data(&self, _: &MemStore, _: auth_chad_core::UserId) -> Value {
        json!({ "projects": ["one"] })
    }

    async fn send(&self, mail: Mail<'_>) -> bool {
        let text = match mail {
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
    site_with(e2ee, email, None)
}

fn site_with(e2ee: bool, email: bool, open: Option<auth_chad_axum::OpenSignup>) -> Site {
    site_full(e2ee, email, open, false)
}

fn site_full(e2ee: bool, email: bool, open: Option<auth_chad_axum::OpenSignup>, deletion: bool) -> Site {
    let mut config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    config.policy.recovery_key_required = true;
    site_of(config, e2ee, email, open, deletion)
}

fn site_policy(e2ee: bool, key: bool) -> Site {
    let mut config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    config.policy.recovery_key_required = key;
    site_of(config, e2ee, false, None, false)
}

fn site_of(config: Config, e2ee: bool, email: bool, open: Option<auth_chad_axum::OpenSignup>, deletion: bool) -> Site {
    let (clock, store, app) = (FakeClock::default(), MemStore::default(), App::default());
    let auth = Auth::new(config, &[1; 32], store.clone())
        .unwrap()
        .with_hooks(app.clone())
        .with_sources(clock.clone(), SeqDraws::default())
        .with_limit(None);
    #[cfg(feature = "e2ee")]
    let auth = if e2ee { auth.with_e2ee() } else { auth };
    let e2ee = e2ee && cfg!(feature = "e2ee");
    let auth = if email { auth.with_email_identity() } else { auth };
    let auth = if deletion { auth.with_account_deletion().with_account_export() } else { auth };
    let auth = Arc::new(match open {
        Some(settings) => auth.with_open_signup(settings).unwrap(),
        None => auth,
    });
    let router = auth.router();
    Site { router, auth, clock, app, store, e2ee }
}

struct Answer {
    status: StatusCode,
    body: Value,
    cookie: Option<String>,
    /// Every cookie that the answer sets, as a `cookie` header sends them back. Only the TOTP tests read it.
    #[cfg_attr(not(feature = "totp"), allow(dead_code))]
    cookies: String,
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
        let all = res.headers().get_all("set-cookie").iter();
        let cookies = all.map(|v| v.to_str().unwrap().split(';').next().unwrap()).collect::<Vec<_>>().join("; ");
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let body = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        Answer { status, body, cookie, cookies }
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
    let identifier = Some(identifier).filter(|i| !i.is_empty());
    join_with(s, seed, json!({ "display_name": "Jane", "identifier": identifier })).await
}

async fn join_with(s: &Site, seed: u8, body: Value) -> Person {
    let soft = World::passkey(seed);
    let options = s.call("POST", "/auth/signup/start", "", body).await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let mut finish = created(&soft, &options.body);
    if !s.e2ee {
        finish["recovery_verifier"] = verifier(seed);
    }
    if s.e2ee {
        let verifier = verifier(seed);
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

fn verifier(seed: u8) -> Value {
    let key = auth_chad_recovery::recovery_signer("test/v1", &[seed; 32]).unwrap();
    serde_json::to_value(key.public().jwk()).unwrap()["x"].clone()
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
    assert_eq!(s.mails().await.last().unwrap(), "known identifier bob@example.com");
    assert_eq!(s.store.count("users"), 2);
}

#[tokio::test]
async fn a_passkey_change_sends_a_notice_to_the_identifier_with_email_identity() {
    for email in [true, false] {
        let s = site(false, email);
        let jane = join(&s, 1, if email { "" } else { "jane" }).await;
        if email {
            prove(&s, &jane.cookie, "jane@example.com").await;
        }
        let names = json!({ "user_name": "jane", "display_name": "Jane" });
        let options = s.call("POST", "/auth/passkeys/start", &jane.cookie, names).await;
        let second = World::passkey(2);
        let added = s.call("POST", "/auth/passkeys", &jane.cookie, created(&second, &options.body)).await;
        assert_eq!(added.status, StatusCode::CREATED);
        let path = format!("/auth/passkeys/{}", b64(&second.credential_id));
        assert_eq!(s.call("DELETE", &path, &jane.cookie, Value::Null).await.status, StatusCode::NO_CONTENT);
        let notices: Vec<String> = s.mails().await.into_iter().filter(|m| m.starts_with("passkey ")).collect();
        let expected: &[&str] =
            if email { &["passkey jane@example.com true", "passkey jane@example.com false"] } else { &[] };
        assert_eq!(notices, expected, "without an address, no notice");
    }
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

#[tokio::test]
async fn open_signup_proves_an_address_and_ends_in_an_invite_signup() {
    for e2ee in [false, true] {
        let s = site_with(e2ee, true, Some(auth_chad_axum::OpenSignup::default()));
        let bob = join(&s, 2, "").await;
        prove(&s, &bob.cookie, "bob@example.com").await;
        let start = s.call("POST", "/auth/signup/code/start", "", json!({ "address": "Jane@Example.com" })).await;
        assert_eq!((start.status, &start.body["minutes"]), (StatusCode::OK, &json!(10)), "{}", start.body);
        let code = last_code(&s.mails().await);
        let body = json!({ "state": start.body["state"], "code": code });
        let invited = s.call("POST", "/auth/signup/code", "", body.clone()).await;
        assert_eq!((invited.status, &invited.body["minutes"]), (StatusCode::OK, &json!(30)), "{}", invited.body);
        assert_eq!(s.call("POST", "/auth/signup/code", "", body).await.body["error"], "ceremony_invalid");
        let invite = invited.body["invite"].as_str().unwrap();
        let other = json!({ "display_name": "Jane", "invite": invite, "identifier": "eve@example.com" });
        assert_eq!(s.call("POST", "/auth/signup/start", "", other).await.status, StatusCode::FORBIDDEN);
        join_with(&s, 3, json!({ "display_name": "Jane", "invite": invite })).await;
        assert_eq!(s.store.count("users"), 2);

        let known = s.call("POST", "/auth/signup/code/start", "", json!({ "address": "BOB@example.com" })).await;
        assert_eq!(known.status, StatusCode::OK, "the same answer for an address with an account");
        assert_eq!(s.mails().await.last().unwrap(), "known signup bob@example.com");
        let wrong = s.call("POST", "/auth/signup/code", "", json!({ "state": known.body["state"], "code": "123456" }));
        assert_eq!(wrong.await.body["error"], "wrong_code");
    }
}

#[tokio::test]
async fn open_signup_is_off_by_default_and_checks_its_settings() {
    let s = site(false, true);
    let start = s.call("POST", "/auth/signup/code/start", "", json!({ "address": "jane@example.com" })).await;
    assert_eq!((start.status, &start.body["error"]), (StatusCode::FORBIDDEN, &json!("signup_closed")));
    let list = vec!["example.org".to_owned()];
    let s = site_with(false, true, Some(auth_chad_axum::OpenSignup { blocked_domains: list, ..Default::default() }));
    let refused = s.call("POST", "/auth/signup/code/start", "", json!({ "address": "jane@example.org" })).await;
    assert_eq!((refused.status, &refused.body["error"]), (StatusCode::FORBIDDEN, &json!("domain_refused")));
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let bad = auth_chad_axum::OpenSignup { per_hour: 0, ..Default::default() };
    assert!(Auth::new(config, &[1; 32], MemStore::default()).unwrap().with_open_signup(bad).is_err());
}

#[tokio::test]
async fn a_person_deletes_their_account_with_a_fresh_passkey_and_the_typed_identifier() {
    for e2ee in [false, true] {
        let s = site_full(e2ee, false, None, true);
        let jane = join(&s, 1, "jane").await;
        let bob = join(&s, 2, "bob").await;
        let envelopes = s.store.count("envelopes");
        let wrong = s.call("POST", "/auth/me/delete", &jane.cookie, json!({ "confirm": "bob" })).await;
        assert_eq!((wrong.status, &wrong.body["error"]), (StatusCode::BAD_REQUEST, &json!("unconfirmed")));
        let refused =
            s.call("POST", "/auth/me/delete", &jane.cookie, json!({ "confirm": "JANE", "app": { "refuse": true } }));
        let refused = refused.await;
        assert_eq!((refused.status, &refused.body["error"]), (StatusCode::CONFLICT, &json!("only_owner")));
        assert_eq!(s.store.count("users"), 2, "a refusal deletes nothing");
        let done = s.call("POST", "/auth/me/delete", &jane.cookie, json!({ "confirm": " Jane " })).await;
        assert_eq!(done.status, StatusCode::NO_CONTENT, "{}", done.body);
        assert_eq!(s.store.count("users"), 1);
        assert_eq!(s.store.count("envelopes"), if e2ee { envelopes / 2 } else { 0 });
        assert_eq!(s.call("GET", "/auth/session", &jane.cookie, json!(null)).await.status, StatusCode::UNAUTHORIZED);
        assert_eq!(s.call("GET", "/auth/session", &bob.cookie, json!(null)).await.status, StatusCode::OK);
        s.clock.advance(16 * 60);
        let stale = s.call("POST", "/auth/me/delete", &bob.cookie, json!({ "confirm": "bob" })).await;
        assert_eq!(stale.body["error"], "step_up_required");
    }
}

#[tokio::test]
async fn deletion_and_export_are_off_by_default_and_an_export_has_both_parts() {
    let off = site(false, false);
    let jane = join(&off, 1, "jane").await;
    let no = off.call("POST", "/auth/me/delete", &jane.cookie, json!({ "confirm": "jane" })).await;
    assert_eq!(no.status, StatusCode::NOT_FOUND);
    assert_eq!(off.call("GET", "/auth/me/export", &jane.cookie, json!(null)).await.status, StatusCode::NOT_FOUND);
    let s = site_full(false, false, None, true);
    let jane = join(&s, 1, "jane").await;
    let got = s.call("GET", "/auth/me/export", &jane.cookie, json!(null)).await;
    assert_eq!(got.status, StatusCode::OK, "{}", got.body);
    assert_eq!((&got.body["identifier"], &got.body["app"]), (&json!("jane"), &json!({ "projects": ["one"] })));
    assert_eq!(got.body["passkeys"].as_array().unwrap().len(), 1);
    assert!(got.body["passkeys"][0].get("public_key").is_none() && got.body.get("envelopes").is_none());
    assert!(got.body["events"].as_array().is_some_and(|e| !e.is_empty()));
}

fn sealed(unlock: u8, kid: &str, method: auth_chad_e2ee::Method) -> Value {
    let context = auth_chad_e2ee::Context { namespace: "test/v1", user: "u", kid, method };
    serde_json::to_value(auth_chad_e2ee::seal(&mut SeqDraws::default(), &[unlock; 32], context, &[9; 64]).unwrap())
        .unwrap()
}

#[tokio::test]
async fn the_policy_needs_a_recovery_key_in_the_signup_with_and_without_e2ee() {
    let modes = [(false, true), (false, false), (true, true), (true, false)];
    for (e2ee, required) in modes.into_iter().filter(|(e2ee, _)| cfg!(feature = "e2ee") || !e2ee) {
        let s = site_policy(e2ee, required);
        let soft = World::passkey(1);
        let start =
            || s.call("POST", "/auth/signup/start", "", json!({ "display_name": "Jane", "identifier": "jane" }));
        let options = start().await;
        assert_eq!(options.body["recovery_key"], json!(required));
        assert_eq!(options.body["namespace"], "test/v1");
        let mut bare = created(&soft, &options.body);
        if e2ee {
            bare["e2ee"] = json!({ "envelope": sealed(1, "a", auth_chad_e2ee::Method::Prf) });
        }
        let plain = s.call("POST", "/auth/signup/finish", "", bare).await;
        if required {
            assert_eq!(
                (plain.status, &plain.body["error"]),
                (StatusCode::BAD_REQUEST, &json!("recovery_key_required"))
            );
            assert_eq!(s.store.count("users"), 0, "e2ee {e2ee}");
            let mut full = created(&soft, &start().await.body);
            if e2ee {
                let recovery = sealed(2, "recovery", auth_chad_e2ee::Method::Recovery);
                let envelope = sealed(1, "a", auth_chad_e2ee::Method::Prf);
                full["e2ee"] =
                    json!({ "envelope": envelope, "recovery_envelope": recovery, "recovery_verifier": verifier(5) });
                let mut both = full.clone();
                both["recovery_verifier"] = verifier(5);
                assert_eq!(s.call("POST", "/auth/signup/finish", "", both).await.body["error"], "invalid_request");
            } else {
                full["recovery_verifier"] = verifier(5);
            }
            let done = s.call("POST", "/auth/signup/finish", "", full).await;
            assert_eq!(done.status, StatusCode::OK, "{}", done.body);
            assert_eq!(s.store.count("recovery_keys"), 1);
        } else {
            assert_eq!(plain.status, StatusCode::OK, "{}", plain.body);
            assert_eq!((s.store.count("users"), s.store.count("recovery_keys")), (1, 0));
        }
    }
}

fn links_site(links: auth_chad_core::EmailLinks) -> Site {
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap().with_email_links(links);
    site_of(config, false, true, None, true)
}

const NEW: auth_chad_core::EmailLinks = auth_chad_core::EmailLinks {
    new_accounts: true,
    with_passkey: false,
    delete_account: false,
    approve_access: false,
    confirm_by_press: false,
    per_hour: 500,
    per_domain_per_hour: 500,
};

/// Asks for a link and waits for the work after the answer. Answers the state and the secrets of the last mail.
async fn ask(s: &Site, address: &str) -> (Value, String, String) {
    let asked = s.call("POST", "/auth/sign-in/email", "", json!({ "address": address })).await;
    assert_eq!((asked.status, &asked.body["minutes"]), (StatusCode::OK, &json!(10)), "{}", asked.body);
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    let mail =
        s.app.mails.lock().unwrap().iter().rev().find(|m| m.starts_with("sign_in ")).cloned().unwrap_or_default();
    let part = |n| mail.split(' ').nth(n).unwrap_or_default().to_owned();
    (asked.body["state"].clone(), part(2), part(3))
}

#[tokio::test]
async fn sign_in_by_email_link_is_off_by_default_and_with_e2ee() {
    let links = |c: Config| c.with_email_links(NEW);
    let config = || Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let mut sites = vec![site(false, true), site_of(links(config()), false, false, None, false)];
    if cfg!(feature = "e2ee") {
        sites.push(site_of(links(config()), true, true, None, false));
    }
    for s in sites {
        let asked = s.call("POST", "/auth/sign-in/email", "", json!({ "address": "jane@example.com" })).await;
        assert_eq!((asked.status, &asked.body["error"]), (StatusCode::NOT_FOUND, &json!("not_found")));
        let body = json!({ "token": "x", "address": "jane@example.com" });
        assert_eq!(s.call("POST", "/auth/sign-in/email/finish", "", body).await.status, StatusCode::NOT_FOUND);
        let peek = s.call("POST", "/auth/sign-in/email/peek", "", json!({ "token": "x" })).await;
        assert_eq!(peek.status, StatusCode::NOT_FOUND);
        assert_eq!((s.store.count("limits"), s.store.count("codes")), (0, 0));
    }
}

#[tokio::test]
async fn an_email_link_creates_an_account_and_a_session_without_a_passkey() {
    let s = links_site(NEW);
    let finish = |body: Value| s.call("POST", "/auth/sign-in/email/finish", "", body);
    let (state, token, _) = ask(&s, "Jane@Example.com").await;
    let refused = finish(json!({ "token": token, "state": state })).await;
    assert_eq!((refused.status, &refused.body["error"]), (StatusCode::FORBIDDEN, &json!("invite_needed")));
    assert_eq!(s.store.count("users"), 0);
    let app = json!({ "invite": "right" });
    let strange = finish(json!({ "token": token, "app": app })).await;
    assert_eq!((strange.status, &strange.body["error"]), (StatusCode::BAD_REQUEST, &json!("unconfirmed")));
    let done = finish(json!({ "token": token, "address": "jane@example.com", "app": app })).await;
    assert_eq!(done.status, StatusCode::OK, "a refusal uses nothing: {}", done.body);
    assert_eq!(*s.app.signed_in.lock().unwrap(), [("Jane@example.com".to_owned(), true)]);
    let cookie = done.cookie.unwrap();
    let me = s.call("GET", "/auth/session", &cookie, json!(null)).await;
    assert_eq!((&me.body["method"], &me.body["proved_at"]), (&json!("email_link"), &json!(null)));
    let rows = s.call("GET", "/auth/sessions", &cookie, json!(null)).await;
    assert_eq!((&rows.body[0]["method"], &rows.body[0]["passkey"]), (&json!("email_link"), &json!(null)));
    let used = finish(json!({ "token": token, "state": state })).await;
    assert_eq!((used.status, &used.body["error"]), (StatusCode::BAD_REQUEST, &json!("ceremony_invalid")));

    for (path, body) in [
        ("/auth/passkeys/start", json!({ "user_name": "jane", "display_name": "Jane" })),
        ("/auth/me/identifier/start", json!({ "address": "new@example.com" })),
        ("/auth/me/delete", json!({ "confirm": "jane@example.com" })),
    ] {
        let strict = s.call("POST", path, &cookie, body).await;
        assert_eq!(
            (strict.status, &strict.body["error"]),
            (StatusCode::UNAUTHORIZED, &json!("step_up_required")),
            "{path}"
        );
    }

    let (state, _, code) = ask(&s, "jane@example.com").await;
    let wrong = finish(json!({ "state": state, "code": "00000000" })).await;
    assert_eq!((wrong.status, &wrong.body["error"]), (StatusCode::BAD_REQUEST, &json!("wrong_code")));
    assert_eq!(finish(json!({ "state": state, "code": code })).await.body["error"], "ceremony_invalid");
    s.clock.advance(60);
    let (state, _, code) = ask(&s, "jane@example.com").await;
    assert_eq!(finish(json!({ "state": state, "code": code })).await.status, StatusCode::OK);
    assert_eq!(s.store.count("users"), 1);
    let both = finish(json!({ "state": state, "code": code, "token": "x" })).await;
    assert_eq!(both.body["error"], "invalid_request");
}

#[tokio::test]
async fn with_confirm_by_press_another_browser_sees_the_masked_address_and_signs_in_with_a_press() {
    let off = links_site(NEW);
    let (_, token, _) = ask(&off, "jane@example.com").await;
    let peeked = off.call("POST", "/auth/sign-in/email/peek", "", json!({ "token": token })).await;
    assert_eq!((peeked.status, &peeked.body["error"]), (StatusCode::NOT_FOUND, &json!("not_found")), "opt-in");
    let alone = off.call("POST", "/auth/sign-in/email/finish", "", json!({ "token": token })).await;
    assert_eq!(alone.body["error"], "unconfirmed");

    let s = links_site(auth_chad_core::EmailLinks { confirm_by_press: true, ..NEW });
    let peek = |token: &str| s.call("POST", "/auth/sign-in/email/peek", "", json!({ "token": token }));
    let finish = |body: Value| s.call("POST", "/auth/sign-in/email/finish", "", body);
    let (state, token, _) = ask(&s, "Jane@Example.com").await;
    for _ in 0..2 {
        let seen = peek(&token).await;
        assert_eq!((seen.status, &seen.body), (StatusCode::OK, &json!({ "address": "J•••@example.com" })));
    }
    let unknown = peek("x").await;
    assert_eq!((unknown.status, &unknown.body["error"]), (StatusCode::BAD_REQUEST, &json!("ceremony_invalid")));
    assert_eq!(s.store.count("users"), 0, "a peek makes nothing");
    let app = json!({ "invite": "right" });
    let typo = finish(json!({ "token": token, "address": "jane@example.org", "app": app })).await;
    assert_eq!(typo.body["error"], "unconfirmed", "a typed address must still match");
    let done = finish(json!({ "token": token, "app": app })).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    assert!(done.cookie.is_some());
    assert_eq!(*s.app.signed_in.lock().unwrap(), [("Jane@example.com".to_owned(), true)]);
    let used = peek(&token).await;
    assert_eq!((used.status, &used.body), (unknown.status, &unknown.body), "a used link is unknown");
    assert_eq!(finish(json!({ "token": token, "state": state })).await.body["error"], "ceremony_invalid");
}

#[tokio::test]
async fn a_peek_counts_in_the_limit_of_unauthenticated_calls() {
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let links = auth_chad_core::EmailLinks { confirm_by_press: true, ..NEW };
    let auth = Auth::new(config.with_email_links(links), &[1; 32], MemStore::default()).unwrap();
    let auth = Arc::new(auth.with_email_identity().with_limit(Some(1)));
    let router: Router = auth.router();
    let peek = || {
        let req = Request::post("/auth/sign-in/email/peek")
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json")
            .body(Body::from(json!({ "token": "x" }).to_string()))
            .unwrap();
        let router = router.clone();
        async move { router.oneshot(req).await.unwrap().status() }
    };
    assert_eq!(peek().await, StatusCode::BAD_REQUEST);
    assert_eq!(peek().await, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn asking_for_a_link_answers_before_the_work_for_every_address() {
    let s = links_site(NEW);
    let jane = join(&s, 1, "").await;
    prove(&s, &jane.cookie, "jane@example.com").await;
    s.app.mails.lock().unwrap().clear();
    let mut sizes = Vec::new();
    for address in ["jane@example.com", "nobo@example.com", "nobo@example.org"] {
        let before = (s.store.count("limits"), s.store.count("outbox"), s.store.count("codes"));
        let asked = s.call("POST", "/auth/sign-in/email", "", json!({ "address": address })).await;
        assert_eq!(asked.status, StatusCode::OK);
        assert_eq!(
            (s.store.count("limits") - before.0, s.store.count("outbox"), s.store.count("codes")),
            (1, before.1, before.2)
        );
        sizes.push(asked.body.to_string().len());
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
    }
    assert!(sizes.iter().all(|n| *n == sizes[0]), "{sizes:?}");
    let mails = s.app.mails.lock().unwrap().clone();
    assert_eq!(mails.len(), 2, "the hook refused the third: {mails:?}");
    assert_eq!(mails[0], "known sign_in jane@example.com", "the account has a passkey");
    assert!(mails[1].starts_with("sign_in nobo@example.com "));
}

#[tokio::test]
async fn a_page_of_another_site_cannot_use_a_link() {
    let s = links_site(NEW);
    let (_, token, _) = ask(&s, "jane@example.com").await;
    let body = json!({ "token": token, "address": "jane@example.com", "app": { "invite": "right" } }).to_string();
    for (origin, site) in
        [("https://evil.example", "cross-site"), (ORIGIN, "cross-site"), ("https://evil.example", "same-origin")]
    {
        let mut req = Request::builder()
            .method("POST")
            .uri("/auth/sign-in/email/finish")
            .header("origin", origin)
            .header("sec-fetch-site", site)
            .header("content-type", "application/json")
            .body(Body::from(body.clone()))
            .unwrap();
        req.extensions_mut().insert(std::net::IpAddr::from([192, 0, 2, 1]));
        let res = s.router.clone().oneshot(req).await.unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        assert!(res.headers().get("set-cookie").is_none());
    }
    assert_eq!(s.store.count("codes"), 1, "the link was not used");
}

#[tokio::test]
async fn a_native_app_signs_in_by_email_with_its_key() {
    let s = links_site(NEW);
    let key = auth_chad_keys::SigningKey::ed25519(&[5; 32]);
    let send = async |method: &'static str, path: &'static str, token: Option<&str>, body: Value, nonce: &str| {
        let target = auth_chad_dpop::Target { method, path, token };
        let now = auth_chad_core::Clock::now(&s.clock);
        let nonce = Some(nonce).filter(|n| !n.is_empty());
        let mut draws = auth_chad_axum::OsDraws;
        let proof = auth_chad_dpop::prove(&key, now, &mut draws, ISSUER, target, nonce).unwrap();
        let mut req = Request::builder().method(method).uri(path).header("content-type", "application/json");
        req = req.header("dpop", proof);
        if let Some(token) = token {
            req = req.header("authorization", format!("DPoP {token}"));
        }
        let mut req = req.body(Body::from(body.to_string())).unwrap();
        req.extensions_mut().insert(std::net::IpAddr::from([192, 0, 2, 1]));
        let res = s.router.clone().oneshot(req).await.unwrap();
        let nonce = res.headers().get("dpop-nonce").unwrap().to_str().unwrap().to_owned();
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        (nonce, serde_json::from_slice::<Value>(&bytes).unwrap_or(Value::Null))
    };
    let (state, _, code) = ask(&s, "jane@example.com").await;
    let body = json!({ "state": state, "code": code, "app": { "invite": "right" } });
    let (nonce, asked) = send("POST", "/auth/sign-in/email/finish", None, body.clone(), "").await;
    assert_eq!(asked["error"], "use_dpop_nonce");
    let (nonce, opened) = send("POST", "/auth/sign-in/email/finish", None, body, &nonce).await;
    let token = opened["access_token"].as_str().unwrap();
    let (_, rows) = send("GET", "/auth/sessions", Some(token), Value::Null, &nonce).await;
    assert_eq!((&rows[0]["kind"], &rows[0]["method"]), (&json!("native"), &json!("email_link")));
}

/// A person in a session without a passkey.
async fn by_mail(s: &Site, address: &str) -> String {
    let (state, token, _) = ask(s, address).await;
    let body = json!({ "token": token, "state": state, "app": { "invite": "right" } });
    let done = s.call("POST", "/auth/sign-in/email/finish", "", body).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    done.cookie.unwrap()
}

/// The value of the header `email-proof` for an action.
async fn confirm(s: &Site, cookie: &str, action: &str) -> String {
    let (proof, mail) = confirm_with(s, cookie, json!({ "action": action })).await;
    assert_eq!(mail.split(' ').nth(2), Some(action));
    proof
}

/// The value of the header `email-proof` for the action of a body, and the mail.
async fn confirm_with(s: &Site, cookie: &str, body: Value) -> (String, String) {
    let asked = s.call("POST", "/auth/confirm/email", cookie, body).await;
    assert_eq!(asked.status, StatusCode::OK, "{}", asked.body);
    let mail = s.mails().await.pop().unwrap();
    let parts: Vec<&str> = mail.split(' ').collect();
    assert_eq!(parts[0], "confirm");
    (format!("{}:{}", asked.body["state"].as_str().unwrap(), parts[3]), mail)
}

async fn send(router: &Router, path: &str, cookie: &str, proof: &str, body: Value) -> (StatusCode, Value) {
    let mut req = Request::builder()
        .method("POST")
        .uri(path)
        .header("origin", ORIGIN)
        .header("content-type", "application/json")
        .header("cookie", cookie)
        .header("email-proof", proof)
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(std::net::IpAddr::from([192, 0, 2, 1]));
    let res = router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    (status, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

#[cfg(feature = "password")]
#[tokio::test]
async fn while_passwords_are_off_their_paths_use_up_no_proof() {
    let s = links_site(auth_chad_core::EmailLinks { delete_account: true, ..NEW });
    let cookie = by_mail(&s, "jane@example.com").await;
    let proof = confirm(&s, &cookie, "delete_account").await;
    for path in ["/auth/sign-in/password", "/auth/signup/password", "/auth/confirm/password", "/auth/me/password"] {
        let (status, _) = send(&s.router, path, &cookie, &proof, json!("not an object")).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{path}");
    }
    let body = json!({ "confirm": "jane@example.com" });
    let (status, got) = send(&s.router, "/auth/me/delete", &cookie, &proof, body).await;
    assert_eq!(status, StatusCode::NO_CONTENT, "the proof is still unused: {got}");
}

#[tokio::test]
async fn an_emailed_proof_deletes_the_account_only_with_the_setting() {
    for on in [false, true] {
        let s = links_site(auth_chad_core::EmailLinks { delete_account: on, ..NEW });
        let cookie = by_mail(&s, "jane@example.com").await;
        let body = json!({ "confirm": "jane@example.com" });
        let wrong = confirm(&s, &cookie, "add_passkey").await;
        let (status, refused) = send(&s.router, "/auth/me/delete", &cookie, &wrong, body.clone()).await;
        assert_eq!((status, &refused["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")));
        let proof = confirm(&s, &cookie, "delete_account").await;
        let (status, refused) = send(&s.router, "/auth/me/delete", &cookie, &proof, body.clone()).await;
        if on {
            assert_eq!((status, s.store.count("users")), (StatusCode::NO_CONTENT, 0), "{refused}");
        } else {
            assert_eq!((status, &refused["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")));
        }
    }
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

/// [`send`] with a barrier that [`Gate`] waits at.
async fn send_held(router: &Router, both: &Arc<tokio::sync::Barrier>, cookie: &str, proof: &str) -> StatusCode {
    let mut req = Request::post("/close")
        .header("origin", ORIGIN)
        .header("cookie", cookie)
        .header("email-proof", proof)
        .body(Body::empty())
        .unwrap();
    req.extensions_mut().insert(std::net::IpAddr::from([192, 0, 2, 1]));
    req.extensions_mut().insert(Arc::clone(both));
    router.clone().oneshot(req).await.unwrap().status()
}

#[tokio::test]
async fn around_the_apps_routes_a_path_without_a_route_uses_up_no_proof() {
    let s = links_site(NEW);
    let routes = Router::new()
        .route("/close", axum::routing::post(async |_: Gate, _: auth_chad_axum::Confirmed<CloseShop>| "closed"))
        .route("/plain", axum::routing::post(async || "plain"));
    let app: Router = s.auth.layer(routes);
    let cookie = by_mail(&s, "jane@example.com").await;
    let proof = confirm(&s, &cookie, "close_shop").await;
    for path in ["/nowhere", "/close/more", "/auth/me/delete"] {
        assert_eq!(send(&app, path, &cookie, &proof, json!({})).await.0, StatusCode::NOT_FOUND, "{path}");
    }
    assert_eq!(send(&app, "/plain", &cookie, &proof, json!({})).await.0, StatusCode::OK, "a route that takes none");
    let (state, _) = proof.rsplit_once(':').unwrap();
    let wrong = format!("{state}:00000000");
    assert_eq!(send(&app, "/nowhere", &cookie, &wrong, json!({})).await.0, StatusCode::NOT_FOUND);
    assert_eq!(send(&app, "/close", &cookie, &proof, json!({})).await.0, StatusCode::OK, "still unused");
    let (status, refused) = send(&app, "/close", &cookie, &proof, json!({})).await;
    assert_eq!((status, &refused["error"]), (StatusCode::BAD_REQUEST, &json!("ceremony_invalid")), "once");

    let proof = confirm(&s, &cookie, "close_shop").await;
    let both = Arc::new(tokio::sync::Barrier::new(2));
    let (a, b) = tokio::join!(send_held(&app, &both, &cookie, &proof), send_held(&app, &both, &cookie, &proof));
    let mut got = [a, b];
    got.sort();
    assert_eq!(got, [StatusCode::OK, StatusCode::CONFLICT], "two at once: one uses it");
}

#[tokio::test]
async fn a_handler_names_the_action_that_a_mail_can_confirm() {
    let s = links_site(NEW);
    let routes = Router::new()
        .route("/close", axum::routing::post(async |_: auth_chad_axum::Confirmed<CloseShop>| "closed"))
        .route("/strict", axum::routing::post(async |_: auth_chad_axum::FreshLogin<900>| "strict"));
    let app: Router = s.auth.layer(routes);
    let cookie = by_mail(&s, "jane@example.com").await;
    let proof = confirm(&s, &cookie, "close_shop").await;
    let (status, refused) = send(&app, "/strict", &cookie, &proof, json!({})).await;
    assert_eq!((status, &refused["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")));
    assert_eq!(send(&app, "/close", &cookie, &proof, json!({})).await.0, StatusCode::OK, "a route without it left it");
    let (status, refused) = send(&app, "/close", &cookie, &proof, json!({})).await;
    assert_eq!((status, &refused["error"]), (StatusCode::BAD_REQUEST, &json!("ceremony_invalid")), "used");
    s.clock.advance(60);
    let proof = confirm(&s, &cookie, "close_shop").await;
    assert_eq!(send(&app, "/close", &cookie, &proof, json!({})).await.0, StatusCode::OK);
    assert_eq!(send(&app, "/close", &cookie, &proof, json!({})).await.0, StatusCode::BAD_REQUEST, "once");
    let proof = confirm(&s, &cookie, "close_shop").await;
    let (state, _) = proof.rsplit_once(':').unwrap();
    let (_, refused) = send(&app, "/close", &cookie, &format!("{state}:00000000"), json!({})).await;
    assert_eq!(refused["error"], "wrong_code");
    let soft = join(&s, 1, "").await;
    let asked = s.call("POST", "/auth/confirm/email", &soft.cookie, json!({ "action": "close_shop" })).await;
    assert_eq!(asked.body["error"], "step_up_required", "an account with a passkey uses it");
    assert_eq!(send(&app, "/close", &soft.cookie, "x", json!({})).await.0, StatusCode::OK, "it was used just now");
}

#[tokio::test]
async fn a_person_adds_the_first_passkey_with_an_emailed_proof() {
    let s = links_site(NEW);
    let (cookie, other) = (by_mail(&s, "jane@example.com").await, by_mail(&s, "jane@example.com").await);
    let proof = confirm(&s, &cookie, "add_passkey").await;
    let names = json!({ "user_name": "jane@example.com", "display_name": "Jane" });
    let (status, options) = send(&s.router, "/auth/passkeys/start", &cookie, &proof, names).await;
    assert_eq!((status, &options["recovery_key"]), (StatusCode::OK, &json!(true)), "{options}");
    let soft = World::passkey(4);
    let mut body = created(&soft, &options);
    let bare = s.call("POST", "/auth/passkeys", &cookie, body.clone()).await;
    assert_eq!(bare.body["error"], "recovery_key_required");
    body["recovery_verifier"] = verifier(4);
    let added = s.call("POST", "/auth/passkeys", &cookie, body).await;
    assert_eq!(added.status, StatusCode::OK, "{}", added.body);
    let next = added.cookie.unwrap();
    assert_eq!(s.mails().await.last().unwrap(), "passkey jane@example.com true");
    let me = s.call("GET", "/auth/session", &next, json!(null)).await;
    assert_eq!((&me.body["method"], me.body["proved_at"].is_u64()), (&json!("passkey"), true));
    for old in [&cookie, &other] {
        assert_eq!(s.call("GET", "/auth/session", old, json!(null)).await.status, StatusCode::UNAUTHORIZED);
    }
    s.clock.advance(60);
    ask(&s, "jane@example.com").await;
    assert_eq!(s.app.mails.lock().unwrap().last().unwrap(), "known sign_in jane@example.com");
}

/// The work after the answer must not show in a later answer of another route: for an account without a passkey, one with a
/// passkey, a disabled one, an unknown address, one that the application refuses, and one of a refused domain.
#[tokio::test]
async fn the_limits_of_other_routes_do_not_show_if_an_address_has_an_account() {
    let cases = ["mail@example.com", "passkey@example.com", "disabled@example.com", "nobody@example.com"];
    let refused = ["nobody@example.org", "nobody@blocked.example"];
    let mut seen = Vec::new();
    for address in cases.into_iter().chain(refused) {
        let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap().with_email_links(NEW);
        let blocked_domains = vec!["blocked.example".to_owned()];
        let open = auth_chad_axum::OpenSignup { blocked_domains, ..Default::default() };
        let s = site_of(config, false, true, Some(open), false);
        by_mail(&s, "mail@example.com").await;
        by_mail(&s, "disabled@example.com").await;
        let person = join(&s, 1, "").await;
        prove(&s, &person.cookie, "passkey@example.com").await;
        let key = auth_chad_core::row::Field::store(Some("disabled@example.com".to_owned()));
        let found = auth_chad_core::Reader::find_by::<auth_chad_core::rows::User>(&s.store, "identifier", key);
        let found = found.await.unwrap().remove(0);
        let off = found.replace(auth_chad_core::rows::User { disabled: true, ..found.row.clone() });
        auth_chad_core::Store::commit(&s.store, vec![off]).await.unwrap();
        s.clock.advance(2 * 24 * 60 * 60);
        let asking = join(&s, 2, "").await;

        let start = async |path: &str, to: &str| {
            let a = s.call("POST", path, &asking.cookie, json!({ "address": to })).await;
            (a.status, a.body["error"].clone())
        };
        for _ in 0..2 {
            ask(&s, address).await;
        }
        let mut answers = vec![start("/auth/me/identifier/start", address).await];
        assert_eq!(answers[0].0, StatusCode::TOO_MANY_REQUESTS, "{address}");
        if !address.ends_with("blocked.example") {
            answers.push(start("/auth/signup/code/start", address).await);
            assert_eq!(answers[1], answers[0], "{address}");
        }
        // The limit of open signup for one client: 5 in an hour. Sign-in uses none of it.
        for n in 0..6 {
            let (status, _) = start("/auth/signup/code/start", &format!("new{n}@example.net")).await;
            assert_eq!(status.is_success(), n < 5, "{address} {n}");
        }
        seen.push(answers[0].clone());
    }
    assert!(seen.iter().all(|a| *a == seen[0]), "{seen:?}");
}

#[tokio::test]
async fn requests_at_the_same_moment_send_the_mails_of_the_limit() {
    let s = links_site(NEW);
    let ask = || s.call("POST", "/auth/sign-in/email", "", json!({ "address": "jane@example.com" }));
    for _ in 0..10 {
        assert_eq!(ask().await.status, StatusCode::OK);
    }
    for _ in 0..200 {
        tokio::task::yield_now().await;
    }
    let mails = s.mails().await;
    assert_eq!(mails.len(), 2, "{mails:?}");
}

#[tokio::test]
async fn recovery_finds_the_account_of_an_address_as_typed() {
    let s = site(false, true);
    let jane = join(&s, 1, "").await;
    prove(&s, &jane.cookie, "jane@example.com").await;
    let me = s.call("GET", "/auth/session", &jane.cookie, json!(null)).await;
    for typed in ["jane@example.com", "Jane@Example.com"] {
        let body = json!({ "identifier": typed, "display_name": "Jane" });
        let options = s.call("POST", "/auth/recovery/key/start", "", body).await;
        assert_eq!(options.body["user_id"], me.body["user"], "{typed}: {}", options.body);
    }
}

#[tokio::test]
async fn a_recovery_mail_goes_to_the_stored_spelling_or_to_a_second_verified_address() {
    let cases = [
        ("JANE@Example.com", "jane@example.com"),
        ("second@example.net", "second@example.net"),
        ("jane@example.com\u{212a}", "jane@example.com"),
    ];
    for (typed, to) in cases {
        let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap().with_email_recovery();
        let s = site_of(config, false, true, None, false);
        let jane = join(&s, 1, "").await;
        prove(&s, &jane.cookie, "jane@example.com").await;
        s.app.mails.lock().unwrap().clear();
        s.call("POST", "/auth/recovery/email", "", json!({ "address": typed })).await;
        for _ in 0..20 {
            tokio::task::yield_now().await;
        }
        assert_eq!(s.mails().await.first().unwrap(), &format!("other {to}"), "{typed}");
    }
}

#[tokio::test]
async fn mails_to_an_account_go_to_its_stored_address() {
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap().with_email_recovery();
    let s = site_of(config, false, true, None, false);
    let (jane, bob) = (join(&s, 1, "").await, join(&s, 2, "").await);
    prove(&s, &jane.cookie, "jane@example.com").await;
    s.app.mails.lock().unwrap().clear();
    let typed = json!({ "address": "JANE@Example.com" });
    let asked = s.call("POST", "/auth/recovery/email", "", typed.clone()).await;
    assert_eq!(asked.status, StatusCode::ACCEPTED);
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    assert_eq!(s.mails().await, ["other jane@example.com"; 2], "the link and the notice");
    s.call("POST", "/auth/me/identifier/start", &bob.cookie, typed).await;
    assert_eq!(s.mails().await.last().unwrap(), "known identifier jane@example.com");
}

/// A site with email links, API keys (if `keys`) and a provider with the scopes `read` and `write`.
fn access_site(approve_access: bool, keys: bool) -> Site {
    use auth_chad_provider::{Provider, Scope};
    let links = auth_chad_core::EmailLinks { approve_access, ..NEW };
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap().with_email_links(links);
    let (clock, store, app) = (FakeClock::default(), MemStore::default(), App::default());
    let scope = |name: &str, write| Scope { name: name.into(), description: name.into(), connected: true, write };
    let offers = Provider {
        scopes: vec![scope("read", false), scope("write", true)],
        audiences: vec!["https://api.example.com/mcp".into()],
        ..Provider::default()
    };
    let auth = Auth::new(config, &[1; 32], store.clone())
        .unwrap()
        .with_hooks(app.clone())
        .with_sources(clock.clone(), SeqDraws::default())
        .with_limit(None)
        .with_email_identity()
        .with_provider(offers);
    let auth = if keys {
        let offered = |prefix| auth_chad_api_key::ApiKeys::new(prefix, &["read", "write"]).unwrap();
        auth.with_api_keys(offered("test_")).with_tenant_keys(offered("team_")).unwrap()
    } else {
        auth
    };
    let auth = Arc::new(auth);
    let router = auth.router();
    Site { router, auth, clock, app, store, e2ee: false }
}

/// A consent request of an app with the name `Notes`, for `read write`. Answers its ID.
async fn consent_request(s: &Site) -> String {
    use auth_chad_axum::Service as _;
    use auth_chad_provider::{self as provider, Parameters};
    let doc = "https://app.example.org/client.json";
    let text = r#"{"client_id":"https://app.example.org/client.json","client_name":"Notes","redirect_uris":["https://app.example.org/cb"]}"#;
    let p = s.auth.auth();
    let ctx = p.ctx(auth_chad_core::Tenant::ROOT, None);
    let client = provider::from_document(&ctx, doc, text).unwrap();
    auth_chad_core::Store::commit(&s.store, vec![auth_chad_core::Write::insert(client)]).await.unwrap();
    let ask = Parameters {
        response_type: "code".into(),
        client_id: doc.into(),
        redirect_uri: "https://app.example.org/cb".into(),
        scope: "read write".into(),
        code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
        code_challenge_method: "S256".into(),
        resource: "https://api.example.com/mcp".into(),
        ..Parameters::default()
    };
    let made = provider::authorize(&ctx, p.store, &mut p.draws(), p.provider, &ask).await.unwrap();
    auth_chad_core::Store::commit(&s.store, made.writes).await.unwrap();
    made.out
}

#[tokio::test]
async fn without_a_passkey_a_mail_approves_a_key_and_write_scopes() {
    use auth_chad_provider as provider;
    let s = access_site(true, true);
    let cookie = by_mail(&s, "jane@example.com").await;
    s.clock.advance(auth_chad_core::owner::SIGN_IN_APPROVES_SECS + 1);

    let body = json!({ "name": "deploy", "scopes": ["write"], "lifetime": 3600 });
    let refused = s.call("POST", "/auth/keys", &cookie, body.clone()).await;
    assert_eq!((refused.status, &refused.body["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")));
    let key = auth_chad_api_key::Request { name: "deploy", scopes: &["write"], lifetime: 3600 };
    let action = auth_chad_api_key::action(&key);
    for wrong in [json!({ "action": action }), json!({ "action": "add_passkey", "api_key": body })] {
        let asked = s.call("POST", "/auth/confirm/email", &cookie, wrong).await;
        assert_eq!(asked.body["error"], "invalid_request", "the mail names what the code approves");
    }
    let (other, _) =
        confirm_with(&s, &cookie, json!({ "api_key": { "name": "deploy", "scopes": ["write"], "lifetime": 60 } }))
            .await;
    let (status, _) = send(&s.router, "/auth/keys", &cookie, &other, body.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a proof of another key");
    s.clock.advance(60);
    let spelled = json!({ "name": " deploy ", "scopes": ["write", "write"], "lifetime": 3600 });
    let (proof, mail) = confirm_with(&s, &cookie, json!({ "action": action, "api_key": spelled })).await;
    assert!(mail.ends_with(r#"Some(ApiKey { name: "deploy", scopes: "write", lifetime: 3600 })"#), "{mail}");
    let (status, made) = send(&s.router, "/auth/keys", &cookie, &proof, body).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");

    let request = consent_request(&s).await;
    let path = format!("/auth/consent/{request}");
    let shown = s.call("GET", &path, &cookie, json!(null)).await.body;
    assert_eq!(shown["needs_fresh"], true);
    s.clock.advance(60);
    let more = json!({ "connect_app": { "request": request, "scopes": ["write", "admin"] } });
    let asked = s.call("POST", "/auth/confirm/email", &cookie, more).await;
    assert_eq!(asked.body["error"], "invalid_scope", "only scopes that the app asked for");
    let (proof, mail) =
        confirm_with(&s, &cookie, json!({ "connect_app": { "request": request, "scopes": ["write"] } })).await;
    assert!(mail.ends_with(r#"Some(ConnectApp { app: "Notes", scopes: "write" })"#), "{mail}");
    assert_eq!(mail.split(' ').nth(2), Some(provider::consent_action(&request, &["write"]).as_str()));
    let (status, out) = send(&s.router, &path, &cookie, &proof, json!({ "allow": true, "scopes": ["write"] })).await;
    assert_eq!(status, StatusCode::OK, "{out}");
    assert!(out["redirect"].as_str().unwrap().starts_with("https://app.example.org/cb?code="));
    let log = s.app.activity.lock().unwrap().clone();
    assert_eq!(log, ["api_key deploy write", "consent https://app.example.org/client.json write Some(\"192.0.2.1\")"]);
}

#[tokio::test]
async fn without_a_passkey_a_mail_approves_a_key_of_a_tenant() {
    use auth_chad_core::{Tenant, UnixTime, Write, rows::TenantRow};
    let s = access_site(true, true);
    let cookie = by_mail(&s, "jane@example.com").await;
    let row =
        |id, name: &str| Write::insert(TenantRow { id: Tenant([id; 16]), name: name.into(), created: UnixTime(1) });
    auth_chad_core::Store::commit(&s.store, vec![row(1, "acme"), row(2, "other")]).await.unwrap();
    s.clock.advance(auth_chad_core::owner::SIGN_IN_APPROVES_SECS + 1);

    let body = json!({ "name": "deploy", "scopes": ["write"], "lifetime": 3600 });
    let of = |tenant: &str| json!({ "tenant_key": { "tenant": tenant, "name": " deploy ", "scopes": ["write"], "lifetime": 3600 } });
    let hidden = json!({ "tenant_key": { "tenant": "acme", "name": "deploy", "scopes": ["read"], "lifetime": 3600 } });
    for (ask, error) in [(hidden, "not_found"), (of("nope"), "not_found")] {
        assert_eq!(s.call("POST", "/auth/confirm/email", &cookie, ask).await.body["error"], error);
    }
    let mut both = of("acme");
    both["api_key"] = body.clone();
    assert_eq!(s.call("POST", "/auth/confirm/email", &cookie, both).await.body["error"], "invalid_request");

    let (proof, mail) = confirm_with(&s, &cookie, of("acme")).await;
    let about = r#"Some(TenantKey { tenant: "acme", name: "deploy", scopes: "write", lifetime: 3600 })"#;
    assert!(mail.ends_with(about), "{mail}");
    let (status, _) = send(&s.router, "/auth/tenants/other/keys", &cookie, &proof, body.clone()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "a proof for another tenant");
    s.clock.advance(60);
    let (proof, _) = confirm_with(&s, &cookie, of("acme")).await;
    let (status, made) = send(&s.router, "/auth/tenants/acme/keys", &cookie, &proof, body).await;
    assert_eq!(status, StatusCode::CREATED, "{made}");
    assert!(made["secret"].as_str().unwrap().starts_with("team_"));
    let log = s.app.activity.lock().unwrap().clone();
    assert_eq!(log, [format!("tenant_key {} deploy write", Tenant([1; 16]))]);
}

/// Right after a sign-in by mail, the sign-in approves a key and write scopes: the consent page asks for no code.
#[tokio::test]
async fn a_recent_sign_in_by_mail_approves_a_key_and_write_scopes() {
    let s = access_site(true, true);
    let cookie = by_mail(&s, "jane@example.com").await;
    let request = consent_request(&s).await;
    let path = format!("/auth/consent/{request}");
    assert_eq!(s.call("GET", &path, &cookie, json!(null)).await.body["needs_fresh"], false);
    let allowed = s.call("POST", &path, &cookie, json!({ "allow": true })).await;
    assert_eq!(allowed.status, StatusCode::OK, "{}", allowed.body);
    let body = json!({ "name": "deploy", "scopes": ["write"], "lifetime": 3600 });
    let made = s.call("POST", "/auth/keys", &cookie, body.clone()).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);

    s.clock.advance(auth_chad_core::owner::SIGN_IN_APPROVES_SECS + 1);
    let refused = s.call("POST", "/auth/keys", &cookie, body).await;
    assert_eq!((refused.status, &refused.body["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")));
    assert_eq!(s.app.activity.lock().unwrap().len(), 2);

    let s = access_site(true, true);
    let cookie = by_mail(&s, "jane@example.com").await;
    s.clock.advance(auth_chad_core::owner::SIGN_IN_APPROVES_SECS + 1);
    let request = consent_request(&s).await;
    let path = format!("/auth/consent/{request}");
    assert_eq!(s.call("GET", &path, &cookie, json!(null)).await.body["needs_fresh"], true);
    let refused = s.call("POST", &path, &cookie, json!({ "allow": true })).await;
    assert_eq!(refused.body["error"], "step_up_required");
}

#[tokio::test]
async fn a_mail_for_a_key_or_a_consent_needs_what_the_action_needs() {
    let key = json!({ "name": "deploy", "scopes": ["write"], "lifetime": 3600 });
    for (approve, keys, want) in [(false, true, "forbidden"), (true, false, "not_found")] {
        let s = access_site(approve, keys);
        let cookie = by_mail(&s, "jane@example.com").await;
        let asked = s.call("POST", "/auth/confirm/email", &cookie, json!({ "api_key": key })).await;
        assert_eq!(asked.body["error"], want, "approve_access {approve}, keys {keys}");
        assert!(s.mails().await.iter().all(|m| !m.starts_with("confirm ")));
    }
    let s = access_site(true, true);
    let cookie = by_mail(&s, "jane@example.com").await;
    for (wrong, want) in [
        (json!({ "name": "evil\u{7}", "scopes": ["write"], "lifetime": 3600 }), "invalid_request"),
        (json!({ "name": "x".repeat(65), "scopes": ["write"], "lifetime": 3600 }), "invalid_request"),
        (json!({ "name": "deploy", "scopes": ["write"], "lifetime": 0 }), "invalid_request"),
        (json!({ "name": "deploy", "scopes": ["admin"], "lifetime": 3600 }), "invalid_scope"),
    ] {
        let asked = s.call("POST", "/auth/confirm/email", &cookie, json!({ "api_key": wrong })).await;
        assert_eq!(asked.body["error"], want, "{wrong}");
    }
    let request = consent_request(&s).await;
    let read = json!({ "connect_app": { "request": request, "scopes": ["read"] } });
    let asked = s.call("POST", "/auth/confirm/email", &cookie, read).await;
    assert_eq!(asked.body["error"], "invalid_request", "reading needs no proof, so no mail");
    assert!(s.mails().await.iter().all(|m| !m.starts_with("confirm ")));
}

/// [`send`] with another method and header.
#[cfg(feature = "totp")]
async fn send_as(s: &Site, method: &str, path: &str, cookie: &str, header: (&str, &str), body: Value) -> Answer {
    let mut req = Request::builder()
        .method(method)
        .uri(path)
        .header("origin", ORIGIN)
        .header("content-type", "application/json")
        .header("cookie", cookie)
        .header(header.0, header.1)
        .body(Body::from(body.to_string()))
        .unwrap();
    req.extensions_mut().insert(std::net::IpAddr::from([192, 0, 2, 1]));
    let res = s.router.clone().oneshot(req).await.unwrap();
    let status = res.status();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    Answer { status, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null), cookie: None, cookies: String::new() }
}

#[cfg(feature = "totp")]
#[tokio::test]
async fn a_lost_totp_device_is_removed_with_an_emailed_proof() {
    use auth_chad_core::Clock as _;
    let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap().with_email_links(NEW);
    let config = config
        .with_password_sign_in(auth_chad_core::PasswordSignIn::default())
        .with_totp(auth_chad_core::Totp::default());
    let s = site_of(config, false, true, None, false);
    let cookie = by_mail(&s, "jane@example.com").await;
    let proof = confirm(&s, &cookie, "set_password").await;
    let password = json!({ "password": "correct horse battery staple" });
    let set = send_as(&s, "PUT", "/auth/me/password", &cookie, ("email-proof", &proof), password).await;
    assert_eq!(set.status, StatusCode::NO_CONTENT, "{}", set.body);
    let proof = confirm(&s, &cookie, "set_totp").await;
    let made = send_as(&s, "POST", "/auth/me/totp", &cookie, ("email-proof", &proof), json!({})).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let secret = auth_chad_totp::unbase32(made.body["secret"].as_str().unwrap()).unwrap();
    let digits = auth_chad_totp::code(&secret, auth_chad_totp::step(s.clock.now())).unwrap();
    let typed = json!({ "code": String::from_utf8(digits.to_vec()).unwrap() });
    assert_eq!(s.call("PUT", "/auth/me/totp", &cookie, typed).await.status, StatusCode::NO_CONTENT);
    assert!(s.mails().await.contains(&"totp jane@example.com true".to_owned()));

    // The right password, then three wrong codes: the owner learns that the password is known.
    let password = json!({ "identifier": "jane@example.com", "password": "correct horse battery staple" });
    let first = s.call("POST", "/auth/sign-in/password", "", password).await;
    assert_eq!(first.body["totp_required"], json!(true), "{}", first.body);
    for _ in 0..auth_chad_totp::sign_in::CODES_PER_STATE {
        let wrong = json!({ "state": first.body["state"], "code": "000000" });
        let got = s.call("POST", "/auth/sign-in/totp", &first.cookies, wrong).await;
        assert_eq!(got.body["error"], json!("wrong_totp"));
    }
    assert!(s.mails().await.contains(&"totp failed jane@example.com".to_owned()));

    // The device is lost: an email link still signs in, and its proof removes TOTP.
    let cookie = by_mail(&s, "jane@example.com").await;
    let proof = confirm(&s, &cookie, "remove_totp").await;
    let removed = send_as(&s, "DELETE", "/auth/me/totp", &cookie, ("email-proof", &proof), json!({})).await;
    assert_eq!(removed.status, StatusCode::NO_CONTENT, "{}", removed.body);
    assert_eq!(s.call("GET", "/auth/me/totp", &cookie, Value::Null).await.status, StatusCode::NOT_FOUND);
    assert!(s.mails().await.contains(&"totp jane@example.com false".to_owned()));
}
