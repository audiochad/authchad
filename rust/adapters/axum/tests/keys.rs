#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::unused_async_trait_impl)]
//! API keys of owners, and the rotation, the renewal and the rate limits of every kind of key.

use std::sync::{Arc, Mutex};

use auth_chad_api_key::ApiKeys;
use auth_chad_api_key::owner::OwnerKeys;
use auth_chad_axum::{
    ApiKey, Auth, By, ChangedKey, FirstParty, Hooks, KeyChange, KeyRates, NewKey, OwnerKey, Refusal, TenantKey,
};
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::{Authenticated, Code, Config, Level, OwnerId, Store, Subject, Tenant, Writes};
use auth_chad_testing::{FakeClock, ISSUER, MemStore, ORIGIN, RP_ID, SeqDraws, World};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tower::ServiceExt;

const DAY: u64 = 24 * 3600;

#[derive(Clone, Default)]
struct App {
    log: Arc<Mutex<Vec<String>>>,
}

impl Hooks<MemStore> for App {
    async fn may_create_tenant(&self, _: &Authenticated) -> bool {
        true
    }

    async fn may_manage_keys(&self, _: &MemStore, _: &Authenticated, _: Tenant, _: &[&str]) -> bool {
        true
    }

    async fn may_manage_owner_keys(&self, _: &MemStore, _: &Authenticated, owner: OwnerId, scopes: &[&str]) -> bool {
        owner.as_str() == "acct_1" && !scopes.contains(&"admin")
    }

    async fn commit_owner_key(
        &self,
        store: &MemStore,
        _: By<'_>,
        owner: OwnerId,
        label: &str,
        key: &NewKey<'_>,
        writes: Writes,
    ) -> Result<(), Refusal> {
        self.log.lock().unwrap().push(format!("new {owner} {label} {} {:?}", key.name, key.scopes));
        Ok(store.commit(writes).await?)
    }

    async fn commit_key_change(
        &self,
        store: &MemStore,
        by: By<'_>,
        key: &ChangedKey<'_>,
        writes: Writes,
    ) -> Result<(), Refusal> {
        if key.name == "locked" && matches!(by.who.level(), Level::ApiKey(_)) {
            return Err(Code::Forbidden.into());
        }
        let of = match key.of {
            Subject::Owner(owner) => owner.to_string(),
            Subject::Tenant(_) => "tenant".into(),
            _ => "user".into(),
        };
        let what = match key.change {
            KeyChange::Rotated { overlap_until } => format!("rotated {}", overlap_until.is_some()),
            KeyChange::Renewed => "renewed".into(),
        };
        self.log.lock().unwrap().push(format!("{what} {of} {:?} {} {:?}", key.label, key.name, key.scopes));
        Ok(store.commit(writes).await?)
    }

    async fn key_rate(&self, _: &MemStore, key: &Authenticated, usual: Option<u32>) -> Option<u32> {
        match key.subject() {
            Subject::Owner(_) if key.has_scope("bulk") => Some(5),
            Subject::Owner(_) if key.has_scope("free") => None,
            _ => usual,
        }
    }
}

struct Site {
    router: Router,
    clock: FakeClock,
    app: App,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

impl Answer {
    fn error(&self) -> (u16, &str) {
        (self.status.as_u16(), self.body["error"].as_str().unwrap_or_default())
    }

    fn text(&self, field: &str) -> String {
        self.body[field].as_str().unwrap().to_owned()
    }
}

fn site(rates: Option<KeyRates>) -> Site {
    let mut config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    config.policy.recovery_key_required = false;
    let (clock, app) = (FakeClock::default(), App::default());
    let scopes = ["read", "write", "rotate", "bulk", "free", "admin"];
    let keys = |prefix| ApiKeys::new(prefix, &scopes).unwrap().with_rotation("rotate").unwrap();
    let owners = OwnerKeys::new(&[("live", "shop_live_"), ("test", "shop_test_")], &scopes).unwrap();
    let auth = Auth::new(config, &[1; 32], MemStore::default())
        .unwrap()
        .with_hooks(app.clone())
        .with_sources(clock.clone(), SeqDraws::default())
        .with_limit(None)
        .with_api_keys(keys("own_"))
        .with_tenant_keys(keys("team_"))
        .unwrap()
        .with_owner_keys(owners.with_rotation("rotate").unwrap())
        .unwrap();
    let auth = Arc::new(match rates {
        Some(rates) => auth.with_key_rates(rates),
        None => auth,
    });
    let routes = Router::new()
        .route("/own", get(|k: ApiKey| async move { k.user().unwrap().to_string() }))
        .route("/team", get(|k: TenantKey| async move { k.tenant().to_string() }))
        .route(
            "/owner",
            get(|k: OwnerKey| async move {
                let by = k.created_by().is_some();
                axum::Json(json!({ "id": k.id(), "owner": k.owner(), "label": k.label(), "by": by }))
            }),
        )
        .route("/maybe", get(|w: Option<FirstParty>| async move { w.is_some().to_string() }));
    Site { router: auth.layer(routes).merge(auth.router()), clock, app }
}

impl Site {
    async fn send(&self, method: &str, path: &str, header: (&str, &str), body: Value) -> Answer {
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("origin", ORIGIN)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json")
            .header(header.0, header.1);
        let res = self.router.clone().oneshot(req.body(Body::from(body.to_string())).unwrap()).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        Answer { status, headers, body: serde_json::from_str(&text).unwrap_or(Value::String(text)) }
    }

    async fn page(&self, cookie: &str, method: &str, path: &str, body: Value) -> Answer {
        self.send(method, path, ("cookie", cookie), body).await
    }

    async fn key(&self, secret: &str, method: &str, path: &str, body: Value) -> Answer {
        self.send(method, path, ("authorization", &format!("Bearer {secret}")), body).await
    }

    async fn uses(&self, secret: &str, path: &str) -> Answer {
        self.key(secret, "GET", path, json!(null)).await
    }

    async fn join(&self, seed: u8) -> String {
        let soft = World::passkey(seed);
        let options = self.page("", "POST", "/auth/signup/start", json!({ "display_name": "Jane" })).await.body;
        let made = soft.create(&unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap());
        let body = json!({ "ceremony": options["ceremony"], "credential": { "id": b64(&soft.credential_id),
            "client_data_json": b64(&made.client_data_json), "attestation_object": b64(&made.attestation_object) } });
        let done = self.page("", "POST", "/auth/signup/finish", body).await;
        assert_eq!(done.status, StatusCode::OK, "{}", done.body);
        done.headers["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_owned()
    }

    /// Makes a key and answers its ID and its secret.
    async fn made(&self, cookie: &str, path: &str, name: &str, scopes: &[&str], label: &str) -> (String, String) {
        let body = json!({ "name": name, "scopes": scopes, "lifetime": DAY, "label": label });
        let made = self.page(cookie, "POST", path, body).await;
        assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
        (made.text("id"), made.text("secret"))
    }
}

const OWNER: &str = "/auth/owners/acct_1/keys";

#[tokio::test]
async fn the_application_says_who_manages_the_keys_of_an_owner() {
    let s = site(None);
    let jane = s.join(1).await;
    let (id, secret) = s.made(&jane, OWNER, " sync ", &["write", "read", "read"], "test").await;
    assert_eq!(s.app.log.lock().unwrap().as_slice(), [r#"new acct_1 test sync ["read", "write"]"#]);
    let seen = s.uses(&secret, "/owner").await;
    assert_eq!(seen.body, json!({ "id": id, "owner": "acct_1", "label": "test", "by": true }));
    for path in ["/own", "/team"] {
        assert_eq!(s.uses(&secret, path).await.error(), (403, "forbidden"), "another kind of key");
    }
    for path in ["/auth/keys", "/auth/tenants", OWNER] {
        assert_eq!(s.uses(&secret, path).await.status, StatusCode::UNAUTHORIZED, "{path}");
    }
    let listed = s.page(&jane, "GET", OWNER, json!(null)).await;
    assert_eq!((&listed.body[0]["label"], &listed.body[0]["older"]), (&json!("test"), &json!([])));
    assert!(listed.body[0]["created_by"].is_string() && listed.body[0]["last_used"].is_number());

    let body = |label, scopes: &[&str]| json!({ "name": "x", "scopes": scopes, "lifetime": 60, "label": label });
    for (path, body, error) in [
        ("/auth/owners/acct_2/keys", body("live", &["read"]), (404, "not_found")),
        ("/auth/owners/acct%201/keys", body("live", &["read"]), (404, "not_found")),
        (OWNER, body("live", &["admin"]), (404, "not_found")),
        (OWNER, body("beta", &["read"]), (400, "invalid_request")),
    ] {
        assert_eq!(s.page(&jane, "POST", path, body).await.error(), error, "{path}");
    }
    let gone = s.page(&jane, "DELETE", &format!("/auth/owners/acct_2/keys/{id}"), json!(null)).await;
    assert_eq!(gone.status, StatusCode::NOT_FOUND);
    let gone = s.page(&jane, "DELETE", &format!("{OWNER}/{id}"), json!(null)).await;
    assert_eq!(gone.status, StatusCode::NO_CONTENT);
    assert_eq!(s.uses(&secret, "/owner").await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn every_kind_of_key_rotates_and_renews() {
    let s = site(None);
    let jane = s.join(1).await;
    assert_eq!(s.page(&jane, "POST", "/auth/tenants", json!({ "name": "acme" })).await.status, StatusCode::OK);
    let john = s.join(2).await;
    let kinds = [("/auth/keys", "/own"), ("/auth/tenants/acme/keys", "/team"), (OWNER, "/owner")];
    for (path, handler) in kinds {
        let (id, one) = s.made(&jane, path, "sync", &["read"], "live").await;
        let change = |what: &str| format!("{path}/{id}/{what}");
        let rotated = s.page(&jane, "POST", &change("rotate"), json!({ "overlap": 60 })).await;
        assert_eq!((rotated.status, rotated.text("id")), (StatusCode::OK, id.clone()), "{path} {}", rotated.body);
        assert_eq!(rotated.body.as_object().unwrap().len(), 4, "{}", rotated.body);
        let two = rotated.text("secret");
        for secret in [&one, &two] {
            assert_eq!(s.uses(secret, handler).await.status, StatusCode::OK);
        }
        let listed = s.page(&jane, "GET", path, json!(null)).await;
        assert_eq!(listed.body.as_array().unwrap().len(), 1, "one entry for one key: {}", listed.body);
        assert!(listed.body[0]["older"][0]["last_used"].is_number(), "{}", listed.body);
        let renewed = s.page(&jane, "POST", &change("renew"), json!({ "lifetime": 30 * DAY })).await;
        assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
        let gone = s.page(&jane, "POST", &change("rotate"), json!({ "overlap": 0 })).await;
        assert_eq!((gone.status, &gone.body["overlap_until"]), (StatusCode::OK, &json!(null)));
        assert_eq!(gone.body["expires"], renewed.body["expires"], "a rotation keeps the end");
        assert_eq!(s.uses(&two, handler).await.status, StatusCode::UNAUTHORIZED);
        let too_long = s.page(&jane, "POST", &change("renew"), json!({ "lifetime": 367 * DAY })).await;
        assert_eq!(too_long.error(), (400, "invalid_request"));
        if path == "/auth/keys" {
            let refused = s.page(&john, "POST", &change("rotate"), json!({ "overlap": 0 })).await;
            assert_eq!(refused.error(), (404, "not_found"));
        }
    }
    let log = s.app.log.lock().unwrap().clone();
    assert!(log.contains(&r#"rotated true user None sync ["read"]"#.to_owned()), "{log:?}");
    assert!(log.contains(&r#"renewed tenant None sync ["read"]"#.to_owned()), "{log:?}");
    assert!(log.contains(&r#"rotated false acct_1 Some("live") sync ["read"]"#.to_owned()), "{log:?}");
}

#[tokio::test]
async fn a_change_needs_the_approval_of_a_new_key() {
    let s = site(None);
    let jane = s.join(1).await;
    let (id, _) = s.made(&jane, OWNER, "sync", &["read"], "live").await;
    s.clock.advance(901);
    for (what, body) in [("rotate", json!({ "overlap": 0 })), ("renew", json!({ "lifetime": 60 }))] {
        let refused = s.page(&jane, "POST", &format!("{OWNER}/{id}/{what}"), body).await;
        assert_eq!(refused.error(), (401, "step_up_required"), "{what}");
    }
}

#[tokio::test]
async fn a_key_rotates_another_key_and_the_application_can_refuse() {
    let s = site(None);
    let jane = s.join(1).await;
    let (by_id, by) = s.made(&jane, OWNER, "rotator", &["rotate"], "live").await;
    let (id, one) = s.made(&jane, OWNER, "sync", &["read"], "live").await;
    let (locked, _) = s.made(&jane, OWNER, "locked", &["read"], "live").await;
    let (test, _) = s.made(&jane, OWNER, "sync", &["read"], "test").await;
    let rotate = async |secret: &str, id: &str| {
        s.key(secret, "POST", "/auth/keys/rotate", json!({ "id": id, "overlap": 0 })).await
    };
    assert_eq!(rotate(&by, &by_id).await.error(), (403, "forbidden"), "itself");
    assert_eq!(rotate(&one, &by_id).await.error(), (403, "forbidden"), "without the scope");
    assert_eq!(rotate(&by, &locked).await.error(), (403, "forbidden"), "the hook");
    assert_eq!(rotate(&by, &test).await.error(), (404, "not_found"), "another label");
    let next = rotate(&by, &id).await;
    assert_eq!((next.status, next.text("id")), (StatusCode::OK, id.clone()), "{}", next.body);
    assert_eq!(s.uses(&one, "/owner").await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(s.uses(&next.text("secret"), "/owner").await.status, StatusCode::OK);
    let person = s.page(&jane, "POST", "/auth/keys/rotate", json!({ "id": id, "overlap": 0 })).await;
    assert_eq!(person.status, StatusCode::UNAUTHORIZED, "a session is no key");
    let refused = s.key(&by, "POST", &format!("{OWNER}/{id}/renew"), json!({ "lifetime": 60 })).await;
    assert_eq!(refused.status, StatusCode::UNAUTHORIZED, "no key renews");
}

/// The calls that `secret` can make now, up to `most`.
async fn allowed(s: &Site, secret: &str, path: &str, most: usize) -> usize {
    for n in 0..most {
        if s.uses(secret, path).await.status != StatusCode::OK {
            return n;
        }
    }
    most
}

#[tokio::test]
async fn each_key_has_its_own_limit_by_default() {
    let s = site(None);
    let jane = s.join(1).await;
    let (id, one) = s.made(&jane, OWNER, "sync", &["read"], "live").await;
    let (_, own) = s.made(&jane, "/auth/keys", "own", &["read"], "").await;
    let now = auth_chad_core::Clock::now(&s.clock).0;
    s.clock.advance(60 - now % 60 + 10);
    assert_eq!(allowed(&s, &one, "/owner", 200).await, 120);
    let over = s.uses(&one, "/owner").await;
    assert_eq!((over.error(), over.headers["retry-after"].to_str().unwrap()), ((429, "rate_limited"), "50"));
    assert_eq!(s.uses(&one, "/maybe").await.headers.get("retry-after"), None, "an answer that is no refusal");
    assert_eq!(s.uses(&own, "/own").await.status, StatusCode::OK, "another key");
    let next = s.page(&jane, "POST", &format!("{OWNER}/{id}/rotate"), json!({ "overlap": 60 })).await;
    assert_eq!(s.uses(&next.text("secret"), "/owner").await.error().0, 429, "a rotation gives no new limit");
    s.clock.advance(50);
    assert_eq!(s.uses(&one, "/owner").await.status, StatusCode::OK, "the next minute");
}

#[tokio::test]
async fn the_application_chooses_the_limits() {
    let s = site(Some(KeyRates { person: Some(3), tenant: None, owner: Some(2) }));
    let jane = s.join(1).await;
    s.page(&jane, "POST", "/auth/tenants", json!({ "name": "acme" })).await;
    let (_, own) = s.made(&jane, "/auth/keys", "own", &["read"], "").await;
    let (_, team) = s.made(&jane, "/auth/tenants/acme/keys", "team", &["read"], "").await;
    let (_, shop) = s.made(&jane, OWNER, "shop", &["read"], "live").await;
    let (_, bulk) = s.made(&jane, OWNER, "bulk", &["bulk"], "live").await;
    let (_, free) = s.made(&jane, OWNER, "free", &["free"], "live").await;
    for (secret, path, calls) in
        [(&own, "/own", 3), (&team, "/team", 130), (&shop, "/owner", 2), (&bulk, "/owner", 5), (&free, "/owner", 130)]
    {
        assert_eq!(allowed(&s, secret, path, 130).await, calls, "{path}");
    }
}

#[tokio::test]
async fn each_kind_has_its_own_prefixes_and_tables() {
    let auth = || {
        let config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
        Auth::new(config, &[1; 32], MemStore::without_features()).unwrap()
    };
    let one = |prefix| ApiKeys::new(prefix, &["read"]).unwrap();
    let owners = || OwnerKeys::new(&[("live", "a_"), ("test", "b_")], &["read"]).unwrap();
    assert!(auth().with_api_keys(one("b_")).with_owner_keys(owners()).is_err());
    assert!(auth().with_tenant_keys(one("a_")).unwrap().with_owner_keys(owners()).is_err());
    assert!(auth().with_owner_keys(owners()).unwrap().with_tenant_keys(one("a_")).is_err());
    let on = auth().with_owner_keys(owners()).unwrap();
    assert_eq!(on.check_tables().await.unwrap_err().0, "owner_keys");
}
