#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::unused_async_trait_impl)]

use std::sync::Arc;

use auth_chad_api_key::ApiKeys;
use auth_chad_axum::{
    ApiKey, At, Auth, FirstParty, Here, Hooks, Member, NoPlaces, PlaceBy, Placement, Tenancy, TenantKey, run_places,
};
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::{Authenticated, Clock as _, Config, Tenant};
use auth_chad_dpop::{Target, prove};
use auth_chad_keys::SigningKey;
use auth_chad_testing::{FakeClock, ISSUER, MemStore, ORIGIN, RP_ID, SeqDraws, SoftAuthenticator, World};
use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tower::ServiceExt;

#[derive(Clone)]
struct App;

impl Hooks<MemStore> for App {
    async fn may_invite(&self, store: &MemStore, who: &Authenticated, tenant: Tenant) -> bool {
        tenant != Tenant::ROOT && self.may_manage(store, who, tenant).await
    }

    async fn may_create_tenant(&self, _: &Authenticated) -> bool {
        true
    }

    async fn may_manage(&self, store: &MemStore, who: &Authenticated, tenant: Tenant) -> bool {
        let member = auth_chad_core::member::read::<()>(store, tenant, who.user().unwrap()).await.unwrap();
        member.is_some()
    }

    async fn may_manage_keys(&self, store: &MemStore, who: &Authenticated, tenant: Tenant, scopes: &[&str]) -> bool {
        !scopes.contains(&"admin") && self.may_manage(store, who, tenant).await
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct Disk {
    db: String,
}

struct Disks(PlaceBy);

impl Placement for Disks {
    type Place = Disk;
    const BY: Option<PlaceBy> = Some(PlaceBy::Tenant);

    async fn choose(&self, owner: [u8; 16]) -> Option<Disk> {
        Some(Disk { db: format!("{}-{:?}", b64(&owner[..2]), self.0) })
    }

    async fn provision(&self, _: [u8; 16], _: &Disk, _: [u8; 16]) -> bool {
        true
    }

    async fn remove(&self, _: [u8; 16], _: &Disk, _: [u8; 16]) -> bool {
        true
    }
}

struct ByUser;

impl Placement for ByUser {
    type Place = Disk;
    const BY: Option<PlaceBy> = Some(PlaceBy::User);

    async fn choose(&self, _: [u8; 16]) -> Option<Disk> {
        Some(Disk { db: "user".into() })
    }

    async fn provision(&self, _: [u8; 16], _: &Disk, _: [u8; 16]) -> bool {
        true
    }

    async fn remove(&self, _: [u8; 16], _: &Disk, _: [u8; 16]) -> bool {
        true
    }
}

struct Site {
    router: Router,
    clock: FakeClock,
    draws: SeqDraws,
    runner: Box<dyn Fn() -> std::pin::Pin<Box<dyn Future<Output = u32> + Send>> + Send + Sync>,
}

struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Value,
}

fn app_routes() -> Router {
    Router::new()
        .route("/hello", get(|w: FirstParty, h: Here| async move { format!("{} {:?}", w.user().unwrap(), h.name) }))
        .route(
            "/t/{name}/hello",
            get(|w: FirstParty, h: Here| async move { format!("{} {:?}", w.user().unwrap(), h.name) }),
        )
        .route("/t/{name}/member", get(|m: Member<()>| async move { m.0.user.to_string() }))
        .route("/member", get(|m: Member<()>| async move { m.0.user.to_string() }))
        .route("/t/{name}/data", get(|a: At<Disk>| async move { format!("{} {}", a.place.db, a.generation) }))
        .route("/key", get(|k: TenantKey| async move { format!("{} {:?}", k.tenant(), k.0.scopes()) }))
        .route("/t/{name}/key", get(|k: TenantKey| async move { k.tenant().to_string() }))
        .route("/own", get(|k: ApiKey| async move { k.user().unwrap().to_string() }))
        .route("/data", get(|a: At<Disk>| async move { a.place.db }))
}

fn site(tenancy: Tenancy, by: Option<PlaceBy>) -> Site {
    let mut config = Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    config.policy.recovery_key_required = false;
    let (clock, draws) = (FakeClock::default(), SeqDraws::default());
    let auth = Auth::new(config, &[1; 32], MemStore::default())
        .unwrap()
        .with_hooks(App)
        .with_sources(clock.clone(), draws.clone())
        .with_tenancy(tenancy)
        .with_login_page("/login")
        .with_limit(None)
        .with_api_keys(ApiKeys::new("own_", &["read"]).unwrap())
        .with_tenant_keys(ApiKeys::new("team_", &["read", "write", "admin"]).unwrap())
        .unwrap();
    match by {
        None => {
            let auth = Arc::new(auth.with_places(NoPlaces));
            let router = auth.layer(app_routes()).merge(auth.router());
            Site { router, clock, draws, runner: Box::new(|| Box::pin(async { 0 })) }
        }
        Some(PlaceBy::Tenant) => {
            let auth = Arc::new(auth.with_places(Disks(PlaceBy::Tenant)));
            let router = auth.layer(app_routes()).merge(auth.router());
            let a = Arc::clone(&auth);
            let runner = move || -> std::pin::Pin<Box<dyn Future<Output = u32> + Send>> {
                let a = Arc::clone(&a);
                Box::pin(async move { run_places(a.as_ref()).await.unwrap().provisioned })
            };
            Site { router, clock, draws, runner: Box::new(runner) }
        }
        Some(PlaceBy::User) => {
            let auth = Arc::new(auth.with_places(ByUser));
            let router = auth.layer(app_routes()).merge(auth.router());
            let a = Arc::clone(&auth);
            let runner = move || -> std::pin::Pin<Box<dyn Future<Output = u32> + Send>> {
                let a = Arc::clone(&a);
                Box::pin(async move { run_places(a.as_ref()).await.unwrap().provisioned })
            };
            Site { router, clock, draws, runner: Box::new(runner) }
        }
    }
}

impl Site {
    async fn send(&self, req: Request<Body>) -> Answer {
        let res = self.router.clone().oneshot(req).await.unwrap();
        let (status, headers) = (res.status(), res.headers().clone());
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&bytes).into_owned();
        Answer { status, headers, body: serde_json::from_str(&text).unwrap_or(Value::String(text)) }
    }

    async fn at(&self, host: &str, method: &str, path: &str, cookie: &str, body: Value) -> Answer {
        let origin = format!("https://{host}");
        let req = Request::builder()
            .method(method)
            .uri(path)
            .header("host", host)
            .header("origin", origin)
            .header("sec-fetch-site", "same-origin")
            .header("content-type", "application/json");
        let req = if cookie.is_empty() { req } else { req.header("cookie", cookie) };
        self.send(req.body(Body::from(body.to_string())).unwrap()).await
    }

    async fn call(&self, method: &str, path: &str, cookie: &str, body: Value) -> Answer {
        self.at("login.example.com", method, path, cookie, body).await
    }

    async fn nonce(&self) -> String {
        let got = self.call("GET", "/auth/session", "", json!(null)).await;
        got.headers["dpop-nonce"].to_str().unwrap().to_owned()
    }

    async fn keyed(&self, key: &SigningKey, method: &str, path: &str, token: Option<&str>, body: Value) -> Answer {
        let nonce = self.nonce().await;
        let target = Target { method, path, token };
        let proof = prove(key, self.clock.now(), &mut self.draws.clone(), ISSUER, target, Some(&nonce)).unwrap();
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header("dpop", proof)
            .header("content-type", "application/json");
        if let Some(token) = token {
            req = req.header("authorization", format!("DPoP {token}"));
        }
        self.send(req.body(Body::from(body.to_string())).unwrap()).await
    }
}

fn cookie(a: &Answer) -> String {
    a.headers["set-cookie"].to_str().unwrap().split(';').next().unwrap().to_owned()
}

fn created(soft: &SoftAuthenticator, options: &Value, tenant: Option<&str>) -> Value {
    let made = soft.create(&unb64_array::<32>(options["challenge"].as_str().unwrap()).unwrap());
    json!({ "ceremony": options["ceremony"], "tenant": tenant, "credential": { "id": b64(&soft.credential_id),
        "client_data_json": b64(&made.client_data_json), "attestation_object": b64(&made.attestation_object) } })
}

struct Person {
    user: String,
    cookie: String,
}

async fn join_with(s: &Site, seed: u8, invite: Option<(&str, &str)>) -> Person {
    let soft = World::passkey(seed);
    let start = json!({ "display_name": "Jane", "invite": invite.map(|i| i.1), "tenant": invite.map(|i| i.0) });
    let options = s.call("POST", "/auth/signup/start", "", start).await;
    assert_eq!(options.status, StatusCode::OK, "{}", options.body);
    let done = s.call("POST", "/auth/signup/finish", "", created(&soft, &options.body, invite.map(|i| i.0))).await;
    assert_eq!(done.status, StatusCode::OK, "{}", done.body);
    Person { user: done.body["user"].as_str().unwrap().to_owned(), cookie: cookie(&done) }
}

async fn join(s: &Site, seed: u8) -> Person {
    join_with(s, seed, None).await
}

async fn acme(s: &Site, owner: &Person) {
    let made = s.call("POST", "/auth/tenants", &owner.cookie, json!({ "name": "acme" })).await;
    assert_eq!((made.status, &made.body["name"]), (StatusCode::OK, &json!("acme")), "{}", made.body);
}

#[tokio::test]
async fn path_tenants_have_their_own_cookie() {
    let s = site(Tenancy::Path { prefix: "/t/".into() }, None);
    let jane = join(&s, 1).await;
    let john = join(&s, 2).await;
    acme(&s, &jane).await;
    let mine = s.call("GET", "/auth/tenants", &jane.cookie, json!(null)).await;
    assert_eq!(mine.body[0]["name"], json!("acme"));
    assert_eq!(
        s.call("POST", "/auth/tenants", &jane.cookie, json!({ "name": "acme" })).await.status,
        StatusCode::CONFLICT
    );
    let entered = s.call("POST", "/auth/tenants/acme/enter", &jane.cookie, json!(null)).await;
    assert_eq!(entered.status, StatusCode::OK, "{}", entered.body);
    let set = entered.headers["set-cookie"].to_str().unwrap();
    assert!(
        set.starts_with("__Host-session-acme=") && set.contains("SameSite=Strict") && set.contains("Path=/"),
        "{set}"
    );
    let both = format!("{}; {}", jane.cookie, cookie(&entered));
    let hello = s.call("GET", "/t/acme/hello", &both, json!(null)).await;
    assert_eq!(hello.body, json!(format!("{} Some(\"acme\")", jane.user)));
    assert_eq!(s.call("GET", "/t/acme/member", &both, json!(null)).await.body, json!(jane.user));
    let root = s.call("GET", "/member", &both, json!(null)).await;
    assert_eq!((root.status, &root.body["error"]), (StatusCode::NOT_FOUND, &json!("not_found")), "no tenant here");
    assert_eq!(
        s.call("GET", "/t/acme/hello", &jane.cookie, json!(null)).await.status,
        StatusCode::UNAUTHORIZED,
        "root only"
    );
    assert_eq!(s.call("GET", "/hello", &both, json!(null)).await.body, json!(format!("{} None", jane.user)));
    assert_eq!(s.call("GET", "/t/nope/hello", &both, json!(null)).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        s.call("POST", "/auth/tenants/acme/enter", &john.cookie, json!(null)).await.status,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        s.call("POST", "/auth/tenants/nope/enter", &john.cookie, json!(null)).await.status,
        StatusCode::NOT_FOUND
    );
    let out = s.call("DELETE", "/auth/session", &jane.cookie, json!(null)).await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert_eq!(
        s.call("GET", "/t/acme/hello", &both, json!(null)).await.status,
        StatusCode::UNAUTHORIZED,
        "ends with root"
    );
}

#[tokio::test]
async fn a_host_tenant_is_entered_with_a_one_use_code() {
    let s = site(Tenancy::Host { parent: "example.com".into() }, None);
    let jane = join(&s, 1).await;
    acme(&s, &jane).await;
    let host = "acme.example.com";
    assert_eq!(
        s.call("POST", "/auth/tenants/acme/enter", &jane.cookie, json!(null)).await.status,
        StatusCode::BAD_REQUEST
    );
    for evil in ["%2F%09%2Fevil.example", "%2F%2Fevil.example", "%2F%5Cevil.example", "https://evil.example", "%2F%20x"]
    {
        let got = s.at(host, "GET", &format!("/auth/enter/start?return={evil}"), "", json!(null)).await;
        assert!(got.headers["location"].to_str().unwrap().ends_with("&return=/"), "{evil}");
    }
    let start = s.at(host, "GET", "/auth/enter/start?return=/dash", "", json!(null)).await;
    assert_eq!(start.status, StatusCode::SEE_OTHER);
    let to_login = start.headers["location"].to_str().unwrap().to_owned();
    assert!(to_login.starts_with("https://login.example.com/auth/enter/code?tenant=acme&challenge="), "{to_login}");
    let enter_cookie = start.headers["set-cookie"].to_str().unwrap();
    assert!(enter_cookie.starts_with("__Host-enter=") && enter_cookie.contains("SameSite=Lax"), "{enter_cookie}");
    let verifier = cookie(&start);
    let path = to_login.strip_prefix("https://login.example.com").unwrap();
    let anonymous = s.call("GET", path, "", json!(null)).await;
    assert_eq!(anonymous.status, StatusCode::SEE_OTHER);
    assert!(
        anonymous.headers["location"].to_str().unwrap().starts_with("/login?return=/auth/enter/code%3Ftenant%3Dacme")
    );
    let code = s.call("GET", path, &jane.cookie, json!(null)).await;
    assert_eq!(code.status, StatusCode::SEE_OTHER, "{}", code.body);
    let back = code.headers["location"].to_str().unwrap().to_owned();
    assert!(
        back.starts_with("https://acme.example.com/auth/enter/finish?code=") && back.ends_with("&return=/dash"),
        "{back}"
    );
    let finish = back.strip_prefix("https://acme.example.com").unwrap();
    assert_eq!(s.at(host, "GET", finish, "", json!(null)).await.status, StatusCode::BAD_REQUEST, "no verifier");
    assert_eq!(s.at(host, "GET", finish, "__Host-enter=wrong", json!(null)).await.status, StatusCode::BAD_REQUEST);
    let done = s.at(host, "GET", finish, &verifier, json!(null)).await;
    assert_eq!((done.status, done.headers["location"].to_str().unwrap()), (StatusCode::SEE_OTHER, "/dash"));
    let session = cookie(&done);
    assert!(session.starts_with("__Host-session="));
    assert!(done.headers.get_all("set-cookie").iter().any(|c| c.to_str().unwrap().starts_with("__Host-enter=;")));
    assert_eq!(s.at(host, "GET", finish, &verifier, json!(null)).await.status, StatusCode::BAD_REQUEST, "once");
    let hello = s.at(host, "GET", "/hello", &session, json!(null)).await;
    assert_eq!(hello.body, json!(format!("{} Some(\"acme\")", jane.user)));
    assert_eq!(s.at(host, "GET", "/member", &session, json!(null)).await.body, json!(jane.user));
    assert_eq!(
        s.call("GET", "/hello", &session, json!(null)).await.status,
        StatusCode::UNAUTHORIZED,
        "not at the root"
    );
    assert_eq!(s.at(host, "GET", "/hello", &jane.cookie, json!(null)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(s.at("nope.example.com", "GET", "/hello", &session, json!(null)).await.status, StatusCode::NOT_FOUND);
    assert_eq!(
        s.at(host, "POST", "/auth/session", &session, json!(null)).await.status,
        StatusCode::UNAUTHORIZED,
        "no proof: not a renewal"
    );
    let evil = Request::delete("/auth/session")
        .header("host", host)
        .header("cookie", &session)
        .header("origin", "https://evil.example.com");
    assert_eq!(s.send(evil.body(Body::empty()).unwrap()).await.status, StatusCode::FORBIDDEN);
    let out = s.at(host, "DELETE", "/auth/session", &session, json!(null)).await;
    assert_eq!(out.status, StatusCode::NO_CONTENT);
    assert_eq!(s.at(host, "GET", "/hello", &session, json!(null)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(s.call("GET", "/hello", &jane.cookie, json!(null)).await.status, StatusCode::OK, "the root stays");
}

#[tokio::test]
async fn a_key_bound_client_enters_with_its_key() {
    let s = site(Tenancy::Path { prefix: "/t/".into() }, None);
    let owner = join(&s, 1).await;
    acme(&s, &owner).await;
    let key = SigningKey::ed25519(&[5; 32]);
    let soft = World::passkey(5);
    let options = s.call("POST", "/auth/signup/start", "", json!({ "display_name": "App" })).await;
    let done = s.keyed(&key, "POST", "/auth/signup/finish", None, created(&soft, &options.body, None)).await;
    let root = done.body["access_token"].as_str().unwrap().to_owned();
    let user = done.body["user"].as_str().unwrap().to_owned();
    let made = s.call("POST", "/auth/tenants/acme/members", &owner.cookie, json!({ "user": user })).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let thief = SigningKey::ed25519(&[6; 32]);
    assert_eq!(
        s.keyed(&thief, "POST", "/auth/tenants/acme/enter", Some(&root), json!(null)).await.status,
        StatusCode::UNAUTHORIZED
    );
    let entered = s.keyed(&key, "POST", "/auth/tenants/acme/enter", Some(&root), json!(null)).await;
    assert_eq!(entered.status, StatusCode::OK, "{}", entered.body);
    assert!(entered.headers.get("set-cookie").is_none());
    let child = entered.body["access_token"].as_str().unwrap().to_owned();
    assert_eq!(
        s.keyed(&key, "GET", "/t/acme/hello", Some(&child), json!(null)).await.body,
        json!(format!("{user} Some(\"acme\")"))
    );
    assert_eq!(s.keyed(&key, "GET", "/t/acme/hello", Some(&root), json!(null)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(s.keyed(&key, "GET", "/hello", Some(&child), json!(null)).await.status, StatusCode::UNAUTHORIZED);
    let renewed = s.keyed(&key, "POST", "/t/acme/auth/session", Some(&child), json!(null)).await;
    assert_ne!(renewed.status, StatusCode::OK, "the API is at the login origin, not below a tenant's path");
    let renewed = s.keyed(&key, "POST", "/auth/session", Some(&child), json!(null)).await;
    assert_eq!(renewed.status, StatusCode::OK, "{}", renewed.body);
    let next = renewed.body["access_token"].as_str().unwrap();
    assert_eq!(s.keyed(&key, "GET", "/t/acme/hello", Some(next), json!(null)).await.status, StatusCode::OK);
    assert_eq!(
        s.keyed(&thief, "POST", "/auth/session", Some(next), json!(null)).await.status,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_signup_into_a_tenant_needs_its_invite() {
    let s = site(Tenancy::Path { prefix: "/t/".into() }, None);
    let owner = join(&s, 1).await;
    acme(&s, &owner).await;
    let start = json!({ "display_name": "Mallory", "tenant": "acme" });
    let refused = s.call("POST", "/auth/signup/start", "", start).await;
    assert_eq!((refused.status, &refused.body["error"]), (StatusCode::FORBIDDEN, &json!("signup_closed")));
    let list = s.call("GET", "/auth/tenants/acme/members", &owner.cookie, json!(null)).await;
    assert_eq!(list.body.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn managers_suspend_and_remove_members_and_invites_make_new_ones() {
    let s = site(Tenancy::Path { prefix: "/t/".into() }, None);
    let owner = join(&s, 1).await;
    let stranger = join(&s, 3).await;
    acme(&s, &owner).await;
    assert_eq!(
        s.call("POST", "/auth/tenants/acme/invites", &stranger.cookie, json!({})).await.status,
        StatusCode::NOT_FOUND,
        "not a member yet"
    );
    let invite = s.call("POST", "/auth/tenants/acme/invites", &owner.cookie, json!({})).await;
    let token = invite.body["token"].as_str().unwrap().to_owned();
    assert_eq!(
        s.call("GET", "/auth/tenants/acme/invites", &owner.cookie, json!(null)).await.body.as_array().unwrap().len(),
        1
    );
    let jane = join_with(&s, 2, Some(("acme", &token))).await;
    let mine = s.call("GET", "/auth/tenants", &jane.cookie, json!(null)).await;
    assert_eq!((&mine.body[0]["name"], &mine.body[0]["state"]), (&json!("acme"), &json!("active")));
    let entered = s.call("POST", "/auth/tenants/acme/enter", &jane.cookie, json!(null)).await;
    let both = format!("{}; {}", jane.cookie, cookie(&entered));
    assert_eq!(s.call("GET", "/t/acme/hello", &both, json!(null)).await.status, StatusCode::OK);
    assert_eq!(
        s.call("GET", "/auth/tenants/acme/members", &stranger.cookie, json!(null)).await.status,
        StatusCode::NOT_FOUND
    );
    let list = s.call("GET", "/auth/tenants/acme/members", &owner.cookie, json!(null)).await;
    assert_eq!(list.body.as_array().unwrap().len(), 2);
    let path = format!("/auth/tenants/acme/members/{}", jane.user);
    let suspended = s.call("PATCH", &path, &owner.cookie, json!({ "state": "suspended" })).await;
    assert_eq!(suspended.status, StatusCode::NO_CONTENT, "{}", suspended.body);
    assert_eq!(s.call("GET", "/t/acme/hello", &both, json!(null)).await.status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        s.call("POST", "/auth/tenants/acme/enter", &jane.cookie, json!(null)).await.status,
        StatusCode::NOT_FOUND
    );
    let (members, invites) = ("/auth/tenants/acme/members", "/auth/tenants/acme/invites");
    let ownership = format!("{members}/{}", owner.user);
    for (method, path, body) in [
        ("PATCH", path.as_str(), json!({ "state": "active" })),
        ("PATCH", &ownership, json!({ "state": "suspended" })),
        ("DELETE", &ownership, json!(null)),
        ("GET", members, json!(null)),
        ("GET", invites, json!(null)),
        ("POST", invites, json!({})),
        ("GET", KEYS, json!(null)),
        ("POST", KEYS, sync()),
    ] {
        let refused = s.call(method, path, &jane.cookie, body).await;
        let why = "a suspended manager, though the hook says yes";
        assert_eq!(refused.status, StatusCode::NOT_FOUND, "{method} {path}: {why}");
    }
    s.call("PATCH", &path, &owner.cookie, json!({ "state": "active" })).await;
    assert_eq!(s.call("GET", KEYS, &jane.cookie, json!(null)).await.status, StatusCode::OK);
    assert_eq!(s.call("POST", "/auth/tenants/acme/enter", &jane.cookie, json!(null)).await.status, StatusCode::OK);
    assert_eq!(s.call("DELETE", &path, &owner.cookie, json!(null)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(
        s.call("POST", "/auth/tenants/acme/enter", &jane.cookie, json!(null)).await.status,
        StatusCode::NOT_FOUND
    );
    let again = s.call("POST", "/auth/tenants/acme/invites", &owner.cookie, json!({})).await;
    let token = again.body["token"].as_str().unwrap();
    assert_eq!(
        s.call("POST", "/auth/tenants/acme/accept", &jane.cookie, json!({ "invite": token })).await.status,
        StatusCode::NO_CONTENT
    );
    assert_eq!(s.call("POST", "/auth/tenants/acme/enter", &jane.cookie, json!(null)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn a_tenant_place_is_ready_after_its_work() {
    let s = site(Tenancy::Path { prefix: "/t/".into() }, Some(PlaceBy::Tenant));
    let jane = join(&s, 1).await;
    acme(&s, &jane).await;
    let entered = s.call("POST", "/auth/tenants/acme/enter", &jane.cookie, json!(null)).await;
    let both = format!("{}; {}", jane.cookie, cookie(&entered));
    assert_eq!(
        s.call("GET", "/t/acme/data", "", json!(null)).await.status,
        StatusCode::NOT_FOUND,
        "strangers learn nothing"
    );
    assert_eq!(
        s.call("GET", "/t/acme/data", &jane.cookie, json!(null)).await.status,
        StatusCode::NOT_FOUND,
        "root only"
    );
    let waiting = s.call("GET", "/t/acme/data", &both, json!(null)).await;
    assert_eq!((waiting.status, &waiting.body["error"]), (StatusCode::SERVICE_UNAVAILABLE, &json!("not_ready")));
    assert_eq!(waiting.headers["retry-after"], "2");
    assert_eq!((s.runner)().await, 1);
    let ready = s.call("GET", "/t/acme/data", &both, json!(null)).await;
    assert_eq!(ready.status, StatusCode::OK, "{}", ready.body);
    assert!(ready.body.as_str().unwrap().ends_with("-Tenant 1"), "{}", ready.body);
    assert_eq!(
        s.call("GET", "/data", &jane.cookie, json!(null)).await.status,
        StatusCode::NOT_FOUND,
        "no tenant, no place"
    );
}

#[tokio::test]
async fn a_user_place_comes_with_signup() {
    let s = site(Tenancy::None, Some(PlaceBy::User));
    let jane = join(&s, 1).await;
    assert_eq!(s.call("GET", "/data", &jane.cookie, json!(null)).await.status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!((s.runner)().await, 1);
    assert_eq!(s.call("GET", "/data", &jane.cookie, json!(null)).await.body, json!("user"));
    assert_eq!(s.call("GET", "/data", "", json!(null)).await.status, StatusCode::NOT_FOUND, "nobody, no place");
}

impl Site {
    async fn bearer(&self, path: &str, secret: &str) -> Answer {
        let req = Request::builder().uri(path).header("host", "login.example.com");
        self.send(req.header("authorization", format!("Bearer {secret}")).body(Body::empty()).unwrap()).await
    }
}

const KEYS: &str = "/auth/tenants/acme/keys";

fn sync() -> Value {
    json!({ "name": "sync", "scopes": ["read"], "lifetime": 366 * 24 * 3600 })
}

#[tokio::test]
async fn a_key_of_a_tenant_works_until_a_manager_revokes_it() {
    let s = site(Tenancy::Path { prefix: "/t/".into() }, Some(PlaceBy::Tenant));
    let (jane, john) = (join(&s, 1).await, join(&s, 2).await);
    acme(&s, &jane).await;
    assert_eq!(s.call("POST", "/auth/tenants", &john.cookie, json!({ "name": "other" })).await.status, StatusCode::OK);
    (s.runner)().await;
    let made = s.call("POST", KEYS, &jane.cookie, sync()).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let (secret, id) = (made.body["secret"].as_str().unwrap(), made.body["id"].as_str().unwrap());
    let mine = s.call("GET", "/auth/tenants", &jane.cookie, json!(null)).await;
    let acme = mine.body[0]["id"].as_str().unwrap();
    assert_eq!(s.bearer("/key", secret).await.body, json!(format!("{acme} [\"read\"]")), "the key names its tenant");
    assert_eq!(s.bearer("/t/acme/key", secret).await.body, json!(acme));
    assert_eq!(s.bearer("/t/other/key", secret).await.status, StatusCode::UNAUTHORIZED);
    for path in ["/data", "/t/acme/data"] {
        assert_eq!(s.bearer(path, secret).await.status, StatusCode::OK, "{path}: the place of the tenant");
    }
    for path in ["/own", "/hello", "/t/acme/hello", "/t/acme/member", "/auth/session", KEYS, "/auth/keys"] {
        assert!(s.bearer(path, secret).await.status.is_client_error(), "{path}");
    }

    let own =
        s.call("POST", "/auth/keys", &jane.cookie, json!({ "name": "a", "scopes": ["read"], "lifetime": 60 })).await;
    let own = own.body["secret"].as_str().unwrap();
    assert_eq!(s.bearer("/own", own).await.body, json!(jane.user));
    assert_eq!(s.bearer("/key", own).await.status, StatusCode::FORBIDDEN, "a key of a person is no key of a tenant");

    let list = s.call("GET", KEYS, &jane.cookie, json!(null)).await;
    assert_eq!((&list.body[0]["id"], &list.body[0]["created_by"]), (&json!(id), &json!(jane.user)));
    assert!(!list.body.to_string().contains(secret));
    let one = format!("{KEYS}/{id}");
    for (method, path, body) in [("GET", KEYS, json!(null)), ("POST", KEYS, sync()), ("DELETE", &one, json!(null))] {
        let refused = s.call(method, path, &john.cookie, body).await;
        assert_eq!((refused.status, &refused.body["error"]), (StatusCode::NOT_FOUND, &json!("not_found")), "{method}");
    }
    let other = format!("/auth/tenants/other/keys/{id}");
    assert_eq!(s.call("DELETE", &other, &john.cookie, json!(null)).await.status, StatusCode::NOT_FOUND);
    let admin = json!({ "name": "sync", "scopes": ["admin"], "lifetime": 60 });
    assert_eq!(
        s.call("POST", KEYS, &jane.cookie, admin).await.status,
        StatusCode::NOT_FOUND,
        "the hook sees the scopes"
    );
    assert!(s.bearer("/key", secret).await.status.is_success());
    assert_eq!(s.call("DELETE", &one, &jane.cookie, json!(null)).await.status, StatusCode::NO_CONTENT);
    assert_eq!(s.bearer("/key", secret).await.status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_key_of_a_tenant_needs_a_recent_passkey() {
    let s = site(Tenancy::Path { prefix: "/t/".into() }, None);
    let jane = join(&s, 1).await;
    acme(&s, &jane).await;
    s.clock.advance(16 * 60);
    let late = s.call("POST", KEYS, &jane.cookie, sync()).await;
    assert_eq!((late.status, &late.body["error"]), (StatusCode::UNAUTHORIZED, &json!("step_up_required")));
    assert_eq!(s.call("GET", KEYS, &jane.cookie, json!(null)).await.status, StatusCode::OK);
}

#[tokio::test]
async fn keys_of_tenants_are_off_by_default_and_have_their_own_prefix() {
    let config = || Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let auth = || Auth::new(config(), &[1; 32], MemStore::default()).unwrap();
    let keys = || ApiKeys::new("own_", &["read"]).unwrap();
    assert!(auth().with_api_keys(keys()).with_tenant_keys(keys()).is_err());
    assert_eq!(auth_chad_axum::features(&auth()), []);
    let on = auth().with_tenant_keys(keys()).unwrap();
    let needs: Vec<&str> =
        auth_chad_axum::features(&on).into_iter().map(auth_chad_core::schema::Feature::name).collect();
    assert_eq!(needs, ["tenants", "tenant_keys"]);
}
