#![allow(clippy::unwrap_used)]

use auth_chad_api_key::{self as api_key, ApiKeys, Created, Request};
use auth_chad_core::policy::Policy;
use auth_chad_core::{Authenticated, Binding, Code, Ctx, Error, KeyId, Level, Store, Subject, Tenant};
use auth_chad_flow_tests::*;
use auth_chad_session as session;

const DAY: u64 = 24 * 3600;
const READ: Request<'static> = Request { name: "sync", scopes: &["read"], lifetime: DAY };

fn keys() -> ApiKeys {
    ApiKeys::new("test_", &["read", "write"]).unwrap()
}

async fn make(w: &World, who: &Person, request: Request<'_>) -> Result<Created, Error> {
    let made = api_key::create(&w.ctx(), &w.store, &mut w.draws(), &keys(), who.fresh(w).await, request).await;
    attempt(w, made).await
}

async fn enter(w: &World, ctx: &Ctx<'_>, secret: &str) -> Result<Authenticated, Error> {
    attempt(w, api_key::authenticate(ctx, &w.store, &mut w.draws(), &keys(), secret).await).await
}

#[test]
fn a_key_is_never_first_party() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let made = make(&w, &jane, READ).await.unwrap();
        assert!(made.secret.starts_with("test_") && made.secret.len() == 48, "{}", made.secret.len());
        assert!(!format!("{made:?}").contains(&made.secret));
        let who = enter(&w, &w.ctx(), &made.secret).await.unwrap();
        assert_eq!((who.subject(), who.binding()), (Subject::User(jane.id), Binding::Bearer));
        assert_eq!(who.level(), &Level::ApiKey(made.id));
        assert_eq!((who.has_scope("read"), who.has_scope("write")), (true, false));
        let refused = Some(Code::Forbidden);
        assert_eq!(code(who.user()), refused);
        assert_eq!(code(who.in_person()), refused);
        assert_eq!(code(who.fresh::<900>(w.ctx().now)), refused);
        assert_eq!(code(session::sign_link(&w.ctx(), &who, "GET", "/a")), refused);
        assert_eq!(code(session::logout_everywhere(&w.ctx(), &w.store, &mut w.draws(), &who).await), refused);
        assert_eq!(code(api_key::list(&w.store, &who).await), refused);
        assert_eq!(code(api_key::revoke(&w.ctx(), &w.store, &mut w.draws(), &who, made.id).await), refused);
        let proof = proof(&w, &jane.key, Some(&made.secret));
        let by_key = session::authenticate_key(&w.ctx(), &w.store, &made.secret, &proof).await;
        assert_eq!(code(by_key), Some(Code::Unauthenticated));
        let bearer = session::authenticate_bearer(&w.ctx(), &w.store, &made.secret, ISSUER).await;
        assert_eq!(code(bearer), Some(Code::Unauthenticated));
        let cookie = session::authenticate_cookie(&w.ctx(), &w.store, &made.secret).await;
        assert_eq!(code(cookie), Some(Code::Unauthenticated));
    });
}

#[test]
fn the_secret_is_not_stored() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let made = make(&w, &jane, READ).await.unwrap();
        let rows = api_key::list(&w.store, &jane.who(&w).await.unwrap()).await.unwrap();
        let text = format!("{rows:?}");
        assert!(!text.contains(&made.secret) && !text.contains(made.secret.strip_prefix("test_").unwrap()));
        assert_eq!(rows.first().unwrap().hash, auth_chad_core::token_hash(&made.secret));
    });
}

#[test]
fn every_key_ends() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        for lifetime in [0, 90 * DAY + 1, u64::MAX] {
            assert_eq!(code(make(&w, &jane, Request { lifetime, ..READ }).await), Some(Code::InvalidRequest));
        }
        assert!(make(&w, &jane, Request { lifetime: 90 * DAY, ..READ }).await.is_ok());
        let made = make(&w, &jane, READ).await.unwrap();
        w.clock.advance(DAY - 1);
        assert!(enter(&w, &w.ctx(), &made.secret).await.is_ok(), "use does not make it longer");
        w.clock.advance(1);
        assert_eq!(code(enter(&w, &w.ctx(), &made.secret).await), Some(Code::Unauthenticated));
        w.store.prune(w.ctx().now).await.unwrap();
        assert_eq!(w.store.count("api_keys"), 1);
    });
}

#[test]
fn only_offered_scopes_and_good_names() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        for scopes in [&[][..], &["admin"], &["read", "admin"], &["read write"], &[""]] {
            assert_eq!(code(make(&w, &jane, Request { scopes, ..READ }).await), Some(Code::InvalidScope), "{scopes:?}");
        }
        for name in ["", "  ", "a\nb", &"a".repeat(65)] {
            assert_eq!(code(make(&w, &jane, Request { name, ..READ }).await), Some(Code::InvalidRequest));
        }
        let both = make(&w, &jane, Request { scopes: &["write", "read", "read"], ..READ }).await.unwrap();
        let fewer = ApiKeys::new("test_", &["read"]).unwrap();
        let who = api_key::authenticate(&w.ctx(), &w.store, &mut w.draws(), &fewer, &both.secret).await.unwrap().out;
        assert_eq!(who.scopes(), ["read"], "a scope that the application removed");
        let other = ApiKeys::new("other_", &["read"]).unwrap();
        let who = api_key::authenticate(&w.ctx(), &w.store, &mut w.draws(), &other, &both.secret).await;
        assert_eq!(code(who), Some(Code::Unauthenticated));
    });
}

#[test]
fn settings() {
    for ok in ["a_", "example_", "my_app_", "abcdefghijklmno_"] {
        assert!(ApiKeys::new(ok, &["read"]).is_ok(), "{ok}");
    }
    for bad in ["", "_", "example", "Example_", "1a_", "a-b_", "é_", "abcdefghijklmnop_"] {
        assert!(ApiKeys::new(bad, &["read"]).is_err(), "{bad}");
    }
    for bad in [&[][..], &[""], &["a b"], &["a\"b"], &["é"], &["a\n"]] {
        assert!(ApiKeys::new("a_", bad).is_err(), "{bad:?}");
    }
    let secret = "A".repeat(43);
    let keys = ApiKeys::new("a_", &["read"]).unwrap();
    assert!(keys.is_key(&format!("a_{secret}")));
    for other in [secret.clone(), format!("a_{secret}A"), format!("b_{secret}"), format!("a_{}", "A".repeat(41))] {
        assert!(!keys.is_key(&other), "an access token has 43 characters");
    }
}

#[test]
fn a_key_belongs_to_one_tenant_and_one_user() {
    block_on(async {
        let w = World::default();
        let (jane, joe) = (Person::join(&w, 1, "jane").await, Person::join(&w, 2, "joe").await);
        let made = make(&w, &jane, READ).await.unwrap();
        let elsewhere = w.ctx_in(Tenant([7; 16]));
        assert_eq!(code(enter(&w, &elsewhere, &made.secret).await), Some(Code::Unauthenticated));
        let joe = joe.who(&w).await.unwrap();
        assert_eq!(api_key::list(&w.store, &joe).await.unwrap().len(), 0);
        for id in [made.id, KeyId([9; 16])] {
            let done = api_key::revoke(&w.ctx(), &w.store, &mut w.draws(), &joe, id).await;
            assert_eq!(code(done), Some(Code::NotFound));
        }
        assert!(enter(&w, &w.ctx(), &made.secret).await.is_ok());
    });
}

#[test]
fn revoking_works_while_the_key_is_used() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let (made, other) = (make(&w, &jane, READ).await.unwrap(), make(&w, &jane, READ).await.unwrap());
        let who = jane.who(&w).await.unwrap();
        let end = api_key::revoke(&w.ctx(), &w.store, &mut w.draws(), &who, made.id).await;
        let late = api_key::authenticate(&w.ctx(), &w.store, &mut w.draws(), &keys(), &made.secret).await.unwrap();
        enter(&w, &w.ctx(), &made.secret).await.unwrap();
        attempt(&w, end).await.unwrap();
        assert!(w.store.commit(late.writes).await.is_err(), "a use does not bring it back");
        assert_eq!(code(enter(&w, &w.ctx(), &made.secret).await), Some(Code::Unauthenticated));
        assert!(enter(&w, &w.ctx(), &other.secret).await.is_ok());
        let done = actions(&w.store, jane.id).await;
        for want in ["api_key_create", "api_key_revoke"] {
            assert!(done.iter().any(|a| a == want), "{want}");
        }
    });
}

#[test]
fn the_owner_sees_the_use() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let made = make(&w, &jane, READ).await.unwrap();
        let who = jane.who(&w).await.unwrap();
        let uses = async || actions(&w.store, jane.id).await.iter().filter(|a| *a == "api_key_use").count();
        let from = async |ip| {
            let ctx = Ctx { ip: Some(ip), ..w.ctx() };
            let found = api_key::authenticate(&ctx, &w.store, &mut w.draws(), &keys(), &made.secret).await.unwrap();
            let wrote = !found.writes.is_empty();
            done(&w, found).await;
            wrote
        };
        assert!(from("192.0.2.1").await);
        let row = api_key::list(&w.store, &who).await.unwrap().remove(0);
        assert_eq!((row.last_used, row.last_ip.as_deref()), (Some(w.ctx().now), Some("192.0.2.1")));
        assert_eq!(uses().await, 1);
        assert!(!from("192.0.2.1").await, "reads stay reads");
        w.clock.advance(300);
        assert!(from("192.0.2.1").await);
        assert_eq!(uses().await, 1, "the same address");
        w.clock.advance(300);
        assert!(from("192.0.2.2").await);
        assert_eq!(uses().await, 2);
    });
}

#[test]
fn keys_end_with_the_account_and_with_everything() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let made = make(&w, &jane, READ).await.unwrap();
        let disabled = session::set_disabled(&w.ctx(), &w.store, &mut w.draws(), jane.id, true).await;
        let late = api_key::create(&w.ctx(), &w.store, &mut w.draws(), &keys(), jane.fresh(&w).await, READ).await;
        attempt(&w, disabled).await.unwrap();
        assert!(attempt(&w, late).await.is_err(), "made at the same moment");
        assert_eq!(code(enter(&w, &w.ctx(), &made.secret).await), Some(Code::Unauthenticated));
        let enabled = session::set_disabled(&w.ctx(), &w.store, &mut w.draws(), jane.id, false).await;
        attempt(&w, enabled).await.unwrap();
        assert_eq!(code(enter(&w, &w.ctx(), &made.secret).await), Some(Code::Unauthenticated));

        let joe = Person::join(&w, 2, "joe").await;
        let made = make(&w, &joe, READ).await.unwrap();
        let out = session::logout_everywhere(&w.ctx(), &w.store, &mut w.draws(), &joe.who(&w).await.unwrap()).await;
        attempt(&w, out).await.unwrap();
        assert_eq!(code(enter(&w, &w.ctx(), &made.secret).await), Some(Code::Unauthenticated));
    });
}

#[test]
fn a_policy_that_needs_a_key_refuses_secrets() {
    block_on(async {
        let mut w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let made = make(&w, &jane, READ).await.unwrap();
        w.config = w.config.clone().with_policy(Policy { key_bound: true, ..Policy::default() });
        assert_eq!(code(enter(&w, &w.ctx(), &made.secret).await), Some(Code::Unauthenticated));
        assert_eq!(code(make(&w, &jane, READ).await), Some(Code::Forbidden));
    });
}
