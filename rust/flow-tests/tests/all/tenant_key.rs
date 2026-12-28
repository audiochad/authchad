#![allow(clippy::unwrap_used)]

use auth_chad_api_key::{ApiKeys, Created, Request, tenant as keys};
use auth_chad_core::policy::Policy;
use auth_chad_core::proof::PasswordProof;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Event, TenantKey};
use auth_chad_core::store::settle;
use auth_chad_core::{
    ActionProof, Authenticated, Binding, Code, Ctx, Error, Level, Reader as _, Store as _, Subject, Tenant,
};
use auth_chad_flow_tests::*;
use auth_chad_session as session;
use auth_chad_tenant as tenant;

const DAY: u64 = 24 * 3600;
const READ: Request<'static> = Request { name: "sync", scopes: &["read"], lifetime: DAY };

fn offered() -> ApiKeys {
    ApiKeys::new("team_", &["read", "write"]).unwrap()
}

async fn team(w: &World, owner: &Person, name: &str) -> Tenant {
    done(w, tenant::create(&w.ctx(), &w.store, &mut w.draws(), name, Some(owner.id)).await.unwrap()).await.id
}

async fn make(w: &World, by: &Person, t: Tenant, request: Request<'_>) -> Result<Created, Error> {
    let fresh = by.fresh(w).await;
    attempt(w, keys::create(&w.ctx(), &w.store, &mut w.draws(), &offered(), fresh, t, request).await).await
}

async fn enter(w: &World, ctx: &Ctx<'_>, secret: &str) -> Result<Authenticated, Error> {
    attempt(w, keys::authenticate(ctx, &w.store, &mut w.draws(), &offered(), secret).await).await
}

#[test]
fn a_key_acts_as_its_tenant_and_as_no_person() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let (acme, other) = (team(&w, &jane, "acme").await, team(&w, &jane, "other").await);
        let made = make(&w, &jane, acme, READ).await.unwrap();
        for ctx in [w.ctx(), w.ctx_in(acme)] {
            let who = enter(&w, &ctx, &made.secret).await.unwrap();
            assert_eq!((who.subject(), who.tenant()), (Subject::Tenant(acme), acme));
            assert_eq!((who.level(), who.binding()), (&Level::ApiKey(made.id), Binding::Bearer));
            assert_eq!((who.has_scope("read"), who.has_scope("write"), who.is_first_party()), (true, false, false));
            let refused = Some(Code::Forbidden);
            assert_eq!((code(who.user()), code(who.in_person())), (refused, refused));
            assert_eq!(code(who.fresh::<900>(w.ctx().now)), refused);
            assert_eq!(code(auth_chad_api_key::list(&w.store, &who).await), refused);
            let end = keys::revoke(&w.ctx(), &w.store, &mut w.draws(), &who, acme, made.id).await;
            assert_eq!(code(end), refused);
        }
        assert_eq!(code(enter(&w, &w.ctx_in(other), &made.secret).await), Some(Code::Unauthenticated));
        let as_person =
            auth_chad_api_key::authenticate(&w.ctx(), &w.store, &mut w.draws(), &offered(), &made.secret).await;
        assert_eq!(code(as_person), Some(Code::Unauthenticated), "the tables are apart");
    });
}

#[test]
fn a_key_lives_on_when_its_maker_leaves() {
    block_on(async {
        let w = World::default();
        let (jane, john) = (Person::join(&w, 1, "jane").await, Person::join(&w, 2, "john").await);
        let acme = team(&w, &jane, "acme").await;
        let made = make(&w, &jane, acme, READ).await.unwrap();
        let who = jane.who(&w).await.unwrap();
        attempt(&w, session::logout_everywhere(&w.ctx(), &w.store, &mut w.draws(), &who).await).await.unwrap();
        assert!(enter(&w, &w.ctx(), &made.secret).await.is_ok(), "log out everywhere");
        attempt(&w, tenant::end(&w.ctx_in(acme), &w.store, &mut w.draws(), Some(john.id), jane.id).await)
            .await
            .unwrap();
        attempt(&w, session::set_disabled(&w.ctx(), &w.store, &mut w.draws(), jane.id, true).await).await.unwrap();
        assert!(enter(&w, &w.ctx(), &made.secret).await.is_ok(), "the maker is gone");
        let rows = keys::list(&w.ctx(), &w.store, acme).await.unwrap();
        assert_eq!(rows.iter().map(|k| k.created_by).collect::<Vec<_>>(), [jane.id]);
    });
}

#[test]
fn a_key_ends_with_its_tenant() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let (acme, other) = (team(&w, &jane, "acme").await, team(&w, &jane, "other").await);
        let (made, stays) = (make(&w, &jane, acme, READ).await.unwrap(), make(&w, &jane, other, READ).await.unwrap());
        let fresh = jane.fresh(&w).await;
        let late = keys::create(&w.ctx(), &w.store, &mut w.draws(), &offered(), fresh, acme, READ).await;
        let left = w.store.get::<TenantKey>(&[auth_chad_core::token_hash(&made.secret).store()]).await.unwrap();
        attempt(&w, tenant::remove(&w.ctx(), &w.store, &mut w.draws(), None, acme).await).await.unwrap();
        assert_eq!(w.store.count("tenant_api_keys"), 1);
        assert!(attempt(&w, late).await.is_err(), "made at the same moment");
        assert_eq!(code(enter(&w, &w.ctx(), &made.secret).await), Some(Code::Unauthenticated));
        assert!(enter(&w, &w.ctx(), &stays.secret).await.is_ok());
        assert_eq!(code(make(&w, &jane, acme, READ).await), Some(Code::NotFound));
        assert_eq!(code(make(&w, &jane, Tenant::ROOT, READ).await), Some(Code::NotFound));
        w.store.commit(vec![auth_chad_core::Write::insert(left.unwrap().row)]).await.unwrap();
        assert_eq!(code(enter(&w, &w.ctx(), &made.secret).await), Some(Code::Unauthenticated), "a leftover row");
    });
}

#[test]
fn removing_a_tenant_works_without_the_table() {
    block_on(async {
        let w = World { store: auth_chad_testing::MemStore::without_features(), ..World::default() };
        let jane = Person::join(&w, 1, "jane").await;
        let acme = team(&w, &jane, "acme").await;
        let gone = tenant::remove(&w.ctx(), &w.store, &mut w.draws(), None, acme).await.unwrap();
        assert!(gone.writes.iter().all(|write| write.table().name != "tenant_api_keys"));
    });
}

#[test]
fn every_key_ends_and_the_next_one_cleans_up() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let acme = team(&w, &jane, "acme").await;
        for lifetime in [0, 366 * DAY + 1, u64::MAX] {
            assert_eq!(code(make(&w, &jane, acme, Request { lifetime, ..READ }).await), Some(Code::InvalidRequest));
        }
        for scopes in [&[][..], &["admin"], &["read", "admin"]] {
            assert_eq!(code(make(&w, &jane, acme, Request { scopes, ..READ }).await), Some(Code::InvalidScope));
        }
        let long = make(&w, &jane, acme, Request { lifetime: 366 * DAY, ..READ }).await.unwrap();
        let short = make(&w, &jane, acme, Request { lifetime: 60, ..READ }).await.unwrap();
        w.clock.advance(59);
        assert!(enter(&w, &w.ctx(), &short.secret).await.is_ok());
        w.clock.advance(1);
        assert_eq!(code(enter(&w, &w.ctx(), &short.secret).await), Some(Code::Unauthenticated));
        assert_eq!(
            (keys::list(&w.ctx(), &w.store, acme).await.unwrap().len(), w.store.count("tenant_api_keys")),
            (1, 2)
        );
        let next = make(&w, &jane, acme, READ).await.unwrap();
        assert_eq!(w.store.count("tenant_api_keys"), 2, "the expired row is gone");
        for secret in [&long.secret, &next.secret] {
            assert!(enter(&w, &w.ctx(), secret).await.is_ok(), "two keys work at once, for a change without a gap");
        }
    });
}

#[test]
fn a_proof_makes_only_the_key_of_its_tenant() {
    block_on(async {
        let mut w = World::default();
        let settings = auth_chad_core::PasswordSignIn { approve_access: true, ..Default::default() };
        w.config = w.config.clone().with_password_sign_in(settings);
        let jane = Person::join(&w, 1, "jane").await;
        let (acme, other) = (team(&w, &jane, "acme").await, team(&w, &jane, "other").await);
        let session = jane.who(&w).await.unwrap().session().unwrap();
        for wrong in [auth_chad_api_key::action(&READ), keys::action(other, &READ)] {
            let proof = PasswordProof::assert(jane.id, session, &wrong);
            let made = keys::create::<900>(
                &w.ctx(),
                &w.store,
                &mut w.draws(),
                &offered(),
                ActionProof::from(&proof),
                acme,
                READ,
            )
            .await;
            assert_eq!(code(made), Some(Code::StepUp), "{wrong}");
        }
        let proof = PasswordProof::assert(jane.id, session, &keys::action(acme, &READ));
        let person = auth_chad_api_key::create::<900>(
            &w.ctx(),
            &w.store,
            &mut w.draws(),
            &offered(),
            ActionProof::from(&proof),
            READ,
        )
        .await;
        assert_eq!(code(person), Some(Code::StepUp), "nor a key of the person");
    });
}

#[test]
fn a_policy_that_needs_a_key_refuses_secrets() {
    block_on(async {
        let mut w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let acme = team(&w, &jane, "acme").await;
        let made = make(&w, &jane, acme, READ).await.unwrap();
        w.config = w.config.clone().with_policy(Policy { key_bound: true, ..Policy::default() });
        assert_eq!(code(enter(&w, &w.ctx(), &made.secret).await), Some(Code::Unauthenticated));
        assert_eq!(code(make(&w, &jane, acme, READ).await), Some(Code::Forbidden));
    });
}

#[test]
fn the_log_has_the_tenant_and_who_did_it() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let (acme, other) = (team(&w, &jane, "acme").await, team(&w, &jane, "other").await);
        let made = make(&w, &jane, acme, READ).await.unwrap();
        let who = jane.who(&w).await.unwrap();
        let wrong = keys::revoke(&w.ctx(), &w.store, &mut w.draws(), &who, other, made.id).await;
        assert_eq!(code(wrong), Some(Code::NotFound), "a key of another tenant");
        let end = keys::revoke(&w.ctx(), &w.store, &mut w.draws(), &who, acme, made.id).await;
        let from = |ip| Ctx { ip: Some(ip), ..w.ctx() };
        for (ip, wrote) in [("192.0.2.1", true), ("192.0.2.1", false)] {
            let used = keys::authenticate(&from(ip), &w.store, &mut w.draws(), &offered(), &made.secret).await.unwrap();
            assert_eq!(!used.writes.is_empty(), wrote, "reads stay reads");
            settle(&w.store, used).await.unwrap();
        }
        let row = keys::list(&w.ctx(), &w.store, acme).await.unwrap().remove(0);
        assert_eq!((row.last_used, row.last_ip.as_deref()), (Some(w.ctx().now), Some("192.0.2.1")));
        attempt(&w, end).await.unwrap();
        assert_eq!(code(enter(&w, &w.ctx(), &made.secret).await), Some(Code::Unauthenticated));
        let by_jane = w.store.find_by::<Event>("user", Some(jane.id).store()).await.unwrap();
        let of_keys: Vec<_> = by_jane.iter().filter(|e| e.row.action.starts_with("tenant_key_")).collect();
        assert_eq!(of_keys.len(), 2);
        assert!(of_keys.iter().all(|e| e.row.tenant == acme && e.row.target == Some(made.id.to_string())));
    });
}
