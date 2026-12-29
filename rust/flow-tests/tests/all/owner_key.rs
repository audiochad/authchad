#![allow(clippy::unwrap_used)]

use auth_chad_api_key::owner::{self as keys, Add, OwnerKeys};
use auth_chad_api_key::{ApiKeys, Created, Request};
use auth_chad_core::policy::Policy;
use auth_chad_core::rows::Event;
use auth_chad_core::store::settle;
use auth_chad_core::{
    Authenticated, Binding, Code, CommitError, Error, KeyId, Level, OwnerId, Reader as _, Store as _, Subject, Tenant,
    UnixTime, token_hash,
};
use auth_chad_flow_tests::*;

const DAY: u64 = 24 * 3600;
const READ: Request<'static> = Request { name: "sync", scopes: &["read"], lifetime: DAY };
const ROTATOR: Request<'static> = Request { name: "rotator", scopes: &["read", "rotate"], lifetime: DAY };

fn offered() -> OwnerKeys {
    let labels = [("live", "shop_live_"), ("test", "shop_test_")];
    OwnerKeys::new(&labels, &["read", "write", "rotate"]).unwrap().with_rotation("rotate").unwrap()
}

fn account(id: &str) -> OwnerId {
    OwnerId::parse(id).unwrap()
}

async fn make(w: &World, by: &Person, owner: &str, label: &str, request: Request<'_>) -> Result<Created, Error> {
    let (fresh, owner) = (by.anew(w).await, account(owner));
    let made = keys::create(&w.ctx(), &w.store, &mut w.draws(), &offered(), fresh, owner, label, request).await;
    attempt(w, made).await
}

async fn enter(w: &World, secret: &str) -> Result<Authenticated, Error> {
    attempt(w, keys::authenticate(&w.ctx(), &w.store, &mut w.draws(), &offered(), secret).await).await
}

fn new(hash: [u8; 32], expires: UnixTime) -> Add<'static> {
    Add { hash, owner: account("acct_1"), label: "live", name: "cli", scopes: &["read"], created_by: None, expires }
}

async fn add(w: &World, new: Add<'_>) -> Result<KeyId, Error> {
    attempt(w, keys::add(&w.ctx(), &w.store, &mut w.draws(), &offered(), new).await).await
}

#[test]
fn a_key_says_whose_it_is_and_is_no_person() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let made = make(&w, &jane, "acct_1", "test", READ).await.unwrap();
        assert!(made.secret.starts_with("shop_test_"));
        let who = enter(&w, &made.secret).await.unwrap();
        assert_eq!((who.subject(), who.tenant()), (Subject::Owner(account("acct_1")), Tenant::ROOT));
        assert_eq!((who.level(), who.binding()), (&Level::ApiKey(made.id), Binding::Bearer));
        let note = who.key_note().unwrap();
        assert_eq!((note.label.as_str(), note.created_by), ("test", Some(jane.id)));
        assert_eq!((who.has_scope("read"), who.has_scope("write"), who.is_first_party()), (true, false, false));
        let refused = Some(Code::Forbidden);
        assert_eq!((code(who.user()), code(who.in_person())), (refused, refused));
        assert_eq!(code(who.fresh::<900>(w.ctx().now)), refused);
        let (ctx, mut draws, offer) = (w.ctx_in(Tenant([7; 16])), w.draws(), offered());
        let inside = keys::authenticate(&ctx, &w.store, &mut draws, &offer, &made.secret);
        assert_eq!(code(inside.await), Some(Code::Unauthenticated), "not inside a tenant");
    });
}

#[test]
fn the_offer_has_one_prefix_for_each_label() {
    let ok = |labels: &[(&str, &str)]| OwnerKeys::new(labels, &["read"]).is_ok();
    assert!(ok(&[("live", "a_")]) && ok(&[("live", "a_live_"), ("test", "a_test_")]));
    let bad: [&[(&str, &str)]; 5] =
        [&[], &[("live", "a_"), ("test", "a_")], &[("live", "a_"), ("live", "b_")], &[("", "a_")], &[("Live", "a_")]];
    for labels in bad {
        assert!(!ok(labels), "{labels:?}");
    }
    assert!(offered().same_prefix(&ApiKeys::new("shop_test_", &["x"]).unwrap()));
    assert_eq!(offered().labels().collect::<Vec<_>>(), ["live", "test"]);
    for bad in ["", "a b", "a\n", "é", &"x".repeat(65)] {
        assert_eq!(OwnerId::parse(bad), None, "{bad:?}");
    }
    let long = "x".repeat(64);
    assert_eq!(account(&long).as_str(), long);
}

#[test]
fn every_key_has_an_end_and_an_offered_label() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        for lifetime in [0, 366 * DAY + 1, u64::MAX] {
            let made = make(&w, &jane, "acct_1", "live", Request { lifetime, ..READ }).await;
            assert_eq!(code(made), Some(Code::InvalidRequest));
        }
        assert_eq!(code(make(&w, &jane, "acct_1", "beta", READ).await), Some(Code::InvalidRequest));
        let admin = Request { scopes: &["admin"], ..READ };
        assert_eq!(code(make(&w, &jane, "acct_1", "live", admin).await), Some(Code::InvalidScope));
        let now = w.ctx().now;
        for expires in [UnixTime(0), now, now.plus(366 * DAY + 1), UnixTime(u64::MAX)] {
            assert_eq!(code(add(&w, new([1; 32], expires)).await), Some(Code::InvalidRequest), "{expires:?}");
        }
        assert!(add(&w, new([1; 32], now.plus(366 * DAY))).await.is_ok());
    });
}

#[test]
fn the_application_adds_a_key_by_its_hash_in_steps() {
    block_on(async {
        let w = World::default();
        let drawn = offered().draw("live", &mut w.draws()).unwrap();
        assert_eq!(drawn.hash, token_hash(&drawn.secret));
        assert!(!format!("{drawn:?}").contains("shop"));
        assert_eq!(code(enter(&w, &drawn.secret).await), Some(Code::Unauthenticated), "drawn, not added");
        let end = w.ctx().now.plus(DAY);
        let id = add(&w, new(drawn.hash, end)).await.unwrap();
        let who = enter(&w, &drawn.secret).await.unwrap();
        assert_eq!((who.level(), who.key_note().unwrap().created_by), (&Level::ApiKey(id), None));
        let again = keys::add(&w.ctx(), &w.store, &mut w.draws(), &offered(), new(drawn.hash, end)).await.unwrap();
        assert_eq!(w.store.commit(again.writes).await, Err(CommitError::Duplicate("owner_api_keys")));
        let test = offered().draw("test", &mut w.draws()).unwrap();
        add(&w, new(test.hash, end)).await.unwrap();
        assert_eq!(code(enter(&w, &test.secret).await), Some(Code::Unauthenticated), "a test secret as a live key");
    });
}

#[test]
fn a_key_rotates_only_its_owner_and_its_label() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let by = make(&w, &jane, "acct_1", "test", ROTATOR).await.unwrap();
        let same = make(&w, &jane, "acct_1", "test", READ).await.unwrap();
        let live = make(&w, &jane, "acct_1", "live", READ).await.unwrap();
        let other = make(&w, &jane, "acct_2", "test", READ).await.unwrap();
        let who = enter(&w, &by.secret).await.unwrap();
        let rotate = async |id| {
            attempt(&w, keys::rotate_by_key(&w.ctx(), &w.store, &mut w.draws(), &offered(), &who, id, 60).await).await
        };
        assert_eq!(code(rotate(by.id).await), Some(Code::Forbidden), "itself");
        assert_eq!(code(rotate(live.id).await), Some(Code::NotFound), "another label");
        assert_eq!(code(rotate(other.id).await), Some(Code::NotFound), "another owner");
        let next = rotate(same.id).await.unwrap();
        assert!(next.secret.starts_with("shop_test_"));
        let after = enter(&w, &next.secret).await.unwrap();
        assert_eq!(after.key_note(), who.key_note(), "the label and the maker stay");
        let events = w.store.find_by::<Event>("user", auth_chad_core::Value::Null).await.unwrap();
        let logged = events.iter().find(|e| e.row.action == "owner_key_rotate_by_key").unwrap();
        assert_eq!(logged.row.target, Some(same.id.to_string()));
    });
}

#[test]
fn a_person_rotates_and_renews_and_the_maker_stays() {
    block_on(async {
        let w = World::default();
        let (jane, john) = (Person::join(&w, 1, "jane").await, Person::join(&w, 2, "john").await);
        let made = make(&w, &jane, "acct_1", "live", READ).await.unwrap();
        let (fresh, own, wrong) = (john.anew(&w).await, account("acct_1"), account("acct_2"));
        let (ctx, mut draws, offer) = (w.ctx(), w.draws(), offered());
        let refused = keys::rotate(&ctx, &w.store, &mut draws, &offer, fresh, wrong, made.id, 0).await;
        assert_eq!(code(refused), Some(Code::NotFound));
        let refused = keys::renew(&ctx, &w.store, &mut draws, fresh, wrong, made.id, DAY).await;
        assert_eq!(code(refused), Some(Code::NotFound));
        let next = keys::rotate(&ctx, &w.store, &mut draws, &offer, fresh, own, made.id, 0).await;
        let next = attempt(&w, next).await.unwrap();
        assert!(next.secret.starts_with("shop_live_"));
        let more = keys::renew(&ctx, &w.store, &mut draws, fresh, own, made.id, 366 * DAY).await;
        assert_eq!(attempt(&w, more).await.unwrap().expires, ctx.now.plus(366 * DAY));
        w.clock.advance(300 * DAY);
        let who = enter(&w, &next.secret).await.unwrap();
        assert_eq!(who.key_note().unwrap().created_by, Some(jane.id));
        let soon = keys::ending(&w.ctx(), &w.store, 66 * DAY).await.unwrap();
        assert_eq!(soon.iter().map(|k| k.id).collect::<Vec<_>>(), [made.id]);
    });
}

#[test]
fn keys_end_one_by_one_or_with_their_owner() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let made = [
            make(&w, &jane, "acct_1", "live", READ).await.unwrap(),
            make(&w, &jane, "acct_1", "test", READ).await.unwrap(),
            make(&w, &jane, "acct_2", "live", READ).await.unwrap(),
        ];
        let (own, by) = (account("acct_1"), Some(jane.id));
        let wrong = keys::revoke(&w.ctx(), &w.store, &mut w.draws(), by, account("acct_2"), made[0].id).await;
        assert_eq!(code(wrong), Some(Code::NotFound));
        let one = keys::revoke(&w.ctx(), &w.store, &mut w.draws(), by, own, made[0].id).await.unwrap();
        settle(&w.store, one).await.unwrap();
        assert_eq!(keys::list(&w.ctx(), &w.store, own).await.unwrap().len(), 1);
        w.store.commit(keys::end_all(&w.ctx(), &mut w.draws(), None, own)).await.unwrap();
        assert_eq!(keys::list(&w.ctx(), &w.store, own).await.unwrap().len(), 0);
        assert!(enter(&w, &made[2].secret).await.is_ok(), "another owner");
        w.clock.advance(DAY);
        make(&w, &jane, "acct_2", "live", READ).await.unwrap();
        assert_eq!(w.store.count("owner_api_keys"), 1, "the next key deletes the ended ones");
    });
}

#[test]
fn a_policy_that_needs_a_key_refuses_every_step() {
    block_on(async {
        let mut w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let made = make(&w, &jane, "acct_1", "live", READ).await.unwrap();
        w.config = w.config.clone().with_policy(Policy { key_bound: true, ..Policy::default() });
        assert_eq!(code(enter(&w, &made.secret).await), Some(Code::Unauthenticated));
        assert_eq!(code(make(&w, &jane, "acct_1", "live", READ).await), Some(Code::Forbidden));
        assert_eq!(code(add(&w, new([1; 32], w.ctx().now.plus(DAY))).await), Some(Code::Forbidden));
        let (fresh, own) = (jane.anew(&w).await, account("acct_1"));
        let more = keys::renew(&w.ctx(), &w.store, &mut w.draws(), fresh, own, made.id, DAY).await;
        assert_eq!(code(more), Some(Code::Forbidden));
    });
}
