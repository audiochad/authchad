#![allow(clippy::unwrap_used)]

use auth_chad_api_key::{self as own, ApiKeys, Created, Request, Rotated, rotate_key_action, tenant as keys};
use auth_chad_core::proof::PasswordProof;
use auth_chad_core::row::Field as _;
use auth_chad_core::rows::Event;
use auth_chad_core::{ActionProof, Authenticated, Code, Error, KeyId, Limits, Reader as _, Row as _, Tenant};
use auth_chad_flow_tests::*;
use auth_chad_session as session;
use auth_chad_tenant as tenant;

const DAY: u64 = 24 * 3600;
const READ: Request<'static> = Request { name: "sync", scopes: &["read"], lifetime: 10 * DAY };
const ROTATOR: Request<'static> = Request { name: "rotator", scopes: &["rotate"], lifetime: 10 * DAY };

fn offered() -> ApiKeys {
    ApiKeys::new("test_", &["read", "write", "rotate"]).unwrap().with_rotation("rotate").unwrap()
}

async fn make(w: &World, by: &Person, request: Request<'_>) -> Created {
    let fresh = by.anew(w).await;
    done(w, own::create(&w.ctx(), &w.store, &mut w.draws(), &offered(), fresh, request).await.unwrap()).await
}

async fn enter(w: &World, secret: &str) -> Result<Authenticated, Error> {
    attempt(w, own::authenticate(&w.ctx(), &w.store, &mut w.draws(), &offered(), secret).await).await
}

async fn rotate(w: &World, by: &Person, id: KeyId, overlap: u64) -> Result<Rotated, Error> {
    let fresh = by.anew(w).await;
    attempt(w, own::rotate(&w.ctx(), &w.store, &mut w.draws(), &offered(), fresh, id, overlap).await).await
}

async fn by_key(w: &World, secret: &str, id: KeyId, overlap: u64) -> Result<Rotated, Error> {
    let who = enter(w, secret).await?;
    attempt(w, own::rotate_by_key(&w.ctx(), &w.store, &mut w.draws(), &offered(), &who, id, overlap).await).await
}

#[test]
fn a_rotation_keeps_the_key_and_its_end() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let made = make(&w, &jane, READ).await;
        w.clock.advance(DAY);
        let next = rotate(&w, &jane, made.id, DAY).await.unwrap();
        assert_eq!((next.id, next.expires), (made.id, made.expires));
        assert_eq!(next.overlap_until, Some(w.ctx().now.plus(DAY)));
        assert_ne!(next.secret, made.secret);
        for secret in [&made.secret, &next.secret] {
            assert_eq!(enter(&w, secret).await.unwrap().scopes(), ["read"], "both work");
        }
        let rows = w.store.find_by::<auth_chad_core::rows::ApiKey>("id", made.id.store()).await.unwrap();
        assert_eq!(rows.iter().filter(|k| k.row.replaced.is_none()).count(), 1);
        w.clock.advance(DAY);
        assert_eq!(code(enter(&w, &made.secret).await), Some(Code::Unauthenticated), "the overlap is over");
        assert!(enter(&w, &next.secret).await.is_ok());
        w.clock.advance(8 * DAY);
        assert_eq!(code(enter(&w, &next.secret).await), Some(Code::Unauthenticated), "the end did not move");
        assert_eq!(code(rotate(&w, &jane, made.id, 0).await), Some(Code::NotFound), "an ended key stays ended");
    });
}

#[test]
fn an_overlap_only_shortens_and_zero_ends_every_older_secret() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let one = make(&w, &jane, READ).await;
        let two = rotate(&w, &jane, one.id, DAY).await.unwrap();
        // The answer with `three` was lost: another rotation leaves the program with `one` alone.
        let three = rotate(&w, &jane, one.id, 5 * DAY).await.unwrap();
        w.clock.advance(DAY - 1);
        for secret in [&one.secret, &two.secret, &three.secret] {
            assert!(enter(&w, secret).await.is_ok());
        }
        w.clock.advance(1);
        assert_eq!(code(enter(&w, &one.secret).await), Some(Code::Unauthenticated), "a longer overlap extends nothing");
        assert!(enter(&w, &two.secret).await.is_ok());
        let four = rotate(&w, &jane, one.id, 0).await.unwrap();
        assert_eq!(four.overlap_until, None);
        for secret in [&one.secret, &two.secret, &three.secret] {
            assert_eq!(code(enter(&w, secret).await), Some(Code::Unauthenticated));
        }
        assert!(enter(&w, &four.secret).await.is_ok());
        assert_eq!(w.store.count("api_keys"), 1);
        let long = rotate(&w, &jane, one.id, Limits::PROFILE.key_overlap).await.unwrap();
        assert_eq!(long.overlap_until, Some(one.expires), "never after the end of the key");
        let longer = rotate(&w, &jane, one.id, Limits::PROFILE.key_overlap + 1).await;
        assert_eq!(code(longer), Some(Code::InvalidRequest));
    });
}

#[test]
fn a_revocation_ends_every_secret_and_beats_a_rotation() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let one = make(&w, &jane, READ).await;
        let two = rotate(&w, &jane, one.id, DAY).await.unwrap();
        let fresh = jane.anew(&w).await;
        let (ctx, mut draws, offer) = (w.ctx(), w.draws(), offered());
        let late = own::rotate(&ctx, &w.store, &mut draws, &offer, fresh, one.id, DAY).await;
        let twin = own::rotate(&ctx, &w.store, &mut draws, &offer, fresh, one.id, DAY).await;
        let three = attempt(&w, twin).await.unwrap();
        assert_eq!(code(attempt(&w, late).await), Some(Code::Conflict), "one of two rotations wins");
        let late = own::rotate(&ctx, &w.store, &mut draws, &offer, fresh, one.id, DAY).await;
        let who = jane.who(&w).await.unwrap();
        let early = own::revoke(&ctx, &w.store, &mut draws, &who, one.id).await;
        let four = rotate(&w, &jane, one.id, DAY).await.unwrap();
        attempt(&w, early).await.expect("a rotation does not stop it");
        assert_eq!(code(enter(&w, &four.secret).await), Some(Code::Unauthenticated));
        assert_eq!(code(attempt(&w, late).await), Some(Code::Conflict));
        assert_eq!(w.store.count("api_keys"), 0);
        for secret in [&one.secret, &two.secret, &three.secret] {
            assert_eq!(code(enter(&w, secret).await), Some(Code::Unauthenticated));
        }
    });
}

#[test]
fn a_key_never_rotates_itself() {
    block_on(async {
        let w = World::default();
        let (jane, john) = (Person::join(&w, 1, "jane").await, Person::join(&w, 2, "john").await);
        let (rotator, plain, his) =
            (make(&w, &jane, ROTATOR).await, make(&w, &jane, READ).await, make(&w, &john, READ).await);
        let refused = Some(Code::Forbidden);
        assert_eq!(code(by_key(&w, &rotator.secret, rotator.id, DAY).await), refused);
        assert_eq!(code(by_key(&w, &plain.secret, rotator.id, DAY).await), refused, "without the scope");
        assert_eq!(code(by_key(&w, &rotator.secret, his.id, DAY).await), Some(Code::NotFound), "of another person");
        let next = by_key(&w, &rotator.secret, plain.id, 0).await.unwrap();
        assert_eq!((next.id, next.expires), (plain.id, plain.expires));
        assert_eq!(code(enter(&w, &plain.secret).await), Some(Code::Unauthenticated));

        let after = rotate(&w, &jane, rotator.id, DAY).await.unwrap();
        for secret in [&rotator.secret, &after.secret] {
            assert_eq!(code(by_key(&w, secret, rotator.id, DAY).await), refused, "nor through its other secret");
        }
        assert_eq!(code(by_key(&w, &rotator.secret, plain.id, DAY).await), refused, "a replaced secret rotates no key");
        let off = ApiKeys::new("test_", &["read", "write", "rotate"]).unwrap();
        let who = enter(&w, &after.secret).await.unwrap();
        let without = own::rotate_by_key(&w.ctx(), &w.store, &mut w.draws(), &off, &who, plain.id, DAY).await;
        assert_eq!(code(without), refused, "off by default");
        let person = jane.who(&w).await.unwrap();
        let without = own::rotate_by_key(&w.ctx(), &w.store, &mut w.draws(), &offered(), &person, plain.id, DAY).await;
        assert_eq!(code(without), refused, "a session is no key");

        let who = enter(&w, &after.secret).await.unwrap();
        let late = own::rotate_by_key(&w.ctx(), &w.store, &mut w.draws(), &offered(), &who, plain.id, DAY).await;
        let me = jane.who(&w).await.unwrap();
        attempt(&w, own::revoke(&w.ctx(), &w.store, &mut w.draws(), &me, rotator.id).await).await.unwrap();
        assert_eq!(code(attempt(&w, late).await), Some(Code::Conflict), "a revoked rotator gets nothing");
        assert!(ApiKeys::new("test_", &["read"]).unwrap().with_rotation("rotate").is_err(), "an offered scope only");
    });
}

#[test]
fn only_a_person_moves_the_end() {
    block_on(async {
        let w = World::default();
        let (jane, john) = (Person::join(&w, 1, "jane").await, Person::join(&w, 2, "john").await);
        let made = make(&w, &jane, READ).await;
        let old = rotate(&w, &jane, made.id, DAY).await.unwrap();
        w.clock.advance(DAY / 2);
        let renew = async |by: &Person, lifetime| {
            let fresh = by.anew(&w).await;
            attempt(&w, own::renew(&w.ctx(), &w.store, &mut w.draws(), fresh, made.id, lifetime).await).await
        };
        for lifetime in [0, Limits::PROFILE.api_key + 1, u64::MAX] {
            assert_eq!(code(renew(&jane, lifetime).await), Some(Code::InvalidRequest));
        }
        assert_eq!(code(renew(&john, DAY).await), Some(Code::NotFound));
        let renewed = renew(&jane, 90 * DAY).await.unwrap();
        assert_eq!((renewed.id, renewed.expires), (made.id, w.ctx().now.plus(90 * DAY)));
        w.clock.advance(DAY / 2);
        assert_eq!(code(enter(&w, &made.secret).await), Some(Code::Unauthenticated), "a replaced secret keeps its end");
        w.clock.advance(80 * DAY);
        assert!(enter(&w, &old.secret).await.is_ok());
        w.clock.advance(10 * DAY);
        assert_eq!(code(renew(&jane, DAY).await), Some(Code::NotFound), "after the end it is too late");

        let one = make(&w, &jane, READ).await;
        let two = rotate(&w, &jane, one.id, 9 * DAY).await.unwrap();
        let fresh = jane.anew(&w).await;
        let sooner = own::renew(&w.ctx(), &w.store, &mut w.draws(), fresh, one.id, 60).await;
        attempt(&w, sooner).await.unwrap();
        w.clock.advance(60);
        for secret in [&one.secret, &two.secret] {
            assert_eq!(
                code(enter(&w, secret).await),
                Some(Code::Unauthenticated),
                "an earlier end is for every secret"
            );
        }
    });
}

#[test]
fn a_proof_confirms_one_change_of_one_key() {
    block_on(async {
        let mut w = World::default();
        let settings = auth_chad_core::PasswordSignIn { approve_access: true, ..Default::default() };
        w.config = w.config.clone().with_password_sign_in(settings);
        let jane = Person::join(&w, 1, "jane").await;
        let (one, two) = (make(&w, &jane, READ).await, make(&w, &jane, READ).await);
        let session = jane.who(&w).await.unwrap().session().unwrap();
        for wrong in [
            rotate_key_action(two.id, DAY),
            rotate_key_action(one.id, DAY + 1),
            own::renew_key_action(one.id, DAY),
            own::action(&READ),
        ] {
            let proof = PasswordProof::assert(jane.id, session, &wrong);
            let proof = ActionProof::from(&proof);
            let made = own::rotate::<900>(&w.ctx(), &w.store, &mut w.draws(), &offered(), proof, one.id, DAY).await;
            assert_eq!(code(made), Some(Code::StepUp), "{wrong}");
        }
        let proof = PasswordProof::assert(jane.id, session, &rotate_key_action(one.id, DAY));
        let renewed =
            own::renew::<900>(&w.ctx(), &w.store, &mut w.draws(), ActionProof::from(&proof), one.id, DAY).await;
        assert_eq!(code(renewed), Some(Code::StepUp), "a rotation approves no new end");
    });
}

#[test]
fn keys_that_end_soon_are_found_once_each() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let week = make(&w, &jane, Request { lifetime: 7 * DAY, ..READ }).await;
        let day = make(&w, &jane, Request { lifetime: DAY, ..READ }).await;
        make(&w, &jane, Request { lifetime: 8 * DAY, ..READ }).await;
        rotate(&w, &jane, week.id, DAY).await.unwrap();
        let ids = async |within| -> Vec<KeyId> {
            own::ending(&w.ctx(), &w.store, within).await.unwrap().iter().map(|k| k.id).collect()
        };
        assert_eq!(ids(7 * DAY).await, [day.id, week.id], "the first end first, and no replaced secret");
        w.clock.advance(DAY);
        assert_eq!(ids(6 * DAY).await, [week.id], "an ended key does not end soon");
        assert_eq!(ids(0).await.len(), 0);
    });
}

#[test]
fn keys_of_a_tenant_change_in_the_same_way() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let team = async |name| -> Tenant {
            done(&w, tenant::create(&w.ctx(), &w.store, &mut w.draws(), name, Some(jane.id)).await.unwrap()).await.id
        };
        let (acme, other) = (team("acme").await, team("other").await);
        let make = async |t, request| {
            let fresh = jane.anew(&w).await;
            let made = keys::create(&w.ctx(), &w.store, &mut w.draws(), &offered(), fresh, t, request).await;
            attempt(&w, made).await.unwrap()
        };
        let enter = async |secret: &str| {
            attempt(&w, keys::authenticate(&w.ctx(), &w.store, &mut w.draws(), &offered(), secret).await).await
        };
        let (rotator, sync, theirs) = (make(acme, ROTATOR).await, make(acme, READ).await, make(other, READ).await);
        let who = enter(&rotator.secret).await.unwrap();
        let by_key = async |id| {
            let made = keys::rotate_by_key(&w.ctx(), &w.store, &mut w.draws(), &offered(), &who, id, 60).await;
            attempt(&w, made).await
        };
        assert_eq!(code(by_key(rotator.id).await), Some(Code::Forbidden));
        assert_eq!(code(by_key(theirs.id).await), Some(Code::NotFound));
        let two = by_key(sync.id).await.unwrap();
        // The next key deletes ended secrets, never the key that still works.
        w.clock.advance(60);
        make(acme, READ).await;
        assert_eq!(code(enter(&sync.secret).await), Some(Code::Unauthenticated));
        assert!(enter(&two.secret).await.is_ok());
        assert_eq!(keys::list(&w.ctx(), &w.store, acme).await.unwrap().iter().filter(|k| k.id == sync.id).count(), 1);

        let fresh = jane.anew(&w).await;
        let wrong = keys::rotate(&w.ctx(), &w.store, &mut w.draws(), &offered(), fresh, other, sync.id, 60).await;
        assert_eq!(code(wrong), Some(Code::NotFound));
        let year = keys::renew(&w.ctx(), &w.store, &mut w.draws(), fresh, acme, sync.id, 366 * DAY).await;
        assert_eq!(attempt(&w, year).await.unwrap().expires, w.ctx().now.plus(366 * DAY));
        let more = keys::renew(&w.ctx(), &w.store, &mut w.draws(), fresh, acme, sync.id, 366 * DAY + 1).await;
        assert_eq!(code(more), Some(Code::InvalidRequest));
        assert_eq!(keys::ending(&w.ctx(), &w.store, 366 * DAY).await.unwrap().last().unwrap().id, sync.id);

        let late = keys::rotate(&w.ctx(), &w.store, &mut w.draws(), &offered(), fresh, acme, sync.id, 60).await;
        attempt(&w, tenant::remove(&w.ctx(), &w.store, &mut w.draws(), None, acme).await).await.unwrap();
        assert!(attempt(&w, late).await.is_err(), "a rotation while the tenant goes");
        let events = w.store.find_by::<Event>("user", auth_chad_core::Value::Null).await.unwrap();
        assert!(events.iter().any(|e| e.row.action == "tenant_key_rotate_by_key" && e.row.tenant == acme));
        assert_eq!(Event::TABLE.name, "events");
    });
}

#[test]
fn a_logout_everywhere_ends_a_rotated_key() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let (rotator, key) = (make(&w, &jane, ROTATOR).await, make(&w, &jane, READ).await);
        let who = enter(&w, &rotator.secret).await.unwrap();
        let late = own::rotate_by_key(&w.ctx(), &w.store, &mut w.draws(), &offered(), &who, key.id, DAY).await;
        let me = jane.who(&w).await.unwrap();
        attempt(&w, session::logout_everywhere(&w.ctx(), &w.store, &mut w.draws(), &me).await).await.unwrap();
        assert!(attempt(&w, late).await.is_err());
        assert_eq!(w.store.count("api_keys"), 0);
    });
}
