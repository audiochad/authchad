#![allow(clippy::unwrap_used)]

use auth_chad_core::policy::Policy;
use auth_chad_core::row::{Field, Row as _};
use auth_chad_core::rows::{Event, ExternalIdentity, Password, Session, Totp as TotpRow, Used, User};
use auth_chad_core::{Code, Error, Reader as _, Store as _, Tenant, Totp, UnixTime, UserId, Write};
use auth_chad_flow_tests::*;
use auth_chad_import::{CheckedPerson, Imported, OldIdentity, OldTotp, person};
use auth_chad_totp::{STEP_SECS, base32, step};

use crate::password::{CFFI, CFFI_RIGHT, RIGHT, hasher, settings, sign_in};
use crate::provider_sign_in::{ALL, ONE, sign_in_at};
use crate::totp::{SECRET, first_as, now_code, second};

const ADDRESS: &str = "Jane.Doe@Example.com";
const KEY: &str = "jane.doe@example.com";
const AT_ONE: OldIdentity<'static> = OldIdentity { issuer: ONE.issuer, subject: "s1", email: Some(ADDRESS) };
const JANE: CheckedPerson<'static> = CheckedPerson {
    id: b"old-1",
    user: None,
    identifier: Some(ADDRESS),
    created: Some(UnixTime(5)),
    password: None,
    totp: None,
    identities: &[],
};

fn world() -> World {
    let mut w = World::default();
    let config = w.config.clone().with_carry_over().with_password_sign_in(settings()).with_totp(Totp::default());
    w.config = config.with_provider_sign_in(ONE.issuer, ALL);
    w.config.email_identity = true;
    w
}

async fn import(w: &World, old: CheckedPerson<'_>) -> Result<Imported, Error> {
    attempt(w, person(&w.ctx(), &w.store, &mut w.draws(), old).await).await
}

async fn new(w: &World, old: CheckedPerson<'_>) -> User {
    match import(w, old).await.unwrap() {
        Imported::Now(user) => user,
        Imported::Before => unreachable!("not imported before"),
    }
}

/// Refused with `expected`, and nothing is stored.
async fn refused(w: &World, old: CheckedPerson<'_>, expected: Code, why: &str) {
    let tables = [User::TABLE, Used::TABLE, Event::TABLE, ExternalIdentity::TABLE, Password::TABLE, TotpRow::TABLE];
    let count = || tables.map(|t| w.store.count(t.name));
    let before = count();
    assert_eq!(code(import(w, old).await), Some(expected), "{why}");
    assert_eq!(count(), before, "{why}");
}

#[test]
fn a_person_moves_in_with_every_part_and_each_one_signs_in() {
    block_on(async {
        let w = world();
        let secret = base32(SECRET);
        let last = step(w.ctx().now);
        let user = new(
            &w,
            CheckedPerson {
                password: Some(CFFI_RIGHT),
                totp: Some(OldTotp { base32: &secret, last_step: Some(last) }),
                identities: &[AT_ONE],
                ..JANE
            },
        )
        .await;
        assert_eq!((user.identifier.as_deref(), user.created), (Some(KEY), UnixTime(5)));
        assert_eq!(w.store.count(Session::TABLE.name), 0, "an import opens no session");
        let events = actions(&w.store, user.id).await;
        assert!(events.contains(&"account_import".into()) && events.contains(&"password_import".into()));

        let linked = w.store.find_by::<ExternalIdentity>("user", user.id.store()).await.unwrap().remove(0).row;
        assert_eq!((linked.checked, linked.email.as_deref()), (UnixTime(0), Some("Jane.Doe@example.com")));
        assert_eq!(sign_in_at(&w, ONE, "s1").await.unwrap().user.id, user.id);

        let h = hasher(&w).with_imports(&[CFFI]).unwrap();
        let state = first_as(&w, &h, KEY, RIGHT, 50).await.unwrap().expect("a code is needed");
        assert_eq!(second(&w, &state, &now_code(&w, SECRET), 50).await.err(), Some(Code::WrongTotp), "last step");
        w.clock.advance(STEP_SECS);
        assert_eq!(second(&w, &state, &now_code(&w, SECRET), 50).await.unwrap().user, user.id);
    });
}

#[test]
fn a_second_run_changes_nothing_whatever_happened_since() {
    block_on(async {
        let w = world();
        let old = CheckedPerson { password: Some(CFFI_RIGHT), identities: &[AT_ONE], ..JANE };
        let user = new(&w, old).await;
        let h = hasher(&w).with_imports(&[CFFI]).unwrap();
        assert!(sign_in(&w, &h, KEY, RIGHT, 41).await.unwrap().1, "rehashed");
        let hash = async || w.store.get::<Password>(&[user.id.store()]).await.unwrap().unwrap().row.hash;
        let rehashed = hash().await;
        let linked = w.store.find_by::<ExternalIdentity>("user", user.id.store()).await.unwrap().remove(0);
        w.store.commit(vec![linked.delete()]).await.unwrap();

        let made = person(&w.ctx(), &w.store, &mut w.draws(), old).await.unwrap();
        assert!(made.out == Imported::Before && made.writes.is_empty());
        assert_eq!(hash().await, rehashed, "it never takes back a rehash");
        assert_eq!(w.store.count(ExternalIdentity::TABLE.name), 0, "it never links again what the person removed");

        let account = w.store.get::<User>(&[user.id.store()]).await.unwrap().unwrap();
        w.store.commit(vec![account.delete()]).await.unwrap();
        assert_eq!(import(&w, old).await.unwrap(), Imported::Before, "it never brings back a deleted account");
    });
}

#[test]
fn an_account_that_exists_gets_no_new_way_in() {
    block_on(async {
        let w = world();
        let user = new(&w, CheckedPerson { identities: &[AT_ONE], ..JANE }).await;
        let other = CheckedPerson { id: b"old-2", identifier: Some("john@example.com"), ..JANE };
        let same = CheckedPerson { identifier: Some("JANE.DOE@example.com"), password: Some(CFFI_RIGHT), ..other };
        refused(&w, same, Code::Taken, "the address").await;
        refused(&w, CheckedPerson { identities: &[AT_ONE], ..other }, Code::Taken, "the identity").await;
        refused(&w, CheckedPerson { user: Some(user.id), ..other }, Code::Taken, "the ID").await;
        let own = UserId([8; 16]);
        assert_eq!(new(&w, CheckedPerson { user: Some(own), ..other }).await.id, own);
    });
}

#[test]
fn an_account_made_at_the_same_moment_wins() {
    block_on(async {
        let w = world();
        let rival = User {
            id: UserId([9; 16]),
            identifier: Some(KEY.into()),
            created: UnixTime(1),
            disabled: false,
            hold_until: None,
            recovered_at: None,
        };
        w.store.race(Write::insert(rival));
        let old = CheckedPerson { password: Some(CFFI_RIGHT), identities: &[AT_ONE], ..JANE };
        assert!(import(&w, old).await.is_err());
        assert_eq!((w.store.count(Password::TABLE.name), w.store.count(Used::TABLE.name)), (0, 0));
        refused(&w, old, Code::Taken, "decided again").await;
    });
}

#[test]
fn a_person_with_only_a_provider_needs_no_identifier() {
    block_on(async {
        let w = world();
        let user = new(&w, CheckedPerson { identifier: None, identities: &[AT_ONE], ..JANE }).await;
        assert_eq!(user.identifier, None);
        assert_eq!(sign_in_at(&w, ONE, "s1").await.unwrap().user.id, user.id);
    });
}

#[test]
fn a_part_that_is_not_right_refuses_the_whole_person() {
    block_on(async {
        let mut w = world();
        let secret = base32(SECRET);
        let totp = Some(OldTotp { base32: &secret, last_step: None });
        let future = Some(w.ctx().now.plus(1));
        let hash = Some(CFFI_RIGHT);
        let cases = [
            ("no name of the old account", CheckedPerson { id: b"", ..JANE }),
            ("no way in", CheckedPerson { identifier: None, ..JANE }),
            ("no address", CheckedPerson { identifier: Some("jane"), ..JANE }),
            ("made in the future", CheckedPerson { created: future, ..JANE }),
            ("the ID of nobody", CheckedPerson { user: Some(UserId([0; 16])), ..JANE }),
            ("another scheme", CheckedPerson { password: Some("$2b$12$notargon2"), ..JANE }),
            (
                "a password without an identifier",
                CheckedPerson { identifier: None, password: hash, identities: &[AT_ONE], ..JANE },
            ),
            ("TOTP without a password", CheckedPerson { totp, ..JANE }),
            (
                "a Unix time as the last step",
                CheckedPerson {
                    password: hash,
                    totp: Some(OldTotp { base32: &secret, last_step: Some(w.ctx().now.0) }),
                    ..JANE
                },
            ),
            (
                "a short secret",
                CheckedPerson { password: hash, totp: Some(OldTotp { base32: "MZXW6YTBOI", last_step: None }), ..JANE },
            ),
        ];
        for (why, old) in cases {
            refused(&w, old, Code::InvalidRequest, why).await;
        }
        let long = "1".repeat(256);
        let identities = [
            ("an unknown issuer", vec![OldIdentity { issuer: "https://three.example.org", ..AT_ONE }]),
            ("no subject", vec![OldIdentity { subject: "", ..AT_ONE }]),
            ("a subject with a space", vec![OldIdentity { subject: "s1 ", ..AT_ONE }]),
            ("a long subject", vec![OldIdentity { subject: &long, ..AT_ONE }]),
            ("no address of the identity", vec![OldIdentity { email: Some("jane"), ..AT_ONE }]),
            ("the same identity twice", vec![AT_ONE, OldIdentity { email: None, ..AT_ONE }]),
        ];
        for (why, list) in &identities {
            refused(&w, CheckedPerson { identities: list, ..JANE }, Code::InvalidRequest, why).await;
        }
        let there = person(&w.ctx_in(Tenant([3; 16])), &w.store, &mut w.draws(), JANE).await;
        assert_eq!(code(there), Some(Code::InvalidRequest), "a tenant");

        let on = w.config.clone();
        w.config.carry_over = false;
        refused(&w, JANE, Code::NotFound, "the carry-over is off").await;
        w.config = on;
        w.config.password_sign_in = None;
        refused(&w, CheckedPerson { password: hash, ..JANE }, Code::NotFound, "passwords are off").await;
    });
}

#[test]
fn a_company_login_moves_in_and_still_needs_a_login_there() {
    block_on(async {
        let mut w = World::default();
        w.config = w.config.clone().with_carry_over();
        w.config.policy = Policy { external: vec![ONE.issuer.into()], ..w.config.policy };
        let user = new(&w, CheckedPerson { identities: &[AT_ONE], ..JANE }).await;
        let linked = w.store.find_by::<ExternalIdentity>("user", user.id.store()).await.unwrap().remove(0);
        assert_eq!(linked.row.checked, UnixTime(0), "no login there counts yet");
    });
}

#[test]
fn debug_output_shows_no_secret_and_no_person() {
    let old = CheckedPerson {
        password: Some(CFFI_RIGHT),
        totp: Some(OldTotp { base32: "MZXW6YTBOI", last_step: None }),
        identities: &[AT_ONE],
        ..JANE
    };
    let made = User {
        id: UserId([9; 16]),
        identifier: Some("Jane".into()),
        created: UnixTime(1),
        disabled: false,
        hold_until: None,
        recovered_at: None,
    };
    assert!(!format!("{:?}", Imported::Now(made)).contains("Jane"));
    let text = format!("{old:?} {:?} {:?}", old.totp, old.identities);
    for hidden in ["argon2", "MZXW", "Jane", "\"s1\""] {
        assert!(!text.contains(hidden), "{hidden}");
    }
}
