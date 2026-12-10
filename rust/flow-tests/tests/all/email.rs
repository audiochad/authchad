#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::row::Field;
use auth_chad_core::rows::{Outbox as Entry, User};
use auth_chad_core::{Authenticated, Code, Error, Reader as _, Store as _, UserId};
use auth_chad_email::{
    ADDRESS_CODES_PER_DAY, CODE_MINUTES, CODES_PER_DAY, Checked, EMAIL_CHANGED, EMAIL_CODE, EMAIL_KNOWN, Outbox,
    WRONG_CODES_PER_DAY, change_finish, change_start,
};
use auth_chad_flow_tests::{Person, World, block_on, code};

const CLIENT: Option<&str> = Some("192.0.2.1");

/// The outbox entries, as (kind, to, data), oldest first.
async fn mails(w: &World) -> Vec<(String, String, String)> {
    let rows = w.store.find_by::<Entry>("attempts", 0u32.store()).await.unwrap();
    rows.into_iter().map(|r| (r.row.kind, r.row.to, r.row.data)).collect()
}

async fn last_code(w: &World) -> String {
    let all = mails(w).await;
    let (_, _, data) = all.iter().rev().find(|(k, _, _)| k == EMAIL_CODE).unwrap();
    data.split(' ').nth(1).unwrap().into()
}

fn other(code: &str) -> &'static str {
    if code == "000000" { "000001" } else { "000000" }
}

async fn identifier(w: &World, user: UserId) -> Option<String> {
    w.store.get::<User>(&[user.store()]).await.unwrap().unwrap().row.identifier
}

/// The passkey use of `who`, which signed up at the start of the test.
fn fresh(who: &Authenticated) -> auth_chad_core::Fresh<900> {
    who.fresh::<900>(auth_chad_testing::NOW).unwrap()
}

async fn start(w: &World, who: &Authenticated, client: Option<&str>, address: &str) -> Result<String, Error> {
    let made = change_start(&w.ctx(), &w.store, &mut w.draws(), &Outbox, fresh(who), client, address).await?;
    w.store.commit(made.writes).await.unwrap();
    Ok(made.out)
}

async fn finish(w: &World, p: &Person, state: &str, code: &str) -> Result<Checked<String>, Error> {
    let who = p.who(w).await.unwrap();
    let done = change_finish(&w.ctx(), &w.store, &mut w.draws(), &Outbox, fresh(&who), CLIENT, state, code).await?;
    w.store.commit(done.writes).await.unwrap();
    Ok(match done.out {
        Checked::Right(a) => Checked::Right(a.display),
        Checked::Wrong => Checked::Wrong,
    })
}

#[test]
fn a_mailed_code_proves_a_new_address_once() {
    block_on(async {
        let w = World::default();
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let bob = Person::join(&w, 2, "bob@example.com").await;
        let state = start(&w, &alice.who(&w).await.unwrap(), CLIENT, " Alice.New@Example.COM ").await.unwrap();
        let (kind, to, data) = mails(&w).await.pop().unwrap();
        assert_eq!((kind.as_str(), to.as_str()), (EMAIL_CODE, "Alice.New@example.com"));
        assert!(data.starts_with("identifier ") && data.ends_with(&format!(" {CODE_MINUTES}")));
        let right = last_code(&w).await;
        assert_eq!(finish(&w, &alice, &state, other(&right)).await, Ok(Checked::Wrong));
        assert_eq!(code(finish(&w, &alice, &state, &right).await), Some(Code::Ceremony), "a wrong code uses it up");
        assert_eq!(identifier(&w, alice.id).await.as_deref(), Some("alice@example.com"));

        let state = start(&w, &alice.who(&w).await.unwrap(), CLIENT, "Alice.New@Example.COM").await.unwrap();
        let right = last_code(&w).await;
        assert_eq!(code(finish(&w, &bob, &state, &right).await), Some(Code::Forbidden), "bound to the account");
        let done = finish(&w, &alice, &state, &format!(" {right} ")).await;
        assert_eq!(done, Ok(Checked::Right("Alice.New@example.com".into())));
        assert_eq!(identifier(&w, alice.id).await.as_deref(), Some("alice.new@example.com"));
        let notice = (EMAIL_CHANGED.into(), "alice@example.com".into(), "A\u{2026}@example.com".into());
        assert_eq!(mails(&w).await.pop(), Some(notice), "a notice to the old address, without a link");
        assert_eq!(code(finish(&w, &alice, &state, &right).await), Some(Code::Ceremony), "once");
        assert_eq!(code(finish(&w, &alice, &format!("{state}x"), &right).await), Some(Code::Ceremony));
        let actions = auth_chad_flow_tests::actions(&w.store, alice.id).await;
        assert!(actions.ends_with(&["email_code".into(), "email_change".into()]), "{actions:?}");
    });
}

#[test]
fn an_address_of_another_account_gets_the_same_answer_and_no_code() {
    block_on(async {
        let w = World::default();
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let bob = Person::join(&w, 2, "bob@example.com").await;
        let taken = start(&w, &bob.who(&w).await.unwrap(), CLIENT, "ALICE@example.com").await.unwrap();
        let fresh = start(&w, &bob.who(&w).await.unwrap(), CLIENT, "carol@example.com").await.unwrap();
        assert_eq!(taken.len(), fresh.len() + "ALICE".len() - "carol".len(), "the same state, for another address");
        let all = mails(&w).await;
        assert!(all.contains(&(EMAIL_KNOWN.into(), "ALICE@example.com".into(), "identifier".into())));
        assert_eq!(finish(&w, &bob, &taken, "123456").await, Ok(Checked::Wrong), "no code is right");
        assert_eq!(identifier(&w, alice.id).await.as_deref(), Some("alice@example.com"));
    });
}

#[test]
fn a_code_expires_and_only_ascii_addresses_work() {
    block_on(async {
        let w = World::default();
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let state = start(&w, &alice.who(&w).await.unwrap(), CLIENT, "a1@example.com").await.unwrap();
        let right = last_code(&w).await;
        w.clock.advance(CODE_MINUTES * 60);
        assert_eq!(code(finish(&w, &alice, &state, &right).await), Some(Code::Ceremony), "expired");
        for bad in ["nope", "\u{212A}im@example.com", "j\u{e4}ne@example.com", "jane@b\u{fc}cher.example"] {
            assert_eq!(
                code(start(&w, &alice.who(&w).await.unwrap(), CLIENT, bad).await),
                Some(Code::InvalidRequest),
                "{bad}"
            );
        }
    });
}

#[test]
fn codes_are_limited_per_minute_and_per_day_for_an_account() {
    block_on(async {
        let w = World::default();
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let bob = Person::join(&w, 2, "bob@example.com").await;
        let (alice, bob) = (alice.who(&w).await.unwrap(), bob.who(&w).await.unwrap());
        start(&w, &alice, CLIENT, "a1@example.com").await.unwrap();
        start(&w, &alice, CLIENT, "a2@example.com").await.unwrap();
        assert_eq!(code(start(&w, &alice, CLIENT, "a3@example.com").await), Some(Code::RateLimited));
        w.clock.advance(60);
        for n in 3..=CODES_PER_DAY {
            start(&w, &alice, CLIENT, &format!("a{n}@example.com")).await.unwrap();
            w.clock.advance(60);
        }
        assert_eq!(code(start(&w, &alice, CLIENT, "more@example.com").await), Some(Code::TooManyCodes));
        start(&w, &bob, CLIENT, "more@example.com").await.unwrap();
        w.clock.advance(24 * 60 * 60);
        start(&w, &alice, CLIENT, "more@example.com").await.unwrap();
    });
}

#[test]
fn codes_to_one_address_are_limited_per_client_and_in_all() {
    block_on(async {
        let w = World::default();
        let people: Vec<Authenticated> = {
            let mut all = Vec::new();
            for n in 0..8u8 {
                all.push(Person::join(&w, n + 1, &format!("p{n}@example.com")).await.who(&w).await.unwrap());
            }
            all
        };
        let ip = |n: usize| format!("198.51.100.{n}");
        start(&w, &people[0], Some(&ip(1)), "jane@example.com").await.unwrap();
        start(&w, &people[1], Some(&ip(2)), "jane+x@example.com").await.unwrap();
        let third = start(&w, &people[2], Some(&ip(3)), "JANE+other@example.com").await;
        assert_eq!(code(third), Some(Code::RateLimited), "2 a minute for one address; a +tag counts as it");
        w.clock.advance(24 * 60 * 60);
        for n in 0..CODES_PER_DAY {
            start(&w, &people[n % 4], Some(&ip(1)), "jane@example.com").await.unwrap();
            w.clock.advance(60);
        }
        let over = start(&w, &people[4], Some(&ip(1)), "jane@example.com").await;
        assert_eq!(code(over), Some(Code::TooManyCodes), "10 a day for one address from one client");
        for client in 2..=ADDRESS_CODES_PER_DAY / CODES_PER_DAY {
            for n in 0..CODES_PER_DAY {
                start(&w, &people[(n + client) % 8], Some(&ip(client)), "jane@example.com").await.unwrap();
                w.clock.advance(60);
            }
        }
        let capped = start(&w, &people[5], Some(&ip(50)), "jane@example.com").await;
        assert_eq!(code(capped), Some(Code::TooManyCodes), "30 a day for one address from all clients");
    });
}

#[test]
fn wrong_codes_block_an_address_for_one_client_and_ipv6_counts_by_its_64() {
    block_on(async {
        let w = World::default();
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let target = "guessed@example.com";
        for _ in 0..WRONG_CODES_PER_DAY {
            let state = start(&w, &alice.who(&w).await.unwrap(), Some("2001:db8:1:2::1"), target).await.unwrap();
            let who = alice.who(&w).await.unwrap();
            let wrong = other(&last_code(&w).await);
            let client = Some("2001:db8:1:2::ffff");
            let (ctx, mut draws) = (w.ctx(), w.draws());
            let done = change_finish(&ctx, &w.store, &mut draws, &Outbox, fresh(&who), client, &state, wrong);
            let done = done.await.unwrap();
            assert_eq!(done.out, Checked::Wrong);
            w.store.commit(done.writes).await.unwrap();
            w.clock.advance(60);
        }
        let blocked = start(&w, &alice.who(&w).await.unwrap(), Some("2001:db8:1:2:aaaa::1"), target).await;
        assert_eq!(code(blocked), Some(Code::TooManyCodes), "the same /64");
        start(&w, &alice.who(&w).await.unwrap(), Some("2001:db8:1:3::1"), target).await.unwrap();
        w.clock.advance(60);
        start(&w, &alice.who(&w).await.unwrap(), Some("2001:db8:1:2::1"), "other@example.com").await.unwrap();
    });
}

mod signup {
    use auth_chad_core::rows::Invite;
    use auth_chad_core::{Code, Store as _, Tenant, token_hash};
    use auth_chad_email::{
        CODE_MINUTES, Checked, EMAIL_CODE, EMAIL_KNOWN, OpenSignup, Outbox, SIGNUP_INVITE_MINUTES, signup_finish,
        signup_start,
    };
    use auth_chad_flow_tests::{Person, World, block_on};
    use auth_chad_signup::{self as signup, Permission};

    use super::{last_code, mails, other};

    async fn start(w: &World, s: &OpenSignup, client: Option<&str>, address: &str) -> Result<String, Code> {
        let made = signup_start(&w.ctx(), &w.store, &mut w.draws(), &Outbox, s, client, address).await;
        let made = made.map_err(auth_chad_core::Error::code)?;
        w.store.commit(made.writes).await.unwrap();
        Ok(made.out)
    }

    async fn finish(w: &World, client: Option<&str>, state: &str, code: &str) -> Result<Checked<String>, Code> {
        let data = |a: &auth_chad_core::email::Address| format!("open {}", a.display);
        let done = signup_finish(&w.ctx(), &w.store, &mut w.draws(), client, state, code, data).await;
        let done = done.map_err(auth_chad_core::Error::code)?;
        w.store.commit(done.writes).await.unwrap();
        Ok(done.out)
    }

    async fn invites(w: &World) -> Vec<Invite> {
        signup::invites(&w.ctx(), &w.store).await.unwrap()
    }

    #[test]
    fn a_mailed_code_gives_a_short_invite_for_the_proved_address() {
        block_on(async {
            let w = World::default();
            let s = OpenSignup::default();
            let state = start(&w, &s, Some("192.0.2.1"), " Jane.Doe@Example.COM ").await.unwrap();
            let (kind, to, data) = mails(&w).await.pop().unwrap();
            assert_eq!((kind.as_str(), to.as_str()), (EMAIL_CODE, "Jane.Doe@example.com"));
            assert!(data.starts_with("signup ") && data.ends_with(&format!(" {CODE_MINUTES}")));
            let right = last_code(&w).await;
            assert_eq!(finish(&w, None, &state, other(&right)).await, Ok(Checked::Wrong));
            assert_eq!(finish(&w, None, &state, &right).await, Err(Code::Ceremony), "a wrong code uses it");
            assert_eq!(invites(&w).await, vec![]);

            let state = start(&w, &s, Some("192.0.2.1"), "jane.doe@example.com").await.unwrap();
            let right = last_code(&w).await;
            let Ok(Checked::Right(token)) = finish(&w, None, &state, &format!(" {right} ")).await else { panic!() };
            assert_eq!(finish(&w, None, &state, &right).await, Err(Code::Ceremony), "used once");
            assert_eq!(finish(&w, None, &format!("{state}x"), &right).await, Err(Code::Ceremony));
            let made = invites(&w).await;
            assert_eq!(made.len(), 1);
            assert_eq!(made[0].hash, token_hash(&token));
            assert_eq!(made[0].identifier.as_deref(), Some("jane.doe@example.com"));
            assert_eq!(made[0].expires, w.ctx().now.plus(SIGNUP_INVITE_MINUTES * 60));
            assert_eq!(
                (made[0].data.as_str(), made[0].creator, made[0].tenant),
                ("open jane.doe@example.com", None, Tenant::ROOT)
            );
            let person = Person::join_with(&w, 3, Permission::Invite(&token), None).await;
            assert_eq!(super::identifier(&w, person.id).await.as_deref(), Some("jane.doe@example.com"));
        });
    }

    #[test]
    fn a_code_expires() {
        block_on(async {
            let w = World::default();
            let state = start(&w, &OpenSignup::default(), None, "jane@example.com").await.unwrap();
            let right = last_code(&w).await;
            w.clock.advance(CODE_MINUTES * 60);
            assert_eq!(finish(&w, None, &state, &right).await, Err(Code::Ceremony));
        });
    }

    #[test]
    fn an_address_with_an_account_gets_the_same_answer_marks_and_another_mail() {
        block_on(async {
            let w = World::default();
            Person::join(&w, 1, "alice@example.com").await;
            let s = OpenSignup::default();
            let limits_before = w.store.count("limits");
            let state = start(&w, &s, None, "ALICE@example.com").await.unwrap();
            let marks = w.store.count("limits") - limits_before;
            assert_eq!(
                mails(&w).await.pop().unwrap(),
                (EMAIL_KNOWN.into(), "ALICE@example.com".into(), "signup".into())
            );
            let fresh = start(&w, &s, None, "jane@example.com").await.unwrap();
            assert_eq!(w.store.count("limits") - limits_before, 2 * marks, "the same marks");
            assert_eq!(state.len(), fresh.len() + "ALICE".len() - "jane".len(), "the same state, for another address");
            assert_eq!(finish(&w, None, &state, "123456").await, Ok(Checked::Wrong), "no code is right");
            assert_eq!(invites(&w).await, vec![]);
        });
    }

    #[test]
    fn signups_are_limited_per_client_per_server_and_per_domain() {
        block_on(async {
            let w = World::default();
            let s = OpenSignup { per_ip_per_hour: 2, per_hour: 4, per_domain_per_hour: 3, ..OpenSignup::default() };
            let go = |ip: &'static str, n: u8, domain: &'static str| {
                let w = &w;
                let s = &s;
                async move { start(w, s, Some(ip), &format!("p{n}@{domain}")).await }
            };
            go("2001:db8:1:2::1", 1, "example.com").await.unwrap();
            go("2001:db8:1:2::ffff", 2, "example.com").await.unwrap();
            assert_eq!(go("2001:db8:1:2:1:2:3:4", 3, "example.com").await, Err(Code::RateLimited), "one /64");
            go("2001:db8:1:3::1", 3, "example.com").await.unwrap();
            assert_eq!(go("192.0.2.9", 4, "example.com").await, Err(Code::RateLimited), "3 an hour for a domain");
            go("192.0.2.9", 4, "example.org").await.unwrap();
            assert_eq!(go("192.0.2.10", 5, "example.net").await, Err(Code::RateLimited), "4 an hour for the server");
            w.clock.advance(60 * 60);
            go("192.0.2.10", 5, "example.net").await.unwrap();
            assert_eq!(mails(&w).await.len(), 5, "a refused start mails nothing");
        });
    }

    #[test]
    fn domain_lists_refuse_and_allow_and_addresses_are_ascii() {
        block_on(async {
            let w = World::default();
            let list = |l: &[&str]| l.iter().map(|d| String::from(*d)).collect::<Vec<_>>();
            let blocked = OpenSignup { blocked_domains: list(&["example.org"]), ..OpenSignup::default() };
            assert_eq!(start(&w, &blocked, None, "jane@Example.ORG").await, Err(Code::DomainRefused));
            start(&w, &blocked, None, "jane@example.com").await.unwrap();
            let company = OpenSignup { allowed_domains: list(&["example.com"]), ..OpenSignup::default() };
            assert_eq!(start(&w, &company, None, "jane@example.net").await, Err(Code::DomainRefused));
            assert_eq!(start(&w, &company, None, "jane").await, Err(Code::InvalidRequest));
            assert_eq!(start(&w, &company, None, "j\u{e4}ne@example.com").await, Err(Code::InvalidRequest));
        });
    }

    #[test]
    fn wrong_signup_codes_count_with_the_codes_of_an_identifier_change() {
        block_on(async {
            let w = World::default();
            let s = OpenSignup { per_ip_per_hour: 1000, per_domain_per_hour: 1000, ..OpenSignup::default() };
            for _ in 0..auth_chad_email::WRONG_CODES_PER_DAY {
                let state = start(&w, &s, Some("198.51.100.1"), "jane@example.com").await.unwrap();
                let wrong = other(&last_code(&w).await);
                assert_eq!(finish(&w, Some("198.51.100.1"), &state, wrong).await, Ok(Checked::Wrong));
                w.clock.advance(60);
            }
            let blocked = start(&w, &s, Some("198.51.100.1"), "jane@example.com").await;
            assert_eq!(blocked, Err(Code::TooManyCodes), "that client gets no code for a day");
            let state = start(&w, &s, Some("198.51.100.2"), "jane@example.com").await.unwrap();
            let right = last_code(&w).await;
            assert!(matches!(finish(&w, Some("198.51.100.2"), &state, &right).await, Ok(Checked::Right(_))));
        });
    }
}
