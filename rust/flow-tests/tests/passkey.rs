#![allow(clippy::unwrap_used)]

use auth_chad_core::config::SignupMode;
use auth_chad_core::policy::Policy;
use auth_chad_core::{Code, Limits, Tenant};
use auth_chad_flow_tests::*;
use auth_chad_passkey as passkey;
use auth_chad_session::{self as session, Bind};
use auth_chad_signup::{self as signup, Permission};

#[test]
fn signup_login_and_replay() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        assert_eq!(p.who(&w).await.unwrap().user(), Ok(p.id));
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let options = passkey::login_start(&ctx, &mut draws).unwrap();
        let answer = assertion(&p.soft, p.id, &options.challenge, 1);
        let first = passkey::login_finish(&ctx, &w.store, &mut draws, &options.ceremony, &answer).await;
        let second = passkey::login_finish(&ctx, &w.store, &mut draws, &options.ceremony, &answer).await;
        assert!(attempt(&w, first).await.is_ok());
        assert_eq!(code(attempt(&w, second).await), Some(Code::Conflict), "both were decided, one commits");
        let third = passkey::login_finish(&ctx, &w.store, &mut draws, &options.ceremony, &answer).await;
        assert!(attempt(&w, third).await.is_err());
        assert_eq!(actions(&w.store, p.id).await, ["signup", "login"], "a replay of a used ceremony writes nothing");
    });
}

#[test]
fn login_refusals_look_the_same() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let other = Person::join(&w, 2, "bob").await;
        let bind = Bind::Cookie;
        let stranger = World::passkey(9);
        assert_eq!(code(p.login(&w, &stranger, bind, 1).await), Some(Code::Passkey), "unknown credential");
        assert_eq!(code(other.login(&w, &p.soft, bind, 1).await), Some(Code::Passkey), "wrong user handle");
        assert!(p.login(&w, &p.soft, bind, 5).await.is_ok());
        assert_eq!(code(p.login(&w, &p.soft, bind, 5).await), Some(Code::Passkey), "counter");
        assert_eq!(actions(&w.store, p.id).await, ["signup", "login", "passkey_counter"], "the refusal has an event");
        done(&w, session::set_disabled(&w.ctx(), &w.store, &mut w.draws(), p.id, true).await.unwrap()).await;
        assert_eq!(code(p.login(&w, &p.soft, bind, 6).await), Some(Code::Passkey), "disabled");
        assert_eq!(code(p.who(&w).await), Some(Code::Unauthenticated), "the session ended");
        done(&w, session::set_disabled(&w.ctx(), &w.store, &mut w.draws(), p.id, false).await.unwrap()).await;
        assert!(p.login(&w, &p.soft, bind, 6).await.is_ok());
    });
}

#[test]
fn ceremonies_are_bound_to_kind_tenant_and_time() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let mut draws = w.draws();
        let options = passkey::login_start(&w.ctx(), &mut draws).unwrap();
        let answer = assertion(&p.soft, p.id, &options.challenge, 1);
        let other = w.ctx_in(Tenant([1; 16]));
        let refused = Some(Code::Ceremony);
        assert_eq!(
            code(passkey::login_finish(&other, &w.store, &mut draws, &options.ceremony, &answer).await),
            refused
        );
        for bad in ["", "a.b", &options.ceremony[1..], &options.ceremony[..options.ceremony.len() - 1]] {
            assert_eq!(
                code(passkey::login_finish(&w.ctx(), &w.store, &mut draws, bad, &answer).await),
                refused,
                "{bad}"
            );
        }
        let fresh = p.fresh(&w).await;
        let add = passkey::add_start(&w.ctx(), &w.store, &mut draws, fresh, NAMES).await.unwrap();
        let mixed = assertion(&p.soft, p.id, &add.challenge, 1);
        assert_eq!(code(passkey::login_finish(&w.ctx(), &w.store, &mut draws, &add.ceremony, &mixed).await), refused);
        w.clock.advance(299);
        assert!(passkey::login_finish(&w.ctx(), &w.store, &mut draws, &options.ceremony, &answer).await.is_ok());
        w.clock.advance(1);
        assert_eq!(
            code(passkey::login_finish(&w.ctx(), &w.store, &mut draws, &options.ceremony, &answer).await),
            refused
        );
    });
}

#[test]
fn adding_and_removing() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let fresh = p.fresh(&w).await;
        let only = passkey::remove(&ctx, &w.store, &mut draws, fresh, &p.soft.credential_id, None).await;
        assert_eq!(code(only), Some(Code::LastPasskey));
        let second = World::passkey(2);
        let options = passkey::add_start(&ctx, &w.store, &mut draws, fresh, NAMES).await.unwrap();
        assert_eq!(options.exclude.len(), 1);
        let new = new_credential(&second, &options);
        let to = Some("jane@example.com");
        let added = passkey::add_finish(&w.ctx(), &w.store, &mut draws, fresh, &options.ceremony, &new, to).await;
        attempt(&w, added).await.unwrap();
        assert_eq!(outbox(&w).await, [("jane@example.com".into(), "added".into())], "a notice, in the same commit");
        let by_second = p.login(&w, &second, Bind::Cookie, 1).await.unwrap();
        assert!(session::authenticate_cookie(&ctx, &w.store, &by_second.token).await.is_ok());

        let bob = Person::join(&w, 3, "bob").await;
        let theirs =
            passkey::remove(&ctx, &w.store, &mut draws, bob.fresh(&w).await, &second.credential_id, None).await;
        assert_eq!(code(theirs), Some(Code::NotFound));

        let one = passkey::remove(&w.ctx(), &w.store, &mut draws, fresh, &second.credential_id, to).await;
        let both = passkey::remove(&ctx, &w.store, &mut draws, fresh, &p.soft.credential_id, None).await;
        attempt(&w, one).await.unwrap();
        assert_eq!(outbox(&w).await.last(), Some(&("jane@example.com".into(), "removed".into())));
        assert_eq!(outbox(&w).await.len(), 2, "a notice for each change, none without an address");
        assert_eq!(code(attempt(&w, both).await), Some(Code::Conflict), "two removals cannot remove both passkeys");
        assert!(session::authenticate_cookie(&ctx, &w.store, &by_second.token).await.is_err(), "its session ended");
        assert!(p.who(&w).await.is_ok());
        assert_eq!(code(p.login(&w, &second, Bind::Cookie, 2).await), Some(Code::Passkey));
        assert_eq!(actions(&w.store, p.id).await, ["signup", "passkey_add", "login", "passkey_remove"]);
    });
}

async fn outbox(w: &World) -> Vec<(String, String)> {
    use auth_chad_core::outbox::PASSKEY_CHANGED;
    use auth_chad_core::row::Field;
    let rows = auth_chad_core::Reader::find_by::<auth_chad_core::rows::Outbox>(
        &w.store,
        "kind",
        String::from(PASSKEY_CHANGED).store(),
    )
    .await;
    let mut rows = rows.unwrap();
    rows.sort_by_key(|r| r.row.id);
    rows.into_iter().map(|r| (r.row.to, r.row.data)).collect()
}

#[test]
fn freshness_is_needed_and_step_up_gives_it() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        w.clock.advance(800);
        let token = done(&w, {
            let proof = proof(&w, &p.key, None);
            session::renew(&w.ctx(), &w.store, &mut w.draws(), &p.opened.token, &proof).await.unwrap()
        })
        .await
        .token;
        w.clock.advance(101);
        let who = p.who_with(&w, &token).await.unwrap();
        assert_eq!(code(who.fresh::<900>(w.ctx().now)), Some(Code::StepUp));
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let options = passkey::step_up_start(&ctx, &mut draws, &who, "delete").unwrap();
        let answer = assertion(&p.soft, p.id, &options.challenge, 1);
        let finish = async |action: &str| {
            passkey::step_up_finish(&ctx, &w.store, &mut w.draws(), &who, action, &options.ceremony, &answer).await
        };
        assert_eq!(code(finish("other").await), Some(Code::Ceremony));
        let proved = finish("delete").await.unwrap();
        let up = session::step_up(&ctx, &w.store, &mut draws, &who, &proved.out).await.unwrap();
        assert_eq!(done(&w, up.and(proved.writes)).await, None, "a key-bound session keeps its token");
        assert!(p.who_with(&w, &token).await.unwrap().fresh::<900>(w.ctx().now).is_ok());

        let bob = Person::join(&w, 2, "bob").await;
        let options = passkey::step_up_start(&ctx, &mut draws, &who, "delete").unwrap();
        let theirs = assertion(&bob.soft, bob.id, &options.challenge, 1);
        let got = passkey::step_up_finish(&ctx, &w.store, &mut draws, &who, "delete", &options.ceremony, &theirs).await;
        assert_eq!(code(got), Some(Code::Passkey), "another user's passkey");

        let options = passkey::step_up_start(&ctx, &mut draws, &who, "delete").unwrap();
        let replayed = assertion(&p.soft, p.id, &options.challenge, 1);
        let got =
            passkey::step_up_finish(&ctx, &w.store, &mut draws, &who, "delete", &options.ceremony, &replayed).await;
        assert_eq!(code(got), Some(Code::Passkey), "the counter did not grow");
        assert!(actions(&w.store, p.id).await.iter().any(|a| a == "passkey_counter"), "the refusal has an event");
    });
}

#[test]
fn device_bound_policy() {
    block_on(async {
        let mut w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        w.config.policy = Policy { device_bound_passkeys: true, ..Policy::default() };
        assert!(p.login(&w, &p.soft, Bind::Cookie, 1).await.is_ok(), "this passkey cannot sync");
    });
}

#[test]
fn signup_rules() {
    block_on(async {
        let mut w = World::default();
        Person::join(&w, 1, "jane").await;
        let mut draws = w.draws();
        let start = async |w: &World, permission: Permission<'_>, name: &str| {
            signup::start(&w.ctx(), &w.store, &mut w.draws(), permission, Some(name), NAMES).await
        };
        assert_eq!(code(start(&w, Permission::Open, "jane").await), Some(Code::Taken));
        assert_eq!(code(start(&w, Permission::Open, " ").await), Some(Code::InvalidRequest));
        assert_eq!(code(start(&w, Permission::Open, "a\nb").await), Some(Code::InvalidRequest));
        assert_eq!(code(start(&w, Permission::Invite("nope"), "bob").await), Some(Code::NotFound));
        assert!(start(&w, Permission::Open, "bob").await.is_ok());

        let invite = done(&w, signup::create_invite(&w.ctx(), &mut draws, None, Some("carol"), "x")).await;
        let permission = Permission::Invite(&invite.token);
        assert_eq!(code(start(&w, permission, "bob").await), Some(Code::Forbidden), "for someone else");
        let options = start(&w, permission, "carol").await.unwrap();
        let credential = new_credential(&World::passkey(5), &options);
        let ready = signup::finish(
            &w.ctx(),
            &w.store,
            &mut draws,
            &options.ceremony,
            &credential,
            auth_chad_flow_tests::RECOVERY.as_ref(),
        )
        .await;
        assert_eq!(ready.as_ref().unwrap().out.invite.as_ref().unwrap().data, "x");
        let hash = auth_chad_core::token_hash(&invite.token);
        let cancel = signup::cancel_invite(&w.ctx(), &w.store, &mut draws, [1; 16].into(), hash).await;
        attempt(&w, cancel).await.unwrap();
        assert_eq!(code(attempt(&w, ready).await), Some(Code::Conflict), "cancelled while the signup ran");
        let late = signup::finish(
            &w.ctx(),
            &w.store,
            &mut draws,
            &options.ceremony,
            &credential,
            auth_chad_flow_tests::RECOVERY.as_ref(),
        )
        .await;
        assert_eq!(code(late), Some(Code::NotFound));

        let open = start(&w, Permission::Open, "dave").await.unwrap();
        w.config.policy = Policy::invite_only();
        assert_eq!(code(start(&w, Permission::Open, "erin").await), Some(Code::SignupClosed));
        let credential = new_credential(&World::passkey(6), &open);
        let closed = signup::finish(
            &w.ctx(),
            &w.store,
            &mut draws,
            &open.ceremony,
            &credential,
            auth_chad_flow_tests::RECOVERY.as_ref(),
        )
        .await;
        assert_eq!(code(closed), Some(Code::SignupClosed), "closed while the signup ran");
        w.config.policy = Policy { signup: [SignupMode::External].into(), ..Policy::default() };
        assert_eq!(code(start(&w, permission, "bob").await), Some(Code::SignupClosed));
    });
}

#[test]
fn an_invite_for_an_identifier_gives_it_to_the_signup() {
    block_on(async {
        let w = World::default();
        let mut draws = w.draws();
        let invite = done(&w, signup::create_invite(&w.ctx(), &mut draws, None, Some("carol@example.com"), "")).await;
        let permission = Permission::Invite(&invite.token);
        let named = signup::identifier(&w.ctx(), &w.store, permission, Some("other")).await.unwrap();
        assert_eq!(named.as_deref(), Some("carol@example.com"), "the invite's identifier");
        let plain = done(&w, signup::create_invite(&w.ctx(), &mut draws, None, None, "")).await;
        let given = signup::identifier(&w.ctx(), &w.store, Permission::Invite(&plain.token), None).await.unwrap();
        assert_eq!(given, None, "an invite without an identifier");
        let options = signup::start(&w.ctx(), &w.store, &mut draws, permission, None, NAMES).await.unwrap();
        assert_eq!(
            (options.user_name.as_str(), options.display_name.as_str()),
            ("carol@example.com", NAMES.display_name)
        );
        let credential = new_credential(&World::passkey(5), &options);
        let made = signup::finish(
            &w.ctx(),
            &w.store,
            &mut draws,
            &options.ceremony,
            &credential,
            auth_chad_flow_tests::RECOVERY.as_ref(),
        )
        .await
        .unwrap();
        assert_eq!(made.out.user.identifier.as_deref(), Some("carol@example.com"));
        attempt(&w, Ok(made)).await.unwrap();

        let open = signup::start(&w.ctx(), &w.store, &mut draws, Permission::Open, None, NAMES).await.unwrap();
        assert_eq!(open.user_name, NAMES.user_name, "without an invite, the given names");
        let again = done(&w, signup::create_invite(&w.ctx(), &mut draws, None, Some("carol@example.com"), "")).await;
        let taken = signup::start(&w.ctx(), &w.store, &mut draws, Permission::Invite(&again.token), None, NAMES).await;
        assert_eq!(code(taken), Some(Code::Taken));
    });
}

#[test]
fn invites_work_once_for_one_tenant_and_seven_days() {
    block_on(async {
        let w = World::default();
        let mut draws = w.draws();
        let a = w.ctx_in(Tenant([1; 16]));
        let invite = done(&w, signup::create_invite(&a, &mut draws, None, None, "")).await;
        let hash = auth_chad_core::token_hash(&invite.token);
        assert!(signup::invite(&a, &w.store, hash).await.is_ok());
        assert_eq!(code(signup::invite(&w.ctx(), &w.store, hash).await), Some(Code::NotFound), "another tenant");
        assert_eq!(signup::invites(&a, &w.store).await.unwrap().len(), 1);
        assert_eq!(signup::invites(&w.ctx(), &w.store).await.unwrap(), []);
        w.clock.advance(Limits::PROFILE.invite);
        let late = w.ctx_in(Tenant([1; 16]));
        assert!(signup::invite(&late, &w.store, hash).await.is_err());

        let invite = done(&w, signup::create_invite(&w.ctx(), &mut draws, None, None, "")).await;
        let mut ready = Vec::new();
        for (n, name) in [(1, "a1"), (2, "b2")] {
            let permission = Permission::Invite(&invite.token);
            let options = signup::start(&w.ctx(), &w.store, &mut draws, permission, Some(name), NAMES).await.unwrap();
            let credential = new_credential(&World::passkey(n), &options);
            ready.push(
                signup::finish(
                    &w.ctx(),
                    &w.store,
                    &mut draws,
                    &options.ceremony,
                    &credential,
                    auth_chad_flow_tests::RECOVERY.as_ref(),
                )
                .await,
            );
        }
        let second = ready.pop().unwrap();
        assert!(attempt(&w, ready.pop().unwrap()).await.is_ok());
        assert_eq!(code(attempt(&w, second).await), Some(Code::Conflict));
        assert_eq!(w.store.count("users"), 1);
    });
}

async fn signup_with(
    w: &World,
    seed: u8,
    name: &str,
    recovery: Option<auth_chad_recovery::Verifier>,
) -> Result<signup::Created, auth_chad_core::Error> {
    let (ctx, mut draws) = (w.ctx(), w.draws());
    let options = signup::start(&ctx, &w.store, &mut draws, Permission::Open, Some(name), NAMES).await.unwrap();
    let credential = new_credential(&World::passkey(seed), &options);
    attempt(w, signup::finish(&ctx, &w.store, &mut draws, &options.ceremony, &credential, recovery.as_ref()).await)
        .await
}

#[test]
fn the_policy_needs_a_recovery_key_in_the_signup_flow() {
    block_on(async {
        let mut w = World::default();
        assert!(auth_chad_core::policy::Policy::default().recovery_key_required, "on by default");
        w.config.policy.recovery_key_required = true;
        assert_eq!(code(signup_with(&w, 1, "jane", None).await), Some(Code::RecoveryKeyRequired));
        assert_eq!(
            code(
                signup_with(&w, 1, "jane", Some(auth_chad_recovery::Verifier { ed25519: [0; 32], mldsa: None })).await
            ),
            Some(Code::InvalidRequest),
            "not a key"
        );
        assert_eq!(w.store.count("users"), 0);
        signup_with(&w, 1, "jane", auth_chad_flow_tests::RECOVERY).await.unwrap();
        assert_eq!(w.store.count("recovery_keys"), 1);
        w.config.policy.recovery_key_required = false;
        signup_with(&w, 2, "bob", None).await.unwrap();
        assert_eq!((w.store.count("users"), w.store.count("recovery_keys")), (2, 1));
    });
}
