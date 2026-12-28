//! TOTP as a second factor after a password (spec 23).
#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::row::Field;
use auth_chad_core::rows::Totp as Row;
use auth_chad_core::store::settle;
use auth_chad_core::{
    ActionProof, Approval, Code, Decision, Keys, Method, PasswordSignIn, Proved, Reader as _, Store as _, Totp, UserId,
};
use auth_chad_flow_tests::{Person, World, code, done};
use auth_chad_password::sign_in::Outcome;
use auth_chad_password::{Argon2id, Hasher as _, proof, sign_in as password};
use auth_chad_session as session;
use auth_chad_totp::enrol::{self, Confirm, Enrolment};
use auth_chad_totp::import::import;
use auth_chad_totp::sign_in::{self, CODES_PER_STATE, Checked, Client, STATE_SECS};
use auth_chad_totp::{PER_ACCOUNT_PER_HOUR, REMOVE_ACTION, SET_ACTION, STEP_SECS, base32, step, unbase32};

use crate::password::{CLIENT, RIGHT, Signed, WRONG, bind, confirmed, hasher, join, settings};

/// A made-up secret of 20 bytes, as another system would export it.
pub(crate) const SECRET: &[u8; 20] = b"made-up totp secret!";

fn on() -> World {
    let mut w = crate::password::world(settings());
    w.config = w.config.clone().with_totp(Totp::default());
    w
}

/// Gives `user` the confirmed TOTP [`SECRET`].
pub(crate) async fn with_totp(w: &World, user: UserId) {
    let made = import(&w.ctx(), &w.store, &mut w.draws(), &[], user, &base32(SECRET), None).await.unwrap();
    done(w, made).await;
}

fn code_at(secret: &[u8], at: u64) -> String {
    String::from_utf8(auth_chad_totp::code(secret, at).unwrap().to_vec()).unwrap()
}

pub(crate) fn now_code(w: &World, secret: &[u8]) -> String {
    code_at(secret, step(w.ctx().now))
}

async fn row(w: &World, user: UserId) -> Option<Row> {
    w.store.get::<Row>(&[user.store()]).await.unwrap().map(|r| r.row)
}

/// The password step, as the adapter does it: `Ok(Some(state))` for an account with TOTP, `Ok(None)` after a session.
async fn first(w: &World, h: &Argon2id, typed: &str, seed: u8) -> Result<Option<String>, Code> {
    first_as(w, h, "jane", typed, seed).await
}

pub(crate) async fn first_as(
    w: &World,
    h: &Argon2id,
    name: &str,
    typed: &str,
    seed: u8,
) -> Result<Option<String>, Code> {
    let mut draws = w.draws();
    let made = password::start(&w.ctx(), &w.store, &mut draws, CLIENT, name, None)
        .await
        .map_err(auth_chad_core::Error::code)?;
    let pending = done(w, made).await;
    let verified = h.verify(pending.check(), &crate::password::password(typed), pending.salt());
    let ctx = w.ctx();
    let made = password::finish(&ctx, &mut draws, pending, verified).map_err(auth_chad_core::Error::code)?;
    let Decision { out, writes } = made;
    w.store.commit(writes).await.unwrap();
    match out {
        Outcome::SignedIn(_) => Ok(None),
        Outcome::CodeNeeded(needed) => {
            let client = Client::Key(bind(seed).0.public().thumbprint());
            Ok(Some(sign_in::start(&ctx, &mut draws, &needed, client).unwrap().state))
        }
    }
}

/// The second step: a session, or the refusal after the commit of the counts.
pub(crate) async fn second(w: &World, state: &str, typed: &str, seed: u8) -> Result<Signed, Code> {
    let (key, bind) = bind(seed);
    let mut draws = w.draws();
    let jkt = Client::Key(key.public().thumbprint());
    let made = sign_in::finish(&w.ctx(), &w.store, &mut draws, &[], CLIENT, state, jkt, typed)
        .await
        .map_err(auth_chad_core::Error::code)?;
    let Decision { out, mut writes } = made;
    let proved = match out {
        Checked::Right(proved) => proved,
        Checked::Wrong { used_up } => {
            if let Some(user) = used_up {
                writes.extend(sign_in::warn(&w.ctx(), &w.store, &mut draws, user, "jane@example.com").await.unwrap());
            }
            w.store.commit(writes).await.unwrap();
            return Err(Code::WrongTotp);
        }
    };
    let opened = session::open(&w.ctx(), &w.store, &mut draws, &proved, bind).await.unwrap().and(writes);
    let opened = settle(&w.store, opened).await.map_err(|_| Code::Conflict)?;
    Ok(Signed { user: proved.user(), opened, key })
}

async fn jane(w: &World, h: &Argon2id) -> UserId {
    let id = join(w, h, "jane").await.user;
    with_totp(w, id).await;
    id
}

#[test]
fn a_right_password_with_totp_opens_no_session_and_a_code_does() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        let id = jane(&w, &h).await;
        let sessions = || async { w.store.find_by::<auth_chad_core::rows::Session>("user", id.store()).await.unwrap() };
        let before = sessions().await.len();
        assert_eq!(first(&w, &h, WRONG, 50).await, Err(Code::WrongCredentials), "a wrong password, as for others");
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        assert_eq!(sessions().await.len(), before, "a right password alone opens nothing");
        let signed = second(&w, &state, &now_code(&w, SECRET), 50).await.unwrap();
        let who = signed.who(&w).await.unwrap();
        assert_eq!(who.method(), Some(Method::PasswordTotp));
        assert_eq!(code(who.fresh::<900>(w.ctx().now)), Some(Code::StepUp), "never a fresh login");
        assert_eq!(row(&w, id).await.unwrap().last_step, Some(step(w.ctx().now)));
    });
}

#[test]
fn the_password_flow_gives_no_session_to_an_account_with_totp() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        let id = jane(&w, &h).await;
        let mut draws = w.draws();
        let made = password::start(&w.ctx(), &w.store, &mut draws, CLIENT, "jane", None).await.unwrap();
        let pending = done(&w, made).await;
        let verified = h.verify(pending.check(), &crate::password::password(RIGHT), pending.salt());
        let made = password::finish(&w.ctx(), &mut draws, pending, verified).unwrap();
        let Outcome::CodeNeeded(needed) = &made.out else { unreachable!("a right password of an account with TOTP") };
        assert_eq!((needed.user(), needed.totp()), (id, row(&w, id).await.unwrap().confirmed.unwrap()));

        // TOTP off: the same account signs in with the password alone, and its row stays.
        let mut off = crate::password::world(settings());
        off.store = w.store.clone();
        let made = password::start(&off.ctx(), &off.store, &mut draws, CLIENT, "jane", None).await.unwrap();
        let pending = done(&off, made).await;
        let verified = h.verify(pending.check(), &crate::password::password(RIGHT), pending.salt());
        let made = password::finish(&off.ctx(), &mut draws, pending, verified).unwrap();
        assert!(matches!(made.out, Outcome::SignedIn(_)), "TOTP off");
    });
}

#[test]
fn a_code_works_one_step_either_side_and_once() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        jane(&w, &h).await;
        let now = step(w.ctx().now);
        for far in [now - 2, now + 2] {
            let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
            assert_eq!(second(&w, &state, &code_at(SECRET, far), 50).await.err(), Some(Code::WrongTotp), "{far}");
        }
        // A new hour for the count of the account, which takes 5 codes.
        w.clock.advance(60 * 60);
        let now = step(w.ctx().now);
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        second(&w, &state, &code_at(SECRET, now - 1), 50).await.unwrap();
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        let reused = second(&w, &state, &code_at(SECRET, now - 1), 50).await;
        assert_eq!(reused.err(), Some(Code::WrongTotp), "the step was used");
        second(&w, &state, &code_at(SECRET, now + 1), 50).await.unwrap();
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        let earlier = second(&w, &state, &code_at(SECRET, now), 50).await;
        assert_eq!(earlier.err(), Some(Code::WrongTotp), "a step before the last accepted one");
    });
}

async fn decide(w: &World, state: &str, typed: &str) -> Decision<Checked> {
    let jkt = Client::Key(bind(50).0.public().thumbprint());
    sign_in::finish(&w.ctx(), &w.store, &mut w.draws(), &[], CLIENT, state, jkt, typed).await.unwrap()
}

fn right(made: &Decision<Checked>) -> Option<Proved> {
    match &made.out {
        Checked::Right(proved) => Some(proved.clone()),
        Checked::Wrong { .. } => None,
    }
}

async fn open(w: &World, made: Decision<Checked>) -> Decision<session::Opened> {
    let proved = right(&made).unwrap();
    session::open(&w.ctx(), &w.store, &mut w.draws(), &proved, bind(50).1).await.unwrap().and(made.writes)
}

#[test]
fn of_two_uses_of_one_code_at_once_one_conflicts() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        jane(&w, &h).await;
        let a = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        let b = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        let typed = now_code(&w, SECRET);
        let (one, two) = (decide(&w, &a, &typed).await, decide(&w, &b, &typed).await);
        assert!(right(&one).is_some() && right(&two).is_some(), "both are right when they are decided");
        let (one, two) = (open(&w, one).await, open(&w, two).await);
        settle(&w.store, one).await.unwrap();
        assert!(settle(&w.store, two).await.is_err(), "the second commit conflicts");
    });
}

#[test]
fn codes_count_for_the_state_and_for_the_account() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        jane(&w, &h).await;
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        let mails = || w.store.count("outbox");
        let before = mails();
        for n in 0..CODES_PER_STATE {
            assert_eq!(mails(), before, "no warning before the last code of the state");
            assert_eq!(second(&w, &state, "000000", 50).await.err(), Some(Code::WrongTotp), "code {n}");
        }
        assert_eq!(mails(), before + 1, "the used-up state warns the owner");
        let right = now_code(&w, SECRET);
        assert_eq!(second(&w, &state, &right, 50).await.err(), Some(Code::Ceremony), "the state is used up");
        let mut tried = CODES_PER_STATE;
        while tried < PER_ACCOUNT_PER_HOUR {
            let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
            assert_eq!(second(&w, &state, "000000", 50).await.err(), Some(Code::WrongTotp), "code {tried}");
            tried += 1;
        }
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        assert_eq!(second(&w, &state, &right, 50).await.err(), Some(Code::RateLimited), "one more in the hour");
        w.clock.advance(60 * 60);
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        second(&w, &state, &now_code(&w, SECRET), 50).await.unwrap();
    });
}

#[test]
fn a_warning_goes_at_most_once_an_hour() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let id = Person::join(&w, 1, "jane").await.id;
        let warn =
            || async { sign_in::warn(&w.ctx(), &w.store, &mut w.draws(), id, "jane@example.com").await.unwrap() };
        let made = warn().await;
        assert_eq!(made.len(), 2, "a place and the mail");
        w.store.commit(made).await.unwrap();
        assert!(warn().await.is_empty(), "the place of the hour is taken");
        w.clock.advance(60 * 60);
        assert_eq!(warn().await.len(), 2);
    });
}

#[test]
fn a_state_works_once_for_its_key_and_expires() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        jane(&w, &h).await;
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        let typed = now_code(&w, SECRET);
        assert_eq!(second(&w, &state, &typed, 51).await.err(), Some(Code::Ceremony), "another key");
        second(&w, &state, &typed, 50).await.unwrap();
        w.clock.advance(STEP_SECS);
        let again = second(&w, &state, &now_code(&w, SECRET), 50).await;
        assert_eq!(again.err(), Some(Code::Ceremony), "used");
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        w.clock.advance(STATE_SECS);
        assert_eq!(second(&w, &state, &now_code(&w, SECRET), 50).await.err(), Some(Code::Ceremony), "expired");
    });
}

#[test]
fn a_change_of_the_password_ends_the_state() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        let id = jane(&w, &h).await;
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        w.clock.advance(1);
        let found = w.store.get::<auth_chad_core::rows::Password>(&[id.store()]).await.unwrap().unwrap();
        let changed = auth_chad_core::rows::Password { changed: w.ctx().now, ..found.row.clone() };
        w.store.commit(vec![found.replace(changed)]).await.unwrap();
        assert_eq!(second(&w, &state, &now_code(&w, SECRET), 50).await.err(), Some(Code::Ceremony));
    });
}

#[test]
fn a_new_master_key_reads_old_secrets_and_encrypts_them_again() {
    auth_chad_flow_tests::block_on(async {
        let mut w = on();
        let h = hasher(&w);
        let id = jane(&w, &h).await;
        let old = w.keys.clone();
        let stored = row(&w, id).await.unwrap();
        assert_eq!(stored.key, old.totp_secret_id());
        assert!(!stored.secret.windows(SECRET.len()).any(|part| part == SECRET), "encrypted at rest");
        w.keys = Keys::new(&[8; 32], "test/v1").unwrap();
        let h = hasher(&w).with_previous(&old);
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        let (key, bind) = bind(50);
        let jkt = Client::Key(key.public().thumbprint());
        let typed = now_code(&w, SECRET);
        let lost = sign_in::finish(&w.ctx(), &w.store, &mut w.draws(), &[], CLIENT, &state, jkt, &typed).await;
        assert_eq!(code(lost), Some(Code::Backend), "without the old key the secret cannot be read");
        let made =
            sign_in::finish(&w.ctx(), &w.store, &mut w.draws(), &[old], CLIENT, &state, jkt, &typed).await.unwrap();
        let proved = right(&made).unwrap();
        let opened = session::open(&w.ctx(), &w.store, &mut w.draws(), &proved, bind).await.unwrap();
        done(&w, opened.and(made.writes)).await;
        let again = row(&w, id).await.unwrap();
        assert_eq!(again.key, w.keys.totp_secret_id(), "under the current key now");
        assert_ne!(again.nonce, stored.nonce);
        w.clock.advance(STEP_SECS);
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        second(&w, &state, &now_code(&w, SECRET), 50).await.unwrap();
    });
}

#[test]
fn an_import_checks_the_secret_and_runs_twice_without_a_change() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        let id = join(&w, &h, "jane").await.user;
        let ctx = w.ctx();
        for bad in ["not base32!", "MZXW6YTBOI", &base32(&[1; 65])] {
            let refused = import(&ctx, &w.store, &mut w.draws(), &[], id, bad, None).await;
            assert_eq!(code(refused), Some(Code::InvalidRequest), "{bad}");
        }
        let last = step(ctx.now);
        let late = import(&ctx, &w.store, &mut w.draws(), &[], id, &base32(SECRET), Some(ctx.now.0)).await;
        assert_eq!(code(late), Some(Code::InvalidRequest), "a Unix time in place of a step");
        let text = base32(SECRET).to_lowercase();
        let made = import(&ctx, &w.store, &mut w.draws(), &[], id, &text, Some(last)).await.unwrap();
        assert!(made.out);
        done(&w, made).await;
        let again = import(&ctx, &w.store, &mut w.draws(), &[], id, &base32(SECRET), None).await.unwrap();
        assert!(!again.out && again.writes.is_empty(), "the same secret: nothing to do");
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        assert_eq!(second(&w, &state, &now_code(&w, SECRET), 50).await.err(), Some(Code::WrongTotp), "last step");
        w.clock.advance(STEP_SECS);
        second(&w, &state, &now_code(&w, SECRET), 50).await.unwrap();
    });
}

async fn enrolled(w: &World, h: &Argon2id, signed: &Signed) -> Result<Enrolment, Code> {
    let who = signed.who(w).await.unwrap();
    let text = confirmed(w, h, &who, SET_ACTION, RIGHT).await?;
    let ctx = w.ctx();
    let right = done(w, proof::check(&ctx, &w.store, &who, &text).await.unwrap()).await;
    let made = enrol::start(&ctx, &w.store, &mut w.draws(), Approval::<900>::Proof(ActionProof::from(&right))).await;
    Ok(done(w, made.map_err(auth_chad_core::Error::code)?).await)
}

async fn confirm(w: &World, who: &auth_chad_core::Authenticated, typed: &str) -> Decision<Confirm> {
    let to = Some("jane@example.com");
    enrol::confirm(&w.ctx(), &w.store, &mut w.draws(), &[], CLIENT, who, typed, to).await.unwrap()
}

#[test]
fn an_enrolment_needs_a_proof_and_a_right_code() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        let signed = join(&w, &h, "jane").await;
        let who = signed.who(&w).await.unwrap();
        let ctx = w.ctx();
        let bare = enrol::start(&ctx, &w.store, &mut w.draws(), Approval::<900>::SignIn(&who)).await;
        assert_eq!(code(bare), Some(Code::StepUp));
        let text = confirmed(&w, &h, &who, REMOVE_ACTION, RIGHT).await.unwrap();
        let other = done(&w, proof::check(&ctx, &w.store, &who, &text).await.unwrap()).await;
        let named =
            enrol::start(&ctx, &w.store, &mut w.draws(), Approval::<900>::Proof(ActionProof::from(&other))).await;
        assert_eq!(code(named), Some(Code::StepUp), "a proof of another action");

        let enrolment = enrolled(&w, &h, &signed).await.unwrap();
        assert!(enrolment.uri.starts_with("otpauth://totp/Example:jane?secret="), "{}", enrolment.uri.as_str());
        assert!(enrolment.uri.ends_with("&issuer=Example&algorithm=SHA1&digits=6&period=30"));
        let secret = unbase32(&enrolment.secret).unwrap();
        assert_eq!(secret.len(), 20);
        let pending = row(&w, signed.user).await.unwrap();
        assert_eq!((pending.confirmed, pending.last_step), (None, None));
        assert_eq!(first(&w, &h, RIGHT, 50).await, Ok(None), "a pending secret does not ask for a code");

        let wrong = confirm(&w, &who, "000000").await;
        assert_eq!(wrong.out, Confirm::Wrong);
        done(&w, wrong).await;
        assert_eq!(row(&w, signed.user).await.unwrap().confirmed, None, "only a right code confirms it");
        let right = confirm(&w, &who, &now_code(&w, &secret)).await;
        let Confirm::Session { opened, .. } = done(&w, right).await else { unreachable!("a password session") };
        let on = row(&w, signed.user).await.unwrap();
        assert_eq!((on.confirmed, on.last_step), (Some(w.ctx().now), Some(step(w.ctx().now))));
        assert_eq!(code(signed.who(&w).await), Some(Code::Unauthenticated), "the password session ended");
        let signed = Signed { user: signed.user, opened, key: bind(40).0 };
        let now = signed.who(&w).await.unwrap();
        assert_eq!(now.method(), Some(Method::PasswordTotp), "the caller has a session with the code now");
        assert!(now.second_factor());
        let export = auth_chad_account::export(&w.store, signed.user).await.unwrap();
        let shown = export.totp.unwrap();
        assert_eq!((shown.created, shown.confirmed), (on.created, on.confirmed), "the export has no secret");
        let again = enrolled(&w, &h, &signed).await;
        assert_eq!(again.err(), Some(Code::InvalidRequest), "remove it first");
        w.clock.advance(STEP_SECS);
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        second(&w, &state, &now_code(&w, &secret), 50).await.unwrap();
    });
}

#[test]
fn a_removal_needs_a_proof_and_the_password_takes_totp_along() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        let id = jane(&w, &h).await;
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        let signed = second(&w, &state, &now_code(&w, SECRET), 50).await.unwrap();
        let who = signed.who(&w).await.unwrap();
        let ctx = w.ctx();
        let bare = enrol::remove(&ctx, &w.store, &mut w.draws(), Approval::<900>::SignIn(&who), None).await;
        assert_eq!(code(bare), Some(Code::StepUp));
        let text = confirmed(&w, &h, &who, REMOVE_ACTION, RIGHT).await.unwrap();
        let right = done(&w, proof::check(&ctx, &w.store, &who, &text).await.unwrap()).await;
        let made = enrol::remove(&ctx, &w.store, &mut w.draws(), Approval::<900>::Proof((&right).into()), None).await;
        done(&w, made.unwrap()).await;
        assert!(row(&w, id).await.is_none());
        assert_eq!(first(&w, &h, RIGHT, 50).await, Ok(None), "the password alone signs in again");

        with_totp(&w, id).await;
        let forget = auth_chad_core::owner::forget_password(&w.store, id).await.unwrap();
        assert_eq!(forget.len(), 2, "the password and its TOTP");
        w.store.commit(forget).await.unwrap();
        assert!(row(&w, id).await.is_none());
    });
}

#[test]
fn a_password_session_without_totp_is_marked_while_totp_is_required() {
    auth_chad_flow_tests::block_on(async {
        let mut w = on();
        let h = hasher(&w);
        let signed = join(&w, &h, "jane").await;
        assert!(!signed.who(&w).await.unwrap().totp_missing(), "not required");
        w.config = w.config.clone().with_totp(Totp { required: true });
        assert!(signed.who(&w).await.unwrap().totp_missing(), "required, and none");
        with_totp(&w, signed.user).await;
        assert!(!signed.who(&w).await.unwrap().totp_missing(), "confirmed now");
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        let both = second(&w, &state, &now_code(&w, SECRET), 50).await.unwrap();
        assert!(!both.who(&w).await.unwrap().totp_missing(), "a session with a code");
        let passkey = Person::join(&w, 2, "john").await;
        assert!(!passkey.who(&w).await.unwrap().totp_missing(), "a passkey session needs none");
    });
}

#[test]
fn a_state_ends_when_totp_is_removed_and_added_again() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        let id = jane(&w, &h).await;
        let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
        let forget = auth_chad_core::owner::forget_totp(&w.store, id).await.unwrap().unwrap();
        w.store.commit(vec![forget]).await.unwrap();
        w.clock.advance(1);
        with_totp(&w, id).await;
        let again = second(&w, &state, &now_code(&w, SECRET), 50).await;
        assert_eq!(again.err(), Some(Code::Ceremony), "the state is of the TOTP before");
    });
}

#[test]
fn a_full_count_of_the_account_warns_too() {
    auth_chad_flow_tests::block_on(async {
        let w = on();
        let h = hasher(&w);
        jane(&w, &h).await;
        let before = w.store.count("outbox");
        // One code for each state, so that no state is used up.
        for n in 0..PER_ACCOUNT_PER_HOUR {
            assert_eq!(w.store.count("outbox"), before, "no warning before the count is full");
            let state = first(&w, &h, RIGHT, 50).await.unwrap().unwrap();
            assert_eq!(second(&w, &state, "000000", 50).await.err(), Some(Code::WrongTotp), "code {n}");
        }
        assert_eq!(w.store.count("outbox"), before + 1, "the code that filled the count warns");
    });
}

#[test]
fn a_passkey_use_in_a_password_session_is_a_second_factor() {
    auth_chad_flow_tests::block_on(async {
        let mut w = on();
        let h = hasher(&w);
        let person = crate::password::with_passkey_password(&mut w, &h).await;
        w.config = w.config.clone().with_password_sign_in(PasswordSignIn { with_passkey: true, ..settings() });
        let (signed, _) = crate::password::sign_in(&w, &h, "jane", RIGHT, 52).await.unwrap();
        let who = signed.who(&w).await.unwrap();
        assert!(!who.second_factor(), "a password alone");
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let options = auth_chad_passkey::step_up_start(&ctx, &mut draws, &who, "admin").unwrap();
        let answer = auth_chad_flow_tests::assertion(&person.soft, person.id, &options.challenge, 2);
        let proved =
            auth_chad_passkey::step_up_finish(&ctx, &w.store, &mut draws, &who, "admin", &options.ceremony, &answer)
                .await
                .unwrap();
        let up = session::step_up(&ctx, &w.store, &mut draws, &who, &proved.out).await.unwrap();
        done(&w, up.and(proved.writes)).await;
        let who = signed.who(&w).await.unwrap();
        assert_eq!(who.method(), Some(Method::Password));
        assert!(who.second_factor(), "a passkey was used in it");
    });
}
