#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_account::{self as account, DELETE_ACTION};
use auth_chad_core::owner::SIGN_IN_APPROVES_SECS;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{
    ApiKey, AuthCode, CodeKind, Grant, Outbox as Entry, RecoveryKey, Session, Token, TokenKind, User,
};
use auth_chad_core::store::settle;
use auth_chad_core::{
    Authenticated, Code, EmailLinks, EmailProof, Error, GrantId, KeyId, Limits, Method, Proved, Reader as _, SessionId,
    Store as _, Tenant, UserId, WithoutPasskey, Write,
};
use auth_chad_email::confirm::{CONFIRM_CODES_PER_DAY, check, start};
use auth_chad_email::sign_in::{self, Answer};
use auth_chad_email::{About, CODES_PER_DAY, CODES_PER_MINUTE, Checked, EMAIL_CONFIRM, OpenSignup, Outbox};
use auth_chad_flow_tests::{NAMES, Person, RECOVERY, World, actions, block_on, code, done, new_credential};
use auth_chad_passkey as passkey;
use auth_chad_recovery as recovery;
use auth_chad_session::{self as session, Bind, Opened};
use auth_chad_signup::{FIRST_PASSKEY, first_passkey_finish, first_passkey_start};

const JANE: UserId = UserId([9; 16]);
const CLIENT: Option<&str> = Some("192.0.2.1");

/// A realm with one account that has no passkey.
async fn world(links: EmailLinks) -> World {
    let mut w = World::default();
    w.config.email_links = Some(links);
    let jane = User {
        id: JANE,
        identifier: Some("jane@example.com".into()),
        created: w.ctx().now,
        disabled: false,
        hold_until: None,
        recovered_at: None,
    };
    w.store.commit(vec![Write::insert(jane)]).await.unwrap();
    w
}

async fn log_in(w: &World, user: UserId) -> Opened {
    let proved = Proved::without_passkey(user, WithoutPasskey::EmailLink);
    done(w, session::open(&w.ctx(), &w.store, &mut w.draws(), &proved, Bind::Cookie).await.unwrap()).await
}

async fn who(w: &World, opened: &Opened) -> Result<Authenticated, Error> {
    settle(&w.store, session::authenticate_cookie(&w.ctx(), &w.store, &opened.token).await?).await
}

/// The details that a test mails with the action of a key or a consent.
fn about(action: &str) -> Option<About<'static>> {
    if action.starts_with("api_key_") {
        Some(About::ApiKey { name: "deploy", scopes: "read write", lifetime: 3600 })
    } else if action.starts_with("connect_app_") {
        Some(About::ConnectApp { app: "Agent", scopes: "read write" })
    } else {
        None
    }
}

async fn ask(w: &World, who: &Authenticated, action: &str) -> Result<(String, String), Error> {
    let asked = start(&w.ctx(), &w.store, &mut w.draws(), &Outbox, who, action, about(action)).await?;
    let state = settle(&w.store, asked).await?;
    let mail = w.store.find_by::<Entry>("attempts", 0u32.store()).await.unwrap().pop().unwrap().row;
    assert_eq!((mail.kind.as_str(), mail.to.as_str()), (EMAIL_CONFIRM, "jane@example.com"));
    let parts: Vec<&str> = mail.data.lines().next().unwrap().split(' ').collect();
    assert_eq!((parts[0], parts[2]), (action, "10"));
    Ok((state, parts[1].into()))
}

async fn take(w: &World, who: &Authenticated, state: &str, code: &str) -> Result<Checked<EmailProof>, Error> {
    settle(&w.store, check(&w.ctx(), &w.store, who, state, code).await?).await
}

async fn proof(w: &World, who: &Authenticated, action: &str) -> EmailProof {
    let (state, code) = ask(w, who, action).await.unwrap();
    let Ok(Checked::Right(proof)) = take(w, who, &state, &code).await else { unreachable!("refused") };
    proof
}

#[test]
fn a_mail_confirms_one_action_of_one_session_once() {
    block_on(async {
        let w = world(EmailLinks::default()).await;
        let (here, there) = (log_in(&w, JANE).await, log_in(&w, JANE).await);
        let (here, there) = (who(&w, &here).await.unwrap(), who(&w, &there).await.unwrap());
        let (state, right) = ask(&w, &here, "close_shop").await.unwrap();
        assert_eq!(code(take(&w, &there, &state, &right).await), Some(Code::Ceremony), "another session");
        assert_eq!(code(take(&w, &here, &format!("{state}x"), &right).await), Some(Code::Ceremony));
        let (ctx, a) = (w.ctx(), check(&w.ctx(), &w.store, &here, &state, &right).await.unwrap());
        let b = check(&ctx, &w.store, &here, &state, &right).await.unwrap();
        let Ok(Checked::Right(proof)) = settle(&w.store, a).await else { unreachable!("refused") };
        assert_eq!(code(settle(&w.store, b).await), Some(Code::Conflict), "two uses at once");
        assert_eq!(code(take(&w, &here, &state, &right).await), Some(Code::Ceremony), "once");
        assert_eq!((proof.user(), Some(proof.session()), proof.action()), (JANE, here.session(), "close_shop"));
        assert_eq!(here.fresh::<900>(w.ctx().now), Err(Error(Code::StepUp)), "it is no fresh login");
        assert_eq!(actions(&w.store, JANE).await, ["email_confirm"]);
    });
}

#[test]
fn a_wrong_code_uses_the_state_and_a_code_expires() {
    block_on(async {
        let w = world(EmailLinks::default()).await;
        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        let (state, right) = ask(&w, &jane, "a").await.unwrap();
        assert_eq!(take(&w, &jane, &state, "00000000").await, Ok(Checked::Wrong));
        assert_eq!(code(take(&w, &jane, &state, &right).await), Some(Code::Ceremony));
        let (state, right) = ask(&w, &jane, "a").await.unwrap();
        assert_eq!(code(ask(&w, &jane, "a").await), Some(Code::RateLimited), "{CODES_PER_MINUTE} a minute");
        w.clock.advance(Limits::PROFILE.email_link);
        assert_eq!(code(take(&w, &jane, &state, &right).await), Some(Code::Ceremony), "expired");
        for bad in ["", "Delete", "a b", "a:b", &"a".repeat(65)] {
            assert_eq!(code(ask(&w, &jane, bad).await), Some(Code::InvalidRequest), "{bad}");
        }
    });
}

#[test]
fn a_code_for_one_purpose_is_none_for_another() {
    block_on(async {
        let w = world(EmailLinks::default()).await;
        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        let (state, right) = ask(&w, &jane, "a").await.unwrap();
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let answer = Answer::Code { state: &state, code: &right };
        assert_eq!(code(sign_in::finish(&ctx, &w.store, &mut draws, CLIENT, answer).await), Some(Code::Ceremony));
        let asked = sign_in::start(&ctx, &w.store, &mut draws, CLIENT, "jane@example.com", None).await.unwrap();
        let (state, _) = done(&w, asked).await;
        assert_eq!(code(take(&w, &jane, &state, &right).await), Some(Code::Ceremony));
    });
}

#[test]
fn an_account_with_a_passkey_uses_it() {
    block_on(async {
        let w = world(EmailLinks { with_passkey: true, ..EmailLinks::default() }).await;
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let by_mail = who(&w, &log_in(&w, alice.id).await).await.unwrap();
        for session in [&by_mail, &alice.who(&w).await.unwrap()] {
            let asked = start(&w.ctx(), &w.store, &mut w.draws(), &Outbox, session, "a", None).await;
            assert_eq!(code(asked), Some(Code::StepUp));
        }
        let mut w = w;
        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        w.config.email_links = None;
        let off = start(&w.ctx(), &w.store, &mut w.draws(), &Outbox, &jane, "a", None).await;
        assert_eq!(code(off), Some(Code::NotFound));
    });
}

#[test]
fn a_deletion_needs_the_setting_and_its_own_action() {
    block_on(async {
        let mut w = world(EmailLinks::default()).await;
        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        let right = proof(&w, &jane, DELETE_ACTION).await;
        let other = proof(&w, &jane, "a").await;
        let ask = "jane@example.com";
        let off = account::delete_confirmed(&w.ctx(), &w.store, &mut w.draws(), &right, ask).await;
        assert_eq!(code(off), Some(Code::StepUp));
        w.config.email_links = Some(EmailLinks { delete_account: true, ..EmailLinks::default() });
        let wrong = account::delete_confirmed(&w.ctx(), &w.store, &mut w.draws(), &other, ask).await;
        assert_eq!(code(wrong), Some(Code::StepUp));
        let typed = account::delete_confirmed(&w.ctx(), &w.store, &mut w.draws(), &right, "bob@example.com").await;
        assert_eq!(code(typed), Some(Code::Unconfirmed));
        done(&w, account::delete_confirmed(&w.ctx(), &w.store, &mut w.draws(), &right, ask).await.unwrap()).await;
        assert_eq!((w.store.count("users"), w.store.count("sessions"), w.store.count("tokens")), (0, 0, 0));
    });
}

#[test]
fn the_first_passkey_replaces_the_email_link_and_ends_the_other_sessions() {
    block_on(async {
        for keep in [false, true] {
            let mut w = world(EmailLinks { with_passkey: keep, ..EmailLinks::default() }).await;
            w.config.policy.recovery_key_required = true;
            let (here, there) = (log_in(&w, JANE).await, log_in(&w, JANE).await);
            let jane = who(&w, &here).await.unwrap();
            let (ctx, mut draws) = (w.ctx(), w.draws());
            let other = proof(&w, &jane, "a").await;
            assert_eq!(code(first_passkey_start(&ctx, &w.store, &mut draws, &other, NAMES).await), Some(Code::StepUp));
            let right = proof(&w, &jane, FIRST_PASSKEY).await;
            let options = first_passkey_start(&ctx, &w.store, &mut draws, &right, NAMES).await.unwrap();
            let soft = World::passkey(3);
            let new = new_credential(&soft, &options);
            let elsewhere = who(&w, &there).await.unwrap();
            let verifier = RECOVERY;
            let stolen = first_passkey_finish(
                &ctx,
                &w.store,
                &mut draws,
                &elsewhere,
                &options.ceremony,
                &new,
                verifier.as_ref(),
                None,
            )
            .await;
            assert_eq!(code(stolen), Some(Code::Ceremony), "another session");
            let bare =
                first_passkey_finish(&ctx, &w.store, &mut draws, &jane, &options.ceremony, &new, None, None).await;
            let verifier = if keep {
                assert!(bare.is_ok(), "the mailbox stays a way in");
                None
            } else {
                assert_eq!(code(bare), Some(Code::RecoveryKeyRequired));
                verifier
            };
            let to = Some("jane@example.com");
            let made =
                first_passkey_finish(&ctx, &w.store, &mut draws, &jane, &options.ceremony, &new, verifier.as_ref(), to);
            let made = done(&w, made.await.unwrap()).await;
            assert_eq!((passkey::list(&w.store, JANE).await.unwrap().len(), made.bind), (1, Bind::Cookie));
            let key = w.store.get::<RecoveryKey>(&[JANE.store()]).await.unwrap();
            assert_eq!(key.is_some(), !keep);
            assert_eq!(code(who(&w, &here).await), Some(Code::Unauthenticated), "its cookie has a new value");
            assert_eq!(who(&w, &there).await.is_ok(), keep);
            let next = who(&w, &made.session).await.unwrap();
            assert_eq!((next.method(), next.proved_at()), (Some(Method::Passkey), Some(ctx.now)), "as after a signup");
            let row = w.store.get::<Session>(&[made.session.session.store()]).await.unwrap().unwrap().row;
            assert_eq!(row.credential, soft.credential_id);
            let left = if keep { 2 } else { 1 };
            assert_eq!((w.store.count("sessions"), w.store.count("tokens")), (left, left));
            let again = first_passkey_start(&ctx, &w.store, &mut draws, &right, NAMES).await;
            assert_eq!(code(again), Some(Code::StepUp), "only the first");
        }
    });
}

/// Asks for a link to Jane's address, and decides its use without the commit.
async fn decided(w: &World) -> auth_chad_core::Decision<Checked<sign_in::SignedIn>> {
    let (ctx, mut draws) = (w.ctx(), w.draws());
    let asked = sign_in::start(&ctx, &w.store, &mut draws, CLIENT, "jane@example.com", None).await.unwrap();
    let (state, asked) = done(w, asked).await;
    let limits = OpenSignup::default();
    let job = sign_in::mail(&ctx, &w.store, &mut draws, &Outbox, &limits, CLIENT, &asked, false).await;
    done(w, job.unwrap()).await;
    let mail = w.store.find_by::<Entry>("attempts", 0u32.store()).await.unwrap().pop().unwrap().row;
    let token = mail.data.split(' ').next().unwrap();
    let answer = Answer::Link { token, state: Some(&state), address: None };
    sign_in::finish(&ctx, &w.store, &mut draws, CLIENT, answer).await.unwrap()
}

#[test]
fn a_sign_in_and_the_first_passkey_at_the_same_moment_do_not_both_succeed() {
    block_on(async {
        for sign_in_first in [false, true] {
            let w = world(EmailLinks::default()).await;
            let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
            let right = proof(&w, &jane, FIRST_PASSKEY).await;
            let (ctx, mut draws) = (w.ctx(), w.draws());
            let options = first_passkey_start(&ctx, &w.store, &mut draws, &right, NAMES).await.unwrap();
            let new = new_credential(&World::passkey(3), &options);
            let by_mail = decided(&w).await;
            let first =
                first_passkey_finish(&ctx, &w.store, &mut draws, &jane, &options.ceremony, &new, None, None).await;
            let (first, by_mail) = (first.unwrap().writes, by_mail.writes);
            let (one, two) = if sign_in_first { (by_mail, first) } else { (first, by_mail) };
            w.store.commit(one).await.unwrap();
            assert!(w.store.commit(two).await.is_err(), "a new session must not survive the first passkey unseen");
            assert_eq!(w.store.find_by::<Session>("user", JANE.store()).await.unwrap().len(), 1);
        }
    });
}

/// What a thief of the mailbox can leave behind: a connected app with its refresh token, a code of another one, a
/// sign-in mail, and, if the application makes one, an API key.
pub(crate) async fn leave_behind(w: &World, user: UserId) {
    let now = w.ctx().now;
    let later = now.plus(Limits::PROFILE.email_link);
    let grant = Grant {
        id: GrantId([3; 16]),
        tenant: Tenant::ROOT,
        user,
        client: "reader".into(),
        scope: "notes:read".into(),
        audience: "https://api.example.com".into(),
        jkt: None,
        created: now,
        last_used: now,
    };
    let token = Token {
        hash: [4; 32],
        kind: TokenKind::Refresh,
        tenant: Tenant::ROOT,
        user: Some(user),
        device: None,
        session: None,
        grant: Some(grant.id),
        jkt: None,
        used: false,
        expires: later,
    };
    let waiting = |n, kind| AuthCode {
        hash: [n; 32],
        kind,
        tenant: Tenant::ROOT,
        user: Some(user),
        client: String::new(),
        data: "jane@example.com".into(),
        grant: None,
        expires: later,
    };
    let key = ApiKey {
        hash: [7; 32],
        id: KeyId([7; 16]),
        tenant: Tenant::ROOT,
        user,
        name: "script".into(),
        scope: String::new(),
        created: now,
        expires: later,
        last_used: None,
        last_ip: None,
        replaced: None,
    };
    let codes = [waiting(5, CodeKind::Code), waiting(6, CodeKind::SignIn)];
    let mut writes = vec![Write::insert(grant), Write::insert(token), Write::insert(key)];
    writes.extend(codes.map(Write::insert));
    w.store.commit(writes).await.unwrap();
}

#[test]
fn the_first_passkey_ends_what_the_mailbox_opened() {
    block_on(async {
        for keep in [false, true] {
            let w = world(EmailLinks { with_passkey: keep, ..EmailLinks::default() }).await;
            let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
            leave_behind(&w, JANE).await;
            let right = proof(&w, &jane, FIRST_PASSKEY).await;
            let (ctx, mut draws) = (w.ctx(), w.draws());
            let options = first_passkey_start(&ctx, &w.store, &mut draws, &right, NAMES).await.unwrap();
            let new = new_credential(&World::passkey(3), &options);
            let key = RECOVERY;
            let made =
                first_passkey_finish(&ctx, &w.store, &mut draws, &jane, &options.ceremony, &new, key.as_ref(), None);
            done(&w, made.await.unwrap()).await;
            let left = ["grants", "codes", "api_keys"].map(|t| w.store.count(t));
            assert_eq!(left, if keep { [1, 2, 1] } else { [0, 0, 0] });
            let refresh = w.store.get::<Token>(&[[4u8; 32].store()]).await.unwrap();
            assert_eq!(refresh.is_some(), keep, "the refresh token of the connected app");
        }
    });
}

#[test]
fn a_session_in_a_tenant_does_not_add_the_first_passkey() {
    block_on(async {
        let w = world(EmailLinks::default()).await;
        let opened = log_in(&w, JANE).await;
        let found = w.store.get::<Session>(&[opened.session.store()]).await.unwrap().unwrap();
        let child = Session { id: SessionId([8; 16]), parent: Some(opened.session), ..found.row.clone() };
        w.store.commit(vec![Write::insert(child)]).await.unwrap();
        let right = EmailProof::assert(JANE, SessionId([8; 16]), FIRST_PASSKEY);
        let refused = first_passkey_start(&w.ctx(), &w.store, &mut w.draws(), &right, NAMES).await;
        assert_eq!(code(refused), Some(Code::Forbidden));
    });
}

#[test]
fn a_stolen_session_does_not_use_up_the_codes_of_the_owner() {
    block_on(async {
        let w = world(EmailLinks::default()).await;
        let (stolen, mine) = (log_in(&w, JANE).await, log_in(&w, JANE).await);
        let thief = who(&w, &stolen).await.unwrap();
        let found = w.store.get::<Session>(&[stolen.session.store()]).await.unwrap().unwrap();
        let child = |n: u8| Session { id: SessionId([n; 16]), parent: Some(stolen.session), ..found.row.clone() };
        w.store.commit(vec![Write::insert(child(8))]).await.unwrap();
        for n in 0..CODES_PER_DAY {
            if n % CODES_PER_MINUTE == 0 {
                w.clock.advance(60);
            }
            ask(&w, &thief, "a").await.unwrap();
        }
        w.clock.advance(60);
        assert_eq!(code(ask(&w, &thief, "a").await), Some(Code::TooManyCodes));
        let claims = auth_chad_core::proof::Claims {
            subject: auth_chad_core::Subject::User(JANE),
            tenant: Tenant([1; 16]),
            level: auth_chad_core::Level::FirstParty,
            binding: auth_chad_core::Binding::Cookie,
            session: Some(SessionId([8; 16])),
            device: None,
            proved_at: None,
            method: Some(Method::EmailLink),
            scopes: Vec::new(),
            view: None,
        };
        let in_tenant = Authenticated::assert(claims);
        assert_eq!(
            code(ask(&w, &in_tenant, "a").await),
            Some(Code::TooManyCodes),
            "a session in a tenant is no other one"
        );
        done(&w, session::logout(&w.ctx(), &w.store, &mut w.draws(), &thief, stolen.session).await.unwrap()).await;
        proof(&w, &who(&w, &mine).await.unwrap(), FIRST_PASSKEY).await;

        let mut sent = CODES_PER_DAY + 1;
        'all: loop {
            let next = who(&w, &log_in(&w, JANE).await).await.unwrap();
            for _ in 0..CODES_PER_MINUTE {
                if code(ask(&w, &next, "a").await) == Some(Code::TooManyCodes) {
                    break 'all;
                }
                sent += 1;
            }
        }
        assert_eq!(sent, CONFIRM_CODES_PER_DAY, "all sessions together");
    });
}

#[test]
fn a_passkey_since_the_proof_stops_the_deletion() {
    block_on(async {
        let w = world(EmailLinks { delete_account: true, ..EmailLinks::default() }).await;
        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        let right = proof(&w, &jane, DELETE_ACTION).await;
        let first = proof(&w, &jane, FIRST_PASSKEY).await;
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let typed = "jane@example.com";
        let before = account::delete_confirmed(&ctx, &w.store, &mut draws, &right, typed).await.unwrap();
        let options = first_passkey_start(&ctx, &w.store, &mut draws, &first, NAMES).await.unwrap();
        let (new, key) = (new_credential(&World::passkey(3), &options), RECOVERY);
        let made = first_passkey_finish(&ctx, &w.store, &mut draws, &jane, &options.ceremony, &new, key.as_ref(), None);
        done(&w, made.await.unwrap()).await;
        assert_eq!(code(settle(&w.store, before).await), Some(Code::Conflict), "at the same moment");
        let after = account::delete_confirmed(&ctx, &w.store, &mut draws, &right, typed).await;
        assert_eq!(code(after), Some(Code::StepUp));
        assert_eq!(w.store.count("users"), 1);
    });
}

/// A thief of the mailbox starts a recovery and waits. The owner adds the first passkey before the thief uses the link.
#[test]
fn a_recovery_from_before_the_first_passkey_does_not_take_the_account() {
    block_on(async {
        for keep in [false, true] {
            let mut w = world(EmailLinks { with_passkey: keep, ..EmailLinks::default() }).await;
            w.config.email_recovery = true;
            let start = async |w: &World| {
                let account = Some(recovery::Account { user: JANE, address: "jane@example.com" });
                let started = recovery::email_start(&w.ctx(), &w.store, &mut w.draws(), account).await.unwrap();
                done(w, started).await;
                let links = w.store.find_by::<Entry>("kind", recovery::RECOVERY_LINK.to_owned().store()).await.unwrap();
                links.last().unwrap().row.data.clone()
            };
            let token = start(&w).await;
            w.clock.advance(Limits::PROFILE.recovery_wait);
            let (ctx, mut draws) = (w.ctx(), w.draws());
            let thief = recovery::link_start(&ctx, &w.store, &mut draws, &token, NAMES).await.unwrap();

            let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
            let right = proof(&w, &jane, FIRST_PASSKEY).await;
            let options = first_passkey_start(&ctx, &w.store, &mut draws, &right, NAMES).await.unwrap();
            let (new, key) = (new_credential(&World::passkey(3), &options), RECOVERY);
            let made =
                first_passkey_finish(&ctx, &w.store, &mut draws, &jane, &options.ceremony, &new, key.as_ref(), None);
            let mine = done(&w, made.await.unwrap()).await.session;

            let again = recovery::link_start(&ctx, &w.store, &mut draws, &token, NAMES).await;
            let new = new_credential(&World::passkey(4), &thief);
            let late = recovery::link_finish(&ctx, &w.store, &mut draws, &thief.ceremony, &new).await;
            if keep {
                assert!(again.is_ok() && late.is_ok(), "the mailbox still opens the account");
                continue;
            }
            assert_eq!((code(again), code(late)), (Some(Code::NotFound), Some(Code::NotFound)));
            assert!(who(&w, &mine).await.is_ok());
            let token = start(&w).await;
            let soon = recovery::link_start(&w.ctx(), &w.store, &mut w.draws(), &token, NAMES).await;
            assert_eq!(code(soon), Some(Code::Pending), "a new recovery waits in full");
        }
    });
}

/// A person without a passkey makes an API key, and gives an app write scopes, with a proof of exactly that key or consent.
#[test]
fn a_proof_approves_the_key_or_the_consent_that_it_names() {
    use auth_chad_api_key::{self as api_key, ApiKeys, Request};
    use auth_chad_core::ActionProof;
    use auth_chad_provider::{self as provider, Choice, Parameters, Provider, Scope};
    let fresh_proof = async |w: &World, who: &Authenticated, action: &str| {
        w.clock.advance(60);
        proof(w, who, action).await
    };
    block_on(async {
        let mut w = world(EmailLinks { approve_access: true, ..EmailLinks::default() }).await;
        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        w.clock.advance(SIGN_IN_APPROVES_SECS);
        let keys = ApiKeys::new("test_", &["read", "write"]).unwrap();
        let key = Request { name: " deploy ", scopes: &["write", "read"], lifetime: 3600 };
        let other = Request { scopes: &["write"], ..key };
        assert_eq!(
            api_key::action(&key),
            api_key::action(&Request { name: "deploy", scopes: &["read", "write"], ..key })
        );
        let right = fresh_proof(&w, &jane, &api_key::action(&key)).await;
        let make = async |w: &World, proof: &EmailProof, request| {
            let ctx = w.ctx();
            api_key::create::<900>(&ctx, &w.store, &mut w.draws(), &keys, ActionProof::from(proof), request).await
        };
        assert_eq!(code(make(&w, &right, other).await), Some(Code::StepUp), "another key");
        done(&w, make(&w, &right, key).await.unwrap()).await;

        let scope = |name: &str, write| Scope { name: name.into(), description: name.into(), connected: true, write };
        let offers = Provider {
            scopes: vec![scope("read", false), scope("write", true)],
            audiences: vec!["https://api.example.com/mcp".into()],
            ..Provider::default()
        };
        let doc = "https://app.example.org/client.json";
        let text =
            r#"{"client_id":"https://app.example.org/client.json","redirect_uris":["https://app.example.org/cb"]}"#;
        w.store.commit(vec![Write::insert(provider::from_document(&w.ctx(), doc, text).unwrap())]).await.unwrap();
        let ask = Parameters {
            response_type: "code".into(),
            client_id: doc.into(),
            redirect_uri: "https://app.example.org/cb".into(),
            scope: "read write".into(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            code_challenge_method: "S256".into(),
            resource: "https://api.example.com/mcp".into(),
            ..Parameters::default()
        };
        let request = async |w: &World| {
            done(w, provider::authorize(&w.ctx(), &w.store, &mut w.draws(), &offers, &ask).await.unwrap()).await
        };
        let (first, second) = (request(&w).await, request(&w).await);
        let consent = async |w: &World, id: &str, proof: Option<&EmailProof>| {
            let choice = Choice::Allow { scopes: None, proof: proof.map(ActionProof::from) };
            let d = provider::decide(&w.ctx(), &w.store, &mut w.draws(), &offers, &jane, id, choice).await;
            Ok::<_, Error>(settle(&w.store, d?).await?.granted.unwrap().scope)
        };
        assert_eq!(code(consent(&w, &first, None).await), Some(Code::StepUp));
        let for_first = fresh_proof(&w, &jane, &provider::consent_action(&first, &["write", "read"])).await;
        assert_eq!(code(consent(&w, &second, Some(&for_first)).await), Some(Code::StepUp), "another request");
        let read_only = fresh_proof(&w, &jane, &provider::consent_action(&first, &["read"])).await;
        assert_eq!(code(consent(&w, &first, Some(&read_only)).await), Some(Code::StepUp), "other scopes");
        assert_eq!(code(consent(&w, &first, Some(&right)).await), Some(Code::StepUp), "a proof of a key");
        w.config.email_links = Some(EmailLinks::default());
        assert_eq!(
            code(consent(&w, &first, Some(&for_first)).await),
            Some(Code::StepUp),
            "the application did not turn it on"
        );
        w.config.email_links = Some(EmailLinks { approve_access: true, ..EmailLinks::default() });
        assert_eq!(consent(&w, &first, Some(&for_first)).await.unwrap(), "read write");
        let fewer = Choice::Allow { scopes: Some(&["read"]), proof: None };
        let d = provider::decide(&w.ctx(), &w.store, &mut w.draws(), &offers, &jane, &second, fewer).await;
        assert_eq!(
            settle(&w.store, d.unwrap()).await.unwrap().granted.unwrap().scope,
            "read",
            "reading needs no proof"
        );

        // A session that stays after the first passkey, with a proof from before it.
        w.config.email_links = Some(EmailLinks { approve_access: true, with_passkey: true, ..EmailLinks::default() });
        let there = who(&w, &log_in(&w, JANE).await).await.unwrap();
        let later = fresh_proof(&w, &there, &api_key::action(&other)).await;
        let first = fresh_proof(&w, &jane, FIRST_PASSKEY).await;
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let options = first_passkey_start(&ctx, &w.store, &mut draws, &first, NAMES).await.unwrap();
        let new = new_credential(&World::passkey(3), &options);
        let added =
            first_passkey_finish(&ctx, &w.store, &mut draws, &jane, &options.ceremony, &new, RECOVERY.as_ref(), None);
        done(&w, added.await.unwrap()).await;
        assert_eq!(code(make(&w, &later, other).await), Some(Code::StepUp), "a passkey since the proof");
    });
}

/// A person without a passkey makes an API key, and gives an app write scopes, in the first minutes of a session that a
/// method with `approve_access` opened. Later, in a session of another method, or with a passkey, a proof is needed.
#[test]
fn a_recent_sign_in_approves_the_key_and_the_consent() {
    use auth_chad_api_key::{self as api_key, ApiKeys, Request};
    use auth_chad_core::Approval;
    use auth_chad_provider::{self as provider, Choice, Parameters, Provider, Scope};
    block_on(async {
        let mut w = world(EmailLinks { approve_access: true, ..EmailLinks::default() }).await;
        let keys = ApiKeys::new("test_", &["read", "write"]).unwrap();
        let key = Request { name: "deploy", scopes: &["write"], lifetime: 3600 };
        let make = async |w: &World, who: &Authenticated| {
            let approval: Approval<'_, 900> = who.into();
            api_key::create(&w.ctx(), &w.store, &mut w.draws(), &keys, approval, key).await
        };
        let scope = |name: &str, write| Scope { name: name.into(), description: name.into(), connected: true, write };
        let offers = Provider {
            scopes: vec![scope("read", false), scope("write", true)],
            audiences: vec!["https://api.example.com/mcp".into()],
            ..Provider::default()
        };
        let doc = "https://app.example.org/client.json";
        let text =
            r#"{"client_id":"https://app.example.org/client.json","redirect_uris":["https://app.example.org/cb"]}"#;
        w.store.commit(vec![Write::insert(provider::from_document(&w.ctx(), doc, text).unwrap())]).await.unwrap();
        let ask = Parameters {
            response_type: "code".into(),
            client_id: doc.into(),
            redirect_uri: "https://app.example.org/cb".into(),
            scope: "read write".into(),
            code_challenge: "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM".into(),
            code_challenge_method: "S256".into(),
            resource: "https://api.example.com/mcp".into(),
            ..Parameters::default()
        };
        let consent = async |w: &World, who: &Authenticated| {
            let id =
                done(w, provider::authorize(&w.ctx(), &w.store, &mut w.draws(), &offers, &ask).await.unwrap()).await;
            let d = provider::decide(&w.ctx(), &w.store, &mut w.draws(), &offers, who, &id, Choice::ALLOW).await;
            Ok::<_, Error>(settle(&w.store, d?).await?.granted.unwrap().scope)
        };

        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        w.clock.advance(SIGN_IN_APPROVES_SECS);
        done(&w, make(&w, &jane).await.unwrap()).await;
        assert_eq!(consent(&w, &jane).await.unwrap(), "read write");
        w.clock.advance(1);
        assert_eq!(code(make(&w, &jane).await), Some(Code::StepUp), "after the window");
        assert_eq!(code(consent(&w, &jane).await), Some(Code::StepUp), "after the window");

        let renewed = who(&w, &log_in(&w, JANE).await).await.unwrap();
        w.config.email_links = Some(EmailLinks::default());
        assert_eq!(code(make(&w, &renewed).await), Some(Code::StepUp), "the application did not turn it on");
        assert_eq!(code(consent(&w, &renewed).await), Some(Code::StepUp), "the application did not turn it on");
        w.config.email_links = Some(EmailLinks { approve_access: true, ..EmailLinks::default() });
        w.config.limits.fresh = 60;
        w.clock.advance(61);
        assert_eq!(code(make(&w, &renewed).await), Some(Code::StepUp), "the fresh limit is shorter");
        w.config.limits = Limits::PROFILE;

        w.config.email_links = Some(EmailLinks { approve_access: true, with_passkey: true, ..EmailLinks::default() });
        let there = who(&w, &log_in(&w, JANE).await).await.unwrap();
        let first = proof(&w, &there, FIRST_PASSKEY).await;
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let options = first_passkey_start(&ctx, &w.store, &mut draws, &first, NAMES).await.unwrap();
        let new = new_credential(&World::passkey(3), &options);
        let added =
            first_passkey_finish(&ctx, &w.store, &mut draws, &there, &options.ceremony, &new, RECOVERY.as_ref(), None);
        done(&w, added.await.unwrap()).await;
        let after = who(&w, &log_in(&w, JANE).await).await.unwrap();
        assert_eq!(code(make(&w, &after).await), Some(Code::StepUp), "an account with a passkey");
        assert_eq!(code(consent(&w, &after).await), Some(Code::StepUp), "an account with a passkey");
    });
}

/// The proof of a consent to a device code names the code in its canonical form: every spelling gives the same action.
#[test]
fn a_proof_names_the_device_code_in_any_spelling() {
    use auth_chad_core::ActionProof;
    use auth_chad_provider::{self as provider, Choice, DeviceAsk, Provider, Scope};
    block_on(async {
        let w = world(EmailLinks { approve_access: true, ..EmailLinks::default() }).await;
        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        let scope = |name: &str, write| Scope { name: name.into(), description: name.into(), connected: true, write };
        let offers = Provider {
            scopes: vec![scope("read", false), scope("write", true)],
            audiences: vec!["https://api.example.com/mcp".into()],
            device_flow: true,
            ..Provider::default()
        };
        let text = r#"{"client_name":"Agent","redirect_uris":["https://app.example.org/cb"]}"#;
        let agent = done(&w, provider::register(&w.ctx(), &mut w.draws(), &offers, text).unwrap()).await;
        let from =
            DeviceAsk { client_id: &agent.id, scope: "read write", resource: Some("https://api.example.com/mcp") };
        let started = provider::device_start(&w.ctx(), &w.store, &mut w.draws(), &offers, None, from).await;
        let started = done(&w, started.unwrap()).await;
        let spelled = started.user_code.to_lowercase().replace('-', " ");
        let action = provider::device_consent_action(&spelled, &["read", "write"]).unwrap();
        assert_eq!(Some(&action), provider::device_consent_action(&started.user_code, &["write", "read"]).as_ref());
        let for_device = proof(&w, &jane, &action).await;
        let choice = Choice::Allow { scopes: None, proof: Some(ActionProof::from(&for_device)) };
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let d = provider::device_decide(&ctx, &w.store, &mut draws, &offers, &jane, &started.user_code, choice).await;
        assert_eq!(done(&w, d.unwrap()).await.unwrap().unwrap().scope, "read write");
    });
}

/// A mail shows every scope that its code approves: a list too long for it gets no mail, and is never cut.
#[test]
fn a_mail_never_hides_a_scope() {
    block_on(async {
        let w = world(EmailLinks { approve_access: true, ..EmailLinks::default() }).await;
        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        let many: Vec<String> = (0..200).map(|n| format!("scope{n:03}")).collect();
        let scopes = many.join(" ");
        let action = auth_chad_core::proof::consent_action("r1", &[&scopes]);
        let about = About::ConnectApp { app: "Agent", scopes: &scopes };
        let asked = start(&w.ctx(), &w.store, &mut w.draws(), &Outbox, &jane, &action, Some(about)).await;
        assert_eq!(code(asked), Some(Code::InvalidRequest));
        let few = About::ConnectApp { app: "Agent", scopes: &scopes[..99] };
        let asked = start(&w.ctx(), &w.store, &mut w.draws(), &Outbox, &jane, &action, Some(few)).await;
        assert!(asked.is_ok(), "a short list");
    });
}

/// Without `approve_access`, nothing accepts the proof of a key or a consent, so nobody gets its mail.
#[test]
fn details_get_no_mail_without_approve_access() {
    block_on(async {
        let w = world(EmailLinks::default()).await;
        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        let action = auth_chad_core::proof::api_key_action("deploy", &["read"], 60);
        let about = About::ApiKey { name: "deploy", scopes: "read", lifetime: 60 };
        let asked = start(&w.ctx(), &w.store, &mut w.draws(), &Outbox, &jane, &action, Some(about)).await;
        assert_eq!(code(asked), Some(Code::Forbidden));
    });
}

#[test]
fn a_first_passkey_that_replaces_the_mailbox_ends_the_old_logins_too() {
    block_on(async {
        let mut w = world(EmailLinks::default()).await;
        w.config = w.config.clone().with_carry_over();
        let jane = who(&w, &log_in(&w, JANE).await).await.unwrap();
        let right = proof(&w, &jane, FIRST_PASSKEY).await;
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let options = first_passkey_start(&ctx, &w.store, &mut draws, &right, NAMES).await.unwrap();
        let new = new_credential(&World::passkey(3), &options);
        let added = first_passkey_finish(&ctx, &w.store, &mut draws, &jane, &options.ceremony, &new, None, None).await;
        done(&w, added.unwrap()).await;
        w.config.email_links = Some(EmailLinks { with_passkey: true, ..EmailLinks::default() });
        let old = session::CheckedOldSession { user: JANE, id: b"1", ends: w.ctx().now.plus(60) };
        let carried = session::carry_over(&w.ctx(), &w.store, &mut w.draws(), old, Bind::Cookie).await;
        assert_eq!(code(carried), Some(Code::Unauthenticated));
    });
}
