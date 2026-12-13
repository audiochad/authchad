#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_core::row::Field;
use auth_chad_core::rows::{AuthCode, Outbox as Entry, Session, Token, User};
use auth_chad_core::store::settle;
use auth_chad_core::{
    Authenticated, Code, Config, EmailLinks, Error, Limits, Method, Proved, Reader as _, Store as _, Stored, UnixTime,
    UserId, WithoutPasskey, Write, token_hash,
};
use auth_chad_email::sign_in::{self, Answer, LINKS_PER_CLIENT_PER_HOUR, SignedIn};
use auth_chad_email::{CODES_PER_MINUTE, Checked, EMAIL_KNOWN, EMAIL_SIGN_IN, OpenSignup, Outbox, WRONG_CODES_PER_DAY};
use auth_chad_flow_tests::{Person, World, actions, block_on, code, done, proof};
use auth_chad_keys::SigningKey;
use auth_chad_passkey as passkey;
use auth_chad_session::{self as session, Bind, Opened};
use auth_chad_signup::{self as signup, Permission};

const CLIENT: Option<&str> = Some("192.0.2.1");
const DAY: u64 = 24 * 60 * 60;
const JANE: &str = "jane@example.com";

fn world(links: EmailLinks) -> World {
    let mut w = World::default();
    w.config.email_links = Some(links);
    w
}

/// New accounts are on.
fn open() -> World {
    world(EmailLinks { new_accounts: true, ..EmailLinks::default() })
}

async fn mails(w: &World) -> Vec<(String, String, String)> {
    let rows = w.store.find_by::<Entry>("attempts", 0u32.store()).await.unwrap();
    rows.into_iter().map(|r| (r.row.kind, r.row.to, r.row.data)).collect()
}

struct Mailed {
    state: String,
    token: String,
    code: String,
}

async fn ask(w: &World, client: Option<&str>, address: &str, may_join: bool) -> Result<String, Error> {
    let asked = sign_in::start(&w.ctx(), &w.store, &mut w.draws(), client, address, None).await?;
    let (state, asked) = settle(&w.store, asked).await?;
    let limits = OpenSignup::default();
    let job = sign_in::mail(&w.ctx(), &w.store, &mut w.draws(), &Outbox, &limits, client, &asked, may_join).await;
    if let Ok(job) = job {
        settle(&w.store, job).await.unwrap();
    }
    Ok(state)
}

async fn mailed(w: &World, address: &str) -> Mailed {
    let state = ask(w, CLIENT, address, true).await.unwrap();
    let (kind, _, data) = mails(w).await.pop().unwrap();
    assert_eq!(kind, EMAIL_SIGN_IN);
    let parts: Vec<&str> = data.split(' ').collect();
    assert_eq!(parts[2], "10");
    Mailed { state, token: parts[0].into(), code: parts[1].into() }
}

impl Mailed {
    fn link(&self) -> Answer<'_> {
        Answer::Link { token: &self.token, state: Some(&self.state), address: None }
    }

    fn code(&self) -> Answer<'_> {
        Answer::Code { state: &self.state, code: &self.code }
    }
}

async fn finish(w: &World, answer: Answer<'_>) -> Result<Checked<SignedIn>, Error> {
    settle(&w.store, sign_in::finish(&w.ctx(), &w.store, &mut w.draws(), CLIENT, answer).await?).await
}

async fn signed_in(w: &World, answer: Answer<'_>) -> SignedIn {
    let Ok(Checked::Right(s)) = finish(w, answer).await else { unreachable!("refused") };
    s
}

async fn open_session(w: &World, user: UserId, bind: Bind) -> Result<Opened, Error> {
    let proved = Proved::without_passkey(user, WithoutPasskey::EmailLink);
    settle(&w.store, session::open(&w.ctx(), &w.store, &mut w.draws(), &proved, bind).await?).await
}

async fn cookie(w: &World, opened: &Opened) -> Result<Authenticated, Error> {
    settle(&w.store, session::authenticate_cookie(&w.ctx(), &w.store, &opened.token).await?).await
}

async fn row(w: &World, opened: &Opened) -> Stored<Session> {
    w.store.get::<Session>(&[opened.session.store()]).await.unwrap().unwrap()
}

#[test]
fn a_link_signs_in_once_and_the_token_is_stored_as_a_hash() {
    block_on(async {
        let w = open();
        let first = mailed(&w, " Jane@Example.com ").await;
        let stored = w.store.get::<AuthCode>(&[token_hash(&first.token).store()]).await.unwrap().unwrap().row;
        assert!(!format!("{stored:?}").contains(&first.token));
        let jane = signed_in(&w, first.link()).await;
        assert!(jane.created);
        assert_eq!((jane.address.display.as_str(), jane.user.identifier.as_deref()), ("Jane@example.com", Some(JANE)));
        assert_eq!(code(finish(&w, first.link()).await), Some(Code::Ceremony), "once");
        assert_eq!(code(finish(&w, first.code()).await), Some(Code::Ceremony), "the link ends the code");

        let again = mailed(&w, JANE).await;
        let back = signed_in(&w, again.code()).await;
        assert_eq!((back.created, back.user.id), (false, jane.user.id));
        assert_eq!(code(finish(&w, again.link()).await), Some(Code::Ceremony), "the code ends the link");
        assert_eq!(actions(&w.store, jane.user.id).await, ["signup", "login"]);
    });
}

#[test]
fn two_uses_at_once_open_one_session() {
    block_on(async {
        let w = open();
        let m = mailed(&w, JANE).await;
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let a = sign_in::finish(&ctx, &w.store, &mut draws, CLIENT, m.link()).await.unwrap();
        let b = sign_in::finish(&ctx, &w.store, &mut draws, CLIENT, m.code()).await.unwrap();
        assert!(settle(&w.store, a).await.is_ok());
        assert_eq!(code(settle(&w.store, b).await), Some(Code::Conflict));
        assert_eq!(w.store.count("users"), 1);

        let (one, two) = (mailed(&w, "bob@example.com").await, mailed(&w, "bob@example.com").await);
        let a = sign_in::finish(&ctx, &w.store, &mut draws, CLIENT, one.link()).await.unwrap();
        let b = sign_in::finish(&ctx, &w.store, &mut draws, CLIENT, two.link()).await.unwrap();
        assert!(settle(&w.store, a).await.is_ok());
        assert_eq!(code(settle(&w.store, b).await), Some(Code::Conflict), "two links make one account");
        assert!(!signed_in(&w, two.link()).await.created, "the second link still works, for that account");
    });
}

#[test]
fn another_browser_needs_the_address_and_a_refusal_uses_nothing() {
    block_on(async {
        let w = open();
        let (m, other) = (mailed(&w, JANE).await, mailed(&w, "bob@example.com").await);
        let link = |state, address| Answer::Link { token: &m.token, state, address };
        for (state, address) in [
            (None, None),
            (None, Some("victim@example.com")),
            (None, Some("jane")),
            (Some(other.state.as_str()), None),
            (Some("x.y"), None),
        ] {
            assert_eq!(code(finish(&w, link(state, address)).await), Some(Code::Unconfirmed), "{state:?} {address:?}");
        }
        assert!(signed_in(&w, link(None, Some("JANE@example.com"))).await.created);
    });
}

async fn peek(w: &World, token: &str) -> Result<String, Error> {
    sign_in::peek(&w.ctx(), &w.store, token).await
}

#[test]
fn with_confirm_by_press_another_browser_signs_in_the_mailed_address_and_links_nothing() {
    block_on(async {
        let w = world(EmailLinks { new_accounts: true, confirm_by_press: true, ..EmailLinks::default() });
        let waiting = Some([7; 32]);
        let asked = sign_in::start(&w.ctx(), &w.store, &mut w.draws(), CLIENT, " Jane@Example.com ", waiting).await;
        let (state, asked) = settle(&w.store, asked.unwrap()).await.unwrap();
        let limits = OpenSignup::default();
        let job = sign_in::mail(&w.ctx(), &w.store, &mut w.draws(), &Outbox, &limits, CLIENT, &asked, true).await;
        settle(&w.store, job.unwrap()).await.unwrap();
        let data = mails(&w).await.pop().unwrap().2;
        let m = Mailed { state, token: data.split(' ').next().unwrap().into(), code: String::new() };
        let peek = |token| peek(&w, token);
        let before = (w.store.count("limits"), w.store.count("codes"));
        assert_eq!(peek(&m.token).await.unwrap(), "J•••@example.com");
        assert_eq!(peek(&m.token).await.unwrap(), "J•••@example.com", "a peek uses nothing");
        assert_eq!((w.store.count("limits"), w.store.count("codes")), before);
        assert_eq!(code(peek("x").await), Some(Code::Ceremony));

        let other = mailed(&w, "bob@example.com").await;
        let link = |state, address| Answer::Link { token: &m.token, state, address };
        for (state, address) in
            [(None, Some("victim@example.com")), (Some(other.state.as_str()), None), (Some("x.y"), None)]
        {
            assert_eq!(code(finish(&w, link(state, address)).await), Some(Code::Unconfirmed), "{state:?} {address:?}");
        }
        let jane = signed_in(&w, link(None, None)).await;
        assert_eq!((jane.address.key.as_str(), jane.created, jane.link), (JANE, true, None), "the waiting login stays");
        assert_eq!(code(peek(&m.token).await), Some(Code::Ceremony), "used");
        assert_eq!(code(finish(&w, link(None, None)).await), Some(Code::Ceremony));

        let late = mailed(&w, JANE).await;
        w.clock.advance(Limits::PROFILE.email_link);
        assert_eq!(code(peek(&late.token).await), Some(Code::Ceremony), "expired");
    });
}

#[test]
fn without_confirm_by_press_there_is_no_peek() {
    block_on(async {
        let w = open();
        let m = mailed(&w, JANE).await;
        assert_eq!(code(peek(&w, &m.token).await), Some(Code::NotFound));
        let alone = Answer::Link { token: &m.token, state: None, address: None };
        assert_eq!(code(finish(&w, alone).await), Some(Code::Unconfirmed));
        let w = World::default();
        assert_eq!(code(peek(&w, &m.token).await), Some(Code::NotFound), "links off");
    });
}

#[test]
fn a_link_and_a_code_expire_and_each_token_has_one_purpose() {
    block_on(async {
        let w = open();
        let m = mailed(&w, JANE).await;
        w.clock.advance(Limits::PROFILE.email_link);
        assert_eq!(code(finish(&w, m.link()).await), Some(Code::Ceremony));
        assert_eq!(code(finish(&w, m.code()).await), Some(Code::Ceremony));
        assert_eq!(
            code(finish(&w, Answer::Link { token: "x", state: None, address: Some(JANE) }).await),
            Some(Code::Ceremony)
        );

        let m = mailed(&w, JANE).await;
        let entered = session::enter_with_code(&w.ctx(), &w.store, &mut w.draws(), &m.token, "v", Bind::Cookie).await;
        assert_eq!(code(entered), Some(Code::InvalidGrant), "a link is no other code");
        let signup = auth_chad_email::signup_start(
            &w.ctx(),
            &w.store,
            &mut w.draws(),
            &Outbox,
            &OpenSignup::default(),
            CLIENT,
            "new@example.com",
        )
        .await;
        let state = done(&w, signup.unwrap()).await;
        assert_eq!(code(finish(&w, Answer::Code { state: &state, code: "0" }).await), Some(Code::Ceremony));
    });
}

#[test]
fn asking_reads_nothing_about_the_address() {
    block_on(async {
        let w = world(EmailLinks::default());
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let keyless =
            User { id: UserId([9; 16]), identifier: Some("kayla@example.com".into()), ..user(&w, alice.id).await };
        let disabled = User {
            id: UserId([8; 16]),
            identifier: Some("diana@example.com".into()),
            disabled: true,
            ..keyless.clone()
        };
        w.store.commit(vec![Write::insert(keyless), Write::insert(disabled)]).await.unwrap();
        let mut lengths = Vec::new();
        for (address, mail) in [
            ("kayla@example.com", Some(EMAIL_SIGN_IN)),
            ("alice@example.com", Some(EMAIL_KNOWN)),
            ("diana@example.com", None),
            ("nobdy@example.com", None),
        ] {
            let before = (w.store.count("limits"), w.store.count("codes"), mails(&w).await.len());
            let asked = sign_in::start(&w.ctx(), &w.store, &mut w.draws(), CLIENT, address, None).await.unwrap();
            assert_eq!(asked.writes.len(), 1, "the same write for every address");
            lengths.push(asked.out.0.len());
            let (_, asked) = done(&w, asked).await;
            assert_eq!(w.store.count("limits"), before.0 + 1);
            let limits = OpenSignup::default();
            let job = sign_in::mail(&w.ctx(), &w.store, &mut w.draws(), &Outbox, &limits, CLIENT, &asked, true).await;
            done(&w, job.unwrap()).await;
            let sent = mails(&w).await;
            assert_eq!(sent.get(before.2).map(|m| m.0.as_str()), mail, "{address}");
            assert_eq!(w.store.count("codes") - before.1, usize::from(mail == Some(EMAIL_SIGN_IN)), "{address}");
        }
        assert!(lengths.iter().all(|l| *l == lengths[0]), "{lengths:?}");
    });
}

async fn user(w: &World, id: UserId) -> User {
    w.store.get::<User>(&[id.store()]).await.unwrap().unwrap().row
}

#[test]
fn addresses_are_limited_without_an_answer_and_clients_with_one() {
    block_on(async {
        let w = open();
        for _ in 0..=CODES_PER_MINUTE {
            ask(&w, CLIENT, JANE, true).await.unwrap();
        }
        assert_eq!(mails(&w).await.len(), CODES_PER_MINUTE, "the answer does not show the limit");
        for n in CODES_PER_MINUTE + 1..LINKS_PER_CLIENT_PER_HOUR {
            ask(&w, CLIENT, &format!("p{n}@example.com"), false).await.unwrap();
        }
        assert_eq!(code(ask(&w, CLIENT, JANE, true).await), Some(Code::RateLimited));
        ask(&w, Some("192.0.2.2"), JANE, true).await.unwrap();
        assert_eq!(code(ask(&w, Some("192.0.2.3"), "jane", true).await), Some(Code::InvalidRequest));
    });
}

#[test]
fn a_wrong_code_uses_the_state_and_not_the_link() {
    block_on(async {
        let w = open();
        let m = mailed(&w, JANE).await;
        let wrong = Answer::Code { state: &m.state, code: "00000000" };
        assert_eq!(finish(&w, wrong).await, Ok(Checked::Wrong));
        assert_eq!(code(finish(&w, m.code()).await), Some(Code::Ceremony), "one try");
        let typed = Answer::Link { token: &m.token, state: None, address: Some(JANE) };
        signed_in(&w, typed).await;

        let m = mailed(&w, JANE).await;
        let (a, b) = m.code.split_at(4);
        let spaced = format!(" {}-{} ", a.to_lowercase(), b.replace('0', "o").replace('1', "l"));
        signed_in(&w, Answer::Code { state: &m.state, code: &spaced }).await;
        for _ in 1..WRONG_CODES_PER_DAY {
            w.clock.advance(60);
            let m = mailed(&w, JANE).await;
            let wrong = Answer::Code { state: &m.state, code: "00000000" };
            assert_eq!(finish(&w, wrong).await, Ok(Checked::Wrong));
        }
        w.clock.advance(60);
        let before = mails(&w).await.len();
        ask(&w, CLIENT, JANE, true).await.unwrap();
        assert_eq!(mails(&w).await.len(), before, "no mail for this client after 5 wrong codes");
    });
}

#[test]
fn new_accounts_need_the_setting_the_hook_and_the_policy() {
    block_on(async {
        for (mut w, may_join) in [(world(EmailLinks::default()), true), (open(), false), (open(), true)] {
            if may_join && w.config.email_links.unwrap().new_accounts {
                w.config.policy.signup = vec![auth_chad_core::SignupMode::Invite];
            }
            ask(&w, CLIENT, JANE, may_join).await.unwrap();
            assert_eq!((mails(&w).await.len(), w.store.count("codes")), (0, 0));
        }
        let mut w = open();
        let m = mailed(&w, JANE).await;
        w.config.email_links = Some(EmailLinks::default());
        assert_eq!(code(finish(&w, m.link()).await), Some(Code::Ceremony), "the setting is checked again");
        w.config.email_links = None;
        assert_eq!(code(finish(&w, m.link()).await), Some(Code::NotFound));
        assert_eq!(code(ask(&w, CLIENT, JANE, true).await), Some(Code::NotFound));
    });
}

#[test]
fn what_changed_after_the_mail_ends_the_link() {
    block_on(async {
        let w = open();
        let jane = signed_in(&w, mailed(&w, JANE).await.link()).await.user;
        let bob = signed_in(&w, mailed(&w, "bob@example.com").await.link()).await.user;

        let m = mailed(&w, JANE).await;
        done(&w, session::set_disabled(&w.ctx(), &w.store, &mut w.draws(), jane.id, true).await.unwrap()).await;
        done(&w, session::set_disabled(&w.ctx(), &w.store, &mut w.draws(), jane.id, false).await.unwrap()).await;
        assert_eq!(code(finish(&w, m.link()).await), Some(Code::Ceremony), "disabled meanwhile");

        w.clock.advance(60);
        let m = mailed(&w, JANE).await;
        let moved = |u: &Stored<User>, to: &str| u.replace(User { identifier: Some(to.into()), ..u.row.clone() });
        let (j, b) = (load(&w, jane.id).await, load(&w, bob.id).await);
        w.store.commit(vec![moved(&j, "jane@example.org"), moved(&b, JANE)]).await.unwrap();
        assert_eq!(code(finish(&w, m.link()).await), Some(Code::Ceremony), "another account has the address");

        let m = mailed(&w, "jane@example.org").await;
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let decided = sign_in::finish(&ctx, &w.store, &mut draws, CLIENT, m.link()).await.unwrap();
        let now = load(&w, jane.id).await;
        w.store.race(now.replace(User { disabled: true, ..now.row.clone() }));
        assert_eq!(code(settle(&w.store, decided).await), Some(Code::Conflict), "disabled at the same moment");
    });
}

async fn load(w: &World, id: UserId) -> Stored<User> {
    w.store.get::<User>(&[id.store()]).await.unwrap().unwrap()
}

#[test]
fn an_account_with_a_passkey_needs_the_setting() {
    block_on(async {
        let mut w = world(EmailLinks { with_passkey: true, ..EmailLinks::default() });
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let m = mailed(&w, "alice@example.com").await;
        w.config.email_links = Some(EmailLinks::default());
        assert_eq!(code(finish(&w, m.link()).await), Some(Code::Ceremony));
        w.config.email_links = Some(EmailLinks { with_passkey: true, ..EmailLinks::default() });
        assert_eq!(signed_in(&w, m.link()).await.user.id, alice.id);
    });
}

#[test]
fn a_session_without_a_passkey_is_never_fresh_and_has_its_own_limits() {
    block_on(async {
        let mut w = open();
        let jane = signed_in(&w, mailed(&w, JANE).await.link()).await.user;
        let opened = open_session(&w, jane.id, Bind::Cookie).await.unwrap();
        assert_eq!(opened.expires_in, 365 * DAY);
        let who = cookie(&w, &opened).await.unwrap();
        assert_eq!((who.method(), who.proved_at()), (Some(Method::EmailLink), None));
        assert_eq!(who.fresh::<900>(w.ctx().now), Err(Error(Code::StepUp)));
        for _ in 0..12 {
            w.clock.advance(30 * DAY - 1);
            assert!(cookie(&w, &opened).await.is_ok(), "30 days, extended by use");
        }
        w.clock.advance(6 * DAY);
        assert_eq!(code(cookie(&w, &opened).await), Some(Code::Unauthenticated), "a year in all");

        let opened = open_session(&w, jane.id, Bind::Cookie).await.unwrap();
        w.clock.advance(30 * DAY);
        assert_eq!(code(cookie(&w, &opened).await), Some(Code::Unauthenticated), "30 days without use");

        let long = Limits { without_passkey_idle: 90 * DAY, without_passkey_absolute: u64::MAX, ..Limits::PROFILE };
        let tight = |c: Config, l| c.with_limits(l).limits;
        let got = tight(w.config.clone(), long);
        assert_eq!((got.without_passkey_idle, got.without_passkey_absolute), (30 * DAY, 365 * DAY), "only tighter");
        w.config.limits = tight(w.config.clone(), Limits { without_passkey_idle: DAY, ..Limits::PROFILE });
        let opened = open_session(&w, jane.id, Bind::Cookie).await.unwrap();
        w.clock.advance(DAY);
        assert_eq!(code(cookie(&w, &opened).await), Some(Code::Unauthenticated));
    });
}

#[test]
fn a_native_app_signs_in_with_the_code_and_its_key() {
    block_on(async {
        let w = open();
        let jane = signed_in(&w, mailed(&w, JANE).await.code()).await.user;
        let key = SigningKey::ed25519(&[5; 32]);
        let bind = Bind::Key { jkt: key.public().thumbprint(), native: true };
        let mut opened = open_session(&w, jane.id, bind).await.unwrap();
        for _ in 0..12 {
            w.clock.advance(30 * DAY - 1);
            let proof = proof(&w, &key, Some(&opened.token));
            opened = done(&w, session::renew(&w.ctx(), &w.store, &mut w.draws(), &opened.token, &proof).await.unwrap())
                .await;
        }
        let other = SigningKey::ed25519(&[6; 32]);
        let wrong = proof(&w, &other, Some(&opened.token));
        let stolen = session::renew(&w.ctx(), &w.store, &mut w.draws(), &opened.token, &wrong).await;
        assert_eq!(code(stolen), Some(Code::Unauthenticated), "the token is bound to the key");
        w.clock.advance(6 * DAY);
        let proof = proof(&w, &key, Some(&opened.token));
        let late = session::renew(&w.ctx(), &w.store, &mut w.draws(), &opened.token, &proof).await;
        assert_eq!(code(late), Some(Code::Unauthenticated), "a year in all, also for a native app");
    });
}

#[test]
fn strict_policies_and_the_switch_end_the_sessions() {
    block_on(async {
        let mut w = open();
        let jane = signed_in(&w, mailed(&w, JANE).await.link()).await.user;
        let opened = open_session(&w, jane.id, Bind::Cookie).await.unwrap();
        let config = w.config.clone();
        let cases: [fn(&mut Config); 4] = [
            |c| c.email_links = None,
            |c| c.policy.device_bound_passkeys = true,
            |c| c.policy.max_proof_age = 365 * DAY,
            |c| c.policy.key_bound = true,
        ];
        for change in cases {
            change(&mut w.config);
            assert_eq!(code(cookie(&w, &opened).await), Some(Code::Unauthenticated));
            assert_eq!(code(open_session(&w, jane.id, Bind::Cookie).await), Some(Code::Forbidden));
            w.config = config.clone();
            assert!(cookie(&w, &opened).await.is_ok());
        }
        let stored = row(&w, &opened).await.row;
        assert_eq!((stored.method, stored.credential.as_slice()), (Method::EmailLink, [].as_slice()));
    });
}

#[test]
fn a_passkey_makes_the_session_fresh_and_keeps_its_method() {
    block_on(async {
        let w = world(EmailLinks { with_passkey: true, ..EmailLinks::default() });
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let opened = open_session(&w, alice.id, Bind::Cookie).await.unwrap();
        let who = cookie(&w, &opened).await.unwrap();
        let proved = Proved::assert(alice.id, alice.soft.credential_id.clone(), w.ctx().now);
        let up = session::step_up(&w.ctx(), &w.store, &mut w.draws(), &who, &proved).await.unwrap();
        let next = done(&w, up).await.unwrap();
        let who = cookie(&w, &next).await.unwrap();
        assert_eq!((who.method(), who.fresh::<900>(w.ctx().now).is_ok()), (Some(Method::EmailLink), true));

        let (ctx, mut draws) = (w.ctx(), w.draws());
        let options =
            passkey::add_start(&ctx, &w.store, &mut draws, alice.fresh(&w).await, auth_chad_flow_tests::NAMES);
        let options = options.await.unwrap();
        let soft = World::passkey(2);
        let new = auth_chad_flow_tests::new_credential(&soft, &options);
        let fresh = alice.fresh(&w).await;
        done(&w, passkey::add_finish(&ctx, &w.store, &mut draws, fresh, &options.ceremony, &new, None).await.unwrap())
            .await;
        done(&w, passkey::remove(&ctx, &w.store, &mut draws, fresh, &alice.soft.credential_id, None).await.unwrap())
            .await;
        assert_eq!(row(&w, &next).await.row.proved_at, UnixTime(0), "the removed passkey does not keep it fresh");
    });
}

#[test]
fn a_passkey_session_can_have_the_limits_of_the_others() {
    block_on(async {
        let mut w = world(EmailLinks { with_passkey: true, ..EmailLinks::default() });
        w.config.email_identity = true;
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let short = alice.login(&w, &alice.soft, Bind::Cookie, 1).await.unwrap();
        let normal = w.config.clone();
        w.config = normal.clone().with_long_passkey_sessions().unwrap();
        let l = Limits::PROFILE;
        let long = alice.login(&w, &alice.soft, Bind::Cookie, 2).await.unwrap();
        assert_eq!((short.expires_in, long.expires_in), (l.browser_absolute, l.without_passkey_absolute));
        for _ in 0..12 {
            w.clock.advance(l.without_passkey_idle - 1);
            w.store.prune(w.ctx().now).await.unwrap();
            let who = cookie(&w, &long).await.unwrap();
            assert_eq!(code(who.fresh::<900>(w.ctx().now)), Some(Code::StepUp), "a fresh login is as short as before");
        }
        w.config = normal;
        assert_eq!(code(cookie(&w, &long).await), Some(Code::Unauthenticated), "turned off");
        w.config = w.config.clone().with_long_passkey_sessions().unwrap();
        assert!(cookie(&w, &long).await.is_ok());
        w.clock.advance(l.without_passkey_absolute - 12 * (l.without_passkey_idle - 1));
        assert_eq!(code(cookie(&w, &long).await), Some(Code::Unauthenticated), "the longest life");
    });
}

#[test]
fn a_policy_with_another_provider_ends_the_session_with_the_browser_limits() {
    block_on(async {
        let mut w = open();
        let jane = signed_in(&w, mailed(&w, JANE).await.link()).await.user;
        let key = SigningKey::ed25519(&[5; 32]);
        let native = Bind::Key { jkt: key.public().thumbprint(), native: true };
        let l = w.config.limits;
        assert!(l.browser_idle < l.without_passkey_idle && l.browser_absolute < l.without_passkey_absolute);
        let alive = async |w: &World, o: &Opened, bind: Bind| match bind {
            Bind::Cookie => cookie(w, o).await.is_ok(),
            Bind::Key { .. } => {
                let proof = proof(w, &key, Some(&o.token));
                session::authenticate_key(&w.ctx(), &w.store, &o.token, &proof).await.is_ok()
            }
        };
        for bind in [Bind::Cookie, native] {
            for age in [l.browser_idle, l.browser_absolute] {
                w.config.policy.external.clear();
                let opened = open_session(&w, jane.id, bind).await.unwrap();
                let found = row(&w, &opened).await;
                let now = w.ctx().now;
                let (created, renewed) = if age == l.browser_idle { (now, now) } else { (now, now.plus(age)) };
                w.store.commit(vec![found.replace(Session { created, renewed, ..found.row.clone() })]).await.unwrap();
                let tokens = w.store.find_by::<Token>("session", Some(opened.session).store()).await.unwrap();
                let long = |t: &Stored<Token>| t.replace(Token { expires: now.plus(365 * DAY), ..t.row.clone() });
                w.store.commit(tokens.iter().map(long).collect()).await.unwrap();
                w.clock.advance(age);
                w.config.policy.external = vec!["https://id.example.com".into()];
                assert!(!alive(&w, &opened, bind).await, "{bind:?} {age}");
                w.config.policy.external.clear();
                assert!(alive(&w, &opened, bind).await, "{bind:?} {age}: only because of the policy");
            }
        }
    });
}

#[test]
fn without_the_setting_a_session_ends_soon_when_the_account_has_a_passkey() {
    block_on(async {
        let mut w = world(EmailLinks { with_passkey: true, ..EmailLinks::default() });
        let alice = Person::join(&w, 1, "alice@example.com").await;
        let key = SigningKey::ed25519(&[5; 32]);
        let bind = Bind::Key { jkt: key.public().thumbprint(), native: true };
        let page = open_session(&w, alice.id, Bind::Cookie).await.unwrap();
        let app = open_session(&w, alice.id, bind).await.unwrap();
        let renew = async |w: &World| {
            let proof = proof(w, &key, Some(&app.token));
            session::renew(&w.ctx(), &w.store, &mut w.draws(), &app.token, &proof).await.map(|_| ())
        };
        w.clock.advance(300);
        assert!(cookie(&w, &page).await.is_ok() && renew(&w).await.is_ok());
        w.config.email_links = Some(EmailLinks::default());
        assert_eq!(code(renew(&w).await), Some(Code::Unauthenticated), "the access token is the last one");
        w.clock.advance(300);
        assert_eq!(code(cookie(&w, &page).await), Some(Code::Unauthenticated), "at most 5 minutes");
        assert!(alice.who(&w).await.is_ok(), "a session with the passkey stays");
    });
}

#[test]
fn the_mail_goes_to_the_address_of_the_account() {
    block_on(async {
        let w = open();
        signed_in(&w, mailed(&w, JANE).await.link()).await;
        let m = mailed(&w, "JANE@Example.com").await;
        assert_eq!(mails(&w).await.pop().unwrap().1, JANE);
        assert_eq!(signed_in(&w, m.code()).await.address.display, JANE, "the address that the mail proved");
        Person::join(&w, 1, "alice@example.com").await;
        ask(&w, CLIENT, "ALICE@example.com", true).await.unwrap();
        let (kind, to, _) = mails(&w).await.pop().unwrap();
        assert_eq!((kind.as_str(), to.as_str()), (EMAIL_KNOWN, "alice@example.com"));
    });
}

#[test]
fn requests_at_the_same_moment_do_not_pass_the_limit_of_an_address() {
    block_on(async {
        let w = open();
        let (ctx, mut draws, limits) = (w.ctx(), w.draws(), OpenSignup::default());
        let mut waiting = Vec::new();
        for _ in 0..10 {
            let asked = sign_in::start(&ctx, &w.store, &mut draws, CLIENT, JANE, None).await.unwrap();
            waiting.push(done(&w, asked).await.1);
        }
        // Every round decides for all of them before it commits one.
        for round in 1..=CODES_PER_MINUTE + 1 {
            let mut jobs = Vec::new();
            for asked in &waiting {
                jobs.push(sign_in::mail(&ctx, &w.store, &mut draws, &Outbox, &limits, CLIENT, asked, true).await);
            }
            for job in jobs.into_iter().flatten() {
                settle(&w.store, job).await.ok();
            }
            assert_eq!(mails(&w).await.len(), round.min(CODES_PER_MINUTE));
        }

        let mut jobs = Vec::new();
        for _ in 0..4 {
            let to = "bob@example.com";
            jobs.push(auth_chad_email::signup_start(&ctx, &w.store, &mut draws, &Outbox, &limits, CLIENT, to).await);
        }
        let mut sent = 0;
        for job in jobs {
            sent += usize::from(settle(&w.store, job.unwrap()).await.is_ok());
        }
        assert_eq!(sent, 1, "the same for a signup code");
    });
}

/// With email identity, an invite for an address and the account that it makes have the lookup key.
#[test]
fn an_invite_as_written_makes_the_account_that_a_mail_finds() {
    block_on(async {
        let mut w = open();
        let invite = |w: &World| signup::create_invite(&w.ctx(), &mut w.draws(), None, Some("Jane@Example.com"), "");
        let before = done(&w, invite(&w)).await;
        w.config.email_identity = true;
        let made = done(&w, invite(&w)).await;
        for token in [&before.token, &made.token] {
            let read = signup::invite(&w.ctx(), &w.store, token_hash(token)).await.unwrap();
            assert_eq!(read.row.identifier.as_deref(), Some(JANE));
        }

        let typed = Some("JANE@example.com");
        let jane = Person::join_with(&w, 1, Permission::Invite(&before.token), typed).await;
        assert_eq!(user(&w, jane.id).await.identifier.as_deref(), Some(JANE));
        ask(&w, CLIENT, "Jane@Example.com", true).await.unwrap();
        assert_eq!(mails(&w).await.pop().unwrap().0, EMAIL_KNOWN, "no second account");
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let again = Permission::Invite(&made.token);
        let again = signup::start(&ctx, &w.store, &mut draws, again, None, auth_chad_flow_tests::NAMES).await;
        assert_eq!(code(again), Some(Code::Taken));
    });
}

/// An account from before email identity has its address as written. A signup with that text is the same person.
#[test]
fn an_account_with_the_address_as_written_stops_a_second_one() {
    block_on(async {
        let mut w = open();
        let text = "Jane@Example.com";
        let names = auth_chad_flow_tests::NAMES;
        let invite = async |w: &World, text| {
            done(w, signup::create_invite(&w.ctx(), &mut w.draws(), None, text, "")).await.token
        };
        // A signup that started before the other account got this text.
        w.config.email_identity = true;
        let (named, open_to_all) = (invite(&w, Some(text)).await, invite(&w, None).await);
        let cases = [(named.as_str(), None), (open_to_all.as_str(), Some(text))];
        let mut started = Vec::new();
        for (token, typed) in cases {
            let permission = Permission::Invite(token);
            let options = signup::start(&w.ctx(), &w.store, &mut w.draws(), permission, typed, names).await.unwrap();
            started.push(options);
        }
        w.config.email_identity = false;
        Person::join(&w, 1, text).await;
        w.config.email_identity = true;
        for (token, typed) in cases {
            let permission = Permission::Invite(token);
            let again = signup::start(&w.ctx(), &w.store, &mut w.draws(), permission, typed, names).await;
            assert_eq!(code(again), Some(Code::Taken), "{typed:?}");
        }
        for options in started {
            let new = auth_chad_flow_tests::new_credential(&World::passkey(2), &options);
            let key = auth_chad_flow_tests::RECOVERY;
            let late = signup::finish(&w.ctx(), &w.store, &mut w.draws(), &options.ceremony, &new, key.as_ref()).await;
            assert_eq!(code(late), Some(Code::Taken));
        }
        assert_eq!(w.store.count("users"), 1);
    });
}

/// Fills the count to its last place, asks for one address, then for an own mailbox.
#[test]
fn the_last_place_of_an_hour_does_not_show_an_account() {
    block_on(async {
        let full = EmailLinks { new_accounts: true, ..EmailLinks::default() };
        for limits in [EmailLinks { per_hour: 3, ..full }, EmailLinks { per_domain_per_hour: 3, ..full }] {
            for known in [false, true] {
                let w = world(limits);
                Person::join(&w, 1, "passkey@example.com").await;
                Person::join(&w, 2, "off@example.com").await;
                let off = load(&w, by_name(&w, "off@example.com").await).await;
                w.store.commit(vec![off.replace(User { disabled: true, ..off.row.clone() })]).await.unwrap();
                let asked = if known { ["passkey@example.com", "off@example.com"] } else { ["a@example.com", JANE] };
                ask(&w, CLIENT, "filler@example.com", true).await.unwrap();
                for x in asked {
                    ask(&w, Some("192.0.2.2"), x, true).await.unwrap();
                }
                let before = mails(&w).await.len();
                ask(&w, Some("192.0.2.3"), "own@example.com", true).await.unwrap();
                assert_eq!(mails(&w).await.len(), before, "known {known}: the hour is full");
                ask(&w, Some("192.0.2.3"), "passkey@example.com", true).await.unwrap();
                assert_eq!(mails(&w).await.len(), before + 1, "an account still gets its mail");
                w.clock.advance(60 * 60);
                ask(&w, Some("192.0.2.3"), "own@example.com", true).await.unwrap();
                assert_eq!(mails(&w).await.len(), before + 2);
            }
        }
    });
}

async fn by_name(w: &World, key: &str) -> UserId {
    auth_chad_email::by_key(&w.store, key).await.unwrap().unwrap().row.id
}

#[test]
fn a_new_address_that_signs_in_does_not_use_the_limits_of_open_signup() {
    block_on(async {
        for limits in [
            OpenSignup { per_hour: 1, ..OpenSignup::default() },
            OpenSignup { per_domain_per_hour: 1, ..OpenSignup::default() },
            OpenSignup { per_ip_per_hour: 1, ..OpenSignup::default() },
        ] {
            let w = open();
            let (ctx, mut draws) = (w.ctx(), w.draws());
            let asked = sign_in::start(&ctx, &w.store, &mut draws, CLIENT, JANE, None).await.unwrap();
            let (_, asked) = done(&w, asked).await;
            let job = sign_in::mail(&ctx, &w.store, &mut draws, &Outbox, &limits, CLIENT, &asked, true).await;
            done(&w, job.unwrap()).await;
            assert_eq!(mails(&w).await.len(), 1);
            let to = "bob@example.com";
            let other = auth_chad_email::signup_start(&ctx, &w.store, &mut draws, &Outbox, &limits, CLIENT, to).await;
            assert!(other.is_ok(), "{limits:?}");
        }
    });
}
