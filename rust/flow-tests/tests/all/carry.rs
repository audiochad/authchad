#![allow(clippy::unwrap_used)]

use auth_chad_core::policy::Policy;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{MemberState, Session, User};
use auth_chad_core::{
    Authenticated, Code, EmailLinks, Error, Limits, Method, Reader as _, Store as _, Tenant, UnixTime, UserId, Write,
    token_hash,
};
use auth_chad_flow_tests::*;
use auth_chad_keys::SigningKey;
use auth_chad_provider::{
    self as provider, Carried, ClientAuth, Exchange, OldGrant, OldToken, Provider, Scope, TokenRequest, TokenResponse,
};
use auth_chad_recovery as recovery;
use auth_chad_session::{self as session, Bind, CheckedOldSession, Opened};
use auth_chad_tenant as tenant;

const DAY: u64 = 24 * 60 * 60;
const JANE: UserId = UserId([7; 16]);
const API: &str = "https://api.example.com/mcp";
const APP: &str = "old-client-1";
const REFRESH: &str = "old_refresh_text";
const ACCESS: &str = "old_access_text";

fn user(id: UserId) -> User {
    User { id, identifier: None, created: UnixTime(1), disabled: false, hold_until: None, recovered_at: None }
}

/// Jane's account has no passkey.
async fn world() -> World {
    let mut w = World::default();
    w.config = w.config.with_email_links(EmailLinks::default()).with_carry_over();
    w.store.commit(vec![Write::insert(user(JANE))]).await.unwrap();
    w
}

async fn change(w: &World, edit: impl Fn(&mut User)) {
    let found = w.store.get::<User>(&[JANE.store()]).await.unwrap().unwrap();
    let mut next = found.row.clone();
    edit(&mut next);
    w.store.commit(vec![found.replace(next)]).await.unwrap();
}

fn old(w: &World, id: &'static [u8], secs: u64) -> CheckedOldSession<'static> {
    CheckedOldSession { user: JANE, id, ends: w.ctx().now.plus(secs) }
}

async fn carry(w: &World, old: CheckedOldSession<'_>, bind: Bind) -> Result<Opened, Error> {
    attempt(w, session::carry_over(&w.ctx(), &w.store, &mut w.draws(), old, bind).await).await
}

async fn cookie(w: &World, opened: &Opened) -> Result<Authenticated, Error> {
    attempt(w, session::authenticate_cookie(&w.ctx(), &w.store, &opened.token).await).await
}

#[test]
fn a_carried_session_is_never_fresh_and_ends_with_the_old_one() {
    block_on(async {
        let w = world().await;
        let page = carry(&w, old(&w, b"1", 40 * DAY), Bind::Cookie).await.unwrap();
        assert_eq!(page.expires_in, 40 * DAY);
        let key = SigningKey::ed25519(&[5; 32]);
        let native = Bind::Key { jkt: key.public().thumbprint(), native: true };
        let app = carry(&w, old(&w, b"2", 40 * DAY), native).await.unwrap();
        let who = cookie(&w, &page).await.unwrap();
        assert_eq!((who.user(), who.method()), (Ok(JANE), Some(Method::CarriedOver)));
        assert_eq!(code(who.fresh::<900>(w.ctx().now)), Some(Code::StepUp));
        assert_eq!(actions(&w.store, JANE).await, ["login", "login"]);
        let renew = async || {
            let proof = proof(&w, &key, Some(&app.token));
            attempt(&w, session::renew(&w.ctx(), &w.store, &mut w.draws(), &app.token, &proof).await).await
        };
        for wait in [20 * DAY, 20 * DAY - 1] {
            w.clock.advance(wait);
            w.store.prune(w.ctx().now).await.unwrap();
            assert!(cookie(&w, &page).await.is_ok() && renew().await.is_ok());
        }
        let row = w.store.get::<Session>(&[page.session.store()]).await.unwrap().unwrap().row;
        assert_eq!(row.expires, w.ctx().now.plus(1), "use does not move the end");
        w.clock.advance(1);
        assert_eq!(code(cookie(&w, &page).await), Some(Code::Unauthenticated));
        assert_eq!(code(renew().await), Some(Code::Unauthenticated));
    });
}

#[test]
fn an_old_session_opens_one_session() {
    block_on(async {
        let w = world().await;
        let decide =
            async || session::carry_over(&w.ctx(), &w.store, &mut w.draws(), old(&w, b"1", DAY), Bind::Cookie).await;
        let (a, b) = (decide().await, decide().await);
        let opened = attempt(&w, a).await.unwrap();
        assert_eq!(code(attempt(&w, b).await), Some(Code::Conflict), "two at once");
        assert_eq!(code(attempt(&w, decide().await).await), Some(Code::Unauthenticated));
        let who = cookie(&w, &opened).await.unwrap();
        attempt(&w, session::logout(&w.ctx(), &w.store, &mut w.draws(), &who, opened.session).await).await.unwrap();
        assert_eq!(code(attempt(&w, decide().await).await), Some(Code::Unauthenticated), "also after a logout");
    });
}

#[test]
fn old_sessions_that_are_refused() {
    block_on(async {
        let mut w = world().await;
        let longest = Limits::PROFILE.without_passkey_absolute;
        for (id, secs, error) in [
            (b"1".as_slice(), 0, Code::Unauthenticated),
            (b"1", longest + 1, Code::InvalidRequest),
            (b"", DAY, Code::InvalidRequest),
        ] {
            assert_eq!(code(carry(&w, old(&w, id, secs), Bind::Cookie).await), Some(error), "{secs}");
        }
        let nobody = CheckedOldSession { user: UserId([8; 16]), ..old(&w, b"1", DAY) };
        assert_eq!(code(carry(&w, nobody, Bind::Cookie).await), Some(Code::Forbidden));
        let edits: [fn(&mut User); 2] = [|u| u.disabled = true, |u| u.recovered_at = Some(UnixTime(9))];
        for edit in edits {
            change(&w, edit).await;
            assert_eq!(code(carry(&w, old(&w, b"1", DAY), Bind::Cookie).await), Some(Code::Forbidden));
            change(&w, |u| (u.disabled, u.recovered_at) = (false, None)).await;
        }
        let late = session::carry_over(&w.ctx(), &w.store, &mut w.draws(), old(&w, b"1", DAY), Bind::Cookie).await;
        change(&w, |u| u.disabled = true).await;
        assert_eq!(code(attempt(&w, late).await), Some(Code::Conflict), "disabled at the same moment");
        change(&w, |u| u.disabled = false).await;

        let opened = carry(&w, old(&w, b"2", DAY), Bind::Cookie).await.unwrap();
        let config = w.config.clone();
        let strict = [
            Policy { device_bound_passkeys: true, ..config.policy.clone() },
            Policy { max_proof_age: 365 * DAY, ..config.policy.clone() },
            Policy { key_bound: true, ..config.policy.clone() },
        ];
        let mut off = config.clone();
        off.carry_over = false;
        let strict = strict.map(|p| (config.clone().with_policy(p), Code::Forbidden));
        for (c, refused) in strict.into_iter().chain([(off, Code::NotFound)]) {
            w.config = c;
            assert_eq!(code(cookie(&w, &opened).await), Some(Code::Unauthenticated));
            assert_eq!(code(carry(&w, old(&w, b"1", DAY), Bind::Cookie).await), Some(refused));
        }
        w.config.carry_over = false;
        assert_eq!(code(bring(&w, grant(&w)).await), Some(Code::NotFound), "grants too");
        w.config = config;
        assert!(cookie(&w, &opened).await.is_ok());
    });
}

#[test]
fn an_account_with_a_passkey_needs_it_unless_every_method_works_beside_it() {
    block_on(async {
        let mut w = world().await;
        let alice = Person::join(&w, 1, "alice").await;
        let hers = |w: &World, id| CheckedOldSession { user: alice.id, ..old(w, id, DAY) };
        assert_eq!(code(carry(&w, hers(&w, b"1"), Bind::Cookie).await), Some(Code::PasskeyRequired));
        let with_passkey = EmailLinks { with_passkey: true, ..EmailLinks::default() };
        w.config.email_links = Some(with_passkey);
        let opened = carry(&w, hers(&w, b"1"), Bind::Cookie).await.unwrap();
        w.config.email_links = Some(EmailLinks::default());
        w.clock.advance(300);
        assert_eq!(code(cookie(&w, &opened).await), Some(Code::Unauthenticated), "the setting went off");
    });
}

fn offers() -> Provider {
    let scope = |name: &str, connected| Scope { name: name.into(), description: name.into(), connected, write: false };
    Provider {
        scopes: [scope("read", true), scope("write", true), scope("admin", false)].into(),
        audiences: [API.into()].into(),
        ..Provider::default()
    }
}

fn grant(w: &World) -> OldGrant<'static> {
    let token = |text, secs| OldToken { sha256: token_hash(text), ends: w.ctx().now.plus(secs) };
    OldGrant {
        user: JANE,
        client: APP,
        scope: "read write",
        audience: API,
        created: UnixTime(5),
        last_used: UnixTime(6),
        refresh: token(REFRESH, 60 * DAY),
        access: Some(token(ACCESS, 600)),
        jkt: None,
    }
}

async fn client(w: &World, id: &str) -> Result<(), Error> {
    let document = r#"{"client_name":"App","redirect_uris":["https://app.example.org/cb"]}"#;
    attempt(w, provider::carry_over_client(&w.ctx(), &w.store, &offers(), id, document).await).await
}

async fn bring(w: &World, old: OldGrant<'_>) -> Result<Carried, Error> {
    attempt(w, provider::carry_over(&w.ctx(), &w.store, &mut w.draws(), &offers(), old).await).await
}

async fn refresh(w: &World, refresh_token: &str) -> Result<TokenResponse, Code> {
    let auth = ClientAuth { client_id: APP, ..ClientAuth::default() };
    let call = Exchange { auth, request: TokenRequest::Refresh { refresh_token }, proof: None };
    let d = provider::exchange(&w.ctx(), &w.store, &mut w.draws(), &offers(), call).await;
    attempt(w, d).await.map_err(Error::code)?.map(|e| e.tokens)
}

async fn bearer(w: &World, token: &str) -> Result<Authenticated, Error> {
    session::authenticate_bearer(&w.ctx(), &w.store, token, API).await
}

#[test]
fn a_carried_grant_is_like_every_other_one() {
    block_on(async {
        let w = world().await;
        client(&w, APP).await.unwrap();
        let Carried::Now(id) = bring(&w, grant(&w)).await.unwrap() else { panic!("the first run") };
        let who = bearer(&w, ACCESS).await.unwrap();
        assert!(who.has_scope("write") && !who.is_first_party());
        assert_eq!(code(bearer(&w, REFRESH).await), Some(Code::Unauthenticated));
        let listed = provider::grants(&w.store, JANE).await.unwrap();
        assert_eq!(listed.iter().map(|g| (g.id, g.created)).collect::<Vec<_>>(), [(id, UnixTime(5))]);

        w.clock.advance(59 * DAY);
        w.store.prune(w.ctx().now).await.unwrap();
        let next = refresh(&w, REFRESH).await.unwrap();
        assert_eq!(next.scope, "read write");
        assert_eq!(bring(&w, grant(&w)).await, Ok(Carried::Before));
        assert!(bearer(&w, &next.access_token).await.is_ok(), "a second run changes nothing");
        assert_eq!(refresh(&w, REFRESH).await, Err(Code::InvalidGrant), "reuse");
        assert!(
            bearer(&w, &next.access_token).await.is_err() && provider::grants(&w.store, JANE).await.unwrap().is_empty()
        );
    });
}

#[test]
fn a_second_run_does_not_bring_back_an_app_that_the_person_ended() {
    block_on(async {
        let w = world().await;
        client(&w, APP).await.unwrap();
        let decide = async || provider::carry_over(&w.ctx(), &w.store, &mut w.draws(), &offers(), grant(&w)).await;
        let (a, b) = (decide().await, decide().await);
        let Carried::Now(id) = attempt(&w, a).await.unwrap() else { panic!("the first run") };
        assert_eq!(code(attempt(&w, b).await), Some(Code::Conflict), "two runs at once");
        attempt(&w, provider::revoke_grant(&w.ctx(), &w.store, &mut w.draws(), JANE, id).await).await.unwrap();
        client(&w, APP).await.unwrap();
        assert_eq!(attempt(&w, decide().await).await, Ok(Carried::Before));
        assert!(bearer(&w, ACCESS).await.is_err());
        assert_eq!(refresh(&w, REFRESH).await, Err(Code::InvalidGrant));
    });
}

#[test]
fn old_grants_that_are_refused() {
    block_on(async {
        let w = world().await;
        assert_eq!(code(bring(&w, grant(&w)).await), Some(Code::InvalidClient), "unknown");
        for bad in ["", "a b", "https://app.example.org/client.json"] {
            assert_eq!(code(client(&w, bad).await), Some(Code::InvalidClient), "{bad}");
        }
        let own = provider::configured("own", "Own", &["https://app.example.com/cb"], None).unwrap();
        w.store.commit(vec![Write::insert(own)]).await.unwrap();
        assert_eq!(code(client(&w, "own").await), Some(Code::InvalidClient), "a first-party client stays");
        client(&w, APP).await.unwrap();
        let g = grant(&w);
        let now = w.ctx().now;
        let ends = |t: OldToken, secs| OldToken { ends: now.plus(secs), ..t };
        let (long, hour) = (Limits::PROFILE.connected_refresh + 1, Limits::PROFILE.connected_access + 1);
        for (bad, error) in [
            (OldGrant { client: "own", ..g }, Code::InvalidClient),
            (OldGrant { scope: "read admin", ..g }, Code::InvalidScope),
            (OldGrant { scope: "other", ..g }, Code::InvalidScope),
            (OldGrant { scope: "", ..g }, Code::InvalidScope),
            (OldGrant { audience: "https://other.example", ..g }, Code::InvalidTarget),
            (OldGrant { refresh: ends(g.refresh, 0), ..g }, Code::InvalidRequest),
            (OldGrant { refresh: ends(g.refresh, long), ..g }, Code::InvalidRequest),
            (OldGrant { access: g.access.map(|t| ends(t, hour)), ..g }, Code::InvalidRequest),
            (OldGrant { last_used: now.plus(1), ..g }, Code::InvalidRequest),
            (OldGrant { user: UserId([8; 16]), ..g }, Code::Forbidden),
            (OldGrant { user: Person::join(&w, 1, "alice").await.id, ..g }, Code::PasskeyRequired),
        ] {
            assert_eq!(code(bring(&w, bad).await), Some(error), "{bad:?}");
        }
        change(&w, |u| u.disabled = true).await;
        assert_eq!(code(bring(&w, g).await), Some(Code::Forbidden));
        change(&w, |u| u.disabled = false).await;
        assert!(matches!(bring(&w, g).await, Ok(Carried::Now(_))));
    });
}

#[test]
fn a_later_import_does_not_bring_back_an_ended_app() {
    block_on(async {
        let w = world().await;
        client(&w, APP).await.unwrap();
        let Carried::Now(id) = bring(&w, grant(&w)).await.unwrap() else { panic!("the first run") };
        attempt(&w, provider::revoke_grant(&w.ctx(), &w.store, &mut w.draws(), JANE, id).await).await.unwrap();
        w.clock.advance(Limits::PROFILE.connected_refresh + DAY);
        w.store.prune(w.ctx().now).await.unwrap();
        client(&w, APP).await.unwrap();
        assert_eq!(bring(&w, grant(&w)).await, Ok(Carried::Before), "the ends are now + 60 days again");
        assert_eq!(refresh(&w, REFRESH).await.err(), Some(Code::InvalidGrant));
    });
}

#[test]
fn an_account_that_was_disabled_takes_no_old_login() {
    block_on(async {
        let w = world().await;
        client(&w, APP).await.unwrap();
        for disabled in [true, false] {
            let d = session::set_disabled(&w.ctx(), &w.store, &mut w.draws(), JANE, disabled).await;
            attempt(&w, d).await.unwrap();
        }
        assert_eq!(code(carry(&w, old(&w, b"1", DAY), Bind::Cookie).await), Some(Code::Unauthenticated));
        assert_eq!(code(bring(&w, grant(&w)).await), Some(Code::Forbidden));
    });
}

#[test]
fn a_logout_everywhere_ends_the_old_logins_too() {
    block_on(async {
        let w = world().await;
        let opened = carry(&w, old(&w, b"1", DAY), Bind::Cookie).await.unwrap();
        let who = cookie(&w, &opened).await.unwrap();
        attempt(&w, session::logout_everywhere(&w.ctx(), &w.store, &mut w.draws(), &who).await).await.unwrap();
        assert_eq!(code(carry(&w, old(&w, b"2", DAY), Bind::Cookie).await), Some(Code::Unauthenticated));
    });
}

#[test]
fn an_undone_recovery_does_not_open_the_account_to_old_logins() {
    block_on(async {
        let mut w = world().await;
        w.config.email_links = Some(EmailLinks { with_passkey: true, ..EmailLinks::default() });
        let jane = Person::join(&w, 1, "jane").await;
        let olga = Person::join(&w, 8, "olga").await;
        w.clock.advance(1);
        let mut draws = w.draws();
        let token = recovery::owner_start(&w.ctx(), &w.store, &mut draws, olga.fresh(&w).await, jane.id).await;
        let token = attempt(&w, token).await.unwrap();
        let options = recovery::link_start(&w.ctx(), &w.store, &mut draws, &token, NAMES).await.unwrap();
        let new = new_credential(&World::passkey(9), &options);
        let end = recovery::link_finish(&w.ctx(), &w.store, &mut draws, &options.ceremony, &new).await;
        attempt(&w, end).await.unwrap();
        let mine = jane.login(&w, &jane.soft, Bind::Cookie, 1).await.unwrap();
        let me = session::authenticate_cookie(&w.ctx(), &w.store, &mine.token).await.unwrap().out;
        attempt(&w, recovery::undo(&w.ctx(), &w.store, &mut draws, &me).await).await.unwrap();
        let theirs = CheckedOldSession { user: jane.id, ..old(&w, b"1", DAY) };
        assert_eq!(code(carry(&w, theirs, Bind::Cookie).await), Some(Code::Unauthenticated));
    });
}

#[test]
fn a_grant_with_a_key_stays_with_it() {
    block_on(async {
        let w = world().await;
        client(&w, APP).await.unwrap();
        let key = SigningKey::es256(&[70; 32]).unwrap();
        let bound = OldGrant { jkt: Some(key.public().thumbprint()), ..grant(&w) };
        bring(&w, bound).await.unwrap();
        assert_eq!(code(bearer(&w, ACCESS).await), Some(Code::Unauthenticated), "not without the key");
        let with = proof(&w, &key, Some(ACCESS));
        assert!(session::authenticate_key(&w.ctx(), &w.store, ACCESS, &with).await.is_ok());
        assert_eq!(refresh(&w, REFRESH).await.err(), Some(Code::InvalidGrant));
        let auth = ClientAuth { client_id: APP, ..ClientAuth::default() };
        let mine = proof(&w, &key, None);
        let call = Exchange { auth, request: TokenRequest::Refresh { refresh_token: REFRESH }, proof: Some(&mine) };
        let d = provider::exchange(&w.ctx(), &w.store, &mut w.draws(), &offers(), call).await;
        assert_eq!(attempt(&w, d).await.unwrap().unwrap().tokens.token_type, "DPoP");
    });
}

#[test]
fn with_the_setting_off_no_session_is_carried_over() {
    block_on(async {
        let mut w = world().await;
        w.config.carry_over = false;
        for (id, secs) in [(&b"1"[..], 0), (b"", DAY), (b"1", 400 * DAY)] {
            let old = CheckedOldSession { id, ..old(&w, b"1", secs) };
            assert_eq!(code(carry(&w, old, Bind::Cookie).await), Some(Code::NotFound), "{secs}");
        }
    });
}

#[test]
fn with_the_setting_off_no_client_is_carried_over() {
    block_on(async {
        let mut w = world().await;
        w.config.carry_over = false;
        assert_eq!(code(client(&w, APP).await), Some(Code::NotFound));
    });
}

async fn bring_in(w: &World, t: Tenant, old: OldGrant<'_>) -> Result<Carried, Error> {
    attempt(w, provider::carry_over(&w.ctx_in(t), &w.store, &mut w.draws(), &offers(), old).await).await
}

async fn carry_in(w: &World, t: Tenant, old: CheckedOldSession<'_>) -> Result<Opened, Error> {
    attempt(w, session::carry_over(&w.ctx_in(t), &w.store, &mut w.draws(), old, Bind::Cookie).await).await
}

#[test]
fn a_tenant_takes_old_logins_of_its_active_members_only() {
    block_on(async {
        let w = world().await;
        client(&w, APP).await.unwrap();
        let t = done(&w, tenant::create(&w.ctx(), &w.store, &mut w.draws(), "acme", None).await.unwrap()).await.id;
        assert_eq!(code(bring_in(&w, t, grant(&w)).await), Some(Code::Forbidden));
        assert_eq!(code(carry_in(&w, t, old(&w, b"1", DAY)).await), Some(Code::Forbidden));
    });
}

#[test]
fn a_suspension_or_end_of_a_membership_ends_the_old_logins_in_that_tenant() {
    block_on(async {
        let w = world().await;
        client(&w, APP).await.unwrap();
        let other = OldGrant { refresh: OldToken { sha256: token_hash("other"), ..grant(&w).refresh }, ..grant(&w) };
        let new = async |name| {
            let made = tenant::create(&w.ctx(), &w.store, &mut w.draws(), name, Some(JANE)).await.unwrap();
            done(&w, made).await.id
        };
        let (paused, left) = (new("paused").await, new("left").await);
        assert!(matches!(bring_in(&w, left, other).await, Ok(Carried::Now(_))), "a member takes old logins");
        for state in [MemberState::Suspended, MemberState::Active] {
            let d = tenant::set_state(&w.ctx_in(paused), &w.store, &mut w.draws(), None, JANE, state).await;
            attempt(&w, d).await.unwrap();
        }
        attempt(&w, tenant::end(&w.ctx_in(left), &w.store, &mut w.draws(), None, JANE).await).await.unwrap();
        attempt(&w, tenant::join(&w.ctx_in(left), &w.store, &mut w.draws(), None, JANE).await).await.unwrap();
        for t in [paused, left] {
            assert_eq!(code(bring_in(&w, t, grant(&w)).await), Some(Code::Forbidden));
            assert_eq!(code(carry_in(&w, t, old(&w, b"1", DAY)).await), Some(Code::Unauthenticated));
        }
        assert!(matches!(bring(&w, grant(&w)).await, Ok(Carried::Now(_))), "the account is not closed");
    });
}
