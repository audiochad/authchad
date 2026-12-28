#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_account::{self as account, DELETE_ACTION};
use auth_chad_core::encoding::b64;
use auth_chad_core::policy::Policy;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{ExternalIdentity, Outbox, Passkey, Session, Used, User};
use auth_chad_core::{
    Authenticated, Code, Config, Decision, EmailLinks, EmailProof, Error, Method, Proved, ProviderProof,
    ProviderSignIn, Reader as _, SignupMode, Store as _, UnixTime, UserId, Write, external_credential,
};
use auth_chad_email::sign_in::{self as by_mail, Answer};
use auth_chad_email::{Checked, OpenSignup};
use auth_chad_flow_tests::*;
use auth_chad_jose::{Header, KeySet, sign};
use auth_chad_keys::SigningKey;
use auth_chad_oidc::by_email::{self, Linked};
use auth_chad_oidc::events::{self, EventKind};
use auth_chad_oidc::sign_in::{self, CONFIRM, Confirmed, SIGN_IN, SignedIn};
use auth_chad_oidc::{
    self as oidc, Callback, Carrier, ExternalProvider, Identity, LINK_ACTION, Purpose, UNLINK_ACTION,
};
use auth_chad_passkey as passkey;
use auth_chad_session::{self as session, Bind, Opened};
use auth_chad_signup::{FIRST_PASSKEY, first_passkey_finish, first_passkey_start};
use serde_json::{Value, json};

type Change = fn(&mut Value);

pub(crate) const ONE: ExternalProvider<'static> = ExternalProvider {
    issuer: "https://one.example.org",
    client_id: "web",
    redirect_uri: "https://api.example.com/cb/one",
    authorization_endpoint: "https://one.example.org/authorize",
    token_endpoint: "https://one.example.org/token",
    sends_iss: false,
    authoritative_for: &["example.org"],
    hosted_domains: true,
    scope: "openid email name",
    form_post: true,
    confirm_prompt: Some("select_account"),
    native_client_ids: &["app.ios", "app.android"],
};
const TWO: ExternalProvider<'static> = ExternalProvider {
    issuer: "https://two.example.org",
    authorization_endpoint: "https://two.example.org/authorize",
    ..ONE
};
pub(crate) const ALL: ProviderSignIn = ProviderSignIn {
    new_accounts: true,
    with_passkey: false,
    delete_account: true,
    link_by_email: false,
    approve_access: false,
};
const BOTH: ProviderSignIn = ProviderSignIn { with_passkey: true, ..ALL };

fn idp() -> SigningKey {
    SigningKey::es256(&[77; 32]).unwrap()
}

fn keys() -> KeySet {
    KeySet { keys: [idp().public().jwk().named("k1")].into() }
}

fn world(settings: ProviderSignIn) -> World {
    let mut w = World::default();
    w.config = w.config.with_provider_sign_in(ONE.issuer, settings).with_provider_sign_in(TWO.issuer, settings);
    w.config.policy.signup = vec![SignupMode::External, SignupMode::Invite];
    w.config.policy.recovery_key_required = false;
    w
}

fn param(url: &str, name: &str) -> String {
    url.split(['?', '&']).find_map(|p| p.strip_prefix(&format!("{name}="))).unwrap().to_owned()
}

fn token(w: &World, p: ExternalProvider<'_>, nonce: &str, subject: &str, edit: impl Fn(&mut Value)) -> String {
    let now = w.ctx().now.0;
    let mut claims = json!({ "iss": p.issuer, "sub": subject, "aud": p.client_id, "iat": now, "exp": now + 300,
        "nonce": nonce, "email": "jane@example.com", "email_verified": true });
    edit(&mut claims);
    sign(&idp(), &Header::new(&idp(), "JWT").with_kid("k1"), &claims).unwrap()
}

/// A login at the provider in a browser, until the checked identity.
async fn trip(
    w: &World,
    p: ExternalProvider<'_>,
    purpose: impl Into<Purpose>,
    subject: &str,
    edit: impl Fn(&mut Value),
) -> Identity {
    let r = oidc::start(&w.ctx(), &mut w.draws(), p, purpose).unwrap();
    let state = param(&r.url, "state");
    let answer = Callback { code: Some("c"), state: Some(&state), iss: None };
    let pending = oidc::callback(&w.ctx(), p, &r.ceremony, answer).unwrap().into_pending();
    let text = token(w, p, &param(&r.url, "nonce"), subject, edit);
    attempt(w, oidc::verify(&w.ctx(), p, &keys(), pending, &text)).await.unwrap()
}

async fn finish(w: &World, who: Identity) -> Result<SignedIn, Error> {
    attempt(w, sign_in::finish(&w.ctx(), &w.store, &mut w.draws(), who).await).await
}

pub(crate) async fn sign_in_at(w: &World, p: ExternalProvider<'_>, subject: &str) -> Result<SignedIn, Error> {
    finish(w, trip(w, p, SIGN_IN, subject, |_| ()).await).await
}

async fn open(w: &World, proved: &Proved) -> Result<Opened, Error> {
    attempt(w, session::open(&w.ctx(), &w.store, &mut w.draws(), proved, Bind::Cookie).await).await
}

async fn cookie(w: &World, opened: &Opened) -> Result<Authenticated, Error> {
    attempt(w, session::authenticate_cookie(&w.ctx(), &w.store, &opened.token).await).await
}

/// A new session of the person with this identity.
async fn enter(w: &World, p: ExternalProvider<'_>, subject: &str) -> (UserId, Opened, Authenticated) {
    let got = sign_in_at(w, p, subject).await.unwrap();
    let opened = open(w, &got.proved).await.unwrap();
    let who = cookie(w, &opened).await.unwrap();
    (got.user.id, opened, who)
}

async fn confirm(
    w: &World,
    who: &Authenticated,
    p: ExternalProvider<'_>,
    subject: &str,
    action: &str,
) -> Result<Confirmed, Error> {
    let purpose = sign_in::to_confirm(&w.ctx(), &w.store, who, p.issuer, action).await?;
    let identity = trip(w, p, purpose, subject, |_| ()).await;
    attempt(w, sign_in::confirm(&w.ctx(), &w.store, who, &identity).await).await
}

async fn proof(w: &World, who: &Authenticated, p: ExternalProvider<'_>, subject: &str, action: &str) -> ProviderProof {
    confirm(w, who, p, subject, action).await.unwrap().proof.unwrap()
}

async fn row(w: &World, p: ExternalProvider<'_>, subject: &str) -> Option<ExternalIdentity> {
    let key = [p.issuer.to_owned().store(), subject.to_owned().store()];
    w.store.get::<ExternalIdentity>(&key).await.unwrap().map(|s| s.row)
}

#[test]
fn it_is_off_by_default_and_for_each_provider() {
    block_on(async {
        let mut w = world(ALL);
        w.config.provider_sign_in.remove(0);
        assert_eq!(code(sign_in_at(&w, ONE, "1").await), Some(Code::NotFound));
        assert!(sign_in_at(&w, TWO, "1").await.is_ok());
        w.config.provider_sign_in.clear();
        assert_eq!(code(sign_in_at(&w, TWO, "1").await), Some(Code::NotFound));
    });
}

#[test]
fn an_account_is_found_by_issuer_and_subject_and_never_by_the_address() {
    block_on(async {
        let mut w = world(ALL);
        w.config.email_identity = true;
        let address = |c: &mut Value| c["email"] = "jane@example.org".into();
        let owner = Person::join(&w, 1, "jane@example.org").await;
        let first = finish(&w, trip(&w, ONE, SIGN_IN, "1", address).await).await.unwrap();
        assert!(first.created && first.user.id != owner.id, "the address of the owner does not open the account");
        assert_eq!(first.user.identifier, None, "the mailbox of the address must not open this account later");
        assert_eq!(first.identity.verified_email(), Some("jane@example.org"));
        let other = |c: &mut Value| c["email"] = "new@example.org".into();
        let again = finish(&w, trip(&w, ONE, SIGN_IN, "1", other).await).await.unwrap();
        assert_eq!((again.user.id, again.created), (first.user.id, false), "another address, the same person");
        assert_eq!(row(&w, ONE, "1").await.unwrap().email.as_deref(), Some("new@example.org"));
        for (p, subject) in [(ONE, "2"), (TWO, "1")] {
            let next = finish(&w, trip(&w, p, SIGN_IN, subject, address).await).await.unwrap();
            assert!(next.created, "the same address, another person");
        }
        assert_eq!(w.store.count("users"), 4);
    });
}

#[test]
fn a_new_account_needs_the_setting_and_the_policy() {
    block_on(async {
        let mut w = world(ProviderSignIn { new_accounts: false, ..ALL });
        assert_eq!(code(sign_in_at(&w, ONE, "1").await), Some(Code::SignupClosed));
        w.config = w.config.clone().with_provider_sign_in(ONE.issuer, ALL);
        w.config.policy.signup = vec![SignupMode::Open];
        assert_eq!(code(sign_in_at(&w, ONE, "1").await), Some(Code::SignupClosed));
        assert_eq!(w.store.count("users"), 0);
    });
}

#[test]
fn two_first_sign_ins_at_the_same_moment_make_one_account() {
    block_on(async {
        let w = world(ALL);
        let (a, b) = (trip(&w, ONE, SIGN_IN, "1", |_| ()).await, trip(&w, ONE, SIGN_IN, "1", |_| ()).await);
        let a = sign_in::finish(&w.ctx(), &w.store, &mut w.draws(), a).await;
        let b = sign_in::finish(&w.ctx(), &w.store, &mut w.draws(), b).await;
        assert!(attempt(&w, a).await.is_ok());
        assert_eq!(code(attempt(&w, b).await), Some(Code::Conflict));
        assert_eq!((w.store.count("users"), w.store.count("identities")), (1, 1));
    });
}

#[test]
fn an_account_with_a_passkey_needs_the_setting_of_every_method() {
    block_on(async {
        let mut w = world(BOTH);
        let p = Person::join(&w, 1, "jane").await;
        let identity = trip(&w, ONE, "link", "1", |_| ()).await;
        attempt(&w, oidc::link(&w.ctx(), &w.store, &mut w.draws(), p.fresh(&w).await, &identity).await).await.unwrap();
        let opened = open(&w, &sign_in_at(&w, ONE, "1").await.unwrap().proved).await.unwrap();
        let good = w.config.clone();
        for config in [
            good.clone().with_provider_sign_in(ONE.issuer, ALL),
            good.clone().with_provider_sign_in(TWO.issuer, ALL),
            good.clone().with_email_links(EmailLinks::default()),
        ] {
            w.config = config;
            assert_eq!(code(sign_in_at(&w, ONE, "1").await), Some(Code::PasskeyRequired));
            w.clock.advance(300);
            assert_eq!(code(cookie(&w, &opened).await), Some(Code::Unauthenticated), "at most 5 minutes");
        }
        w.config = good;
        assert!(cookie(&w, &opened).await.is_ok());
        w.store.commit(vec![disabled(&w, p.id).await]).await.unwrap();
        assert_eq!(code(sign_in_at(&w, ONE, "1").await), Some(Code::External), "a disabled account");
    });
}

async fn disabled(w: &World, id: UserId) -> Write {
    let found = w.store.get::<User>(&[id.store()]).await.unwrap().unwrap();
    found.replace(User { disabled: true, ..found.row.clone() })
}

#[test]
fn a_session_names_its_identity_is_never_fresh_and_ends_with_the_switch() {
    block_on(async {
        let mut w = world(ALL);
        let (_, opened, who) = enter(&w, ONE, "1").await;
        assert_eq!((who.method(), who.proved_at(), opened.expires_in), (Some(Method::External), None, 365 * 86_400));
        assert_eq!(who.fresh::<900>(w.ctx().now), Err(Error(Code::StepUp)));
        let stored = w.store.get::<Session>(&[opened.session.store()]).await.unwrap().unwrap().row;
        assert_eq!(stored.credential, external_credential(ONE.issuer, "1"));
        let good = w.config.clone();
        let cases: [fn(&mut Config); 5] = [
            |c| c.provider_sign_in.retain(|(i, _)| i.as_ref() != ONE.issuer),
            |c| c.policy.external = vec![ONE.issuer.into()],
            |c| c.policy.device_bound_passkeys = true,
            |c| c.policy.max_proof_age = 86_400,
            |c| c.policy.key_bound = true,
        ];
        for (i, change) in cases.iter().enumerate() {
            change(&mut w.config);
            assert_eq!(code(cookie(&w, &opened).await), Some(Code::Unauthenticated), "case {i}");
            w.config = good.clone();
            assert!(cookie(&w, &opened).await.is_ok());
        }
        w.config.provider_sign_in.retain(|(i, _)| i.as_ref() == ONE.issuer);
        assert!(cookie(&w, &opened).await.is_ok(), "the other provider does not matter");
        w.clock.advance(30 * 86_400);
        assert_eq!(code(cookie(&w, &opened).await), Some(Code::Unauthenticated), "30 days without use");
    });
}

#[test]
fn a_company_login_stays_an_addition_to_the_sign_in() {
    block_on(async {
        let mut w = world(ALL);
        let (id, .., who) = enter(&w, ONE, "1").await;
        w.config.policy = Policy { external: vec![TWO.issuer.into()], ..w.config.policy.clone() };
        assert_eq!(code(sign_in_at(&w, TWO, "1").await), Some(Code::NotFound), "the company login alone is no sign-in");
        let got = sign_in_at(&w, ONE, "1").await.unwrap();
        assert_eq!(code(open(&w, &got.proved).await), Some(Code::External), "the sign-in alone");
        let identity = trip(&w, TWO, "link", "1", |_| ()).await;
        let proof = EmailProof::assert(id, who.session().unwrap(), LINK_ACTION);
        let linked = oidc::link_confirmed(&w.ctx(), &w.store, &mut w.draws(), &proof, &identity).await;
        attempt(&w, linked).await.unwrap();
        assert!(open(&w, &got.proved).await.is_ok(), "both");
    });
}

#[test]
fn the_url_asks_for_what_the_provider_needs() {
    block_on(async {
        let w = world(ALL);
        let url = oidc::start(&w.ctx(), &mut w.draws(), ONE, SIGN_IN).unwrap().url;
        assert_eq!(param(&url, "response_mode"), "form_post");
        assert_eq!((param(&url, "scope").as_str(), url.contains("prompt=")), ("openid%20email%20name", false));
        assert_eq!(param(&url, "code_challenge").len(), 43);
        let (.., who) = enter(&w, ONE, "1").await;
        let purpose = sign_in::to_confirm(&w.ctx(), &w.store, &who, ONE.issuer, "a").await.unwrap();
        let url = oidc::start(&w.ctx(), &mut w.draws(), ONE, purpose).unwrap().url;
        assert_eq!(param(&url, "prompt"), "select_account", "the provider asks the person");
        let mut w = w;
        w.config = w.config.with_provider_sign_in(ONE.issuer, ProviderSignIn { link_by_email: true, ..ALL });
        let url = oidc::start(&w.ctx(), &mut w.draws(), ONE, SIGN_IN).unwrap().url;
        assert_eq!(param(&url, "prompt"), "select_account", "a session at the provider can be of somebody else");
    });
}

#[test]
fn claims_are_given_as_the_provider_said_them() {
    block_on(async {
        let w = world(ALL);
        let who = trip(&w, ONE, SIGN_IN, "1", |c| c["is_private_email"] = "true".into()).await;
        let claimed = who.claimed_email().unwrap();
        assert_eq!(
            (claimed.address.as_str(), claimed.verified, claimed.private_relay),
            ("jane@example.com", true, true)
        );
        assert_eq!(who.verified_email(), None, "the provider does not host this domain");
        let hosted = |hd: &'static str| move |c: &mut Value| c["hd"] = hd.into();
        assert!(trip(&w, ONE, SIGN_IN, "1", hosted("example.com")).await.verified_email().is_some());
        assert!(trip(&w, ONE, SIGN_IN, "1", hosted("example.net")).await.verified_email().is_none());
        let plain = ExternalProvider { hosted_domains: false, ..ONE };
        assert!(trip(&w, plain, SIGN_IN, "1", hosted("example.com")).await.verified_email().is_none());
        let named = |name: &str| who.clone().with_untrusted_name(Some(name)).untrusted_name().map(str::to_owned);
        assert_eq!(named(" Jane\n\u{202E}\tDoe ").as_deref(), Some("Jane Doe"));
        assert_eq!(named(&"x".repeat(1000)).unwrap().len(), 64);
        assert_eq!(named("\u{200B}\0"), None);
        for c in "\u{AD}\u{61C}\u{115F}\u{180E}\u{3164}\u{FFA0}\u{E0000}\u{E0001}\u{E0041}\u{E007F}".chars() {
            assert_eq!(named(&format!("Ja{c}ne")).as_deref(), Some("Jane"), "{c:?} shows nothing");
            assert_eq!(named(&c.to_string()), None, "{c:?}");
        }
        assert_eq!(named("Zo\u{EB} \u{645}\u{62D}").as_deref(), Some("Zo\u{EB} \u{645}\u{62D}"));
        assert!(!format!("{who:?}").contains("jane"), "no personal data in debug output");
    });
}

const PHONE: [u8; 32] = [5; 32];

async fn native(
    w: &World,
    p: ExternalProvider<'_>,
    jkt: [u8; 32],
    edit: impl Fn(&mut Value),
) -> Result<Identity, Error> {
    let start = oidc::native_start(&w.ctx(), &mut w.draws(), p, SIGN_IN, PHONE)?;
    let pending = oidc::native_answer(&w.ctx(), p, &start.state, jkt)?;
    let text = token(w, p, &start.nonce, "1", |c| {
        c["aud"] = "app.ios".into();
        edit(c);
    });
    attempt(w, oidc::verify(&w.ctx(), p, &keys(), pending, &text)).await
}

#[test]
fn a_native_app_sends_an_id_token_for_its_own_client_and_key() {
    block_on(async {
        let w = world(ALL);
        let who = native(&w, ONE, PHONE, |_| ()).await.unwrap();
        assert_eq!(oidc::native_exchange(&who, "c0de")[2], ("client_id", "app.ios".to_owned()));
        let bad: [(&str, Change); 6] = [
            ("the web client", |c| c["aud"] = "web".into()),
            ("another app", |c| c["aud"] = "app.evil".into()),
            ("another app asked", |c| c["azp"] = "app.evil".into()),
            ("two audiences", |c| c["aud"] = json!(["app.ios", "x"])),
            ("another nonce", |c| c["nonce"] = "x".into()),
            ("too old", |c| c["exp"] = c["iat"].clone()),
        ];
        for (why, edit) in bad {
            assert_eq!(code(native(&w, ONE, PHONE, edit).await), Some(Code::External), "{why}");
        }
        assert!(native(&w, ONE, PHONE, |c| c["azp"] = "app.android".into()).await.is_ok(), "two clients of one owner");
        assert_eq!(code(native(&w, ONE, [6; 32], |_| ()).await), Some(Code::Ceremony), "another key");
        let off = ExternalProvider { native_client_ids: &[], ..ONE };
        assert_eq!(code(native(&w, off, PHONE, |_| ()).await), Some(Code::NotFound));

        let start = oidc::native_start(&w.ctx(), &mut w.draws(), ONE, SIGN_IN, PHONE).unwrap();
        assert!(oidc::native_answer(&w.ctx(), TWO, &start.state, PHONE).is_err(), "another provider");
        let text = token(&w, ONE, &start.nonce, "1", |c| c["aud"] = "app.ios".into());
        let use_it = || {
            let pending = oidc::native_answer(&w.ctx(), ONE, &start.state, PHONE)?;
            oidc::verify(&w.ctx(), ONE, &keys(), pending, &text)
        };
        assert!(attempt(&w, use_it()).await.is_ok());
        assert_eq!(code(attempt(&w, use_it()).await), Some(Code::Conflict), "a nonce works once");
        let r = oidc::start(&w.ctx(), &mut w.draws(), ONE, SIGN_IN).unwrap();
        let state = param(&r.url, "state");
        let answer = Callback { code: Some("c"), state: Some(&state), iss: None };
        let pending = oidc::callback(&w.ctx(), ONE, &r.ceremony, answer).unwrap().into_pending();
        let text = token(&w, ONE, &param(&r.url, "nonce"), "1", |c| c["aud"] = "app.ios".into());
        assert!(oidc::verify(&w.ctx(), ONE, &keys(), pending, &text).is_err(), "a web login takes no app token");
    });
}

#[test]
fn a_checked_identity_belongs_to_its_carrier_and_its_purpose() {
    block_on(async {
        let w = world(ALL);
        let (web, app) = (trip(&w, ONE, SIGN_IN, "1", |_| ()).await, native(&w, ONE, PHONE, |_| ()).await.unwrap());
        let carry = |who| oidc::carry(&w.ctx(), &mut w.draws(), who).unwrap();
        let (page, phone) = (carry(&web), carry(&app));
        let take = |text: &str, carrier, purposes: &[&str]| oidc::carried(&w.ctx(), text, carrier, purposes);
        assert_eq!(take(&page, Carrier::Cookie, &["link", SIGN_IN]).unwrap().out, web);
        assert_eq!(take(&phone, Carrier::Key(PHONE), &[SIGN_IN]).unwrap().out, app);
        for (text, carrier, purpose) in [
            (&page, Carrier::Key(PHONE), SIGN_IN),
            (&phone, Carrier::Cookie, SIGN_IN),
            (&phone, Carrier::Key([6; 32]), SIGN_IN),
            (&page, Carrier::Cookie, "signup"),
            (&page, Carrier::Cookie, CONFIRM),
        ] {
            assert_eq!(code(take(text, carrier, &[purpose])), Some(Code::Ceremony), "{carrier:?} {purpose}");
        }
        assert!(attempt(&w, take(&page, Carrier::Cookie, &[SIGN_IN])).await.is_ok());
        assert_eq!(code(attempt(&w, take(&page, Carrier::Cookie, &[SIGN_IN])).await), Some(Code::Conflict), "once");
    });
}

#[test]
fn a_new_login_confirms_one_action_of_one_session() {
    block_on(async {
        let mut w = world(ALL);
        let (id, _, here) = enter(&w, ONE, "1").await;
        let (_, _, there) = enter(&w, ONE, "1").await;
        let (_, _, eve) = enter(&w, ONE, "2").await;
        let ok = proof(&w, &here, ONE, "1", "close_shop").await;
        assert_eq!(
            (ok.user(), Some(ok.session()), ok.action(), ok.issuer()),
            (id, here.session(), "close_shop", ONE.issuer)
        );
        assert_eq!(code(confirm(&w, &here, ONE, "2", "a").await), Some(Code::External), "the identity of someone else");
        assert_eq!(code(confirm(&w, &here, TWO, "1", "a").await), Some(Code::NotFound), "not linked");
        for bad in ["", "Delete", "a b"] {
            assert_eq!(code(confirm(&w, &here, ONE, "1", bad).await), Some(Code::InvalidRequest), "{bad}");
        }
        let purpose = sign_in::to_confirm(&w.ctx(), &w.store, &here, ONE.issuer, "a").await.unwrap();
        let identity = trip(&w, ONE, purpose, "1", |_| ()).await;
        for other in [&there, &eve] {
            let stolen = sign_in::confirm(&w.ctx(), &w.store, other, &identity).await;
            assert_eq!(code(stolen), Some(Code::Ceremony), "another session");
        }
        let plain = trip(&w, ONE, SIGN_IN, "1", |_| ()).await;
        assert_eq!(code(sign_in::confirm(&w.ctx(), &w.store, &here, &plain).await), Some(Code::Ceremony), "a sign-in");

        w.config.email_identity = true;
        w.config = w.config.clone().with_email_links(EmailLinks::default());
        assert!(confirm(&w, &here, ONE, "1", "a").await.is_ok(), "no address yet");
        let found = w.store.get::<User>(&[id.store()]).await.unwrap().unwrap();
        let next = User { identifier: Some("jane@example.com".into()), ..found.row.clone() };
        w.store.commit(vec![found.replace(next)]).await.unwrap();
        assert!(confirm(&w, &here, ONE, "1", "a").await.unwrap().proof.is_none(), "the emailed proof is needed");
        assert!(sign_in::confirm(&w.ctx(), &w.store, &here, &identity).await.unwrap().out.proof.is_none());
        let purpose = async |w: &World| sign_in::to_confirm(&w.ctx(), &w.store, &here, ONE.issuer, "a").await.unwrap();
        assert!(!purpose(&w).await.proves());
        w.config.email_links = None;
        assert!(purpose(&w).await.proves());
    });
}

#[test]
fn an_account_with_a_passkey_gets_no_proof_and_can_still_revoke() {
    block_on(async {
        let w = world(BOTH);
        let p = Person::join(&w, 1, "jane").await;
        let identity = trip(&w, ONE, "link", "1", |_| ()).await;
        attempt(&w, oidc::link(&w.ctx(), &w.store, &mut w.draws(), p.fresh(&w).await, &identity).await).await.unwrap();
        let who = p.who(&w).await.unwrap();
        let purpose = sign_in::to_confirm(&w.ctx(), &w.store, &who, ONE.issuer, DELETE_ACTION).await.unwrap();
        let identity = trip(&w, ONE, purpose, "1", |_| ()).await;
        let identity = identity.with_token(&w.ctx(), &mut w.draws(), "t0ken").unwrap();
        let got = attempt(&w, sign_in::confirm(&w.ctx(), &w.store, &who, &identity).await).await.unwrap();
        assert!(got.proof.is_none() && got.revocation.is_some());
    });
}

#[test]
fn a_token_waits_encrypted_until_it_is_revoked() {
    block_on(async {
        let w = world(ALL);
        let (.., who) = enter(&w, ONE, "1").await;
        let purpose = sign_in::to_confirm(&w.ctx(), &w.store, &who, ONE.issuer, DELETE_ACTION).await.unwrap();
        let identity = trip(&w, ONE, purpose, "1", |_| ()).await;
        let with = |t: &str| identity.clone().with_token(&w.ctx(), &mut w.draws(), t).unwrap();
        let sealed = oidc::carry(&w.ctx(), &mut w.draws(), &with("t0ken")).unwrap();
        let body = String::from_utf8(auth_chad_core::encoding::unb64(sealed.split('.').next().unwrap()).unwrap());
        assert!(!body.unwrap().contains("t0ken"));
        let got = attempt(&w, sign_in::confirm(&w.ctx(), &w.store, &who, &with("t0ken")).await).await.unwrap();
        let revocation = got.revocation.unwrap();
        assert!(revocation.queue(&w.ctx(), &mut w.draws(), "a").is_none(), "only with the confirmed action");
        let entry = revocation.queue(&w.ctx(), &mut w.draws(), DELETE_ACTION).unwrap();
        w.store.commit(vec![entry]).await.unwrap();
        let entry = w.store.find_by::<Outbox>("attempts", 0u32.store()).await.unwrap().pop().unwrap().row;
        assert_eq!((entry.kind.as_str(), entry.to.as_str()), (oidc::EXTERNAL_REVOKE, ONE.issuer));
        assert!(!entry.data.contains("t0ken") && !entry.data.contains(&b64(b"t0ken")));
        let open = |issuer: &str, data: &str| oidc::open_revocation(&w.keys, &w.config.namespace, issuer, data);
        let form = open(ONE.issuer, &entry.data).unwrap().map(|(k, v)| (k, v.to_string()));
        assert_eq!(form, [("client_id", "web".to_owned()), ("token", "t0ken".to_owned())]);
        assert!(open(TWO.issuer, &entry.data).is_none(), "never to another provider");
        assert!(open(ONE.issuer, "").is_none() && open(ONE.issuer, "AA.AA").is_none());
        let long = attempt(&w, sign_in::confirm(&w.ctx(), &w.store, &who, &with(&"x".repeat(1025))).await).await;
        assert!(long.unwrap().revocation.is_none(), "the cookie could not hold it");
        let login = trip(&w, ONE, SIGN_IN, "1", |_| ()).await.with_token(&w.ctx(), &mut w.draws(), "t").unwrap();
        let body = oidc::carry(&w.ctx(), &mut w.draws(), &login).unwrap();
        let body = auth_chad_core::encoding::unb64(body.split('.').next().unwrap()).unwrap();
        let body: Value = serde_json::from_slice(&body).unwrap();
        assert!(body["data"]["token"].is_null(), "a sign-in keeps no token");
    });
}

#[test]
fn a_person_links_a_second_provider_after_a_proof_of_the_first() {
    block_on(async {
        let w = world(ALL);
        let (id, _, who) = enter(&w, ONE, "1").await;
        let (_, _, eve) = enter(&w, ONE, "2").await;
        let second = trip(&w, TWO, SIGN_IN, "1", |_| ()).await;
        let link = async |proof: &ProviderProof| {
            attempt(&w, oidc::link_confirmed(&w.ctx(), &w.store, &mut w.draws(), proof, &second).await).await
        };
        let other = proof(&w, &who, ONE, "1", "a").await;
        assert_eq!(code(link(&other).await), Some(Code::StepUp), "a proof of another action");
        link(&proof(&w, &who, ONE, "1", LINK_ACTION).await).await.unwrap();
        assert_eq!(sign_in_at(&w, TWO, "1").await.unwrap().user.id, id);
        assert_eq!(code(link(&proof(&w, &eve, ONE, "2", LINK_ACTION).await).await), Some(Code::Taken));
    });
}

async fn add_first_passkey(w: &World, who: &Authenticated, proof: &ProviderProof) -> Opened {
    let (ctx, mut draws) = (w.ctx(), w.draws());
    let options = first_passkey_start(&ctx, &w.store, &mut draws, proof, NAMES).await.unwrap();
    let new = new_credential(&World::passkey(3), &options);
    let made = first_passkey_finish(&ctx, &w.store, &mut draws, who, &options.ceremony, &new, None, None).await;
    attempt(w, made).await.unwrap().session
}

#[test]
fn the_first_passkey_ends_what_the_provider_opened() {
    block_on(async {
        for keep in [false, true] {
            let w = world(if keep { BOTH } else { ALL });
            let (id, _, who) = enter(&w, ONE, "1").await;
            let (_, there, _) = enter(&w, ONE, "1").await;
            crate::confirm::leave_behind(&w, id).await;
            let waiting = auth_chad_core::rows::Recovery {
                hash: [1; 32],
                user: id,
                method: auth_chad_core::rows::RecoveryMethod::Email,
                created: w.ctx().now,
                ready_at: w.ctx().now,
                expires: w.ctx().now.plus(900),
            };
            w.store.commit(vec![Write::insert(waiting)]).await.unwrap();
            let right = proof(&w, &who, ONE, "1", FIRST_PASSKEY).await;
            let linking = proof(&w, &who, ONE, "1", LINK_ACTION).await;
            let removing = proof(&w, &who, ONE, "1", UNLINK_ACTION).await;
            let deleting = proof(&w, &who, ONE, "1", DELETE_ACTION).await;
            let same_moment = trip(&w, ONE, SIGN_IN, "1", |_| ()).await;
            let same_moment = sign_in::finish(&w.ctx(), &w.store, &mut w.draws(), same_moment).await;
            let second = trip(&w, TWO, "link", "1", |_| ()).await;
            let link = async || oidc::link_confirmed(&w.ctx(), &w.store, &mut w.draws(), &linking, &second).await;
            let early_link = link().await;
            let next = add_first_passkey(&w, &who, &right).await;
            assert_eq!(cookie(&w, &next).await.unwrap().method(), Some(Method::Passkey));
            assert_eq!(cookie(&w, &there).await.is_ok(), keep);
            let left = ["grants", "codes", "api_keys", "recoveries"].map(|t| w.store.count(t));
            assert_eq!(left, if keep { [1, 2, 1, 1] } else { [0, 0, 0, 0] });
            assert_eq!(code(attempt(&w, same_moment).await), Some(Code::Conflict));
            assert_eq!(code(attempt(&w, early_link).await), Some(Code::Conflict), "a link at the same moment");
            assert_eq!(code(link().await), Some(Code::StepUp), "an old proof links nothing more");
            let gone = account::delete_confirmed(&w.ctx(), &w.store, &mut w.draws(), &deleting, "delete").await;
            assert_eq!(code(gone), Some(Code::StepUp));
            let off = sign_in::unlink_confirmed(&w.ctx(), &w.store, &mut w.draws(), &removing, ONE.issuer, "1").await;
            assert_eq!(code(off), Some(Code::StepUp));
            assert_eq!(sign_in_at(&w, ONE, "1").await.is_ok(), keep);
        }
    });
}

#[test]
fn the_first_passkey_unlinks_the_identities_that_did_not_open_the_session_or_prove_it() {
    block_on(async {
        for (setting, prover, left) in [(ALL, ONE, [true, false]), (ALL, TWO, [true, true]), (BOTH, ONE, [true, true])]
        {
            let w = world(setting);
            let (id, _, who) = two_ways(&w).await;
            let company =
                ExternalIdentity { issuer: "https://company.example".into(), ..row(&w, ONE, "1").await.unwrap() };
            w.store.commit(vec![Write::insert(company)]).await.unwrap();
            let right = proof(&w, &who, prover, "1", FIRST_PASSKEY).await;
            let (ctx, mut draws) = (w.ctx(), w.draws());
            let options = first_passkey_start(&ctx, &w.store, &mut draws, &right, NAMES).await.unwrap();
            let new = new_credential(&World::passkey(3), &options);
            let to = Some("user@example.com");
            let made = first_passkey_finish(&ctx, &w.store, &mut draws, &who, &options.ceremony, &new, None, to).await;
            attempt(&w, made).await.unwrap();
            assert_eq!([row(&w, ONE, "1").await.is_some(), row(&w, TWO, "1").await.is_some()], left);
            let rows = w.store.find_by::<ExternalIdentity>("user", id.store()).await.unwrap();
            assert!(rows.iter().any(|r| r.row.issuer == "https://company.example"), "a company login is no sign-in");
            let mails = w.store.find_by::<Outbox>("attempts", 0_u32.store()).await.unwrap();
            let gone = mails.iter().filter(|m| m.row.data == format!("removed {}", TWO.issuer)).count();
            assert_eq!(gone, usize::from(!left[1]), "the owner gets a notice");
        }
    });
}

#[test]
fn a_link_at_the_same_moment_as_the_first_passkey_does_not_survive_it() {
    block_on(async {
        let w = world(ALL);
        let (_, _, who) = enter(&w, ONE, "1").await;
        let right = proof(&w, &who, ONE, "1", FIRST_PASSKEY).await;
        let linking = proof(&w, &who, ONE, "1", LINK_ACTION).await;
        let second = trip(&w, TWO, "link", "1", |_| ()).await;
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let options = first_passkey_start(&ctx, &w.store, &mut draws, &right, NAMES).await.unwrap();
        let new = new_credential(&World::passkey(3), &options);
        let made = first_passkey_finish(&ctx, &w.store, &mut draws, &who, &options.ceremony, &new, None, None).await;
        let link = oidc::link_confirmed(&ctx, &w.store, &mut draws, &linking, &second).await;
        attempt(&w, link).await.unwrap();
        assert_eq!(code(attempt(&w, made).await), Some(Code::Conflict));
    });
}

#[test]
fn a_person_deletes_the_account_if_the_provider_has_the_setting() {
    block_on(async {
        let mut w = world(ProviderSignIn { delete_account: false, ..ALL });
        let (_, _, who) = enter(&w, ONE, "1").await;
        let (right, wrong) = (proof(&w, &who, ONE, "1", DELETE_ACTION).await, proof(&w, &who, ONE, "1", "a").await);
        let delete = async |w: &World, proof: &ProviderProof| {
            attempt(w, account::delete_confirmed(&w.ctx(), &w.store, &mut w.draws(), proof, "delete").await).await
        };
        assert_eq!(code(delete(&w, &right).await), Some(Code::StepUp));
        w.config = w.config.clone().with_provider_sign_in(ONE.issuer, ALL);
        assert_eq!(code(delete(&w, &wrong).await), Some(Code::StepUp));
        delete(&w, &right).await.unwrap();
        assert_eq!(["users", "identities", "sessions", "tokens"].map(|t| w.store.count(t)), [0; 4]);
        assert!(sign_in_at(&w, ONE, "1").await.unwrap().created, "a new account, without the old data");
    });
}

async fn unlink(w: &World, proof: &ProviderProof, p: ExternalProvider<'_>) -> Result<(), Error> {
    attempt(w, sign_in::unlink_confirmed(&w.ctx(), &w.store, &mut w.draws(), proof, p.issuer, "1").await).await
}

/// A person with the identity `1` at both providers.
async fn two_ways(w: &World) -> (UserId, Opened, Authenticated) {
    let (id, opened, who) = enter(w, ONE, "1").await;
    let second = trip(w, TWO, "link", "1", |_| ()).await;
    let right = proof(w, &who, ONE, "1", LINK_ACTION).await;
    attempt(w, oidc::link_confirmed(&w.ctx(), &w.store, &mut w.draws(), &right, &second).await).await.unwrap();
    (id, opened, who)
}

#[test]
fn the_last_way_in_stays() {
    block_on(async {
        let mut w = world(ALL);
        let (id, _, who) = two_ways(&w).await;
        let (a, b) = (proof(&w, &who, ONE, "1", UNLINK_ACTION).await, proof(&w, &who, TWO, "1", UNLINK_ACTION).await);
        let one = sign_in::unlink_confirmed(&w.ctx(), &w.store, &mut w.draws(), &a, ONE.issuer, "1").await;
        let two = sign_in::unlink_confirmed(&w.ctx(), &w.store, &mut w.draws(), &b, TWO.issuer, "1").await;
        let good = w.config.clone();
        w.config.provider_sign_in.retain(|(i, _)| i.as_ref() == ONE.issuer);
        assert_eq!(code(unlink(&w, &a, ONE).await), Some(Code::LastSignIn), "the other provider signs nobody in");
        w.config = good;
        assert!(one.is_ok() && two.is_ok());
        assert!(attempt(&w, two).await.is_ok());
        assert_eq!(code(attempt(&w, one).await), Some(Code::Conflict), "two at the same moment");
        let other = proof(&w, &who, ONE, "1", "a").await;
        assert_eq!(code(unlink(&w, &other, ONE).await), Some(Code::StepUp));
        let right = proof(&w, &who, ONE, "1", UNLINK_ACTION).await;
        assert_eq!(code(unlink(&w, &right, ONE).await), Some(Code::LastSignIn));

        let found = w.store.get::<User>(&[id.store()]).await.unwrap().unwrap();
        let next = User { identifier: Some("jane@example.com".into()), ..found.row.clone() };
        w.store.commit(vec![found.replace(next)]).await.unwrap();
        assert_eq!(code(unlink(&w, &right, ONE).await), Some(Code::LastSignIn), "nobody mails links");
        w.config.email_identity = true;
        w.config = w.config.clone().with_email_links(EmailLinks::default());
        unlink(&w, &right, ONE).await.unwrap();
    });
}

#[test]
fn unlinking_ends_exactly_the_sessions_of_the_identity() {
    block_on(async {
        let w = world(BOTH);
        let (id, here, who) = two_ways(&w).await;
        let (_, there, _) = enter(&w, TWO, "1").await;
        let (_, eve, _) = enter(&w, ONE, "2").await;
        // A client chooses the ID of its passkey, also the bytes that name an identity of someone else.
        let p = Person::join(&w, 1, "mallory").await;
        let copy = Proved::assert(p.id, external_credential(ONE.issuer, "1"), w.ctx().now);
        let copy = open(&w, &copy).await.unwrap();
        let right = proof(&w, &who, ONE, "1", UNLINK_ACTION).await;
        unlink(&w, &right, ONE).await.unwrap();
        assert_eq!(code(cookie(&w, &here).await), Some(Code::Unauthenticated));
        for (opened, why) in [(&there, "the other identity"), (&eve, "another person"), (&copy, "a passkey")] {
            assert!(cookie(&w, opened).await.is_ok(), "{why}");
        }
        assert!(row(&w, ONE, "1").await.is_none() && sign_in_at(&w, ONE, "1").await.unwrap().user.id != id);
    });
}

#[test]
fn a_passkey_with_the_bytes_of_an_identity_ends_no_session_of_it() {
    block_on(async {
        let w = world(ALL);
        let (_, opened, _) = enter(&w, ONE, "1").await;
        let p = Person::join(&w, 1, "mallory").await;
        let found = w.store.find_by::<Passkey>("user", p.id.store()).await.unwrap().pop().unwrap();
        let copy = Passkey { id: external_credential(ONE.issuer, "1"), ..found.row };
        w.store.commit(vec![Write::insert(copy.clone())]).await.unwrap();
        let fresh = p.fresh(&w).await;
        let gone = passkey::remove(&w.ctx(), &w.store, &mut w.draws(), fresh, &copy.id, None).await;
        attempt(&w, gone).await.unwrap();
        assert!(cookie(&w, &opened).await.is_ok());
    });
}

#[test]
fn after_a_recovery_an_older_identity_stays_for_the_hold() {
    block_on(async {
        let mut w = world(BOTH);
        let p = Person::join(&w, 1, "jane").await;
        let identity = trip(&w, ONE, "link", "1", |_| ()).await;
        attempt(&w, oidc::link(&w.ctx(), &w.store, &mut w.draws(), p.fresh(&w).await, &identity).await).await.unwrap();
        w.clock.advance(10);
        let found = w.store.get::<User>(&[p.id.store()]).await.unwrap().unwrap();
        let now = w.ctx().now;
        let held = User { recovered_at: Some(now), hold_until: Some(now.plus(60)), ..found.row.clone() };
        w.store.commit(vec![found.replace(held)]).await.unwrap();
        let fresh = p.fresh(&w).await;
        let unlink = async |w: &World| oidc::unlink(&w.ctx(), &w.store, &mut w.draws(), fresh, ONE.issuer, "1").await;
        assert_eq!(code(unlink(&w).await), Some(Code::OnHold));
        w.clock.advance(60);
        assert!(unlink(&w).await.is_ok());
        w.clock.advance(1);
        w.config.provider_sign_in.clear();
        assert!(unlink(&w).await.is_ok());
    });
}

fn event(
    w: &World,
    p: ExternalProvider<'_>,
    subject: &str,
    kind: &str,
    at: u64,
    id: &str,
) -> Result<Option<events::ProviderEvent>, Error> {
    event_with(w, p, |c| c["events"] = json!({ "type": kind, "sub": subject, "event_time": at }), id)
}

fn event_with(
    w: &World,
    p: ExternalProvider<'_>,
    edit: impl Fn(&mut Value),
    id: &str,
) -> Result<Option<events::ProviderEvent>, Error> {
    let mut claims = json!({ "iss": p.issuer, "aud": p.client_id, "iat": w.ctx().now.0, "jti": id });
    edit(&mut claims);
    let text = sign(&idp(), &Header::new(&idp(), "JWT").with_kid("k1"), &claims).unwrap();
    oidc::apple::notification(&w.ctx(), p, &keys(), &text)
}

async fn apply(w: &World, e: &events::ProviderEvent) -> Option<UserId> {
    attempt(w, events::apply(&w.ctx(), &w.store, &mut w.draws(), e).await).await.unwrap()
}

#[test]
fn a_notification_is_checked_and_read_in_both_forms() {
    block_on(async {
        let w = world(ALL);
        let now = w.ctx().now.0;
        let body = json!({ "type": "email-disabled", "sub": "1", "event_time": now * 1000, "email": "a@example.org",
            "is_private_email": "true" });
        let object = event_with(&w, ONE, |c| c["events"] = body.clone(), "1").unwrap().unwrap();
        let text = event_with(&w, ONE, |c| c["events"] = body.to_string().into(), "1").unwrap().unwrap();
        assert_eq!(object, text);
        assert_eq!(
            (object.kind(), object.at(), object.email()),
            (EventKind::EmailDisabled, UnixTime(now), Some("a@example.org"))
        );
        assert!(object.private_relay());
        assert_eq!(event(&w, ONE, "1", "later", now, "1"), Ok(None), "an unknown type");
        let bad: [(&str, Change); 6] = [
            ("issuer", |c| c["iss"] = "https://evil.example".into()),
            ("audience", |c| c["aud"] = "other".into()),
            ("from the future", |c| c["iat"] = (c["iat"].as_u64().unwrap() + 61).into()),
            ("a month old", |c| c["iat"] = (c["iat"].as_u64().unwrap() - events::MAX_EVENT_AGE_SECS).into()),
            ("no ID", |c| c["jti"] = "".into()),
            ("an ID token", |c| c["events"] = Value::Null),
        ];
        for (why, edit) in bad {
            let refused = event_with(
                &w,
                ONE,
                |c| {
                    c["events"] = body.clone();
                    edit(c);
                },
                "1",
            );
            assert_eq!(code(refused), Some(Code::External), "{why}");
        }
        assert!(event_with(&w, ONE, |c| (c["aud"], c["events"]) = ("app.ios".into(), body.clone()), "1").is_ok());
    });
}

#[test]
fn consent_taken_back_ends_exactly_the_sessions_of_the_identity() {
    block_on(async {
        for kind in ["consent-revoked", "account-deleted"] {
            let w = world(BOTH);
            let (id, here, who) = two_ways(&w).await;
            let (_, there, _) = enter(&w, TWO, "1").await;
            let (_, eve, _) = enter(&w, ONE, "2").await;
            let old = trip(&w, ONE, SIGN_IN, "1", |_| ()).await;
            let purpose = sign_in::to_confirm(&w.ctx(), &w.store, &who, ONE.issuer, "a").await.unwrap();
            let old_proof = trip(&w, ONE, purpose, "1", |_| ()).await;
            let e = event(&w, ONE, "1", kind, w.ctx().now.0, "e1").unwrap().unwrap();
            assert_eq!(apply(&w, &e).await, Some(id));
            assert_eq!(code(cookie(&w, &here).await), Some(Code::Unauthenticated));
            assert!(cookie(&w, &there).await.is_ok() && cookie(&w, &eve).await.is_ok());
            assert_eq!(code(finish(&w, old).await), Some(Code::External), "an ID token from before");
            let stale = sign_in::confirm(&w.ctx(), &w.store, &who, &old_proof).await;
            assert_eq!(code(stale), Some(Code::External), "a proof from before");
            let by_two = cookie(&w, &there).await.unwrap();
            let right = proof(&w, &by_two, TWO, "1", UNLINK_ACTION).await;
            assert_eq!(code(unlink(&w, &right, TWO).await), Some(Code::LastSignIn), "a revoked identity is no way in");

            w.clock.advance(120);
            let (again, back, _) = enter(&w, ONE, "1").await;
            assert_eq!(again, id, "a new consent opens the same account");
            assert_eq!(apply(&w, &e).await, None, "a replay");
            let late = event(&w, ONE, "1", kind, w.ctx().now.0 - 100, "e2").unwrap().unwrap();
            assert_eq!(apply(&w, &late).await, None, "the person logged in again since");
            assert!(cookie(&w, &back).await.is_ok());
            assert_eq!(row(&w, ONE, "1").await.unwrap().checked, w.ctx().now);
            assert!(unlink(&w, &right, TWO).await.is_ok());
        }
    });
}

#[test]
fn an_event_for_nobody_writes_nothing_and_a_mail_event_ends_nothing() {
    block_on(async {
        let w = world(ALL);
        let now = w.ctx().now.0;
        let nobody = event(&w, ONE, "9", "consent-revoked", now, "1").unwrap().unwrap();
        assert_eq!((apply(&w, &nobody).await, w.store.count(<Used as auth_chad_core::Row>::TABLE.name)), (None, 0));
        let (id, opened, _) = enter(&w, ONE, "1").await;
        let mail = event(&w, ONE, "1", "email-disabled", now, "2").unwrap().unwrap();
        assert_eq!(apply(&w, &mail).await, Some(id));
        assert_eq!(apply(&w, &mail).await, None, "once");
        assert!(cookie(&w, &opened).await.is_ok());
        let soon = event(&w, ONE, "1", "consent-revoked", now + 1_000_000, "3").unwrap().unwrap();
        assert_eq!(soon.at(), UnixTime(now), "an event is not later than its signature");
        let login = trip(&w, ONE, SIGN_IN, "1", |_| ()).await;
        let login = sign_in::finish(&w.ctx(), &w.store, &mut w.draws(), login).await;
        apply(&w, &soon).await;
        assert_eq!(code(attempt(&w, login).await), Some(Code::Conflict), "a login at the same moment");
    });
}

#[test]
fn an_answer_of_one_provider_does_not_finish_a_login_at_another() {
    let w = world(ALL);
    let r = oidc::start(&w.ctx(), &mut w.draws(), ONE, SIGN_IN).unwrap();
    let state = param(&r.url, "state");
    let answer = Callback { code: Some("c"), state: Some(&state), iss: None };
    assert_eq!(code(oidc::callback(&w.ctx(), TWO, &r.ceremony, answer)), Some(Code::External), "mix-up");
    assert!(oidc::callback(&w.ctx(), ONE, &r.ceremony, answer).is_ok());
}

/// The first passkey ends the sessions that it sees, so a sign-in that commits just before it must stop it.
#[test]
fn a_sign_in_just_before_the_first_passkey_stops_it() {
    block_on(async {
        let w = world(ALL);
        let (_, _, who) = enter(&w, ONE, "1").await;
        let right = proof(&w, &who, ONE, "1", FIRST_PASSKEY).await;
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let options = first_passkey_start(&ctx, &w.store, &mut draws, &right, NAMES).await.unwrap();
        let new = new_credential(&World::passkey(3), &options);
        let made = first_passkey_finish(&ctx, &w.store, &mut draws, &who, &options.ceremony, &new, None, None).await;
        enter(&w, ONE, "1").await;
        assert_eq!(code(attempt(&w, made).await), Some(Code::Conflict));
        assert_eq!(w.store.count("passkeys"), 0);
    });
}

#[test]
fn a_first_passkey_at_the_same_moment_stops_a_proof() {
    block_on(async {
        let w = world(ALL);
        let (_, _, who) = enter(&w, ONE, "1").await;
        let right = proof(&w, &who, ONE, "1", FIRST_PASSKEY).await;
        let purpose = sign_in::to_confirm(&w.ctx(), &w.store, &who, ONE.issuer, "close_shop").await.unwrap();
        let identity = trip(&w, ONE, purpose, "1", |_| ()).await;
        let early = sign_in::confirm(&w.ctx(), &w.store, &who, &identity).await;
        assert!(early.as_ref().unwrap().out.proof.is_some());
        add_first_passkey(&w, &who, &right).await;
        assert_eq!(code(attempt(&w, early).await), Some(Code::Conflict));
    });
}

/// One tab: a login that waits, the mail for it, and the decision of the sign-in that links it.
async fn tab(w: &World, subject: &str) -> Decision<(UserId, Linked)> {
    let (ctx, mut draws) = (w.ctx(), w.draws());
    let identity = trip(w, ONE, SIGN_IN, subject, |_| ()).await;
    let text = oidc::carry(&ctx, &mut draws, &identity).unwrap();
    let found = by_email::waiting(&ctx, &w.store, &text, Carrier::Cookie).await.unwrap();
    let name = found.out.waiting_name();
    let (text, _) = by_email::wait(&ctx, &mut draws, found.out).unwrap();
    let asked = by_mail::start(&ctx, &w.store, &mut draws, None, "jane@example.com", Some(name)).await;
    let (state, asked) = attempt(w, asked).await.unwrap();
    let lists = OpenSignup::default();
    let mails = auth_chad_email::Outbox;
    let mail = by_mail::mail(&ctx, &w.store, &mut draws, &mails, &lists, None, &asked, true).await;
    attempt(w, mail).await.unwrap();
    let sent = w.store.find_by::<Outbox>("attempts", 0u32.store()).await.unwrap().pop().unwrap().row.data;
    let answer = Answer::Code { state: &state, code: sent.split(' ').nth(1).unwrap() };
    let done = by_mail::finish(&ctx, &w.store, &mut draws, None, answer).await.unwrap();
    let Checked::Right(jane) = done.out else { unreachable!("a wrong code") };
    let login = by_email::waiting(&ctx, &w.store, &text, Carrier::Cookie).await.unwrap();
    let link = by_email::link(&ctx, &w.store, &mut draws, &jane.proved, jane.link, name, login).await.unwrap();
    Decision { out: (jane.user.id, link.out), writes: done.writes }.and(link.writes)
}

#[test]
fn a_login_that_waits_is_linked_once_also_when_two_tabs_or_a_first_passkey_finish_at_once() {
    block_on(async {
        let mut w = world(ProviderSignIn { new_accounts: false, link_by_email: true, ..ALL });
        w.config.email_identity = true;
        w.config.policy.signup.push(SignupMode::App);
        w.config = w.config.with_email_links(EmailLinks { new_accounts: true, ..EmailLinks::default() });
        let (a, b) = (tab(&w, "1").await, tab(&w, "1").await);
        let (jane, linked) = attempt(&w, Ok(a)).await.unwrap();
        assert_eq!(linked, Linked::Now);
        assert_eq!(code(attempt(&w, Ok(b)).await), Some(Code::Conflict));
        assert_eq!((w.store.count("users"), w.store.count("identities")), (1, 1));
        w.clock.advance(61);
        assert_eq!(attempt(&w, Ok(tab(&w, "1").await)).await.unwrap(), (jane, Linked::Before));

        let late = tab(&w, "2").await;
        let user = w.store.get::<User>(&[jane.store()]).await.unwrap().unwrap();
        w.store.commit(vec![user.touch()]).await.unwrap();
        assert_eq!(code(attempt(&w, Ok(late)).await), Some(Code::Conflict), "a credential came at this moment");
        assert_eq!(row(&w, ONE, "2").await, None);
    });
}

/// A sign-in at a provider with `approve_access` approves an API key in the first minutes of its session.
#[test]
fn a_recent_sign_in_at_a_provider_approves_a_key() {
    use auth_chad_api_key::{self as api_key, ApiKeys, Request};
    use auth_chad_core::Approval;
    block_on(async {
        let mut w = world(ProviderSignIn { approve_access: true, ..ALL });
        let keys = ApiKeys::new("test_", &["write"]).unwrap();
        let key = Request { name: "deploy", scopes: &["write"], lifetime: 3600 };
        let make = async |w: &World, who: &Authenticated| {
            let approval: Approval<'_, 900> = who.into();
            attempt(w, api_key::create(&w.ctx(), &w.store, &mut w.draws(), &keys, approval, key).await).await
        };
        let (_, _, jane) = enter(&w, ONE, "jane").await;
        make(&w, &jane).await.unwrap();
        w.config = w.config.with_provider_sign_in(ONE.issuer, ALL);
        assert_eq!(code(make(&w, &jane).await), Some(Code::StepUp), "the provider does not approve access");
    });
}
