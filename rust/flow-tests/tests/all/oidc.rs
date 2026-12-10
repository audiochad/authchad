#![allow(clippy::unwrap_used)]

use auth_chad_core::encoding::b64;
use auth_chad_core::policy::Policy;
use auth_chad_core::{Code, Error};
use auth_chad_flow_tests::*;
use auth_chad_jose::{Header, KeySet, sign};
use auth_chad_keys::SigningKey;
use auth_chad_oidc::{self as oidc, Callback, ExternalProvider, Identity};
use auth_chad_session::{self as session, Bind};
use auth_chad_signup::{self as signup, Permission};
use serde_json::{Value, json};

const PROVIDER: ExternalProvider<'static> = ExternalProvider {
    issuer: "https://idp.example.org",
    client_id: "client",
    redirect_uri: "https://login.example.com/cb",
    authorization_endpoint: "https://idp.example.org/authorize?x=1",
    token_endpoint: "https://idp.example.org/token",
    sends_iss: true,
    authoritative_for: &["example.org"],
    hosted_domains: false,
    scope: "",
    form_post: false,
    confirm_prompt: None,
    native_client_ids: &[],
};

fn idp() -> SigningKey {
    SigningKey::es256(&[77; 32]).unwrap()
}

fn keys() -> KeySet {
    KeySet { keys: [idp().public().jwk().named("k1")].into() }
}

fn param(url: &str, name: &str) -> String {
    url.split(['?', '&']).find_map(|p| p.strip_prefix(&format!("{name}="))).unwrap().to_owned()
}

fn token(w: &World, nonce: &str, edit: impl Fn(&mut Value)) -> String {
    let now = w.ctx().now.0;
    let mut claims = json!({ "iss": PROVIDER.issuer, "sub": "s1", "aud": "client", "iat": now, "exp": now + 300,
        "nonce": nonce, "email": "jane@example.org", "email_verified": true });
    edit(&mut claims);
    sign(&idp(), &Header::new(&idp(), "JWT").with_kid("k1"), &claims).unwrap()
}

pub async fn identity(w: &World, edit: impl Fn(&mut Value)) -> Result<Identity, Error> {
    let r = oidc::start(&w.ctx(), &mut w.draws(), PROVIDER, "signup").unwrap();
    let state = param(&r.url, "state");
    let answer = Callback { code: Some("c"), state: Some(&state), iss: Some(PROVIDER.issuer) };
    let exchange = oidc::callback(&w.ctx(), PROVIDER, &r.ceremony, answer)?;
    let verifier = &exchange.form.iter().find(|(k, _)| *k == "code_verifier").unwrap().1;
    assert_eq!(param(&r.url, "code_challenge"), b64(&auth_chad_core::crypto::sha256(verifier.as_bytes())));
    let text = token(w, &param(&r.url, "nonce"), edit);
    attempt(w, oidc::verify(&w.ctx(), PROVIDER, &keys(), exchange.into_pending(), &text)).await
}

#[test]
fn a_good_token() {
    block_on(async {
        let w = World::default();
        let who = identity(&w, |_| ()).await.unwrap();
        assert_eq!((who.issuer(), who.subject(), who.purpose()), (PROVIDER.issuer, "s1", "signup"));
        assert_eq!(who.verified_email(), Some("jane@example.org"));
        let many = identity(&w, |c| {
            c["aud"] = json!(["client", "x"]);
            c["azp"] = "client".into();
        })
        .await;
        assert!(many.is_ok());
    });
}

#[test]
fn bad_tokens() {
    block_on(async {
        let w = World::default();
        let edits: [fn(&mut Value); 12] = [
            |c| c["iss"] = "https://evil.example".into(),
            |c| c["aud"] = "other".into(),
            |c| c["aud"] = json!(["client", "x"]),
            |c| c["azp"] = "other".into(),
            |c| c["nonce"] = "x".into(),
            |c| c["sub"] = "".into(),
            |c| c["sub"] = "x".repeat(256).into(),
            |c| c["exp"] = (c["iat"].as_u64().unwrap()).into(),
            |c| c["iat"] = (c["iat"].as_u64().unwrap() + 61).into(),
            |c| c["iat"] = (c["iat"].as_u64().unwrap() - 600).into(),
            |c| {
                c.as_object_mut().unwrap().remove("nonce");
            },
            |c| {
                c.as_object_mut().unwrap().remove("aud");
            },
        ];
        for (i, edit) in edits.iter().enumerate() {
            assert_eq!(code(identity(&w, edit).await), Some(Code::External), "edit {i}");
        }
    });
}

#[test]
fn emails_count_only_if_verified_by_an_authority() {
    block_on(async {
        let w = World::default();
        let edits: [fn(&mut Value); 5] = [
            |c| c["email_verified"] = false.into(),
            |c| c["email_verified"] = "false".into(),
            |c| {
                c.as_object_mut().unwrap().remove("email_verified");
            },
            |c| c["email"] = "jane@example.com".into(),
            |c| c["email"] = "jane@example.com@evil.example.org".into(),
        ];
        for edit in edits {
            assert_eq!(identity(&w, edit).await.unwrap().verified_email(), None);
        }
        let text = identity(&w, |c| c["email_verified"] = "true".into()).await.unwrap();
        assert!(text.verified_email().is_some());
    });
}

#[test]
fn keys_and_callbacks_are_checked() {
    block_on(async {
        let w = World::default();
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let r = oidc::start(&ctx, &mut draws, PROVIDER, "x").unwrap();
        let (state, nonce) = (param(&r.url, "state"), param(&r.url, "nonce"));
        let good = Callback { code: Some("c"), state: Some(&state), iss: Some(PROVIDER.issuer) };
        for (bad, why) in [
            (Callback { state: Some("x"), ..good }, "state"),
            (Callback { state: None, ..good }, "no state"),
            (Callback { iss: Some("https://evil.example"), ..good }, "mix-up"),
            (Callback { iss: None, ..good }, "iss left out"),
            (Callback { code: None, ..good }, "no code"),
        ] {
            assert_eq!(code(oidc::callback(&ctx, PROVIDER, &r.ceremony, bad)), Some(Code::External), "{why}");
        }
        let other = ExternalProvider { issuer: "https://other.example", ..PROVIDER };
        assert!(oidc::callback(&ctx, other, &r.ceremony, good).is_err(), "another provider's answer");
        let pending = || oidc::callback(&ctx, PROVIDER, &r.ceremony, good).unwrap().into_pending();
        let text = token(&w, &nonce, |_| ());
        let stranger = KeySet { keys: [SigningKey::es256(&[8; 32]).unwrap().public().jwk().named("k1")].into() };
        assert_eq!(code(oidc::verify(&ctx, PROVIDER, &stranger, pending(), &text)), Some(Code::External));
        let unnamed = KeySet { keys: [idp().public().jwk().named("k2")].into() };
        assert!(oidc::verify(&ctx, PROVIDER, &unnamed, pending(), &text).is_err());
        let first = oidc::verify(&ctx, PROVIDER, &keys(), pending(), &text);
        let second = oidc::verify(&ctx, PROVIDER, &keys(), pending(), &text);
        assert!(attempt(&w, first).await.is_ok());
        assert_eq!(code(attempt(&w, second).await), Some(Code::Conflict), "a ceremony works once");
    });
}

#[test]
fn rs256_providers() {
    let key = SigningKey::rs256(include_bytes!("../rsa2048.p8")).unwrap();
    let w = World::default();
    let (ctx, mut draws) = (w.ctx(), w.draws());
    let r = oidc::start(&ctx, &mut draws, PROVIDER, "x").unwrap();
    let state = param(&r.url, "state");
    let answer = Callback { code: Some("c"), state: Some(&state), iss: Some(PROVIDER.issuer) };
    let pending = oidc::callback(&ctx, PROVIDER, &r.ceremony, answer).unwrap().into_pending();
    let now = ctx.now.0;
    let claims = json!({ "iss": PROVIDER.issuer, "sub": "s", "aud": "client", "iat": now, "exp": now + 60,
        "nonce": param(&r.url, "nonce") });
    let text = sign(&key, &Header::new(&key, "JWT").with_kid("r"), &claims).unwrap();
    let set = KeySet { keys: [key.public().jwk().named("r")].into() };
    assert!(oidc::verify(&ctx, PROVIDER, &set, pending, &text).is_ok());
}

#[test]
fn linking_signup_and_company_rules() {
    block_on(async {
        let mut w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let who = identity(&w, |_| ()).await.unwrap();
        let fresh = p.fresh(&w).await;
        let mut draws = w.draws();
        attempt(&w, oidc::link(&w.ctx(), &w.store, &mut draws, fresh, &who).await).await.unwrap();
        assert_eq!(oidc::linked_user(&w.store, &who).await, Ok(Some(p.id)));
        let bob = Person::join(&w, 2, "bob").await;
        let taken = oidc::link(&w.ctx(), &w.store, &mut draws, bob.fresh(&w).await, &who).await;
        assert_eq!(code(taken), Some(Code::Taken));
        let permission = Permission::External { issuer: who.issuer(), subject: who.subject(), email: None };
        let start = signup::start(&w.ctx(), &w.store, &mut draws, permission, None, NAMES).await;
        assert_eq!(code(start), Some(Code::Taken), "this identity has an account");

        w.config.policy = Policy { external: [PROVIDER.issuer.into()].into(), ..Policy::default() };
        assert!(p.login(&w, &p.soft, Bind::Cookie, 1).await.is_ok());
        assert_eq!(code(bob.login(&w, &bob.soft, Bind::Cookie, 1).await), Some(Code::External), "passkey alone");
        w.clock.advance(session::EXTERNAL_MAX_AGE_SECS + 1);
        assert_eq!(code(p.login(&w, &p.soft, Bind::Cookie, 2).await), Some(Code::External), "too old");
        let again = identity(&w, |_| ()).await.unwrap();
        assert_eq!(code(oidc::refresh(&w.ctx(), &w.store, bob.id, &again).await), Some(Code::External));
        attempt(&w, oidc::refresh(&w.ctx(), &w.store, p.id, &again).await).await.unwrap();
        let cookie = p.login(&w, &p.soft, Bind::Cookie, 3).await.unwrap().token;
        let who = session::authenticate_cookie(&w.ctx(), &w.store, &cookie).await.unwrap().out;
        let fresh = who.fresh::<900>(w.ctx().now).unwrap();
        let off = oidc::unlink(&w.ctx(), &w.store, &mut draws, fresh, PROVIDER.issuer, "s1").await;
        attempt(&w, off).await.unwrap();
        assert_eq!(code(p.login(&w, &p.soft, Bind::Cookie, 4).await), Some(Code::External));
    });
}

#[test]
fn external_signup() {
    block_on(async {
        let w = World::default();
        let who = identity(&w, |_| ()).await.unwrap();
        let mut draws = w.draws();
        let permission =
            Permission::External { issuer: who.issuer(), subject: who.subject(), email: who.verified_email() };
        let options = signup::start(&w.ctx(), &w.store, &mut draws, permission, None, NAMES).await.unwrap();
        let credential = new_credential(&World::passkey(1), &options);
        let made = signup::finish(
            &w.ctx(),
            &w.store,
            &mut draws,
            &options.ceremony,
            &credential,
            auth_chad_flow_tests::RECOVERY.as_ref(),
        )
        .await;
        let made = attempt(&w, made).await.unwrap();
        assert_eq!(oidc::linked_user(&w.store, &who).await, Ok(Some(made.user.id)));
    });
}
