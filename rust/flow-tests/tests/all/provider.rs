#![allow(clippy::unwrap_used)]

use auth_chad_core::encoding::b64;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{AuthCode, Client, DeviceKind, Grant, MemberState, Token};
use auth_chad_core::{Authenticated, Code, Error, Level, Limits, Reader, Store, Write, token_hash};
use auth_chad_device as device;
use auth_chad_dpop::Proof;
use auth_chad_flow_tests::*;
use auth_chad_jose::{KeySet, Unverified};
use auth_chad_keys::SigningKey;
use auth_chad_provider::{
    self as provider, AuthorizeError, Choice, ClientAuth, DeviceAsk, DeviceConsent, DeviceStart, Exchange, IdTokenKey,
    Parameters, Provider, Scope, TokenRequest, TokenResponse,
};
use auth_chad_recovery as recovery;
use auth_chad_session::{self as session, Bind};
use auth_chad_tenant as tenant;
use serde_json::{Value, json};

const API: &str = "https://api.example.com/mcp";
const DOC: &str = "https://app.example.org/client.json";
const CB: &str = "https://app.example.org/cb";
const TOKEN_URL: &str = "https://api.example.com/oauth/token";
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";

fn scope(name: &str, connected: bool, write: bool) -> Scope {
    Scope { name: name.into(), description: name.into(), connected, write }
}

fn offers() -> Provider {
    Provider {
        scopes: [scope("read", true, false), scope("write", true, true), scope("admin", false, true)].into(),
        audiences: [API.into(), "https://api.example.com/v1".into()].into(),
        id_token_keys: [IdTokenKey { kid: "p1".into(), key: SigningKey::es256(&[60; 32]).unwrap() }].into(),
        dynamic_registration: true,
        device_flow: true,
    }
}

fn document(edit: impl Fn(&mut Value)) -> String {
    let mut v = json!({ "client_id": DOC, "client_name": "App", "redirect_uris": [CB],
        "token_endpoint_auth_method": "none" });
    edit(&mut v);
    v.to_string()
}

fn ask() -> Parameters {
    Parameters {
        response_type: "code".into(),
        client_id: DOC.into(),
        redirect_uri: CB.into(),
        scope: "read".into(),
        state: Some("st ate".into()),
        code_challenge: b64(&auth_chad_core::crypto::sha256(VERIFIER.as_bytes())),
        code_challenge_method: "S256".into(),
        resource: API.into(),
        nonce: None,
        dpop_jkt: None,
    }
}

struct Set {
    w: World,
    p: Person,
    who: Authenticated,
    offers: Provider,
}

async fn set() -> Set {
    let w = World::default();
    let p = Person::join(&w, 1, "jane").await;
    let who = p.who(&w).await.unwrap();
    let client = provider::from_document(&w.ctx(), DOC, &document(|_| ())).unwrap();
    w.store.commit([Write::insert(client)].into()).await.unwrap();
    Set { w, p, who, offers: offers() }
}

fn param(url: &str, name: &str) -> Option<String> {
    url.split(['?', '&']).find_map(|p| p.strip_prefix(&format!("{name}="))).map(Into::into)
}

impl Set {
    async fn authorize(&self, r: &Parameters) -> Result<String, AuthorizeError> {
        let d = provider::authorize(&self.w.ctx(), &self.w.store, &mut self.w.draws(), &self.offers, r).await?;
        Ok(done(&self.w, d).await)
    }

    async fn decide(&self, id: &str, choice: Choice<'_>) -> Result<String, Error> {
        let (ctx, mut draws) = (self.w.ctx(), self.w.draws());
        let d = provider::decide(&ctx, &self.w.store, &mut draws, &self.offers, &self.who, id, choice).await;
        attempt(&self.w, d).await.map(|d| d.redirect)
    }

    async fn code(&self, r: &Parameters) -> String {
        let id = self.authorize(r).await.unwrap();
        param(&self.decide(&id, Choice::ALLOW).await.unwrap(), "code").unwrap()
    }

    async fn exchange(
        &self,
        auth: ClientAuth<'_>,
        request: TokenRequest<'_>,
        proof: Option<&Proof>,
    ) -> Result<TokenResponse, Code> {
        let w = &self.w;
        let call = Exchange { auth, request, proof };
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let d = provider::exchange(&ctx, &w.store, &mut draws, &self.offers, call).await;
        match attempt(w, d).await {
            Ok(r) => r.map(|e| e.tokens),
            Err(e) => Err(e.code()),
        }
    }

    async fn redeem(&self, code: &str) -> Result<TokenResponse, Code> {
        self.exchange(AUTH, TokenRequest::Code { code, verifier: VERIFIER, redirect_uri: CB }, None).await
    }

    async fn refresh(&self, refresh_token: &str) -> Result<TokenResponse, Code> {
        self.exchange(AUTH, TokenRequest::Refresh { refresh_token }, None).await
    }

    async fn logout_everywhere(&self) {
        let w = &self.w;
        attempt(w, session::logout_everywhere(&w.ctx(), &w.store, &mut w.draws(), &self.who).await).await.unwrap();
    }

    async fn bearer(&self, token: &str, audience: &str) -> Result<Authenticated, Error> {
        session::authenticate_bearer(&self.w.ctx(), &self.w.store, token, audience).await
    }
}

const AUTH: ClientAuth<'static> = ClientAuth { client_id: DOC, assertion: None, token_endpoint: TOKEN_URL };

async fn recovered(s: &Set) -> Authenticated {
    let w = &s.w;
    let olga = Person::join(w, 8, "olga").await;
    let mut draws = w.draws();
    let token = recovery::owner_start(&w.ctx(), &w.store, &mut draws, olga.fresh(w).await, s.p.id).await;
    let token = attempt(w, token).await.unwrap();
    let options = recovery::link_start(&w.ctx(), &w.store, &mut draws, &token, NAMES).await.unwrap();
    let soft = World::passkey(9);
    let new = new_credential(&soft, &options);
    let end = recovery::link_finish(&w.ctx(), &w.store, &mut draws, &options.ceremony, &new).await;
    attempt(w, end).await.unwrap();
    cookie(s, &soft).await
}

async fn cookie(s: &Set, soft: &SoftAuthenticator) -> Authenticated {
    let token = s.p.login(&s.w, soft, Bind::Cookie, 1).await.unwrap().token;
    session::authenticate_cookie(&s.w.ctx(), &s.w.store, &token).await.unwrap().out
}

#[test]
fn undo_of_a_recovery_ends_connected_apps_and_open_codes() {
    block_on(async {
        let mut s = set().await;
        s.w.clock.advance(1);
        s.who = recovered(&s).await;
        let app = s.redeem(&s.code(&ask()).await).await.unwrap();
        let open = s.code(&ask()).await;
        assert!(s.bearer(&app.access_token, API).await.is_ok());
        let me = cookie(&s, &s.p.soft).await;
        let grant = s.w.store.find_by::<Grant>("user", s.p.id.store()).await.unwrap().remove(0).row.id;
        attempt(&s.w, recovery::undo(&s.w.ctx(), &s.w.store, &mut s.w.draws(), &me).await).await.unwrap();
        assert_eq!(code(s.bearer(&app.access_token, API).await), Some(Code::Unauthenticated));
        assert_eq!(s.refresh(&app.refresh_token.unwrap()).await.err(), Some(Code::InvalidGrant));
        assert_eq!(s.redeem(&open).await.err(), Some(Code::InvalidGrant));
        let left = s.w.store.find_by::<Grant>("user", s.p.id.store()).await.unwrap();
        assert_eq!((left.len(), s.w.store.count("codes")), (0, 0));
        assert_eq!(s.w.store.find_by::<Token>("grant", grant.store()).await.unwrap(), []);
    });
}

#[test]
fn a_session_that_an_undo_ended_connects_no_app() {
    block_on(async {
        let mut s = set().await;
        s.w.clock.advance(1);
        s.who = recovered(&s).await;
        let id = s.authorize(&ask()).await.unwrap();
        let me = cookie(&s, &s.p.soft).await;
        attempt(&s.w, recovery::undo(&s.w.ctx(), &s.w.store, &mut s.w.draws(), &me).await).await.unwrap();
        assert_eq!(code(s.decide(&id, Choice::ALLOW).await), Some(Code::Unauthenticated));
        s.who = me;
        assert!(s.decide(&id, Choice::ALLOW).await.is_ok());
    });
}

#[test]
fn logout_everywhere_ends_open_codes() {
    block_on(async {
        let s = set().await;
        let open = s.code(&ask()).await;
        s.logout_everywhere().await;
        assert_eq!(s.redeem(&open).await.err(), Some(Code::InvalidGrant));
    });
}

#[test]
fn consent_and_a_change_of_the_account_at_once() {
    block_on(async {
        let s = set().await;
        let id = s.authorize(&ask()).await.unwrap();
        let (ctx, mut draws) = (s.w.ctx(), s.w.draws());
        let yes = provider::decide(&ctx, &s.w.store, &mut draws, &s.offers, &s.who, &id, Choice::ALLOW).await;
        let off = session::set_disabled(&ctx, &s.w.store, &mut draws, s.p.id, true).await;
        attempt(&s.w, off).await.unwrap();
        assert_eq!(code(attempt(&s.w, yes).await), Some(Code::Conflict));
        let late = provider::decide(&ctx, &s.w.store, &mut draws, &s.offers, &s.who, &id, Choice::ALLOW).await;
        assert_eq!(code(late), Some(Code::Forbidden));
    });
}

#[test]
fn no_consent_survives_the_end_of_all_sessions_at_the_same_moment() {
    block_on(async {
        let s = set().await;
        let (app, id) = (agent(&s).await, s.authorize(&ask()).await.unwrap());
        let waiting = s.start(&app.id, "read", Some(API)).await.unwrap().user_code;
        let (ctx, store, mut draws) = (s.w.ctx(), &s.w.store, s.w.draws());
        let page = provider::decide(&ctx, store, &mut draws, &s.offers, &s.who, &id, Choice::ALLOW).await;
        let device = provider::device_decide(&ctx, store, &mut draws, &s.offers, &s.who, &waiting, Choice::ALLOW).await;
        s.logout_everywhere().await;
        assert_eq!(code(attempt(&s.w, page).await), Some(Code::Conflict));
        assert_eq!(code(attempt(&s.w, device).await), Some(Code::Conflict));
    });
}

#[test]
fn no_consent_survives_the_end_of_a_membership_at_the_same_moment() {
    block_on(async {
        let s = set().await;
        let (w, mut draws) = (&s.w, s.w.draws());
        let t = done(w, tenant::create(&w.ctx(), &w.store, &mut draws, "acme", Some(s.p.id)).await.unwrap()).await.id;
        let ctx = w.ctx_in(t);
        let id = provider::authorize(&ctx, &w.store, &mut draws, &s.offers, &ask()).await.unwrap();
        let id = done(w, id).await;
        let yes = provider::decide(&ctx, &w.store, &mut draws, &s.offers, &s.who, &id, Choice::ALLOW).await;
        for state in [MemberState::Suspended, MemberState::Active] {
            attempt(w, tenant::set_state(&ctx, &w.store, &mut draws, None, s.p.id, state).await).await.unwrap();
        }
        assert_eq!(code(attempt(w, yes).await), Some(Code::Conflict), "also when the person is a member again");
    });
}

#[test]
fn a_connected_app_gets_a_limited_bearer_token() {
    block_on(async {
        let s = set().await;
        let id = s.authorize(&ask()).await.unwrap();
        let shown = provider::consent(&s.w.ctx(), &s.w.store, &s.offers, &id).await.unwrap();
        assert_eq!((shown.client.name.as_str(), shown.first_party, shown.needs_fresh), ("App", false, false));
        let url = s.decide(&id, Choice::ALLOW).await.unwrap();
        assert!(url.starts_with("https://app.example.org/cb?code="));
        assert_eq!(param(&url, "state").as_deref(), Some("st%20ate"));
        assert_eq!(param(&url, "iss").as_deref(), Some("https%3A%2F%2Fapi.example.com"));
        assert!(s.decide(&id, Choice::ALLOW).await.is_err(), "one choice");
        let t = s.redeem(&param(&url, "code").unwrap()).await.unwrap();
        assert_eq!((t.token_type.as_str(), t.expires_in, t.scope.as_str()), ("Bearer", 3600, "read"));
        assert_eq!(t.id_token, None);
        let who = s.bearer(&t.access_token, API).await.unwrap();
        assert!(who.has_scope("read") && !who.has_scope("write"));
        assert!(matches!(who.level(), Level::Connected { client, .. } if client == DOC));
        assert_eq!(code(who.user()), Some(Code::Forbidden), "never the first-party level");
        assert_eq!(code(who.fresh::<900>(s.w.ctx().now)), Some(Code::Forbidden));
        assert!(s.bearer(&t.access_token, "https://api.example.com/v1").await.is_err(), "another API");
        assert!(s.bearer(&t.refresh_token.unwrap(), API).await.is_err(), "a refresh token is not an access token");
        s.w.clock.advance(Limits::PROFILE.connected_access);
        assert!(s.bearer(&t.access_token, API).await.is_err());
    });
}

#[test]
fn requests_are_checked_before_any_redirect() {
    block_on(async {
        let s = set().await;
        for r in [
            Parameters { client_id: "nobody".into(), ..ask() },
            Parameters { redirect_uri: "https://evil.example/cb".into(), ..ask() },
            Parameters { redirect_uri: String::new(), ..ask() },
        ] {
            assert!(matches!(s.authorize(&r).await, Err(AuthorizeError::Page(_))), "{r:?}");
        }
        for (r, error) in [
            (Parameters { response_type: "token".into(), ..ask() }, Code::InvalidRequest),
            (Parameters { code_challenge_method: "plain".into(), ..ask() }, Code::InvalidRequest),
            (Parameters { code_challenge: String::new(), ..ask() }, Code::InvalidRequest),
            (Parameters { state: Some("x".repeat(1025)), ..ask() }, Code::InvalidRequest),
            (Parameters { resource: String::new(), ..ask() }, Code::InvalidTarget),
            (Parameters { resource: "https://other.example".into(), ..ask() }, Code::InvalidTarget),
            (Parameters { scope: String::new(), ..ask() }, Code::InvalidScope),
            (Parameters { scope: "read admin".into(), ..ask() }, Code::InvalidScope),
            (Parameters { scope: "nope".into(), ..ask() }, Code::InvalidScope),
        ] {
            assert_eq!(s.authorize(&r).await, Err(AuthorizeError::Page(error)), "{r:?}");
        }
        let id = s.authorize(&ask()).await.unwrap();
        let no = s.decide(&id, Choice::Deny).await.unwrap();
        assert_eq!(param(&no, "error").as_deref(), Some("access_denied"));
        assert!(param(&no, "code").is_none());
    });
}

#[test]
fn codes_are_bound_short_and_single_use() {
    block_on(async {
        let s = set().await;
        let code = s.code(&ask()).await;
        let with = |verifier, redirect_uri| TokenRequest::Code { code: &code, verifier, redirect_uri };
        let wrong = "x".repeat(43);
        let refused = Err(Code::InvalidGrant);
        assert_eq!(s.exchange(AUTH, with(&wrong, CB), None).await, refused);
        assert_eq!(s.exchange(AUTH, with("short", CB), None).await, refused);
        assert_eq!(s.exchange(AUTH, with(VERIFIER, "https://app.example.org/other"), None).await, refused);
        let other = provider::register(
            &s.w.ctx(),
            &mut s.w.draws(),
            &s.offers,
            r#"{"redirect_uris":["https://b.example/cb"]}"#,
        );
        let other = done(&s.w, other.unwrap()).await;
        let theirs = ClientAuth { client_id: &other.id, assertion: None, token_endpoint: TOKEN_URL };
        assert_eq!(s.exchange(theirs, with(VERIFIER, CB), None).await, refused, "another client");
        let t = s.redeem(&code).await.unwrap();
        assert!(s.bearer(&t.access_token, API).await.is_ok());
        assert_eq!(s.redeem(&code).await, refused, "used twice");
        assert!(s.bearer(&t.access_token, API).await.is_err(), "reuse ends the grant");
        assert_eq!(s.refresh(&t.refresh_token.unwrap()).await, refused);
        assert_eq!(provider::grants(&s.w.store, s.p.id).await.unwrap(), []);

        let code = s.code(&ask()).await;
        s.w.clock.advance(Limits::PROFILE.code);
        assert_eq!(s.redeem(&code).await, refused, "late");
    });
}

#[test]
fn refresh_tokens_work_once_and_reuse_ends_the_grant() {
    block_on(async {
        let s = set().await;
        let first = s.redeem(&s.code(&ask()).await).await.unwrap();
        let old = first.refresh_token.unwrap();
        let second = s.refresh(&old).await.unwrap();
        assert!(s.bearer(&second.access_token, API).await.is_ok());
        assert_eq!(s.refresh(&old).await, Err(Code::InvalidGrant));
        assert!(s.bearer(&second.access_token, API).await.is_err());
        assert_eq!(s.refresh(&second.refresh_token.unwrap()).await, Err(Code::InvalidGrant));
        assert!(actions(&s.w.store, s.p.id).await.contains(&"refresh_reuse".into()));
    });
}

#[test]
fn the_end_of_a_grant_wins_over_a_refresh_at_the_same_moment() {
    block_on(async {
        let s = set().await;
        let (w, app) = (&s.w, agent(&s).await);
        for case in ["code", "device code", "refresh token", "revoke", "person"] {
            let start = s.start(&app.id, "read", Some(API)).await.unwrap();
            s.choose(&start.user_code, Choice::ALLOW).await.unwrap();
            let code = s.code(&ask_as(&app)).await;
            let auth = ClientAuth { client_id: &app.id, ..AUTH };
            let first = match case {
                "device code" => TokenRequest::Device { device_code: &start.device_code },
                _ => TokenRequest::Code { code: &code, verifier: VERIFIER, redirect_uri: CB },
            };
            let mut old = s.exchange(auth, first, None).await.unwrap().refresh_token.unwrap();
            let again = if case == "refresh token" {
                let used = old.clone();
                old = s
                    .exchange(auth, TokenRequest::Refresh { refresh_token: &used }, None)
                    .await
                    .unwrap()
                    .refresh_token
                    .unwrap();
                Some(used)
            } else {
                None
            };
            let request = again.as_ref().map_or(first, |used| TokenRequest::Refresh { refresh_token: used });
            let grant = provider::grants(&w.store, s.p.id).await.unwrap().remove(0).id;
            let (ctx, mut draws) = (w.ctx(), w.draws());
            let end = match case {
                "revoke" => provider::revoke(&ctx, &w.store, &app.id, &old).await.unwrap().writes,
                "person" => provider::revoke_grant(&ctx, &w.store, &mut draws, s.p.id, grant).await.unwrap().writes,
                _ => {
                    let call = Exchange { auth, request, proof: None };
                    provider::exchange(&ctx, &w.store, &mut draws, &s.offers, call).await.unwrap().writes
                }
            };
            let thief = s.exchange(auth, TokenRequest::Refresh { refresh_token: &old }, None).await.unwrap();
            assert_eq!(w.store.commit(end).await, Ok(()), "{case}");
            assert_eq!(s.bearer(&thief.access_token, API).await.err().map(Error::code), Some(Code::Unauthenticated));
            assert_eq!(provider::grants(&w.store, s.p.id).await.unwrap(), [], "{case}");
            assert_eq!(w.store.find_by::<Token>("grant", grant.store()).await.unwrap(), [], "{case}");
        }
    });
}

#[test]
fn write_scopes_need_a_fresh_login() {
    block_on(async {
        let s = set().await;
        let r = Parameters { scope: "read write".into(), ..ask() };
        let id = s.authorize(&r).await.unwrap();
        assert!(provider::consent(&s.w.ctx(), &s.w.store, &s.offers, &id).await.unwrap().needs_fresh);
        assert!(s.decide(&id, Choice::ALLOW).await.is_ok());
        s.w.clock.advance(Limits::PROFILE.fresh + 1);
        let id = s.authorize(&r).await.unwrap();
        assert_eq!(code(s.decide(&id, Choice::ALLOW).await), Some(Code::StepUp));
        let id = s.authorize(&ask()).await.unwrap();
        assert!(s.decide(&id, Choice::ALLOW).await.is_ok(), "reading does not");
    });
}

#[test]
fn a_grant_with_a_key_stays_with_it() {
    block_on(async {
        let s = set().await;
        let key = SigningKey::es256(&[70; 32]).unwrap();
        let mine = || proof(&s.w, &key, None);
        let code = s.code(&ask()).await;
        let request = TokenRequest::Code { code: &code, verifier: VERIFIER, redirect_uri: CB };
        let t = s.exchange(AUTH, request, Some(&mine())).await.unwrap();
        assert_eq!(t.token_type, "DPoP");
        assert!(s.bearer(&t.access_token, API).await.is_err(), "not without the key");
        let with = proof(&s.w, &key, Some(&t.access_token));
        assert!(session::authenticate_key(&s.w.ctx(), &s.w.store, &t.access_token, &with).await.is_ok());
        let refresh = t.refresh_token.unwrap();
        let request = TokenRequest::Refresh { refresh_token: &refresh };
        assert_eq!(s.exchange(AUTH, request, None).await, Err(Code::InvalidGrant));
        let thief = proof(&s.w, &SigningKey::ed25519(&[71; 32]), None);
        assert_eq!(s.exchange(AUTH, request, Some(&thief)).await, Err(Code::InvalidGrant));
        assert!(s.exchange(AUTH, request, Some(&mine())).await.is_ok());
    });
}

#[test]
fn connected_apps_cannot_use_device_only_keys() {
    block_on(async {
        let s = set().await;
        let device = SigningKey::mldsa44(&[72; 32]);
        let code = s.code(&ask()).await;
        let request = TokenRequest::Code { code: &code, verifier: VERIFIER, redirect_uri: CB };
        let refused = s.exchange(AUTH, request, Some(&proof(&s.w, &device, None))).await;
        assert_eq!(refused, Err(Code::DpopProof), "a DPoP key");
        let doc = document(|v| {
            v["token_endpoint_auth_method"] = "private_key_jwt".into();
            v["jwks"] = jwks(&device);
        });
        assert!(provider::from_document(&s.w.ctx(), DOC, &doc).is_err(), "a client key");
        let keys: KeySet = serde_json::from_value(jwks(&device)).unwrap();
        assert!(provider::configured("app", "App", &["https://app.example/cb"], Some(&keys)).is_err());
        let es = SigningKey::es256(&[73; 32]).unwrap();
        let both = KeySet { keys: [device.public().jwk().named("d"), es.public().jwk().named("e")].into() };
        let c = provider::configured("app", "App", &["https://app.example/cb"], Some(&both)).unwrap();
        let none = KeySet { keys: Vec::new() };
        assert!(provider::configured("app", "App", &["https://app.example/cb"], Some(&none)).is_err());
        s.w.store.commit([Write::insert(c.clone())].into()).await.unwrap();
        let make = |k: &SigningKey, kid: &str| {
            let now = s.w.ctx().now;
            let claims = serde_json::json!({ "iss": "app", "sub": "app", "aud": ISSUER, "iat": now.0, "exp": now.0 + 60, "jti": kid });
            let header = auth_chad_jose::Header::new(k, "JWT").with_kid(kid);
            auth_chad_jose::sign_with(k, &header, &claims, &mut s.w.draws()).unwrap()
        };
        let check = |text: String| {
            let c = c.clone();
            let w = &s.w;
            async move { provider::check_client(&w.ctx(), &w.store, &c, Some(&text), &[ISSUER]).await }
        };
        let skipped = check(make(&device, "d")).await.map_err(auth_chad_core::Error::code);
        assert_eq!(skipped, Err(Code::InvalidClient), "the device-only key is skipped");
        assert!(check(make(&es, "e")).await.is_ok());
    });
}

fn jwks(key: &SigningKey) -> Value {
    serde_json::to_value(KeySet { keys: [key.public().jwk().named("c1")].into() }).unwrap()
}

#[test]
fn clients_with_keys_must_use_them() {
    block_on(async {
        let s = set().await;
        let key = SigningKey::es256(&[80; 32]).unwrap();
        let doc = document(|v| {
            v["token_endpoint_auth_method"] = "private_key_jwt".into();
            v["jwks"] = jwks(&key);
        });
        let client = provider::from_document(&s.w.ctx(), DOC, &doc).unwrap();
        let old = provider::client(&s.w.ctx(), &s.w.store, DOC).await.unwrap();
        s.w.store.commit([old.replace(client)].into()).await.unwrap();
        let code = s.code(&ask()).await;
        let request = TokenRequest::Code { code: &code, verifier: VERIFIER, redirect_uri: CB };
        assert_eq!(s.exchange(AUTH, request, None).await, Err(Code::InvalidClient));
        let make = |k: &SigningKey, aud: &str| {
            let sub = DOC;
            let now = s.w.ctx().now;
            auth_chad_dpop::assertion(k, now, &mut s.w.draws(), sub, aud).unwrap()
        };
        for text in [make(&key, "https://evil.example"), make(&SigningKey::es256(&[81; 32]).unwrap(), ISSUER)] {
            let auth = ClientAuth { assertion: Some(&text), ..AUTH };
            assert_eq!(s.exchange(auth, request, None).await, Err(Code::InvalidClient));
        }
        let text = make(&key, TOKEN_URL);
        let auth = ClientAuth { assertion: Some(&text), ..AUTH };
        assert!(s.exchange(auth, request, None).await.is_ok());
        assert_eq!(s.exchange(auth, request, None).await, Err(Code::InvalidClient), "an assertion works once");
    });
}

#[test]
fn documents_are_checked() {
    let w = World::default();
    let check = |url: &str, text: &str| provider::from_document(&w.ctx(), url, text).is_ok();
    assert!(check(DOC, &document(|_| ())));
    for url in [
        "http://app.example.org/client.json",
        "https://app.example.org",
        "https://app.example.org/",
        "https://app.example.org:8443/client.json",
        "https://u@app.example.org/client.json",
        "https://app.example.org/../client.json",
        "https://app.example.org/client.json?x",
        "https://app.example.org/client.json#x",
    ] {
        assert!(!check(url, &document(|v| v["client_id"] = url.into())), "{url}");
    }
    let edits: [fn(&mut Value); 7] = [
        |v| v["client_id"] = "https://other.example/client.json".into(),
        |v| v["redirect_uris"] = json!([]),
        |v| v["redirect_uris"] = json!(["http://app.example.org/cb"]),
        |v| v["token_endpoint_auth_method"] = "client_secret_post".into(),
        |v| v["token_endpoint_auth_method"] = "private_key_jwt".into(),
        |v| v["client_secret"] = "x".into(),
        |v| *v = json!([]),
    ];
    for (i, edit) in edits.iter().enumerate() {
        assert!(!check(DOC, &document(edit)), "edit {i}");
    }
    for bad in [r#"{"redirect_uris":["https://a.b/c"],"token_endpoint_auth_method":"client_secret_basic"}"#, "{}", ""] {
        assert!(provider::register(&w.ctx(), &mut w.draws(), &offers(), bad).is_err(), "{bad}");
    }
}

async fn first_party(s: &Set, key: &SigningKey) -> Client {
    let keys: KeySet = serde_json::from_value(jwks(key)).unwrap();
    let c = provider::configured("tenant-web", "Tenant", &["https://tenant.example/cb"], Some(&keys)).unwrap();
    s.w.store.commit([Write::insert(c.clone())].into()).await.unwrap();
    c
}

#[test]
fn first_party_apps_push_their_requests_and_bind_tokens() {
    block_on(async {
        let s = set().await;
        let key = SigningKey::es256(&[90; 32]).unwrap();
        let c = first_party(&s, &key).await;
        let r = Parameters {
            client_id: c.id.clone(),
            redirect_uri: "https://tenant.example/cb".into(),
            scope: "openid admin".into(),
            nonce: Some("n1".into()),
            ..ask()
        };
        assert!(matches!(s.authorize(&r).await, Err(AuthorizeError::Page(_))), "only pushed");
        let pushed = provider::push(&s.w.ctx(), &mut s.w.draws(), &s.offers, &c, &r).unwrap();
        let id = done(&s.w, pushed).await;
        assert!(provider::resume(&s.w.ctx(), &s.w.store, &id, "other").await.is_err());
        assert!(provider::resume(&s.w.ctx(), &s.w.store, &id, &c.id).await.is_ok());
        let code = param(&s.decide(&id, Choice::ALLOW).await.unwrap(), "code").unwrap();
        let request = TokenRequest::Code { code: &code, verifier: VERIFIER, redirect_uri: "https://tenant.example/cb" };
        let auth_text = || auth_chad_dpop::assertion(&key, s.w.ctx().now, &mut s.w.draws(), &c.id, ISSUER).unwrap();
        let (one, two) = (auth_text(), auth_text());
        let auth = ClientAuth { client_id: &c.id, assertion: Some(&one), token_endpoint: TOKEN_URL };
        assert_eq!(s.exchange(auth, request, None).await, Err(Code::InvalidGrant), "needs a key");
        let auth = ClientAuth { client_id: &c.id, assertion: Some(&two), token_endpoint: TOKEN_URL };
        let bound = proof(&s.w, &SigningKey::ed25519(&[91; 32]), None);
        let t = s.exchange(auth, request, Some(&bound)).await.unwrap();
        let id_token = t.id_token.unwrap();
        let jws = Unverified::parse(&id_token).unwrap();
        assert_eq!(jws.header().kid.as_deref(), Some("p1"));
        let claims: Value = jws.verify(&s.offers.id_token_keys[0].key.public()).unwrap();
        assert_eq!((claims["iss"].as_str(), claims["aud"].as_str()), (Some(ISSUER), Some("tenant-web")));
        assert_eq!((claims["nonce"].as_str(), claims["sub"].as_str()), (Some("n1"), Some(s.p.id.to_string().as_str())));
    });
}

#[test]
fn id_tokens_can_use_rs256() {
    block_on(async {
        let mut s = set().await;
        let key = SigningKey::rs256(include_bytes!("../rsa2048.p8")).unwrap();
        s.offers.id_token_keys.insert(0, IdTokenKey { kid: "r1".into(), key });
        let t = s.redeem(&s.code(&Parameters { scope: "openid read".into(), ..ask() }).await).await.unwrap();
        let text = t.id_token.unwrap();
        let jws = Unverified::parse(&text).unwrap();
        assert_eq!(jws.header().alg, "RS256");
        assert!(jws.verify::<Value>(&s.offers.id_token_keys[0].key.public()).is_ok());
        let meta = provider::authorization_server(&s.w.ctx(), &s.offers, "https://api.example.com/oauth");
        assert_eq!(meta["id_token_signing_alg_values_supported"], json!(["RS256", "ES256"]));
    });
}

#[test]
fn the_user_and_the_app_can_end_a_grant() {
    block_on(async {
        let s = set().await;
        let t = s.redeem(&s.code(&ask()).await).await.unwrap();
        let other = provider::revoke(&s.w.ctx(), &s.w.store, "other", &t.access_token).await;
        attempt(&s.w, other).await.unwrap();
        assert!(s.bearer(&t.access_token, API).await.is_ok(), "only its own client");
        let grant = provider::grants(&s.w.store, s.p.id).await.unwrap().remove(0);
        let bob = Person::join(&s.w, 5, "bob").await;
        let theirs = provider::revoke_grant(&s.w.ctx(), &s.w.store, &mut s.w.draws(), bob.id, grant.id).await;
        assert_eq!(code(theirs), Some(Code::NotFound));
        let mine = provider::revoke_grant(&s.w.ctx(), &s.w.store, &mut s.w.draws(), s.p.id, grant.id).await;
        attempt(&s.w, mine).await.unwrap();
        assert!(s.bearer(&t.access_token, API).await.is_err());
        assert!(s.refresh(&t.refresh_token.unwrap()).await.is_err());

        let t = s.redeem(&s.code(&ask()).await).await.unwrap();
        let refresh = t.refresh_token.unwrap();
        attempt(&s.w, provider::revoke(&s.w.ctx(), &s.w.store, DOC, &refresh).await).await.unwrap();
        assert!(s.bearer(&t.access_token, API).await.is_err() && s.refresh(&refresh).await.is_err());
        assert_eq!(provider::revoke(&s.w.ctx(), &s.w.store, DOC, "unknown").await.unwrap().writes, []);
    });
}

#[test]
fn metadata() {
    let w = World::default();
    let meta = provider::authorization_server(&w.ctx(), &offers(), "https://api.example.com/oauth");
    assert_eq!(meta["issuer"], ISSUER);
    assert_eq!(meta["code_challenge_methods_supported"], json!(["S256"]));
    assert_eq!(meta["scopes_supported"], json!(["read", "write"]), "only for connected apps");
    let api = provider::protected_resource(&w.ctx(), &offers(), API);
    assert_eq!((&api["resource"], &api["authorization_servers"]), (&json!(API), &json!([ISSUER])));
    let plain = provider::authorization_server(&w.ctx(), &Provider::default(), "x");
    assert!(plain.get("jwks_uri").is_none() && plain.get("registration_endpoint").is_none());
    let device = |meta: &Value| {
        let grants = meta["grant_types_supported"].as_array().unwrap();
        (meta.get("device_authorization_endpoint").is_some(), grants.contains(&json!(device::DEVICE_CODE_GRANT)))
    };
    assert_eq!((device(&meta), device(&plain)), ((true, true), (false, false)), "only when it is on");
}

#[test]
fn a_registered_client_lives_as_long_as_its_refresh_token() {
    block_on(async {
        let s = set().await;
        let day = 24 * 3600;
        let idle = Limits::PROFILE.connected_refresh - 1;
        let metadata = format!(r#"{{"redirect_uris":["{CB}"]}}"#);
        let c = done(&s.w, provider::register(&s.w.ctx(), &mut s.w.draws(), &s.offers, &metadata).unwrap()).await;
        let unused = done(&s.w, provider::register(&s.w.ctx(), &mut s.w.draws(), &s.offers, &metadata).unwrap()).await;
        let auth = ClientAuth { client_id: &c.id, ..AUTH };
        s.w.clock.advance(6 * day);
        let given = s.code(&Parameters { client_id: c.id.clone(), ..ask() }).await;
        let request = TokenRequest::Code { code: &given, verifier: VERIFIER, redirect_uri: CB };
        let mut refresh = s.exchange(auth, request, None).await.unwrap().refresh_token.unwrap();
        s.w.clock.advance(day);
        let gone = provider::client(&s.w.ctx(), &s.w.store, &unused.id).await;
        assert_eq!(code(gone), Some(Code::InvalidClient), "nobody used it for a week");
        for wait in [idle - day, 1, 29 * day, 15 * day, idle] {
            s.w.clock.advance(wait);
            s.w.store.prune(s.w.ctx().now).await.unwrap();
            let request = TokenRequest::Refresh { refresh_token: &refresh };
            refresh = s.exchange(auth, request, None).await.unwrap().refresh_token.unwrap();
        }
    });
}

#[test]
fn a_registered_client_in_use_does_not_expire() {
    block_on(async {
        let s = set().await;
        let made =
            provider::register(&s.w.ctx(), &mut s.w.draws(), &s.offers, &format!(r#"{{"redirect_uris":["{CB}"]}}"#));
        let c = done(&s.w, made.unwrap()).await;
        let auth = ClientAuth { client_id: &c.id, ..AUTH };
        let code = s.code(&Parameters { client_id: c.id.clone(), ..ask() }).await;
        let request = TokenRequest::Code { code: &code, verifier: VERIFIER, redirect_uri: CB };
        let mut refresh = s.exchange(auth, request, None).await.unwrap().refresh_token.unwrap();
        for _ in 0..5 {
            s.w.clock.advance(60 * 24 * 3600);
            let request = TokenRequest::Refresh { refresh_token: &refresh };
            refresh = s.exchange(auth, request, None).await.unwrap().refresh_token.unwrap();
        }
        s.w.clock.advance(120 * 24 * 3600);
        assert_eq!(
            code_of(s.w.store.get::<Client>(&[auth_chad_core::Value::Text(c.id.clone())]).await.unwrap(), &s),
            None
        );
    });
}

fn code_of(c: Option<auth_chad_core::Stored<Client>>, s: &Set) -> Option<()> {
    c.filter(|c| c.row.expires > s.w.ctx().now).map(|_| ())
}

/// An agent without a browser and without a key, as it registered itself.
async fn agent(s: &Set) -> Client {
    let text = format!(r#"{{"client_name":"Agent\u202e\u200b","redirect_uris":["{CB}"]}}"#);
    done(&s.w, provider::register(&s.w.ctx(), &mut s.w.draws(), &s.offers, &text).unwrap()).await
}

impl Set {
    async fn start(&self, client_id: &str, scope: &str, resource: Option<&str>) -> Result<DeviceStart, Error> {
        let (ctx, mut draws) = (self.w.ctx(), self.w.draws());
        let ask = DeviceAsk { client_id, scope, resource };
        let from = Some("192.0.2.7");
        attempt(&self.w, provider::device_start(&ctx, &self.w.store, &mut draws, &self.offers, from, ask).await).await
    }

    async fn shown(&self, code: &str) -> Result<DeviceConsent, Code> {
        let d = provider::device_consent(&self.w.ctx(), &self.w.store, &self.offers, self.p.id, code).await;
        attempt(&self.w, d).await.map_err(Error::code)?
    }

    async fn choose(&self, code: &str, choice: Choice<'_>) -> Result<(), Code> {
        let (ctx, mut draws) = (self.w.ctx(), self.w.draws());
        let d = provider::device_decide(&ctx, &self.w.store, &mut draws, &self.offers, &self.who, code, choice).await;
        attempt(&self.w, d).await.map_err(Error::code)?.map(|_| ())
    }

    async fn poll(&self, client_id: &str, device_code: &str) -> Result<TokenResponse, Code> {
        self.exchange(ClientAuth { client_id, ..AUTH }, TokenRequest::Device { device_code }, None).await
    }
}

#[test]
fn an_app_without_a_browser_gets_the_grant_of_a_connected_app() {
    block_on(async {
        let s = set().await;
        let (app, other) = (agent(&s).await, agent(&s).await);
        let r = s.start(&app.id, "read", Some(API)).await.unwrap();
        assert_eq!((r.expires_in, r.interval), (900, 5));
        assert_eq!(s.poll(&app.id, &r.device_code).await, Err(Code::Pending));
        assert_eq!(s.poll(&app.id, &r.device_code).await, Err(Code::SlowDown));
        s.w.clock.advance(5);
        assert_eq!(s.poll(&app.id, &r.device_code).await, Err(Code::Pending));
        let shown = s.shown(&r.user_code.to_lowercase().replace('-', " ")).await.unwrap();
        assert_eq!((shown.client.name.as_str(), &shown.client.id), ("Agent", &app.id), "no hidden characters");
        assert_eq!((&shown.user_code, shown.audience.as_str(), shown.needs_fresh), (&r.user_code, API, false));
        s.choose(&r.user_code, Choice::ALLOW).await.unwrap();
        assert_eq!(s.choose(&r.user_code, Choice::Deny).await, Err(Code::NotFound), "one choice");
        assert_eq!(s.poll(&other.id, &r.device_code).await, Err(Code::InvalidGrant), "another client");
        let t = s.poll(&app.id, &r.device_code).await.unwrap();
        assert_eq!((t.token_type.as_str(), t.expires_in, t.scope.as_str()), ("Bearer", 3600, "read"));
        let who = s.bearer(&t.access_token, API).await.unwrap();
        assert!(matches!(who.level(), Level::Connected { client, .. } if *client == app.id));
        assert_eq!(code(who.user()), Some(Code::Forbidden), "never the first-party level");
        assert!(s.bearer(&t.access_token, "https://api.example.com/v1").await.is_err(), "another API");
        assert_eq!(s.poll(&other.id, &r.device_code).await, Err(Code::InvalidGrant));
        assert!(s.bearer(&t.access_token, API).await.is_ok(), "another client cannot end it");
        let auth = ClientAuth { client_id: &app.id, ..AUTH };
        let old = t.refresh_token.unwrap();
        let request = TokenRequest::Refresh { refresh_token: &old };
        let next = s.exchange(auth, request, None).await.unwrap();
        assert_eq!(provider::grants(&s.w.store, s.p.id).await.unwrap().len(), 1);
        assert_eq!(s.exchange(auth, request, None).await, Err(Code::InvalidGrant));
        assert!(s.bearer(&next.access_token, API).await.is_err(), "reuse of a refresh token ends the grant");
        assert!(actions(&s.w.store, s.p.id).await.contains(&"device_consent".into()));
    });
}

/// A code from a server without consent IDs still works after an update.
#[test]
fn a_code_from_before_consent_ids_gives_a_grant_without_one() {
    block_on(async {
        let s = set().await;
        let code = s.code(&ask()).await;
        let row = s.w.store.get::<AuthCode>(&[token_hash(&code).store()]).await.unwrap().unwrap();
        let mut data: serde_json::Value = serde_json::from_str(&row.row.data).unwrap();
        assert!(data.as_object_mut().unwrap().remove("consent").is_some());
        let old = AuthCode { data: data.to_string(), ..row.row.clone() };
        s.w.store.commit([row.replace(old)].into()).await.unwrap();
        let request = TokenRequest::Code { code: &code, verifier: VERIFIER, redirect_uri: CB };
        let call = Exchange { auth: AUTH, request, proof: None };
        let d = provider::exchange(&s.w.ctx(), &s.w.store, &mut s.w.draws(), &s.offers, call).await;
        let new = attempt(&s.w, d).await.unwrap().unwrap().new.unwrap();
        assert_eq!((new.consent, new.grant.user), (None, s.p.id));
    });
}

#[test]
fn a_device_code_gives_one_grant() {
    block_on(async {
        let s = set().await;
        let app = agent(&s).await;
        let r = s.start(&app.id, "read", Some(API)).await.unwrap();
        s.choose(&r.user_code, Choice::ALLOW).await.unwrap();
        let (ctx, mut draws) = (s.w.ctx(), s.w.draws());
        let request = TokenRequest::Device { device_code: &r.device_code };
        let call = Exchange { auth: ClientAuth { client_id: &app.id, ..AUTH }, request, proof: None };
        let at_once = provider::exchange(&ctx, &s.w.store, &mut draws, &s.offers, call).await;
        let lost = s.poll(&app.id, &r.device_code).await.unwrap();
        assert_eq!(code(attempt(&s.w, at_once).await), Some(Code::Conflict), "two polls at once");
        assert_eq!(provider::grants(&s.w.store, s.p.id).await.unwrap().len(), 1);
        assert_eq!(s.poll(&app.id, &r.device_code).await, Err(Code::InvalidGrant), "the answer was lost");
        assert_eq!(provider::grants(&s.w.store, s.p.id).await.unwrap(), []);
        assert!(s.bearer(&lost.access_token, API).await.is_err());
    });
}

#[test]
fn only_a_registered_public_client_starts_the_device_flow() {
    block_on(async {
        let mut s = set().await;
        let app = agent(&s).await;
        let own = first_party(&s, &SigningKey::es256(&[92; 32]).unwrap()).await;
        let public = provider::configured("own-cli", "Own", &["https://tenant.example/cb"], None).unwrap();
        s.w.store.commit([Write::insert(public)].into()).await.unwrap();
        for id in [DOC, &own.id, "own-cli", "nobody", ""] {
            assert_eq!(code(s.start(id, "read", Some(API)).await), Some(Code::InvalidClient), "{id}");
        }
        for (scope, resource, error) in [
            ("", Some(API), Code::InvalidScope),
            (&"read ".repeat(300), Some(API), Code::InvalidRequest),
            ("read admin", Some(API), Code::InvalidScope),
            ("read", Some("https://other.example"), Code::InvalidTarget),
            ("read", None, Code::InvalidTarget),
        ] {
            assert_eq!(code(s.start(&app.id, scope, resource).await), Some(error), "{scope} {resource:?}");
        }
        let waiting = s.start(&app.id, "read", Some(API)).await.unwrap();
        s.offers.audiences.truncate(1);
        let one = s.start(&app.id, "read", None).await.unwrap();
        assert_eq!(s.shown(&one.user_code).await.unwrap().audience, API, "the only one");

        s.offers.device_flow = false;
        assert_eq!(code(s.start(&app.id, "read", Some(API)).await), Some(Code::UnsupportedGrant));
        assert_eq!(s.shown(&waiting.user_code).await, Err(Code::NotFound));
        assert_eq!(s.choose(&waiting.user_code, Choice::ALLOW).await, Err(Code::NotFound));
        assert_eq!(s.poll(&app.id, &waiting.device_code).await, Err(Code::UnsupportedGrant));
    });
}

#[test]
fn device_codes_of_apps_are_denied_expire_and_end_with_the_sessions() {
    block_on(async {
        let s = set().await;
        let app = agent(&s).await;
        let r = s.start(&app.id, "read", Some(API)).await.unwrap();
        s.choose(&r.user_code, Choice::Deny).await.unwrap();
        for _ in 0..2 {
            assert_eq!(s.poll(&app.id, &r.device_code).await, Err(Code::AccessDenied));
        }
        assert!(actions(&s.w.store, s.p.id).await.contains(&"device_consent_deny".into()));

        let (late, allowed) =
            (s.start(&app.id, "read", Some(API)).await.unwrap(), s.start(&app.id, "read", Some(API)).await.unwrap());
        s.choose(&allowed.user_code, Choice::ALLOW).await.unwrap();
        s.w.clock.advance(Limits::PROFILE.device_code);
        assert_eq!(s.poll(&app.id, &late.device_code).await, Err(Code::Expired));
        assert_eq!(s.poll(&app.id, &allowed.device_code).await, Err(Code::Expired), "also after the consent");
        assert_eq!(s.choose(&late.user_code, Choice::ALLOW).await, Err(Code::NotFound));

        let open = s.start(&app.id, "read", Some(API)).await.unwrap();
        s.choose(&open.user_code, Choice::ALLOW).await.unwrap();
        s.logout_everywhere().await;
        assert_eq!(s.poll(&app.id, &open.device_code).await, Err(Code::InvalidGrant));
        assert_eq!(provider::grants(&s.w.store, s.p.id).await.unwrap(), []);
    });
}

#[test]
fn a_device_consent_needs_the_proof_of_every_consent() {
    block_on(async {
        let mut s = set().await;
        let app = agent(&s).await;
        s.w.clock.advance(Limits::PROFILE.fresh + 1);
        let (write, read) = (
            s.start(&app.id, "read write", Some(API)).await.unwrap(),
            s.start(&app.id, "read", Some(API)).await.unwrap(),
        );
        assert!(s.shown(&write.user_code).await.unwrap().needs_fresh);
        assert_eq!(s.choose(&write.user_code, Choice::ALLOW).await, Err(Code::StepUp));
        assert_eq!(s.choose(&read.user_code, Choice::ALLOW).await, Ok(()), "reading does not");
        let t = s.poll(&app.id, &read.device_code).await.unwrap();
        s.who = s.bearer(&t.access_token, API).await.unwrap();
        assert_eq!(s.choose(&write.user_code, Choice::ALLOW).await, Err(Code::Forbidden), "an app connects no app");
        s.who = cookie(&s, &s.p.soft).await;
        assert_eq!(s.choose(&write.user_code, Choice::ALLOW).await, Ok(()));
    });
}

#[test]
fn the_codes_of_the_two_device_flows_are_never_exchanged() {
    block_on(async {
        let s = set().await;
        let (w, app, key) = (&s.w, agent(&s).await, SigningKey::ed25519(&[93; 32]));
        let theirs = s.start(&app.id, "read", Some(API)).await.unwrap();
        let ask = device::Request { name: "laptop", scope: "read", data: "", enc_key: None };
        let ours = done(w, device::request(&w.ctx(), &mut w.draws(), &proof(w, &key, None), ask).unwrap()).await;

        assert_eq!(code(device::find(&w.ctx(), &w.store, &theirs.user_code).await), Some(Code::NotFound));
        assert_eq!(s.shown(&ours.user_code).await, Err(Code::NotFound));
        assert_eq!(s.choose(&ours.user_code, Choice::ALLOW).await, Err(Code::NotFound));

        s.choose(&theirs.user_code, Choice::ALLOW).await.unwrap();
        let waiting = device::find(&w.ctx(), &w.store, &ours.user_code).await.unwrap();
        let fresh = s.p.fresh(w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        attempt(w, yes).await.unwrap();

        let with_key = proof(w, &key, None);
        let first_party = device::poll(&w.ctx(), &w.store, &mut w.draws(), &theirs.device_code, &with_key).await;
        assert_eq!(code(first_party), Some(Code::InvalidGrant));
        assert_eq!(s.poll(&app.id, &ours.device_code).await, Err(Code::InvalidGrant));
        let as_code = TokenRequest::Code { code: &theirs.device_code, verifier: VERIFIER, redirect_uri: CB };
        let auth = ClientAuth { client_id: &app.id, ..AUTH };
        assert_eq!(s.exchange(auth, as_code, None).await, Err(Code::InvalidGrant));
        let request = s.authorize(&ask_as(&app)).await.unwrap();
        assert_eq!(s.poll(&app.id, &request).await, Err(Code::InvalidGrant));
        assert!(s.poll(&app.id, &theirs.device_code).await.is_ok());
    });
}

fn ask_as(c: &Client) -> Parameters {
    Parameters { client_id: c.id.clone(), ..ask() }
}

#[test]
fn starting_and_guessing_are_limited() {
    block_on(async {
        let s = set().await;
        let app = agent(&s).await;
        let r = s.start(&app.id, "read", Some(API)).await.unwrap();
        for _ in 1..30 {
            s.start(&app.id, "read", Some(API)).await.unwrap();
        }
        assert_eq!(code(s.start(&app.id, "read", Some(API)).await), Some(Code::RateLimited));
        for n in 0..20 {
            let got = if n % 2 == 0 {
                s.shown("BBBB-BBBB").await.err()
            } else {
                s.choose("BBBB-BBBB", Choice::ALLOW).await.err()
            };
            assert_eq!(got, Some(Code::NotFound));
        }
        assert_eq!(s.choose(&r.user_code, Choice::ALLOW).await, Err(Code::RateLimited), "also the right one");
        s.w.clock.advance(3600);
        assert!(s.start(&app.id, "read", Some(API)).await.is_ok());
        assert_eq!(s.shown("BBBB-BBBB").await, Err(Code::NotFound));
    });
}

#[test]
fn starts_and_guesses_at_the_same_moment_do_not_pass_the_limits() {
    block_on(async {
        let s = set().await;
        let (w, app) = (&s.w, agent(&s).await);
        w.clock.advance(Limits::PROFILE.fresh + 1);
        let ask = DeviceAsk { client_id: &app.id, scope: "write", resource: Some(API) };
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let one = provider::device_start(&ctx, &w.store, &mut draws, &s.offers, None, ask).await;
        let two = provider::device_start(&ctx, &w.store, &mut draws, &s.offers, None, ask).await;
        let r = attempt(w, one).await.unwrap();
        assert_eq!(code(attempt(w, two).await), Some(Code::Conflict));

        for right_first in [false, true] {
            let wrong = provider::device_consent(&ctx, &w.store, &s.offers, s.p.id, "BBBB-BBBB").await;
            let seen = provider::device_consent(&ctx, &w.store, &s.offers, s.p.id, &r.user_code).await;
            let chosen = Choice::ALLOW;
            let chosen =
                provider::device_decide(&ctx, &w.store, &mut draws, &s.offers, &s.who, &r.user_code, chosen).await;
            let (first, second) = if right_first { (seen, wrong) } else { (wrong, seen) };
            assert!(attempt(w, first).await.is_ok());
            assert_eq!(code(attempt(w, second).await), Some(Code::Conflict), "a guess shows nothing without its place");
            assert_eq!(code(attempt(w, chosen).await), Some(Code::Conflict), "also not step_up_required");
        }
        for _ in 0..40 {
            assert!(s.shown(&r.user_code).await.is_ok(), "right codes do not count");
        }
        assert_eq!(s.choose(&r.user_code, Choice::ALLOW).await, Err(Code::StepUp));
    });
}

#[test]
fn the_consent_pages_show_every_scope_that_is_granted() {
    block_on(async {
        let mut s = set().await;
        let app = agent(&s).await;
        for text in ["Sign you in, and know the ID of your account", "Anmelden"] {
            let id = s.authorize(&Parameters { scope: "openid read".into(), ..ask() }).await.unwrap();
            let page = provider::consent(&s.w.ctx(), &s.w.store, &s.offers, &id).await.unwrap();
            let r = s.start(&app.id, "openid read", Some(API)).await.unwrap();
            let device = s.shown(&r.user_code).await.unwrap();
            for (scopes, fresh) in [(page.scopes, page.needs_fresh), (device.scopes, device.needs_fresh)] {
                let shown: Vec<_> = scopes.iter().map(|s| (s.name.as_str(), s.description.as_str())).collect();
                assert_eq!((shown, fresh), (vec![("openid", text), ("read", "read")], false));
            }
            s.choose(&r.user_code, Choice::ALLOW).await.unwrap();
            assert!(s.poll(&app.id, &r.device_code).await.unwrap().id_token.is_some());
            s.offers.scopes.push(Scope { description: "Anmelden".into(), ..scope("openid", true, false) });
        }
    });
}

#[test]
fn a_client_of_the_device_flow_alone_needs_no_redirect_address() {
    block_on(async {
        let mut s = set().await;
        let device = "urn:ietf:params:oauth:grant-type:device_code";
        let register = |s: &Set, grants: Value| {
            let text = json!({ "client_name": "Agent", "grant_types": grants }).to_string();
            provider::register(&s.w.ctx(), &mut s.w.draws(), &s.offers, &text)
        };
        for grants in
            [json!([]), json!(["refresh_token"]), json!([device, "authorization_code"]), json!([device, "implicit"])]
        {
            assert_eq!(code(register(&s, grants.clone())), Some(Code::InvalidRequest), "{grants}");
        }
        let app = done(&s.w, register(&s, json!([device, "refresh_token"])).unwrap()).await;
        let r = s.start(&app.id, "read", Some(API)).await.unwrap();
        s.choose(&r.user_code, Choice::ALLOW).await.unwrap();
        let refresh = s.poll(&app.id, &r.device_code).await.unwrap().refresh_token.unwrap();
        let auth = ClientAuth { client_id: &app.id, ..AUTH };
        assert!(s.exchange(auth, TokenRequest::Refresh { refresh_token: &refresh }, None).await.is_ok());

        for redirect_uri in [CB, "", "http://127.0.0.1/cb"] {
            let ask = Parameters { redirect_uri: redirect_uri.into(), ..ask_as(&app) };
            let refused = s.authorize(&ask).await;
            assert!(matches!(refused, Err(AuthorizeError::Page(Code::InvalidRequest))), "{redirect_uri}");
            assert!(provider::push(&s.w.ctx(), &mut s.w.draws(), &s.offers, &app, &ask).is_err(), "{redirect_uri}");
        }
        s.offers.device_flow = false;
        assert_eq!(code(register(&s, json!([device]))), Some(Code::InvalidRequest), "only when it is on");
    });
}

#[test]
fn a_person_grants_some_of_the_scopes_and_never_more() {
    block_on(async {
        let s = set().await;
        let asked = Parameters { scope: "read write".into(), ..ask() };
        for wrong in [&[][..], &["admin"], &["read", "admin"]] {
            let id = s.authorize(&asked).await.unwrap();
            let choice = Choice::Allow { scopes: Some(wrong), proof: None };
            assert_eq!(code(s.decide(&id, choice).await), Some(Code::InvalidScope), "{wrong:?}");
        }
        let id = s.authorize(&asked).await.unwrap();
        let url = s.decide(&id, Choice::Allow { scopes: Some(&["read", "read"]), proof: None }).await.unwrap();
        let t = s.redeem(&param(&url, "code").unwrap()).await.unwrap();
        assert_eq!(t.scope, "read", "the answer names what was granted");
        assert!(!s.bearer(&t.access_token, API).await.unwrap().has_scope("write"));

        let app = agent(&s).await;
        let r = s.start(&app.id, "read write", Some(API)).await.unwrap();
        assert_eq!(
            s.choose(&r.user_code, Choice::Allow { scopes: Some(&["admin"]), proof: None }).await,
            Err(Code::InvalidScope)
        );
        s.choose(&r.user_code, Choice::Allow { scopes: Some(&["read"]), proof: None }).await.unwrap();
        assert_eq!(s.poll(&app.id, &r.device_code).await.unwrap().scope, "read");
    });
}
