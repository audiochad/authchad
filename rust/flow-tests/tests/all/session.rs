#![allow(clippy::unwrap_used)]

use auth_chad_core::policy::Policy;
use auth_chad_core::{Code, Limits, Tenant};
use auth_chad_flow_tests::*;
use auth_chad_keys::SigningKey;
use auth_chad_session::{self as session, Bind};

#[test]
fn a_token_needs_its_key_and_its_tenant() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let token = &p.opened.token;
        let thief = SigningKey::ed25519(&[99; 32]);
        let refused = Some(Code::Unauthenticated);
        let with = proof(&w, &thief, Some(token));
        assert_eq!(code(session::authenticate_key(&w.ctx(), &w.store, token, &with).await), refused, "stolen token");
        let mine = proof(&w, &p.key, Some(token));
        let other = w.ctx_in(Tenant([2; 16]));
        assert_eq!(code(session::authenticate_key(&other, &w.store, token, &mine).await), refused, "another tenant");
        assert_eq!(code(session::authenticate_cookie(&w.ctx(), &w.store, token).await), refused, "not a cookie");
        assert_eq!(code(session::authenticate_bearer(&w.ctx(), &w.store, token, "x").await), refused, "not a bearer");
        assert!(p.who(&w).await.is_ok());
    });
}

#[test]
fn tokens_expire_and_renew_until_the_limits() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let l = Limits::PROFILE;
        w.clock.advance(l.access_token - 1);
        assert!(p.who(&w).await.is_ok());
        w.clock.advance(1);
        assert_eq!(code(p.who(&w).await), Some(Code::Unauthenticated));
        let renew = async |token: &str| {
            let proof = proof(&w, &p.key, None);
            attempt(&w, session::renew(&w.ctx(), &w.store, &mut w.draws(), token, &proof).await).await
        };
        let mut token = renew(&p.opened.token).await.unwrap().token;
        assert!(p.who_with(&w, &token).await.is_ok());
        let thief = proof(&w, &SigningKey::ed25519(&[9; 32]), None);
        assert!(session::renew(&w.ctx(), &w.store, &mut w.draws(), &token, &thief).await.is_err());
        for _ in 0..6 {
            w.clock.advance(l.browser_idle - 1);
            token = renew(&token).await.unwrap().token;
        }
        w.clock.advance(l.browser_idle - l.access_token + 5);
        token = renew(&token).await.unwrap().token;
        w.clock.advance(1);
        assert!(renew(&token).await.is_err(), "absolute limit");
    });
}

#[test]
fn idle_sessions_end() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        w.clock.advance(Limits::PROFILE.browser_idle);
        let proof = proof(&w, &p.key, None);
        let got = session::renew(&w.ctx(), &w.store, &mut w.draws(), &p.opened.token, &proof).await;
        assert_eq!(code(got), Some(Code::Unauthenticated));
    });
}

#[test]
fn cookies() {
    block_on(async {
        let mut w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let cookie = p.login(&w, &p.soft, Bind::Cookie, 1).await.unwrap().token;
        let check = async |w: &World, cookie: &str| {
            attempt(w, session::authenticate_cookie(&w.ctx(), &w.store, cookie).await).await
        };
        assert_eq!(check(&w, &cookie).await.unwrap().user(), Ok(p.id));
        for _ in 0..20 {
            w.clock.advance(Limits::PROFILE.browser_idle / 4);
            assert!(check(&w, &cookie).await.is_ok(), "use keeps it alive");
        }
        w.clock.advance(Limits::PROFILE.browser_idle);
        assert!(check(&w, &cookie).await.is_err());

        let cookie = p.login(&w, &p.soft, Bind::Cookie, 2).await.unwrap().token;
        let who = check(&w, &cookie).await.unwrap();
        let mut draws = w.draws();
        let options = auth_chad_passkey::step_up_start(&w.ctx(), &mut draws, &who, "x").unwrap();
        let answer = assertion(&p.soft, p.id, &options.challenge, 3);
        let ceremony = &options.ceremony;
        let proved = auth_chad_passkey::step_up_finish(&w.ctx(), &w.store, &mut draws, &who, "x", ceremony, &answer)
            .await
            .unwrap();
        let up = session::step_up(&w.ctx(), &w.store, &mut draws, &who, &proved.out).await.unwrap();
        let next = done(&w, up.and(proved.writes)).await.unwrap().token;
        assert!(check(&w, &cookie).await.is_err() && check(&w, &next).await.is_ok(), "a new value");

        w.config.policy = Policy { key_bound: true, ..Policy::default() };
        assert!(check(&w, &next).await.is_err());
        assert_eq!(code(p.login(&w, &p.soft, Bind::Cookie, 4).await), Some(Code::Forbidden));
    });
}

#[test]
fn logout() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let bob = Person::join(&w, 2, "bob").await;
        let cookie = p.login(&w, &p.soft, Bind::Cookie, 1).await.unwrap();
        let who = p.who(&w).await.unwrap();
        let theirs = session::logout(&w.ctx(), &w.store, &mut w.draws(), &who, bob.opened.session).await;
        assert_eq!(code(theirs), Some(Code::NotFound));
        attempt(&w, session::logout(&w.ctx(), &w.store, &mut w.draws(), &who, cookie.session).await).await.unwrap();
        assert!(session::authenticate_cookie(&w.ctx(), &w.store, &cookie.token).await.is_err());
        assert!(p.who(&w).await.is_ok());
        p.login(&w, &p.soft, Bind::Cookie, 2).await.unwrap();
        attempt(&w, session::logout_everywhere(&w.ctx(), &w.store, &mut w.draws(), &who).await).await.unwrap();
        assert!(p.who(&w).await.is_err() && bob.who(&w).await.is_ok());
        assert_eq!(session::list(&w.store, p.id).await.unwrap().len(), 0);
    });
}

#[test]
fn a_tenant_session_is_for_one_tenant() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let mut tenants = Vec::new();
        for name in ["a", "b"] {
            let made = auth_chad_tenant::create(&w.ctx(), &w.store, &mut w.draws(), name, Some(p.id)).await;
            tenants.push(done(&w, made.unwrap()).await.id);
        }
        let (a, b) = (tenants[0], tenants[1]);
        let cookie = p.login_in(&w, a, &p.soft, Bind::Cookie, 1).await.unwrap().token;
        assert!(session::authenticate_cookie(&w.ctx_in(a), &w.store, &cookie).await.is_ok());
        assert!(session::authenticate_cookie(&w.ctx_in(b), &w.store, &cookie).await.is_err());
        assert!(session::authenticate_cookie(&w.ctx(), &w.store, &cookie).await.is_err());
    });
}

#[test]
fn proof_age_policy() {
    block_on(async {
        let mut w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        w.config.policy = Policy { max_proof_age: 60, ..Policy::default() };
        w.clock.advance(60);
        assert!(p.who(&w).await.is_ok());
        w.clock.advance(1);
        assert!(p.who(&w).await.is_err());
    });
}

#[test]
fn signed_links() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let who = p.who(&w).await.unwrap();
        let query = session::sign_link(&w.ctx(), &who, "GET", "/audio/1").unwrap();
        let check = |w: &World, tenant, method, path, query: &str| {
            session::check_link(&w.ctx_in(tenant), method, path, query).ok()
        };
        let root = Tenant::ROOT;
        assert_eq!(check(&w, root, "GET", "/audio/1", &query), Some(p.id));
        assert_eq!(check(&w, root, "GET", "/audio/2", &query), None);
        assert_eq!(check(&w, root, "POST", "/audio/1", &query), None);
        assert_eq!(check(&w, Tenant([1; 16]), "GET", "/audio/1", &query), None);
        let longer = query.replace("&e=1", "&e=2");
        assert_ne!(longer, query);
        assert_eq!(check(&w, root, "GET", "/audio/1", &longer), None);
        for bad in ["", "u=x", "u=&e=&s=", &query.replace("&s=", "&t=")] {
            assert_eq!(check(&w, root, "GET", "/audio/1", bad), None);
        }
        w.clock.advance(Limits::PROFILE.link - 1);
        assert!(check(&w, root, "GET", "/audio/1", &query).is_some());
        w.clock.advance(1);
        assert_eq!(check(&w, root, "GET", "/audio/1", &query), None);
    });
}
