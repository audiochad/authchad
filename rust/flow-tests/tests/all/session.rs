#![allow(clippy::unwrap_used)]

use auth_chad_core::policy::Policy;
use auth_chad_core::row::Field;
use auth_chad_core::rows::Token;
use auth_chad_core::schema::Prefix;
use auth_chad_core::store::settle;
use auth_chad_core::{Code, Error, Limits, Proved, Store, Tenant, UserId};
use auth_chad_flow_tests::*;
use auth_chad_keys::SigningKey;
use auth_chad_session::{self as session, Bind, Opened};
use auth_chad_sqlite::SqliteStore;
use auth_chad_testing::MemStore;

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

async fn open_native(w: &World, store: &impl Store, key: &SigningKey) -> Opened {
    let proved = Proved::assert(UserId([1; 16]), vec![1], w.ctx().now);
    let bind = Bind::Key { jkt: key.public().thumbprint(), native: true };
    settle(store, session::open(&w.ctx(), store, &mut w.draws(), &proved, bind).await.unwrap()).await.unwrap()
}

async fn renew_at(w: &World, store: &impl Store, key: &SigningKey, token: &str) -> Result<String, Error> {
    let proof = proof(w, key, Some(token));
    let next = session::renew(&w.ctx(), store, &mut w.draws(), token, &proof).await?;
    Ok(settle(store, next).await?.token)
}

async fn a_day_without_use(w: &World, store: &impl Store) {
    w.clock.advance(24 * 60 * 60);
    store.prune(w.ctx().now).await.unwrap();
}

async fn native_sessions_live_through_the_cleanup(store: impl Store) {
    let (w, key) = (World::default(), SigningKey::ed25519(&[5; 32]));
    let refused = Some(Code::Unauthenticated);
    let opened = open_native(&w, &store, &key).await;
    let kept = opened.token;
    let works = async |token: &str| {
        session::authenticate_key(&w.ctx(), &store, token, &proof(&w, &key, Some(token))).await.map(|_| ())
    };

    a_day_without_use(&w, &store).await;
    assert_eq!(code(works(&kept).await), refused, "an expired token only renews");
    assert_eq!(code(renew_at(&w, &store, &SigningKey::ed25519(&[6; 32]), &kept).await), refused, "another key");
    renew_at(&w, &store, &key, &kept).await.unwrap();

    a_day_without_use(&w, &store).await;
    // The answer of the last renewal was lost, so the client still has the first token.
    let mut token = renew_at(&w, &store, &key, &kept).await.unwrap();
    let other = renew_at(&w, &store, &key, &kept).await.unwrap();
    assert!(works(&token).await.is_ok() && works(&other).await.is_ok(), "two parts of one application");

    let both = [0, 1].map(|_| proof(&w, &key, Some(&token)));
    let [a, b] = both.each_ref().map(|p| async { session::renew(&w.ctx(), &store, &mut w.draws(), &token, p).await });
    let (a, b) = (a.await.unwrap(), b.await.unwrap());
    let first = settle(&store, a).await.unwrap().token;
    assert_eq!(code(settle(&store, b).await), Some(Code::Conflict), "both were decided, one commits");
    renew_at(&w, &store, &key, &token).await.unwrap();
    assert!(works(&first).await.is_ok(), "the second one asked again");

    for _ in 0..5 {
        a_day_without_use(&w, &store).await;
        token = renew_at(&w, &store, &key, &token).await.unwrap();
    }
    let rows = async || store.find_by::<Token>("session", Some(opened.session).store()).await.unwrap().len();
    assert_eq!(rows().await, 2, "the token that renewed, and the new one");
    for _ in 0..60 {
        renew_at(&w, &store, &key, &token).await.unwrap();
    }
    assert_eq!(rows().await, 52, "many renewals at one time");

    w.clock.advance(Limits::PROFILE.native_idle);
    assert_eq!(code(renew_at(&w, &store, &key, &token).await), refused, "the limit of the session");
    store.prune(w.ctx().now).await.unwrap();
    assert_eq!(rows().await, 0);

    let ended = open_native(&w, &store, &key).await.token;
    store.commit(session::end_everything(UserId([1; 16])).into()).await.unwrap();
    assert_eq!(code(renew_at(&w, &store, &key, &ended).await), refused);
}

#[tokio::test]
async fn native_sessions_live_through_the_cleanup_in_memory() {
    native_sessions_live_through_the_cleanup(MemStore::default()).await;
}

#[tokio::test]
async fn native_sessions_live_through_the_cleanup_in_sqlite() {
    native_sessions_live_through_the_cleanup(SqliteStore::in_memory(&Prefix::default()).unwrap()).await;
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
