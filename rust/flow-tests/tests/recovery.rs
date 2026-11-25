#![allow(clippy::unwrap_used)]

use auth_chad_api_key as api_key;
use auth_chad_core::row::Row;
use auth_chad_core::rows::Outbox;
use auth_chad_core::{Code, Limits, Reader, Value};
use auth_chad_flow_tests::*;
use auth_chad_passkey as passkey;
use auth_chad_recovery::{self as recovery, Account};
use auth_chad_session::{self as session, Bind};

async fn mails(w: &World, kind: &str) -> Vec<Outbox> {
    let found = w.store.find_by::<Outbox>("kind", Value::Text(kind.into())).await.unwrap();
    found.into_iter().map(|m| m.row).collect()
}

async fn request(w: &World, p: &Person) -> Option<String> {
    let account = Some(Account { user: p.id, address: "jane@example.com" });
    let before = mails(w, recovery::RECOVERY_LINK).await.len();
    attempt(w, recovery::email_start(&w.ctx(), &w.store, &mut w.draws(), account).await).await.unwrap();
    let links = mails(w, recovery::RECOVERY_LINK).await;
    (links.len() > before).then(|| links.last().unwrap().data.clone())
}

async fn finish(w: &World, token: &str, seed: u8) -> Result<SoftAuthenticator, auth_chad_core::Error> {
    let mut draws = w.draws();
    let options = recovery::link_start(&w.ctx(), &w.store, &mut draws, token, NAMES).await?;
    let soft = World::passkey(seed);
    let new = new_credential(&soft, &options);
    attempt(w, recovery::link_finish(&w.ctx(), &w.store, &mut draws, &options.ceremony, &new).await).await?;
    Ok(soft)
}

#[test]
fn email_waits_notifies_and_works_once() {
    block_on(async {
        let mut w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let account = Some(Account { user: p.id, address: "jane@example.com" });
        let off = recovery::email_start(&w.ctx(), &w.store, &mut w.draws(), account).await;
        assert_eq!(code(off), Some(Code::Forbidden), "off unless the application turns it on");
        w.config.email_recovery = true;
        let nobody = recovery::email_start(&w.ctx(), &w.store, &mut w.draws(), None).await.unwrap();
        assert_eq!(nobody.writes, []);
        let token = request(&w, &p).await.unwrap();
        assert_eq!(request(&w, &p).await, None, "one at a time");
        assert_eq!(mails(&w, recovery::RECOVERY_NOTICE).await.len(), 1);
        let l = Limits::PROFILE;
        assert_eq!(code(finish(&w, &token, 2).await), Some(Code::Pending));
        w.clock.advance(l.recovery_wait - 1);
        assert_eq!(code(finish(&w, &token, 2).await), Some(Code::Pending));
        w.clock.advance(1);
        assert_eq!(code(finish(&w, "nope", 2).await), Some(Code::NotFound));
        let soft = finish(&w, &token, 2).await.unwrap();
        assert_eq!(code(finish(&w, &token, 3).await), Some(Code::NotFound));
        assert!(p.who(&w).await.is_err(), "every session ended");
        assert!(p.login(&w, &soft, Bind::Cookie, 1).await.is_ok());
        assert!(p.login(&w, &p.soft, Bind::Cookie, 1).await.is_ok(), "the old passkey still works");
    });
}

#[test]
fn links_expire_and_can_be_cancelled() {
    block_on(async {
        let mut w = World::default();
        w.config.email_recovery = true;
        let p = Person::join(&w, 1, "jane").await;
        let token = request(&w, &p).await.unwrap();
        w.clock.advance(Limits::PROFILE.recovery_wait * 2);
        assert_eq!(code(finish(&w, &token, 2).await), Some(Code::NotFound));
        let token = request(&w, &p).await.unwrap();
        let cookie = p.login(&w, &p.soft, Bind::Cookie, 1).await.unwrap().token;
        let who = session::authenticate_cookie(&w.ctx(), &w.store, &cookie).await.unwrap().out;
        done(&w, recovery::cancel(&w.ctx(), &mut w.draws(), &who).unwrap()).await;
        w.clock.advance(Limits::PROFILE.recovery_wait);
        assert_eq!(code(finish(&w, &token, 2).await), Some(Code::NotFound));
    });
}

#[test]
fn the_owner_can_take_the_account_back() {
    block_on(async {
        let mut w = World::default();
        w.config.email_recovery = true;
        let p = Person::join(&w, 1, "jane").await;
        w.clock.advance(1);
        let token = request(&w, &p).await.unwrap();
        w.clock.advance(Limits::PROFILE.recovery_wait);
        let thief = finish(&w, &token, 2).await.unwrap();
        let bind = Bind::Cookie;
        let stolen = p.login(&w, &thief, bind, 1).await.unwrap().token;
        let theirs = session::authenticate_cookie(&w.ctx(), &w.store, &stolen).await.unwrap().out;
        let fresh = theirs.fresh::<900>(w.ctx().now).unwrap();
        let mut draws = w.draws();
        let remove = passkey::remove(&w.ctx(), &w.store, &mut draws, fresh, &p.soft.credential_id).await;
        assert_eq!(code(remove), Some(Code::OnHold));
        let keys = api_key::ApiKeys::new("test_", &["read"]).unwrap();
        let wanted = api_key::Request { name: "k", scopes: &["read"], lifetime: 60 };
        let made = api_key::create(&w.ctx(), &w.store, &mut draws, &keys, fresh, wanted).await;
        let secret = attempt(&w, made).await.unwrap().secret;
        assert_eq!(code(recovery::undo(&w.ctx(), &w.store, &mut draws, &theirs).await), Some(Code::Forbidden));
        let mine = p.login(&w, &p.soft, bind, 1).await.unwrap().token;
        let mine = session::authenticate_cookie(&w.ctx(), &w.store, &mine).await.unwrap().out;
        attempt(&w, recovery::undo(&w.ctx(), &w.store, &mut draws, &mine).await).await.unwrap();
        assert!(session::authenticate_cookie(&w.ctx(), &w.store, &stolen).await.is_err());
        let by_key = api_key::authenticate(&w.ctx(), &w.store, &mut draws, &keys, &secret).await;
        assert_eq!(code(by_key), Some(Code::Unauthenticated));
        assert_eq!(code(p.login(&w, &thief, bind, 2).await), Some(Code::Passkey));
        assert_eq!(code(recovery::undo(&w.ctx(), &w.store, &mut draws, &mine).await), Some(Code::NotFound));
    });
}

#[test]
fn the_hold_ends() {
    block_on(async {
        let mut w = World::default();
        w.config.email_recovery = true;
        let p = Person::join(&w, 1, "jane").await;
        w.clock.advance(1);
        let token = request(&w, &p).await.unwrap();
        w.clock.advance(Limits::PROFILE.recovery_wait);
        let soft = finish(&w, &token, 2).await.unwrap();
        w.clock.advance(Limits::PROFILE.recovery_hold);
        let cookie = p.login(&w, &soft, Bind::Cookie, 1).await.unwrap().token;
        let who = session::authenticate_cookie(&w.ctx(), &w.store, &cookie).await.unwrap().out;
        let fresh = who.fresh::<900>(w.ctx().now).unwrap();
        let mut draws = w.draws();
        let gone = passkey::remove(&w.ctx(), &w.store, &mut draws, fresh, &p.soft.credential_id).await;
        attempt(&w, gone).await.unwrap();
        assert_eq!(code(recovery::undo(&w.ctx(), &w.store, &mut draws, &who).await), Some(Code::NotFound));
    });
}

#[test]
fn owners() {
    block_on(async {
        let w = World::default();
        let (p, owner) = (Person::join(&w, 1, "jane").await, Person::join(&w, 2, "olga").await);
        let fresh = owner.fresh(&w).await;
        let mut draws = w.draws();
        let own = recovery::owner_start(&w.ctx(), &w.store, &mut draws, fresh, owner.id).await;
        assert_eq!(code(own), Some(Code::Forbidden));
        let token = recovery::owner_start(&w.ctx(), &w.store, &mut draws, fresh, p.id).await;
        let token = attempt(&w, token).await.unwrap();
        let soft = finish(&w, &token, 3).await.unwrap();
        assert!(p.login(&w, &soft, Bind::Cookie, 1).await.is_ok());
        assert!(actions(&w.store, p.id).await.contains(&"recovery_approve".into()));
    });
}

#[test]
fn recovery_key() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let signer = recovery::recovery_signer("test/v1", &[5; 32]).unwrap();
        let verifier: [u8; 32] = {
            let x = signer.public().jwk().x.unwrap();
            auth_chad_core::encoding::unb64_array(&x).unwrap()
        };
        let mut draws = w.draws();
        let set = recovery::set_key(&w.ctx(), &w.store, &mut draws, p.fresh(&w).await, verifier).await;
        attempt(&w, set).await.unwrap();
        let run = async |key: &auth_chad_keys::SigningKey, seed: u8| {
            let mut draws = w.draws();
            let options = recovery::key_start(&w.ctx(), &w.store, &mut draws, Some(p.id), NAMES).await.unwrap();
            let soft = World::passkey(seed);
            let new = new_credential(&soft, &options);
            let signature = key.sign(&recovery::recovery_message("test/v1", &options.challenge, p.id));
            let got = recovery::key_finish(&w.ctx(), &w.store, &mut draws, &options.ceremony, &signature, &new).await;
            attempt(&w, got).await.map(|_| soft)
        };
        let wrong = recovery::recovery_signer("test/v1", &[6; 32]).unwrap();
        assert_eq!(code(run(&wrong, 2).await), Some(Code::Forbidden));
        let other_app = recovery::recovery_signer("other/v1", &[5; 32]).unwrap();
        assert_eq!(code(run(&other_app, 2).await), Some(Code::Forbidden));
        let soft = run(&signer, 3).await.unwrap();
        assert!(p.login(&w, &soft, Bind::Cookie, 1).await.is_ok() && p.who(&w).await.is_err());

        let unknown = recovery::key_start(&w.ctx(), &w.store, &mut draws, None, NAMES).await.unwrap();
        let known = recovery::key_start(&w.ctx(), &w.store, &mut draws, Some(p.id), NAMES).await.unwrap();
        assert_eq!(unknown.ceremony.len(), known.ceremony.len(), "the same shape");
        assert_eq!(unknown.exclude, known.exclude);
        let again = recovery::key_start(&w.ctx(), &w.store, &mut draws, None, NAMES).await.unwrap();
        assert_eq!(unknown.user_id, again.user_id, "asking twice shows nothing");
        assert_eq!(Outbox::TABLE.name, "outbox");
    });
}

struct Post {
    fail: std::sync::atomic::AtomicBool,
    sent: std::sync::atomic::AtomicU32,
}

impl recovery::Mailer for Post {
    fn send(&self, _: recovery::Mail<'_>) -> impl Future<Output = bool> + Send {
        let fails = self.fail.load(std::sync::atomic::Ordering::Relaxed);
        if !fails {
            self.sent.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
        std::future::ready(!fails)
    }
}

#[test]
fn the_outbox_is_sent_once_and_never_keeps_a_secret() {
    block_on(async {
        let mut w = World::default();
        w.config.email_recovery = true;
        let p = Person::join(&w, 1, "jane").await;
        let post = Post { fail: true.into(), sent: 0.into() };
        request(&w, &p).await.unwrap();
        for left in [2, 2, 2, 2, 0] {
            assert_eq!(recovery::deliver(&w.store, &post).await.unwrap(), 0);
            assert_eq!(w.store.count("outbox"), left);
        }
        let who = p.who(&w).await.unwrap();
        attempt(&w, recovery::cancel(&w.ctx(), &mut w.draws(), &who)).await.unwrap();
        request(&w, &p).await.unwrap();
        recovery::deliver(&w.store, &post).await.unwrap();
        post.fail.store(false, std::sync::atomic::Ordering::Relaxed);
        assert_eq!(recovery::deliver(&w.store, &post).await.unwrap(), 2);
        assert_eq!((recovery::deliver(&w.store, &post).await.unwrap(), w.store.count("outbox")), (0, 0));
        assert_eq!(post.sent.load(std::sync::atomic::Ordering::Relaxed), 2);
        let status = recovery::status(&w.ctx(), &w.store, &who).await.unwrap();
        assert!(status.ready_at.is_some() && status.hold_until.is_none() && !status.has_key);
    });
}
