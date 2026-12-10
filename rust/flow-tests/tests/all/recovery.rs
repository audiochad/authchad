#![allow(clippy::unwrap_used)]

use auth_chad_api_key as api_key;
use auth_chad_core::row::Field;
use auth_chad_core::row::Row;
use auth_chad_core::rows::{DeviceKind, Envelope, ExternalIdentity, Outbox, Recovery, RecoveryKey};
use auth_chad_core::{Authenticated, Code, Fresh, Limits, Reader, Store, UnixTime, Value, Write};
use auth_chad_device as device;
use auth_chad_flow_tests::*;
use auth_chad_keys::SigningKey;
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
fn a_link_ceremony_for_another_user_is_refused() {
    use auth_chad_core::encoding::b64;
    block_on(async {
        let mut w = World::default();
        w.config.email_recovery = true;
        let p = Person::join(&w, 1, "jane").await;
        let bob = Person::join(&w, 2, "bob").await;
        let token = request(&w, &p).await.unwrap();
        w.clock.advance(Limits::PROFILE.recovery_wait);
        let mut draws = w.draws();
        let data = serde_json::json!({ "user": bob.id, "hash": b64(&auth_chad_core::token_hash(&token)) });
        let forged = auth_chad_core::ceremony::start(&w.ctx(), &mut draws, "recovery_link", data).unwrap();
        let options = recovery::link_start(&w.ctx(), &w.store, &mut draws, &token, NAMES).await.unwrap();
        let soft = World::passkey(3);
        let new = new_credential(
            &soft,
            &auth_chad_passkey::CreationOptions {
                ceremony: forged.ceremony.clone(),
                challenge: forged.challenge,
                user_id: bob.id,
                ..options
            },
        );
        let got = recovery::link_finish(&w.ctx(), &w.store, &mut draws, &forged.ceremony, &new).await;
        assert_eq!(code(got), Some(Code::Ceremony), "the recovery row's user is not the ceremony's");
        assert!(finish(&w, &token, 4).await.is_ok(), "the link still works for its own user");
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
        let remove = passkey::remove(&w.ctx(), &w.store, &mut draws, fresh, &p.soft.credential_id, None).await;
        assert_eq!(code(remove), Some(Code::OnHold));
        let keys = api_key::ApiKeys::new("test_", &["read"]).unwrap();
        let wanted = api_key::Request { name: "k", scopes: &["read"], lifetime: 60 };
        let made = api_key::create(&w.ctx(), &w.store, &mut draws, &keys, fresh, wanted).await;
        let secret = attempt(&w, made).await.unwrap().secret;
        assert_eq!(code(recovery::undo(&w.ctx(), &w.store, &mut draws, &theirs).await), Some(Code::Forbidden));
        w.config.email_links = Some(auth_chad_core::EmailLinks::default());
        let mailed = auth_chad_core::Proved::without_passkey(p.id, auth_chad_core::WithoutPasskey::EmailLink);
        let by_link = session::open(&w.ctx(), &w.store, &mut draws, &mailed, bind).await;
        let by_link = attempt(&w, by_link).await.unwrap().token;
        let mine = p.login(&w, &p.soft, bind, 1).await.unwrap().token;
        let mine = session::authenticate_cookie(&w.ctx(), &w.store, &mine).await.unwrap().out;
        attempt(&w, recovery::undo(&w.ctx(), &w.store, &mut draws, &mine).await).await.unwrap();
        assert!(session::authenticate_cookie(&w.ctx(), &w.store, &stolen).await.is_err());
        assert!(session::authenticate_cookie(&w.ctx(), &w.store, &by_link).await.is_err(), "also without a passkey");
        let by_key = api_key::authenticate(&w.ctx(), &w.store, &mut draws, &keys, &secret).await;
        assert_eq!(code(by_key), Some(Code::Unauthenticated));
        assert_eq!(code(p.login(&w, &thief, bind, 2).await), Some(Code::Passkey));
        assert_eq!(code(recovery::undo(&w.ctx(), &w.store, &mut draws, &mine).await), Some(Code::NotFound));
    });
}

async fn cookie_login(w: &World, p: &Person, soft: &SoftAuthenticator, count: u32) -> Authenticated {
    let token = p.login(w, soft, Bind::Cookie, count).await.unwrap().token;
    session::authenticate_cookie(&w.ctx(), &w.store, &token).await.unwrap().out
}

/// Approves a device. A user device gets an envelope of the identity key, as with end-to-end encryption.
async fn add_device(w: &World, key: &SigningKey, fresh: Fresh<900>, kind: DeviceKind) -> device::Issued {
    let enc_key = device::EncKey { suite: auth_chad_e2ee::DeviceSuite::XWing, key: &[7; 1216] };
    let ask = device::Request { name: "laptop", scope: "user", data: "{}", enc_key: Some(enc_key) };
    let mut draws = w.draws();
    let asked = done(w, device::request(&w.ctx(), &mut draws, &proof(w, key, None), ask).unwrap()).await;
    let waiting = device::find(&w.ctx(), &w.store, &asked.user_code).await.unwrap();
    let mut yes = device::approve(&w.ctx(), &w.store, &mut draws, fresh, &waiting, kind).await.unwrap();
    if kind == DeviceKind::User {
        let suite = auth_chad_e2ee::DeviceSuite::XWing;
        let envelope = auth_chad_e2ee::DeviceEnvelope { suite, enc: vec![1; 1120], ciphertext: [2; 64], tag: [3; 16] };
        yes.writes.push(auth_chad_e2ee::attach_device(&w.ctx(), fresh.user(), asked.device, &envelope));
    }
    done(w, yes).await;
    let got = device::poll(&w.ctx(), &w.store, &mut draws, &asked.device_code, &proof(w, key, None)).await;
    match attempt(w, got).await.unwrap() {
        device::Poll::Issued(issued) => issued,
        other => unreachable!("{other:?}"),
    }
}

async fn renew(w: &World, key: &SigningKey, of: &device::Issued) -> Result<device::Issued, auth_chad_core::Error> {
    let url = "https://api.example.com/oauth/token";
    let text = auth_chad_dpop::assertion(key, w.ctx().now, &mut w.draws(), &of.device.to_string(), url).unwrap();
    let proof = proof(w, key, None);
    let got = device::assertion_grant(&w.ctx(), &w.store, &mut w.draws(), &text, &proof, url).await;
    attempt(w, got).await
}

async fn uses(w: &World, key: &SigningKey, token: &str) -> bool {
    session::authenticate_key(&w.ctx(), &w.store, token, &proof(w, key, Some(token))).await.is_ok()
}

async fn sealed(w: &World, p: &Person, kid: &str) {
    let row = Envelope {
        user: p.id,
        kid: kid.into(),
        method: "prf".into(),
        envelope: vec![1],
        created: w.ctx().now,
        suite: None,
    };
    w.store.commit([Write::insert(row)].into()).await.unwrap();
}

async fn link(w: &World, p: &Person, subject: &str) {
    let row = ExternalIdentity {
        issuer: "https://idp.example.com".into(),
        subject: subject.into(),
        user: p.id,
        email: None,
        linked: w.ctx().now,
        checked: w.ctx().now,
        revoked: None,
    };
    w.store.commit([Write::insert(row)].into()).await.unwrap();
}

/// The verifier of a client from before the composite: Ed25519 only.
fn verifier(seed: u8) -> recovery::Verifier {
    recovery::Verifier { mldsa: None, ..recovery::Verifier::of("test/v1", &[seed; 32]).unwrap() }
}

async fn key_made(w: &World, p: &Person) -> Option<UnixTime> {
    w.store.get::<RecoveryKey>(&[p.id.store()]).await.unwrap().map(|k| k.row.created)
}

async fn set_key(w: &World, fresh: Fresh<900>, seed: u8) -> Result<(), auth_chad_core::Error> {
    attempt(w, recovery::set_key(&w.ctx(), &w.store, &mut w.draws(), fresh, &verifier(seed)).await).await
}

#[test]
fn undo_leaves_the_thief_nothing_and_the_owner_everything() {
    block_on(async {
        for own_key in [false, true] {
            let mut w = World::default();
            w.config.email_recovery = true;
            let p = Person::join(&w, 1, "jane").await;
            let [mine, old, user, machine] = [40, 41, 42, 43].map(|n| SigningKey::ed25519(&[n; 32]));
            let fresh = p.fresh(&w).await;
            let before = add_device(&w, &mine, fresh, DeviceKind::User).await;
            let gone = add_device(&w, &old, fresh, DeviceKind::User).await;
            let revoked = device::revoke(&w.ctx(), &w.store, &mut w.draws(), p.id, gone.device).await;
            attempt(&w, revoked).await.unwrap();
            link(&w, &p, "jane").await;
            sealed(&w, &p, "mine").await;
            if own_key {
                set_key(&w, fresh, 5).await.unwrap();
            }
            let first = key_made(&w, &p).await;
            w.clock.advance(1);
            let token = request(&w, &p).await.unwrap();
            w.clock.advance(Limits::PROFILE.recovery_wait);
            let thief = finish(&w, &token, 2).await.unwrap();
            let theirs = cookie_login(&w, &p, &thief, 1).await;
            let fresh = theirs.fresh::<900>(w.ctx().now).unwrap();
            let as_user = add_device(&w, &user, fresh, DeviceKind::User).await;
            let as_machine = add_device(&w, &machine, fresh, DeviceKind::Machine).await;
            link(&w, &p, "thief").await;
            sealed(&w, &p, "theirs").await;
            assert_eq!(code(set_key(&w, fresh, 6).await), own_key.then_some(Code::OnHold));
            assert!(uses(&w, &user, &as_user.access_token).await && uses(&w, &machine, &as_machine.access_token).await);
            let me = cookie_login(&w, &p, &p.soft, 1).await;
            let back = attempt(&w, recovery::undo(&w.ctx(), &w.store, &mut w.draws(), &me).await).await;
            let mut revoked: Vec<_> = back.unwrap().iter().map(|d| d.id).collect();
            let mut expected = [as_user.device, as_machine.device];
            revoked.sort_unstable();
            expected.sort_unstable();
            assert_eq!(revoked, expected, "the answer names what the undo revoked");
            for (key, issued) in [(&user, &as_user), (&machine, &as_machine)] {
                assert!(!uses(&w, key, &issued.access_token).await, "the token ended");
                assert_eq!(code(renew(&w, key, issued).await), Some(Code::InvalidGrant), "and no new one");
            }
            let again = renew(&w, &mine, &before).await.unwrap();
            assert!(uses(&w, &mine, &again.access_token).await, "the owner's own device stays");
            let linked = w.store.find_by::<ExternalIdentity>("user", p.id.store()).await.unwrap();
            let linked: Vec<_> = linked.iter().map(|i| i.row.subject.as_str()).collect();
            assert_eq!(linked, ["jane"]);
            let kept = w.store.find_by::<Envelope>("user", p.id.store()).await.unwrap();
            let mut kept: Vec<_> = kept.iter().map(|e| e.row.kid.clone()).collect();
            kept.sort_unstable();
            let own = Envelope::device_kid(before.device);
            assert_eq!(kept, [own, "mine".into()], "envelopes sealed since the recovery go, a revoked device's too");
            assert_eq!((key_made(&w, &p).await, first.is_some()), (first, own_key));
            let all = actions(&w.store, p.id).await;
            assert_eq!(all.iter().filter(|a| *a == "device_revoke").count(), 3, "two here, one before");
            assert_eq!(w.store.find_by::<Recovery>("user", p.id.store()).await.unwrap(), []);
        }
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
        let gone = passkey::remove(&w.ctx(), &w.store, &mut draws, fresh, &p.soft.credential_id, None).await;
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
        let mut draws = w.draws();
        let set = recovery::set_key(&w.ctx(), &w.store, &mut draws, p.fresh(&w).await, &verifier(5)).await;
        attempt(&w, set).await.unwrap();
        let run = async |key: &auth_chad_keys::SigningKey, seed: u8| {
            let mut draws = w.draws();
            let options = recovery::key_start(&w.ctx(), &w.store, &mut draws, Some(p.id), NAMES).await.unwrap();
            let soft = World::passkey(seed);
            let new = new_credential(&soft, &options);
            let signature = key.sign(&recovery::recovery_message("test/v1", &options.challenge, p.id)).unwrap();
            let got =
                recovery::key_finish(&w.ctx(), &w.store, &mut draws, &options.ceremony, &signature, None, &new).await;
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

/// The ML-DSA-65 public key of the recovery key `seed` and its hedged signature over `message`.
fn mldsa_sign(seed: u8, message: &[u8], draws: &mut impl auth_chad_core::Draws) -> (Vec<u8>, Vec<u8>) {
    let signer = recovery::recovery_mldsa_signer("test/v1", &[seed; 32]).unwrap();
    (signer.public().to_bytes(), signer.sign(message, draws).unwrap())
}

/// A recovery with the key of `seed`: the Ed25519 signature, and with `composite` the ML-DSA-65 part.
async fn key_recovery(
    w: &World,
    p: &Person,
    seed: u8,
    composite: bool,
    passkey: u8,
) -> Result<SoftAuthenticator, auth_chad_core::Error> {
    let mut draws = w.draws();
    let options = recovery::key_start(&w.ctx(), &w.store, &mut draws, Some(p.id), NAMES).await.unwrap();
    let new = new_credential(&World::passkey(passkey), &options);
    let message = recovery::recovery_message("test/v1", &options.challenge, p.id);
    let signature = recovery::recovery_signer("test/v1", &[seed; 32]).unwrap().sign(&message).unwrap();
    let (key, mldsa_signature) = mldsa_sign(seed, &message, &mut draws);
    let proof = composite.then_some(recovery::MlDsaProof { key: &key, signature: &mldsa_signature });
    let got = recovery::key_finish(&w.ctx(), &w.store, &mut draws, &options.ceremony, &signature, proof, &new).await;
    attempt(w, got).await.map(|_| World::passkey(passkey))
}

async fn stored_key(w: &World, p: &Person) -> RecoveryKey {
    w.store.get::<RecoveryKey>(&[p.id.store()]).await.unwrap().unwrap().row
}

#[test]
fn a_recovery_makes_the_verifier_composite_and_then_needs_both_signatures() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        set_key(&w, p.fresh(&w).await, 5).await.unwrap();
        let made = stored_key(&w, &p).await;
        assert_eq!(made.mldsa, None, "an older client's verifier");
        w.clock.advance(1);
        key_recovery(&w, &p, 5, true, 2).await.unwrap();
        let now = stored_key(&w, &p).await;
        let mldsa = recovery::recovery_mldsa_signer("test/v1", &[5; 32]).unwrap().public().to_bytes();
        assert_eq!((now.mldsa.as_deref(), now.mldsa_added), (Some(mldsa.as_slice()), Some(w.ctx().now)));
        assert_eq!((now.verifier, now.created), (made.verifier, made.created), "the Ed25519 part stays");
        assert_eq!(code(key_recovery(&w, &p, 5, false, 3).await), Some(Code::Forbidden), "Ed25519 alone");
        assert!(key_recovery(&w, &p, 5, true, 4).await.is_ok());
        assert_eq!(code(key_recovery(&w, &p, 6, true, 5).await), Some(Code::Forbidden), "another key");
    });
}

#[test]
fn the_undo_of_a_recovery_removes_the_ml_dsa_key_that_it_added() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        set_key(&w, p.fresh(&w).await, 5).await.unwrap();
        w.clock.advance(1);
        key_recovery(&w, &p, 5, true, 2).await.unwrap();
        let me = cookie_login(&w, &p, &p.soft, 1).await;
        attempt(&w, recovery::undo(&w.ctx(), &w.store, &mut w.draws(), &me).await).await.unwrap();
        let key = stored_key(&w, &p).await;
        assert_eq!((key.mldsa, key.mldsa_added), (None, None), "the owner's key works again as it was");
        assert!(key_recovery(&w, &p, 5, false, 3).await.is_ok());
    });
}

#[test]
fn an_upgrade_between_the_read_and_the_commit_of_an_undo_makes_the_undo_stale() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        set_key(&w, p.fresh(&w).await, 5).await.unwrap();
        w.clock.advance(1);
        let thief = key_recovery(&w, &p, 5, false, 2).await.unwrap();
        let theirs = cookie_login(&w, &p, &thief, 1).await.fresh::<900>(w.ctx().now).unwrap();
        let me = cookie_login(&w, &p, &p.soft, 1).await;
        let undo = recovery::undo(&w.ctx(), &w.store, &mut w.draws(), &me).await.unwrap();
        upgrade(&w, theirs, p.id, 5).await.unwrap();
        assert!(w.store.commit(undo.writes).await.is_err(), "the undo read the key before the upgrade");
        let undo = recovery::undo(&w.ctx(), &w.store, &mut w.draws(), &me).await;
        attempt(&w, undo).await.unwrap();
        assert_eq!(stored_key(&w, &p).await.mldsa, None, "the second undo removes the key that the upgrade added");
    });
}

#[test]
fn after_the_end_date_a_verifier_of_ed25519_only_is_refused() {
    block_on(async {
        let mut w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let fresh = p.fresh(&w).await;
        set_key(&w, fresh, 5).await.unwrap();
        w.config.ed25519_verifier_until = Some(w.ctx().now);
        assert_eq!(code(key_recovery(&w, &p, 5, true, 2).await), Some(Code::Forbidden), "a stored old verifier");
        assert_eq!(code(set_key(&w, fresh, 6).await), Some(Code::InvalidRequest), "a new old verifier");
        let composite = recovery::Verifier::of("test/v1", &[6; 32]).unwrap();
        let set = recovery::set_key(&w.ctx(), &w.store, &mut w.draws(), fresh, &composite).await;
        attempt(&w, set).await.unwrap();
        let bad = recovery::Verifier { mldsa: Some(vec![0; 12]), ..composite };
        let set = recovery::set_key(&w.ctx(), &w.store, &mut w.draws(), fresh, &bad).await;
        assert_eq!(code(set), Some(Code::InvalidRequest), "an ML-DSA-65 key has 1,952 bytes");
        assert!(key_recovery(&w, &p, 6, true, 3).await.is_ok());
    });
}

async fn upgrade(
    w: &World,
    fresh: Fresh<900>,
    user: auth_chad_core::UserId,
    seed: u8,
) -> Result<(), auth_chad_core::Error> {
    let mut draws = w.draws();
    let started = recovery::upgrade_start(&w.ctx(), &mut draws, fresh).unwrap();
    let message = recovery::upgrade_message("test/v1", &started.challenge, user);
    let signature = recovery::recovery_signer("test/v1", &[seed; 32]).unwrap().sign(&message).unwrap();
    let (key, mldsa_signature) = mldsa_sign(seed, &message, &mut draws);
    let proof = recovery::MlDsaProof { key: &key, signature: &mldsa_signature };
    let ceremony = &started.ceremony;
    attempt(w, recovery::upgrade_finish(&w.ctx(), &w.store, &mut draws, fresh, ceremony, &signature, proof).await).await
}

#[test]
fn after_the_end_date_the_upgrade_still_works() {
    block_on(async {
        let mut w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let fresh = p.fresh(&w).await;
        set_key(&w, fresh, 5).await.unwrap();
        w.config.ed25519_verifier_until = Some(w.ctx().now);
        assert_eq!(code(key_recovery(&w, &p, 5, false, 2).await), Some(Code::Forbidden), "Ed25519 alone");
        upgrade(&w, fresh, p.id, 5).await.unwrap();
        assert!(stored_key(&w, &p).await.mldsa.is_some(), "the way off Ed25519 only");
        assert_eq!(code(key_recovery(&w, &p, 5, false, 3).await), Some(Code::Forbidden));
        assert!(key_recovery(&w, &p, 5, true, 4).await.is_ok());
    });
}

#[test]
fn a_signed_in_person_types_the_key_once_to_make_it_composite() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let fresh = p.fresh(&w).await;
        assert_eq!(code(upgrade(&w, fresh, p.id, 5).await), Some(Code::NotFound), "no key yet");
        set_key(&w, fresh, 5).await.unwrap();
        assert_eq!(code(upgrade(&w, fresh, p.id, 6).await), Some(Code::Forbidden), "the stored verifier must sign");
        assert_eq!(stored_key(&w, &p).await.mldsa, None);
        let me = cookie_login(&w, &p, &p.soft, 1).await;
        assert!(!recovery::status(&w.ctx(), &w.store, &me).await.unwrap().key_composite);
        upgrade(&w, fresh, p.id, 5).await.unwrap();
        assert!(stored_key(&w, &p).await.mldsa.is_some());
        assert!(recovery::status(&w.ctx(), &w.store, &me).await.unwrap().key_composite);
        assert_eq!(code(set_key(&w, fresh, 6).await), Some(Code::InvalidRequest), "no way back to Ed25519 only");
        let composite = recovery::Verifier::of("test/v1", &[6; 32]).unwrap();
        attempt(&w, recovery::set_key(&w.ctx(), &w.store, &mut w.draws(), fresh, &composite).await).await.unwrap();
        assert!(actions(&w.store, p.id).await.contains(&"recovery_key_upgrade".into()));
        upgrade(&w, fresh, p.id, 6).await.unwrap();
        let other = Person::join(&w, 2, "john").await;
        let theirs = other.fresh(&w).await;
        let started = recovery::upgrade_start(&w.ctx(), &mut w.draws(), fresh).unwrap();
        let proof = recovery::MlDsaProof { key: &[], signature: &[] };
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let got = recovery::upgrade_finish(&ctx, &w.store, &mut draws, theirs, &started.ceremony, &[], proof).await;
        assert_eq!(code(got), Some(Code::Ceremony), "the challenge of another person");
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
            assert_eq!(recovery::deliver(&w.store, &post, &w.clock).await.unwrap(), 0);
            assert_eq!(w.store.count("outbox"), left);
            assert_eq!(recovery::deliver(&w.store, &post, &w.clock).await.unwrap(), 0, "the lease holds");
            w.clock.advance(60);
        }
        let who = p.who(&w).await.unwrap();
        attempt(&w, recovery::cancel(&w.ctx(), &mut w.draws(), &who)).await.unwrap();
        request(&w, &p).await.unwrap();
        recovery::deliver(&w.store, &post, &w.clock).await.unwrap();
        post.fail.store(false, std::sync::atomic::Ordering::Relaxed);
        w.clock.advance(60);
        assert_eq!(recovery::deliver(&w.store, &post, &w.clock).await.unwrap(), 2);
        assert_eq!((recovery::deliver(&w.store, &post, &w.clock).await.unwrap(), w.store.count("outbox")), (0, 0));
        assert_eq!(post.sent.load(std::sync::atomic::Ordering::Relaxed), 2);
        let status = recovery::status(&w.ctx(), &w.store, &who).await.unwrap();
        assert!(status.ready_at.is_some() && status.hold_until.is_none() && !status.has_key);
    });
}

struct Kept(std::sync::Mutex<Vec<String>>);

impl recovery::Mailer for Kept {
    fn send(&self, mail: recovery::Mail<'_>) -> impl Future<Output = bool> + Send {
        if let recovery::Mail::App { kind, to, data } = mail {
            self.0.lock().unwrap().push(format!("{kind} {to} {data}"));
        }
        std::future::ready(true)
    }
}

#[test]
fn the_application_queues_its_own_mail() {
    block_on(async {
        let w = World::default();
        let entry = recovery::queue(&w.ctx(), &mut w.draws(), "welcome", "jane@example.com", "{}".into());
        w.store.commit([entry].into()).await.unwrap();
        let post = Kept(std::sync::Mutex::new(Vec::new()));
        assert_eq!(recovery::deliver(&w.store, &post, &w.clock).await.unwrap(), 1);
        assert_eq!(
            (w.store.count("outbox"), post.0.lock().unwrap().as_slice()),
            (0, &["welcome jane@example.com {}".to_owned()][..])
        );
    });
}

/// A slow mail server: each send takes 40 seconds, within a lease, but two sends take longer than one lease. While it
/// sends the second entry, another sender runs.
struct Slow<'a> {
    w: &'a World,
    calls: std::sync::atomic::AtomicU32,
    again: std::sync::atomic::AtomicU32,
}

impl recovery::Mailer for Slow<'_> {
    fn send(&self, _: recovery::Mail<'_>) -> impl Future<Output = bool> + Send {
        self.w.clock.advance(40);
        if self.calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed) == 1 {
            let other = Kept(std::sync::Mutex::new(Vec::new()));
            let sent = block_on(recovery::deliver(&self.w.store, &other, &self.w.clock)).unwrap();
            self.again.store(sent, std::sync::atomic::Ordering::Relaxed);
        }
        std::future::ready(true)
    }
}

#[test]
fn a_slow_send_does_not_let_another_sender_take_the_next_entry() {
    block_on(async {
        let w = World::default();
        for to in ["a@example.com", "b@example.com"] {
            let entry = recovery::queue(&w.ctx(), &mut w.draws(), "welcome", to, "{}".into());
            w.store.commit([entry].into()).await.unwrap();
        }
        let slow = Slow { w: &w, calls: 0.into(), again: 0.into() };
        assert_eq!(recovery::deliver(&w.store, &slow, &w.clock).await.unwrap(), 2);
        assert_eq!(slow.again.load(std::sync::atomic::Ordering::Relaxed), 0, "the lease of the second entry holds");
        assert_eq!(w.store.count("outbox"), 0);
    });
}

/// A thief recovered the account and is logged in. The owner is logged in with the older passkey.
async fn stolen() -> (World, Person, Fresh<900>, Authenticated) {
    let mut w = World::default();
    w.config.email_recovery = true;
    let p = Person::join(&w, 1, "jane").await;
    w.clock.advance(1);
    let token = request(&w, &p).await.unwrap();
    w.clock.advance(Limits::PROFILE.recovery_wait);
    let thief = finish(&w, &token, 2).await.unwrap();
    let theirs = cookie_login(&w, &p, &thief, 1).await.fresh::<900>(w.ctx().now).unwrap();
    let me = cookie_login(&w, &p, &p.soft, 1).await;
    (w, p, theirs, me)
}

/// Commits an undo that read the account before the thief added a credential: it is stale. The next undo works.
async fn undo_again(w: &World, me: &Authenticated, stale: auth_chad_core::Writes) {
    assert!(w.store.commit(stale).await.is_err(), "the undo did not see the new credential");
    attempt(w, recovery::undo(&w.ctx(), &w.store, &mut w.draws(), me).await).await.unwrap();
}

#[test]
fn a_passkey_added_between_the_read_and_the_commit_of_an_undo_does_not_survive() {
    block_on(async {
        let (w, p, theirs, me) = stolen().await;
        let mut draws = w.draws();
        let options = passkey::add_start(&w.ctx(), &w.store, &mut draws, theirs, NAMES).await.unwrap();
        let second = World::passkey(3);
        let new = new_credential(&second, &options);
        let undo = recovery::undo(&w.ctx(), &w.store, &mut w.draws(), &me).await.unwrap();
        let added = passkey::add_finish(&w.ctx(), &w.store, &mut draws, theirs, &options.ceremony, &new, None).await;
        attempt(&w, added).await.unwrap();
        undo_again(&w, &me, undo.writes).await;
        assert!(p.login(&w, &second, Bind::Cookie, 1).await.is_err());
        assert!(p.login(&w, &p.soft, Bind::Cookie, 2).await.is_ok());
    });
}

#[test]
fn a_device_approved_between_the_read_and_the_commit_of_an_undo_does_not_survive() {
    block_on(async {
        for kind in [DeviceKind::User, DeviceKind::Machine] {
            let (w, _, theirs, me) = stolen().await;
            let key = SigningKey::ed25519(&[42; 32]);
            let undo = recovery::undo(&w.ctx(), &w.store, &mut w.draws(), &me).await.unwrap();
            let issued = add_device(&w, &key, theirs, kind).await;
            undo_again(&w, &me, undo.writes).await;
            assert!(!uses(&w, &key, &issued.access_token).await);
            assert_eq!(code(renew(&w, &key, &issued).await), Some(Code::InvalidGrant));
        }
    });
}

#[test]
fn an_identity_linked_between_the_read_and_the_commit_of_an_undo_does_not_survive() {
    block_on(async {
        let (w, p, theirs, me) = stolen().await;
        let who = crate::oidc::identity(&w, |_| ()).await.unwrap();
        let undo = recovery::undo(&w.ctx(), &w.store, &mut w.draws(), &me).await.unwrap();
        let linked = auth_chad_oidc::link(&w.ctx(), &w.store, &mut w.draws(), theirs, &who).await;
        attempt(&w, linked).await.unwrap();
        undo_again(&w, &me, undo.writes).await;
        assert_eq!(w.store.find_by::<ExternalIdentity>("user", p.id.store()).await.unwrap(), []);
    });
}

#[test]
fn a_session_that_an_undo_ended_adds_nothing() {
    block_on(async {
        let (w, p, theirs, me) = stolen().await;
        let mut draws = w.draws();
        let options = passkey::add_start(&w.ctx(), &w.store, &mut draws, theirs, NAMES).await.unwrap();
        let new = new_credential(&World::passkey(3), &options);
        let key = SigningKey::ed25519(&[42; 32]);
        let ask = device::Request { name: "laptop", scope: "user", data: "{}", enc_key: None };
        let asked = done(&w, device::request(&w.ctx(), &mut draws, &proof(&w, &key, None), ask).unwrap()).await;
        let waiting = device::find(&w.ctx(), &w.store, &asked.user_code).await.unwrap();
        let who = crate::oidc::identity(&w, |_| ()).await.unwrap();
        attempt(&w, recovery::undo(&w.ctx(), &w.store, &mut draws, &me).await).await.unwrap();
        // The requests of the thief were authenticated before the undo.
        let passkey = passkey::add_finish(&w.ctx(), &w.store, &mut draws, theirs, &options.ceremony, &new, None).await;
        let device = device::approve(&w.ctx(), &w.store, &mut draws, theirs, &waiting, DeviceKind::User).await;
        let linked = auth_chad_oidc::link(&w.ctx(), &w.store, &mut draws, theirs, &who).await;
        let refused = Some(Code::Unauthenticated);
        assert_eq!([code(passkey), code(device), code(linked)], [refused, refused, refused]);
        assert_eq!(passkey::list(&w.store, p.id).await.unwrap().len(), 1);
    });
}

#[test]
fn a_session_that_an_undo_ended_makes_no_api_key_and_no_recovery_key() {
    block_on(async {
        let (w, p, theirs, me) = stolen().await;
        attempt(&w, recovery::undo(&w.ctx(), &w.store, &mut w.draws(), &me).await).await.unwrap();
        let keys = api_key::ApiKeys::new("test_", &["read"]).unwrap();
        let ask = api_key::Request { name: "sync", scopes: &["read"], lifetime: 3600 };
        let made = api_key::create(&w.ctx(), &w.store, &mut w.draws(), &keys, theirs, ask).await;
        assert_eq!(code(made), Some(Code::Unauthenticated));
        assert_eq!(code(set_key(&w, theirs, 6).await), Some(Code::Unauthenticated));
        let mine = me.fresh::<900>(w.ctx().now).unwrap();
        set_key(&w, mine, 5).await.unwrap();
        assert_eq!(code(upgrade(&w, theirs, p.id, 5).await), Some(Code::Unauthenticated));
        assert_eq!(stored_key(&w, &p).await.mldsa, None);
        upgrade(&w, mine, p.id, 5).await.unwrap();
    });
}

#[test]
fn a_recovery_key_set_between_the_read_and_the_commit_of_an_undo_does_not_survive() {
    block_on(async {
        let (w, p, theirs, me) = stolen().await;
        let undo = recovery::undo(&w.ctx(), &w.store, &mut w.draws(), &me).await.unwrap();
        set_key(&w, theirs, 6).await.unwrap();
        undo_again(&w, &me, undo.writes).await;
        assert_eq!(key_made(&w, &p).await, None);
    });
}

#[test]
fn a_user_device_acts_until_an_undo_revokes_it() {
    block_on(async {
        let (w, _, theirs, me) = stolen().await;
        let key = SigningKey::ed25519(&[42; 32]);
        let issued = add_device(&w, &key, theirs, DeviceKind::User).await;
        let token = &issued.access_token;
        let who = session::authenticate_key(&w.ctx(), &w.store, token, &proof(&w, &key, Some(token))).await.unwrap();
        assert_eq!((who.session(), who.device()), (None, Some(issued.device)));
        assert!(auth_chad_core::owner::acting(&w.store, &who).await.is_ok());
        attempt(&w, recovery::undo(&w.ctx(), &w.store, &mut w.draws(), &me).await).await.unwrap();
        assert_eq!(code(auth_chad_core::owner::acting(&w.store, &who).await), Some(Code::Unauthenticated));
    });
}
