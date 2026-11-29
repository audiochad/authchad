#![allow(clippy::unwrap_used)]

use auth_chad_core::rows::DeviceKind;
use auth_chad_core::{Code, Limits, Subject, Tenant};
use auth_chad_device::{self as device, Poll, Request};
use auth_chad_flow_tests::*;
use auth_chad_keys::SigningKey;
use auth_chad_session as session;

const ASK: Request<'static> = Request { name: "laptop", scope: "user", data: "{}", enc_key: None };
const TOKEN_URL: &str = "https://api.example.com/oauth/token";

fn keys() -> [SigningKey; 2] {
    [SigningKey::ed25519(&[40; 32]), SigningKey::es256(&[41; 32]).unwrap()]
}

async fn requested(w: &World, key: &SigningKey) -> device::Requested {
    let proof = proof(w, key, None);
    done(w, device::request(&w.ctx(), &mut w.draws(), &proof, ASK).unwrap()).await
}

async fn poll(w: &World, key: &SigningKey, code: &str) -> Result<Poll, auth_chad_core::Error> {
    let proof = proof(w, key, None);
    attempt(w, device::poll(&w.ctx(), &w.store, &mut w.draws(), code, &proof).await).await
}

#[test]
fn the_whole_way_with_both_key_types() {
    block_on(async {
        for key in keys() {
            let w = World::default();
            let p = Person::join(&w, 1, "jane").await;
            let r = requested(&w, &key).await;
            assert_eq!(poll(&w, &key, &r.device_code).await, Ok(Poll::Pending));
            assert_eq!(poll(&w, &key, &r.device_code).await, Ok(Poll::SlowDown));
            w.clock.advance(5);
            assert_eq!(poll(&w, &key, &r.device_code).await, Ok(Poll::Pending));
            let waiting =
                device::find(&w.ctx(), &w.store, &r.user_code.to_lowercase().replace('-', " ")).await.unwrap();
            assert_eq!(waiting.fingerprint(), device::fingerprint(&key.public()));
            let fresh = p.fresh(&w).await;
            let kind = DeviceKind::User;
            let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, kind).await;
            let again = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, kind).await;
            attempt(&w, yes).await.unwrap();
            assert_eq!(code(attempt(&w, again).await), Some(Code::Conflict));
            w.clock.advance(5);
            let thief = SigningKey::ed25519(&[50; 32]);
            assert_eq!(code(poll(&w, &thief, &r.device_code).await), Some(Code::DpopProof));
            let Poll::Issued(issued) = poll(&w, &key, &r.device_code).await.unwrap() else { unreachable!() };
            assert_eq!((issued.user, issued.device), (Some(p.id), r.device));
            assert_eq!(code(poll(&w, &key, &r.device_code).await), Some(Code::InvalidGrant), "once");
            let checked = proof(&w, &key, Some(&issued.access_token));
            let who = session::authenticate_key(&w.ctx(), &w.store, &issued.access_token, &checked).await.unwrap();
            assert_eq!((who.user(), who.device()), (Ok(p.id), Some(r.device)));
            assert_eq!(code(who.fresh::<900>(w.ctx().now)), Some(Code::StepUp), "a device is never fresh");
        }
    });
}

#[test]
fn assertions_renew_and_revocation_ends() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let [key, _] = keys();
        let r = requested(&w, &key).await;
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        let fresh = p.fresh(&w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::Machine).await;
        attempt(&w, yes).await.unwrap();
        let grant = async |text: &str, with: &SigningKey| {
            let proof = proof(&w, with, None);
            let got = device::assertion_grant(&w.ctx(), &w.store, &mut w.draws(), text, &proof, TOKEN_URL).await;
            attempt(&w, got).await
        };
        let sub = r.device.to_string();
        let make = || auth_chad_dpop::assertion(&key, w.ctx().now, &mut w.draws(), &sub, TOKEN_URL).unwrap();
        let text = make();
        let issued = grant(&text, &key).await.unwrap();
        assert_eq!(issued.user, None, "a machine acts as itself");
        assert_eq!(code(grant(&text, &key).await), Some(Code::InvalidGrant), "replay");
        assert_eq!(code(grant(&make(), &SigningKey::ed25519(&[50; 32])).await), Some(Code::DpopProof));
        assert_eq!(code(grant("a.b.c", &key).await), Some(Code::InvalidGrant));
        let checked = proof(&w, &key, Some(&issued.access_token));
        let who = session::authenticate_key(&w.ctx(), &w.store, &issued.access_token, &checked).await.unwrap();
        assert_eq!(who.subject(), Subject::Machine(r.device));
        assert_eq!(code(who.user()), Some(Code::Forbidden));
        let off = device::revoke(&w.ctx(), &w.store, &mut w.draws(), p.id, r.device).await;
        attempt(&w, off).await.unwrap();
        let checked = proof(&w, &key, Some(&issued.access_token));
        assert!(session::authenticate_key(&w.ctx(), &w.store, &issued.access_token, &checked).await.is_err());
        assert_eq!(code(grant(&make(), &key).await), Some(Code::InvalidGrant));
        let again = device::revoke(&w.ctx(), &w.store, &mut w.draws(), p.id, r.device).await;
        assert_eq!(code(again), Some(Code::NotFound));
    });
}

#[test]
fn denied_expired_and_other_tenants() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let [key, _] = keys();
        let r = requested(&w, &key).await;
        let other = w.ctx_in(Tenant([1; 16]));
        assert_eq!(code(device::find(&other, &w.store, &r.user_code).await), Some(Code::NotFound));
        for bad in ["", "AAAA-AAAA", "BBBB-BBB", "BBBB-BBBBB", "BBBB-BBBB"] {
            assert_eq!(code(device::find(&w.ctx(), &w.store, bad).await), Some(Code::NotFound), "{bad}");
        }
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        done(&w, device::deny(&w.ctx(), &mut w.draws(), p.id, &waiting)).await;
        assert!(device::find(&w.ctx(), &w.store, &r.user_code).await.is_err());
        assert_eq!(poll(&w, &key, &r.device_code).await, Ok(Poll::Denied));
        assert_eq!(code(poll(&w, &key, &r.device_code).await), Some(Code::InvalidGrant));

        let r = requested(&w, &key).await;
        w.clock.advance(Limits::PROFILE.device_code);
        assert_eq!(code(poll(&w, &key, &r.device_code).await), Some(Code::Expired));
        assert!(device::find(&w.ctx(), &w.store, &r.user_code).await.is_err());
    });
}

#[test]
fn a_disabled_user_ends_user_devices() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let [key, _] = keys();
        let r = requested(&w, &key).await;
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        let fresh = p.fresh(&w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        attempt(&w, yes).await.unwrap();
        let Poll::Issued(issued) = poll(&w, &key, &r.device_code).await.unwrap() else { unreachable!() };
        done(&w, session::set_disabled(&w.ctx(), &w.store, &mut w.draws(), p.id, true).await.unwrap()).await;
        let checked = proof(&w, &key, Some(&issued.access_token));
        assert!(session::authenticate_key(&w.ctx(), &w.store, &issued.access_token, &checked).await.is_err());
        let text =
            auth_chad_dpop::assertion(&key, w.ctx().now, &mut w.draws(), &r.device.to_string(), TOKEN_URL).unwrap();
        let checked = proof(&w, &key, None);
        let got = device::assertion_grant(&w.ctx(), &w.store, &mut w.draws(), &text, &checked, TOKEN_URL).await;
        assert_eq!(code(got), Some(Code::InvalidGrant));
    });
}

#[test]
fn requests_are_checked() {
    let w = World::default();
    let [key, _] = keys();
    let proof = proof(&w, &key, None);
    let long = "x".repeat(65);
    for name in ["", "  ", "a\u{7}", long.as_str()] {
        let got = device::request(&w.ctx(), &mut w.draws(), &proof, Request { name, ..ASK });
        assert_eq!(code(got), Some(Code::InvalidRequest), "{name}");
    }
}

#[test]
fn an_encryption_key_is_in_the_fingerprint_and_revoking_deletes_the_envelope() {
    use auth_chad_core::row::Field;
    use auth_chad_core::rows::Envelope;
    use auth_chad_core::{Reader, UserId};
    use auth_chad_e2ee::{DeviceEnvelope, attach_device, device_envelope};
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let key = SigningKey::ed25519(&[40; 32]);
        let ask = Request { enc_key: Some([7; 32]), ..ASK };
        let r = done(&w, device::request(&w.ctx(), &mut w.draws(), &proof(&w, &key, None), ask).unwrap()).await;
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        assert_eq!(waiting.request().enc_key, Some([7; 32]));
        assert_eq!(waiting.fingerprint(), device::fingerprint_of(&key.public(), Some(&[7; 32])));
        assert_ne!(waiting.fingerprint(), device::fingerprint(&key.public()), "the person compares both keys");
        assert_ne!(waiting.fingerprint(), device::fingerprint_of(&key.public(), Some(&[8; 32])));
        let fresh = p.fresh(&w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        let envelope = DeviceEnvelope { enc: [1; 32], ciphertext: [2; 64], tag: [3; 16] };
        let mut yes = yes.unwrap();
        yes.writes.push(attach_device(&w.ctx(), p.id, r.device, &envelope));
        done(&w, yes).await;
        assert_eq!(device_envelope(&w.store, p.id, r.device).await, Ok(Some(envelope)), "in the approval's commit");
        let gone = device::revoke(&w.ctx(), &w.store, &mut w.draws(), p.id, r.device).await;
        attempt(&w, gone).await.unwrap();
        assert_eq!(device_envelope(&w.store, p.id, r.device).await, Ok(None), "revoking deletes it");
        let rows = w.store.find_by::<Envelope>("user", p.id.store()).await.unwrap();
        assert!(rows.iter().all(|e| !e.row.kid.starts_with("device:")));
        assert_eq!(device_envelope(&w.store, UserId([0; 16]), r.device).await, Ok(None));
    });
}
