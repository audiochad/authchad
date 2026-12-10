#![allow(clippy::unwrap_used)]

use auth_chad_core::rows::DeviceKind;
use auth_chad_core::{Code, Limits, Subject, Tenant};
use auth_chad_device::{self as device, Poll, Request};
use auth_chad_flow_tests::*;
use auth_chad_keys::SigningKey;
use auth_chad_session as session;

const ASK: Request<'static> = Request { name: "laptop", scope: "user", data: "{}", enc_key: None };
const TOKEN_URL: &str = "https://api.example.com/oauth/token";

fn keys() -> [SigningKey; 3] {
    [SigningKey::ed25519(&[40; 32]), SigningKey::es256(&[41; 32]).unwrap(), SigningKey::mldsa44(&[42; 32])]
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
fn the_whole_way_with_every_key_type() {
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
        let [key, ..] = keys();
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
fn a_rename_keeps_the_key_and_follows_the_name_rules() {
    use auth_chad_core::row::Field;
    use auth_chad_core::rows::Device;
    use auth_chad_core::{Reader, Store};
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let [key, ..] = keys();
        let r = requested(&w, &key).await;
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        let fresh = p.fresh(&w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        attempt(&w, yes).await.unwrap();
        let w = &w;
        let rename = |name: &str| {
            let name = name.to_owned();
            async move { device::rename(&w.ctx(), &w.store, &mut w.draws(), p.id, r.device, &name).await }
        };
        let long = "a".repeat(65);
        for bad in ["", "   ", "bad\nname", "tab\tname"].into_iter().chain(INVISIBLE) {
            assert_eq!(code(rename(bad).await), Some(Code::InvalidRequest), "{bad:?}");
        }
        assert_eq!(code(rename(&long).await), Some(Code::InvalidRequest), "65 characters");
        assert!(rename(&"é".repeat(64)).await.is_ok(), "64 characters");
        let before = w.store.get::<Device>(&[r.device.store()]).await.unwrap().unwrap().row;
        let stale = rename("work laptop").await.unwrap();
        let renamed = attempt(w, rename(" work laptop\n").await).await.unwrap();
        assert_eq!(renamed.name, "work laptop");
        assert!(w.store.commit(stale.writes).await.is_err(), "a rename needs the version it read");
        let after = w.store.get::<Device>(&[r.device.store()]).await.unwrap().unwrap().row;
        assert_eq!(after, Device { name: "work laptop".into(), ..before });
        assert!(actions(&w.store, p.id).await.iter().any(|a| a == "device_rename"));
        let other = w.ctx_in(Tenant([1; 16]));
        let elsewhere = device::rename(&other, &w.store, &mut w.draws(), p.id, r.device, "x").await;
        assert_eq!(code(elsewhere), Some(Code::NotFound));
        attempt(w, device::revoke(&w.ctx(), &w.store, &mut w.draws(), p.id, r.device).await).await.unwrap();
        assert_eq!(code(rename("gone").await), Some(Code::NotFound), "a revoked device keeps its name");
        let kept = w.store.get::<Device>(&[r.device.store()]).await.unwrap().unwrap().row;
        assert_eq!((kept.name.as_str(), kept.revoked), ("work laptop", true));
    });
}

#[test]
fn denied_expired_and_other_tenants() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let [key, ..] = keys();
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
        let [key, ..] = keys();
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
    let [key, ..] = keys();
    let proof = proof(&w, &key, None);
    let long = "x".repeat(65);
    for name in ["", "  ", "a\u{7}", long.as_str()].into_iter().chain(INVISIBLE) {
        let got = device::request(&w.ctx(), &mut w.draws(), &proof, Request { name, ..ASK });
        assert_eq!(code(got), Some(Code::InvalidRequest), "{name:?}");
    }
}

/// A bidirectional override, a zero-width space, a zero-width joiner, a byte order mark, a soft hyphen, a tag, a line
/// separator and a paragraph separator: format characters (Cf) and separators (Zl, Zp).
const INVISIBLE: [&str; 8] = [
    "lap\u{202E}pot",
    "lap\u{200B}top",
    "a\u{200D}b",
    "\u{FEFF}laptop",
    "lap\u{AD}top",
    "a\u{E0041}",
    "a\u{2028}b",
    "a\u{2029}b",
];

#[test]
fn a_requested_name_loses_the_spaces_around_it() {
    block_on(async {
        let w = World::default();
        let [key, ..] = keys();
        let ask = Request { name: "  my laptop \t", ..ASK };
        let r = done(&w, device::request(&w.ctx(), &mut w.draws(), &proof(&w, &key, None), ask).unwrap()).await;
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        assert_eq!(waiting.request().name, "my laptop");
        let ask = Request { name: "café ünïcode 名前", ..ASK };
        assert!(device::request(&w.ctx(), &mut w.draws(), &proof(&w, &key, None), ask).is_ok(), "letters stay");
    });
}

#[test]
fn an_encryption_key_is_in_the_fingerprint_and_revoking_deletes_the_envelope() {
    use auth_chad_core::row::Field;
    use auth_chad_core::rows::{DeviceSuite, Envelope};
    use auth_chad_core::{Reader, UserId};
    use auth_chad_e2ee::{DeviceEnvelope, attach_device, device_envelope};
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let key = SigningKey::ed25519(&[40; 32]);
        let xwing = [7; 1216];
        let ask = Request { enc_key: Some(device::EncKey { suite: DeviceSuite::XWing, key: &xwing }), ..ASK };
        let r = done(&w, device::request(&w.ctx(), &mut w.draws(), &proof(&w, &key, None), ask).unwrap()).await;
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        assert_eq!(waiting.request().enc_key.as_deref(), Some(&xwing[..]));
        assert_eq!((waiting.enc_suite(), waiting.again()), (Some(DeviceSuite::XWing), false));
        assert_eq!(waiting.fingerprint(), device::fingerprint_of(&key.public(), Some(&xwing)));
        assert_ne!(waiting.fingerprint(), device::fingerprint(&key.public()), "the person compares both keys");
        let mut other = xwing;
        other[1215] = 8;
        assert_ne!(waiting.fingerprint(), device::fingerprint_of(&key.public(), Some(&other)), "all of the key");
        let fresh = p.fresh(&w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        let suite = DeviceSuite::XWing;
        let envelope = DeviceEnvelope { suite, enc: vec![1; 1120], ciphertext: [2; 64], tag: [3; 16] };
        let mut yes = yes.unwrap();
        yes.writes.push(attach_device(&w.ctx(), p.id, r.device, &envelope));
        done(&w, yes).await;
        let stored = device_envelope(&w.store, p.id, r.device).await;
        assert_eq!(stored, Ok(Some(envelope)), "in the approval's commit");
        let gone = device::revoke(&w.ctx(), &w.store, &mut w.draws(), p.id, r.device).await;
        attempt(&w, gone).await.unwrap();
        assert_eq!(device_envelope(&w.store, p.id, r.device).await, Ok(None), "revoking deletes it");
        let rows = w.store.find_by::<Envelope>("user", p.id.store()).await.unwrap();
        assert!(rows.iter().all(|e| !e.row.kid.starts_with("device:")));
        assert_eq!(device_envelope(&w.store, UserId([0; 16]), r.device).await, Ok(None));
    });
}

#[test]
fn an_encryption_key_has_the_length_of_its_suite_and_x25519_ends_at_its_date() {
    use auth_chad_core::UnixTime;
    use auth_chad_core::policy::Policy;
    use auth_chad_core::rows::DeviceSuite;
    let mut w = World::default();
    let key = SigningKey::ed25519(&[41; 32]);
    let proof = proof(&w, &key, None);
    let ask = |suite, key| Request { enc_key: Some(device::EncKey { suite, key }), ..ASK };
    let wrong = [(DeviceSuite::XWing, &[7; 32][..]), (DeviceSuite::X25519, &[7; 1216][..]), (DeviceSuite::X25519, &[])];
    for (suite, bytes) in wrong {
        let got = device::request(&w.ctx(), &mut w.draws(), &proof, ask(suite, bytes));
        assert_eq!(code(got), Some(Code::InvalidRequest), "{suite:?} {}", bytes.len());
    }
    assert!(device::request(&w.ctx(), &mut w.draws(), &proof, ask(DeviceSuite::X25519, &[7; 32])).is_ok());
    let lax = w.config.policy.clone();
    w.config.policy = Policy { x25519_requests_until: Some(w.ctx().now), ..lax.clone() };
    let late = device::request(&w.ctx(), &mut w.draws(), &proof, ask(DeviceSuite::X25519, &[7; 32]));
    assert_eq!(code(late), Some(Code::InvalidRequest), "after the end date");
    assert!(device::request(&w.ctx(), &mut w.draws(), &proof, ask(DeviceSuite::XWing, &[7; 1216])).is_ok());
    w.config.policy = Policy { x25519_requests_until: Some(UnixTime(w.ctx().now.0 + 1)), ..lax };
    assert!(device::request(&w.ctx(), &mut w.draws(), &proof, ask(DeviceSuite::X25519, &[7; 32])).is_ok());
}

#[test]
fn a_device_is_approved_again_with_a_new_key_and_its_envelope_is_replaced() {
    use auth_chad_core::Reader;
    use auth_chad_core::row::Field;
    use auth_chad_core::rows::{Device, DeviceSuite};
    use auth_chad_e2ee::{DeviceEnvelope, attach_device, device_envelope, store_device};
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let key = SigningKey::ed25519(&[42; 32]);
        let old = Request { enc_key: Some(device::EncKey { suite: DeviceSuite::X25519, key: &[7; 32] }), ..ASK };
        let r = done(&w, device::request(&w.ctx(), &mut w.draws(), &proof(&w, &key, None), old).unwrap()).await;
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        let fresh = p.fresh(&w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        let mut yes = yes.unwrap();
        let first = DeviceEnvelope { suite: DeviceSuite::X25519, enc: vec![1; 32], ciphertext: [2; 64], tag: [3; 16] };
        yes.writes.push(attach_device(&w.ctx(), p.id, r.device, &first));
        done(&w, yes).await;
        let created = w.store.get::<Device>(&[r.device.store()]).await.unwrap().unwrap().row.created;

        let new = Request { enc_key: Some(device::EncKey { suite: DeviceSuite::XWing, key: &[9; 1216] }), ..ASK };
        let w = &w;
        let again = |key: &SigningKey, ask: Request<'static>, id| {
            let proof = proof(w, key, None);
            async move { device::request_again(&w.ctx(), &w.store, &mut w.draws(), &proof, ask, id).await }
        };
        let other = SigningKey::ed25519(&[43; 32]);
        assert_eq!(code(again(&other, new, r.device).await), Some(Code::InvalidRequest), "only the device's key");
        assert_eq!(code(again(&key, ASK, r.device).await), Some(Code::InvalidRequest), "a new key is the point");
        let unknown = auth_chad_core::DeviceId([9; 16]);
        assert_eq!(code(again(&key, new, unknown).await), Some(Code::InvalidRequest));
        let wider = Request { scope: "user admin", ..new };
        assert_eq!(code(again(&key, wider, r.device).await), Some(Code::InvalidScope), "a key move keeps the scope");

        let renamed = Request { name: "other", data: "{\"admin\":true}", ..new };
        let asked = done(w, again(&key, renamed, r.device).await.unwrap()).await;
        assert_eq!(asked.device, r.device, "the same device");
        let waiting = device::find(&w.ctx(), &w.store, &asked.user_code).await.unwrap();
        assert!(waiting.again());
        assert_eq!(waiting.enc_suite(), Some(DeviceSuite::XWing));
        let shown = waiting.request();
        assert_eq!((shown.name.as_str(), shown.scope.as_str(), shown.data.as_str()), ("laptop", "user", "{}"));
        let stranger = Person::join(w, 2, "john").await;
        let fresh = stranger.fresh(w).await;
        let theirs = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        assert_eq!(code(theirs), Some(Code::Forbidden), "only the device's own user");
        let fresh = p.fresh(w).await;
        let machine = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::Machine).await;
        assert_eq!(code(machine), Some(Code::Forbidden));
        let fresh = p.fresh(w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        let mut yes = yes.unwrap();
        let next = DeviceEnvelope { suite: DeviceSuite::XWing, enc: vec![4; 1120], ciphertext: [5; 64], tag: [6; 16] };
        yes.writes.push(store_device(&w.ctx(), &w.store, p.id, r.device, &next).await.unwrap());
        done(w, yes).await;
        assert_eq!(device_envelope(&w.store, p.id, r.device).await, Ok(Some(next)), "the old envelope is gone");
        let device = w.store.get::<Device>(&[r.device.store()]).await.unwrap().unwrap().row;
        assert_eq!((device.created, device.revoked), (created, false));
        assert_eq!((device.name.as_str(), device.scope.as_str(), device.data.as_str()), ("laptop", "user", "{}"));
        let got = device::poll(&w.ctx(), &w.store, &mut w.draws(), &asked.device_code, &proof(w, &key, None)).await;
        assert!(matches!(attempt(w, got).await.unwrap(), Poll::Issued(i) if i.device == r.device));
    });
}

#[test]
fn an_approval_again_keeps_a_stored_name_from_before_the_rules() {
    use auth_chad_core::row::Field;
    use auth_chad_core::rows::{Device, DeviceSuite};
    use auth_chad_core::{Reader, Store};
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let key = SigningKey::ed25519(&[45; 32]);
        let r = done(&w, device::request(&w.ctx(), &mut w.draws(), &proof(&w, &key, None), ASK).unwrap()).await;
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        let fresh = p.fresh(&w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        done(&w, yes.unwrap()).await;
        let stored = w.store.get::<Device>(&[r.device.store()]).await.unwrap().unwrap();
        let old = Device { name: "old\u{200B}name".into(), ..stored.row.clone() };
        w.store.commit(vec![stored.replace(old)]).await.unwrap();
        let new = Request { enc_key: Some(device::EncKey { suite: DeviceSuite::XWing, key: &[9; 1216] }), ..ASK };
        let proof = proof(&w, &key, None);
        let asked = device::request_again(&w.ctx(), &w.store, &mut w.draws(), &proof, new, r.device).await;
        let asked = done(&w, asked.unwrap()).await;
        let waiting = device::find(&w.ctx(), &w.store, &asked.user_code).await.unwrap();
        assert_eq!(waiting.request().name, "old\u{200B}name", "the rules check new names only");
    });
}

#[test]
fn a_revocation_while_asking_again_wins() {
    use auth_chad_core::Store;
    use auth_chad_core::rows::DeviceSuite;
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let key = SigningKey::ed25519(&[44; 32]);
        let r = done(&w, device::request(&w.ctx(), &mut w.draws(), &proof(&w, &key, None), ASK).unwrap()).await;
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        let fresh = p.fresh(&w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        done(&w, yes.unwrap()).await;
        let new = Request { enc_key: Some(device::EncKey { suite: DeviceSuite::XWing, key: &[9; 1216] }), ..ASK };
        let proof = proof(&w, &key, None);
        let asked = device::request_again(&w.ctx(), &w.store, &mut w.draws(), &proof, new, r.device).await.unwrap();
        let gone = device::revoke(&w.ctx(), &w.store, &mut w.draws(), p.id, r.device).await;
        attempt(&w, gone).await.unwrap();
        assert!(w.store.commit(asked.writes).await.is_err(), "the request read the device before it was revoked");
    });
}

#[test]
fn ml_dsa_44_device_keys_renew_and_nothing_else_takes_them() {
    block_on(async {
        let w = World::default();
        let p = Person::join(&w, 1, "jane").await;
        let [.., key] = keys();
        let r = requested(&w, &key).await;
        let waiting = device::find(&w.ctx(), &w.store, &r.user_code).await.unwrap();
        assert_eq!(waiting.request().public_key, auth_chad_keys::canonical(&key.public()));
        assert!(waiting.request().public_key.starts_with(r#"{"alg":"ML-DSA-44","kty":"AKP","pub":""#));
        let fresh = p.fresh(&w).await;
        let yes = device::approve(&w.ctx(), &w.store, &mut w.draws(), fresh, &waiting, DeviceKind::User).await;
        attempt(&w, yes).await.unwrap();
        let sub = r.device.to_string();
        let text = auth_chad_dpop::assertion(&key, w.ctx().now, &mut w.draws(), &sub, TOKEN_URL).unwrap();
        let checked = proof(&w, &key, None);
        let got = device::assertion_grant(&w.ctx(), &w.store, &mut w.draws(), &text, &checked, TOKEN_URL).await;
        let issued = attempt(&w, got).await.unwrap();
        let checked = proof(&w, &key, Some(&issued.access_token));
        let who = session::authenticate_key(&w.ctx(), &w.store, &issued.access_token, &checked).await.unwrap();
        assert_eq!((who.user(), who.device()), (Ok(p.id), Some(r.device)));

        let checked = proof(&w, &key, None);
        assert_eq!(code(session::Bind::key(&checked, true)), Some(Code::DpopProof), "a native session");
        assert_eq!(code(session::Bind::key(&checked, false)), Some(Code::DpopProof), "a browser session");
        let ed = SigningKey::ed25519(&[43; 32]);
        assert!(session::Bind::key(&proof(&w, &ed, None), false).is_ok());
        let bind = session::Bind::Key { jkt: key.public().thumbprint(), native: true };
        let opened = p.login(&w, &p.soft, bind, 2).await.unwrap();
        let checked = proof(&w, &key, Some(&opened.token));
        let got = session::authenticate_key(&w.ctx(), &w.store, &opened.token, &checked).await;
        assert_eq!(code(got), Some(Code::Unauthenticated), "a session bound to it by mistake");
    });
}
