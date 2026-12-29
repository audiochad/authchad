//! Vectors for clients in other languages, in `tests/vectors/client.json`: the recovery key's text, composite verifier
//! and signatures, device fingerprints, an Ed25519 and an ML-DSA-44 device key with `DPoP` proofs and an assertion, and the
//! actions of keys and consents.
//! `AUTH_CHAD_BLESS=1` writes the file again.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use auth_chad_core::encoding::{b64, unb64, unb64_array};
use auth_chad_core::{UnixTime, UserId};
use auth_chad_dpop::Target;
use auth_chad_e2ee::RecoveryKey;
use auth_chad_keys::{SigningKey, canonical};
use serde_json::{Value, json};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/client.json");

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(u8::try_from(i % 256).unwrap()))
}

fn verifier(namespace: &str, key: &RecoveryKey) -> String {
    let signer = auth_chad_recovery::recovery_signer(namespace, key.as_bytes()).unwrap();
    signer.public().jwk().x.unwrap()
}

fn signature(namespace: &str, key: &RecoveryKey, challenge: &[u8; 32], user: UserId) -> String {
    let signer = auth_chad_recovery::recovery_signer(namespace, key.as_bytes()).unwrap();
    b64(&signer.sign(&auth_chad_recovery::recovery_message(namespace, challenge, user)).unwrap())
}

fn upgrade_signature(namespace: &str, key: &RecoveryKey, challenge: &[u8; 32], user: UserId) -> String {
    let signer = auth_chad_recovery::recovery_signer(namespace, key.as_bytes()).unwrap();
    b64(&signer.sign(&auth_chad_recovery::upgrade_message(namespace, challenge, user)).unwrap())
}

fn verifier_mldsa(namespace: &str, key: &RecoveryKey) -> String {
    b64(&auth_chad_recovery::recovery_mldsa_signer(namespace, key.as_bytes()).unwrap().public().to_bytes())
}

/// ML-DSA-65 over the recovery proof, deterministic so that every client can compare. Clients sign hedged.
fn signature_mldsa(namespace: &str, key: &RecoveryKey, challenge: &[u8; 32], user: UserId) -> String {
    let signer = auth_chad_recovery::recovery_mldsa_signer(namespace, key.as_bytes()).unwrap();
    b64(&signer.sign_deterministic(&auth_chad_recovery::recovery_message(namespace, challenge, user)).unwrap())
}

fn fingerprint(key: &str, enc: Option<&str>) -> String {
    let enc = enc.map(|e| unb64(e).unwrap());
    auth_chad_device::fingerprint_of(&auth_chad_keys::from_canonical(key).unwrap(), enc.as_deref())
}

const NOW: UnixTime = UnixTime(1_795_464_840);
const DEVICE_PATH: &str = "/oauth/device_authorization";

/// An ML-DSA-44 device key from a fixed seed: its canonical JWK, thumbprint and fingerprint, a `DPoP` proof of a device
/// request and an assertion (RFC 7523), both signed hedged with fixed draws.
fn mldsa44_device() -> Value {
    let w = auth_chad_testing::World::default();
    let seed: [u8; 32] = seq(0x03);
    let key = SigningKey::mldsa44(&seed);
    let public_key = canonical(&key.public());
    let nonce = auth_chad_dpop::nonce(&w.keys, NOW).unwrap();
    let target = Target { method: "POST", path: DEVICE_PATH, token: None };
    let mut draws = auth_chad_testing::SeqDraws::default();
    let issuer = auth_chad_testing::ISSUER;
    let proof = auth_chad_dpop::prove(&key, NOW, &mut draws, issuer, target, Some(&nonce)).unwrap();
    let audience = format!("{issuer}/oauth/token");
    let subject = "AQIDBAUGBwgJCgsMDQ4PEA";
    let assertion = auth_chad_dpop::assertion(&key, NOW, &mut draws, subject, &audience).unwrap();
    json!({
        "seed": b64(&seed),
        "public_key": public_key,
        "thumbprint": b64(&key.public().thumbprint()),
        "fingerprint": fingerprint(&public_key, None),
        "issuer": issuer,
        "now": NOW.0,
        "dpop": { "method": "POST", "path": DEVICE_PATH, "nonce": nonce, "proof": proof },
        "assertion": { "subject": subject, "audience": audience, "text": assertion },
    })
}

/// An Ed25519 device key from a fixed seed, as [`mldsa44_device`], and a proof of a request with a token (`ath`). The
/// signatures are deterministic.
fn ed25519_device() -> Value {
    let w = auth_chad_testing::World::default();
    let seed: [u8; 32] = seq(0x02);
    let key = SigningKey::ed25519(&seed);
    let public_key = canonical(&key.public());
    let nonce = auth_chad_dpop::nonce(&w.keys, NOW).unwrap();
    let mut draws = auth_chad_testing::SeqDraws::default();
    let issuer = auth_chad_testing::ISSUER;
    let mut proof = |method: &str, path: &str, token: Option<&str>| {
        let target = Target { method, path, token };
        let text = auth_chad_dpop::prove(&key, NOW, &mut draws, issuer, target, Some(&nonce)).unwrap();
        json!({ "method": method, "path": path, "token": token, "nonce": nonce, "proof": text })
    };
    let dpop = [proof("POST", DEVICE_PATH, None), proof("GET", "/api/jobs", Some("an-example-token"))];
    let audience = format!("{issuer}/oauth/token");
    let subject = "AQIDBAUGBwgJCgsMDQ4PEA";
    let assertion = auth_chad_dpop::assertion(&key, NOW, &mut draws, subject, &audience).unwrap();
    json!({
        "seed": b64(&seed),
        "public_key": public_key,
        "thumbprint": b64(&key.public().thumbprint()),
        "fingerprint": fingerprint(&public_key, None),
        "issuer": issuer,
        "now": NOW.0,
        "dpop": dpop,
        "assertion": { "subject": subject, "audience": audience, "text": assertion },
    })
}

fn check_ed25519(v: &Value) {
    let w = auth_chad_testing::World::default();
    let mut ctx = w.ctx();
    ctx.now = UnixTime(v["now"].as_u64().unwrap());
    let key = auth_chad_keys::from_canonical(v["public_key"].as_str().unwrap()).unwrap();
    for d in v["dpop"].as_array().unwrap() {
        let (method, path) = (d["method"].as_str().unwrap(), d["path"].as_str().unwrap());
        let target = Target { method, path, token: d["token"].as_str() };
        let once = auth_chad_dpop::verify(&ctx, d["proof"].as_str().unwrap(), target).unwrap();
        let checked = auth_chad_testing::block_on(once.first_use(&w.store)).unwrap();
        assert_eq!((checked.key, b64(&checked.jkt)), (key.clone(), v["thumbprint"].as_str().unwrap().to_owned()));
    }
    let a = &v["assertion"];
    let (sub, aud) = (a["subject"].as_str().unwrap(), a["audience"].as_str().unwrap());
    let once = auth_chad_dpop::verify_assertion(&ctx, a["text"].as_str().unwrap(), &key, sub, aud).unwrap();
    auth_chad_testing::block_on(once.first_use(&w.store)).unwrap();
}

/// The vector verifies as a server checks it: the key from the proof, the stored key, the signatures.
fn check_mldsa44(v: &Value) {
    let w = auth_chad_testing::World::default();
    let mut ctx = w.ctx();
    ctx.now = UnixTime(v["now"].as_u64().unwrap());
    let seed = unb64_array(v["seed"].as_str().unwrap()).unwrap();
    let key = SigningKey::mldsa44(&seed).public();
    let stored = auth_chad_keys::from_canonical(v["public_key"].as_str().unwrap()).unwrap();
    assert_eq!(stored, key);
    assert!(auth_chad_keys::Jwk::key(&key.jwk()).is_err(), "not a key for any other use");
    assert_eq!(b64(&key.thumbprint()), v["thumbprint"].as_str().unwrap());
    let d = &v["dpop"];
    let target = Target { method: d["method"].as_str().unwrap(), path: d["path"].as_str().unwrap(), token: None };
    let proof = d["proof"].as_str().unwrap();
    assert!(proof.len() <= auth_chad_dpop::MAX_PROOF);
    let once = auth_chad_dpop::verify(&ctx, proof, target).unwrap();
    let checked = auth_chad_testing::block_on(once.first_use(&w.store)).unwrap();
    assert_eq!((checked.key, b64(&checked.jkt)), (key.clone(), v["thumbprint"].as_str().unwrap().to_owned()));
    let a = &v["assertion"];
    let (sub, aud) = (a["subject"].as_str().unwrap(), a["audience"].as_str().unwrap());
    let once = auth_chad_dpop::verify_assertion(&ctx, a["text"].as_str().unwrap(), &key, sub, aud).unwrap();
    auth_chad_testing::block_on(once.first_use(&w.store)).unwrap();
    let other = SigningKey::mldsa44(&seq(0x04)).public();
    assert!(auth_chad_dpop::verify_assertion(&ctx, a["text"].as_str().unwrap(), &other, sub, aud).is_err());
}

/// The actions of an API key and of consents (spec 04), with the cases where a careless client differs: whitespace that
/// is not ASCII, and scopes above U+FFFF, whose UTF-16 order is not their UTF-8 order.
fn actions() -> Value {
    use auth_chad_core::proof::{
        api_key_action, consent_action, device_consent_action, machine_action, owner_key_action, renew_key_action,
        rotate_key_action, tenant_key_action,
    };
    let key = |name: &str, scopes: &[&str], lifetime| json!({ "name": name, "scopes": scopes, "lifetime": lifetime, "action": api_key_action(name, scopes, lifetime) });
    let tenant = auth_chad_core::Tenant(seq(0x10));
    let of_tenant = |name: &str, scopes: &[&str], lifetime| json!({ "tenant": tenant, "name": name, "scopes": scopes, "lifetime": lifetime, "action": tenant_key_action(tenant, name, scopes, lifetime) });
    let owner = auth_chad_core::OwnerId::parse("acct_1").unwrap();
    let of_owner = |label: &str, name: &str, scopes: &[&str], lifetime| json!({ "owner": owner, "label": label, "name": name, "scopes": scopes, "lifetime": lifetime, "action": owner_key_action(owner, label, name, scopes, lifetime) });
    let id = auth_chad_core::KeyId(seq(0x30));
    let rotation = |s| json!({ "id": id, "overlap": s, "action": rotate_key_action(id, s) });
    let device = |code: &str, scopes: &[&str]| json!({ "user_code": code, "scopes": scopes, "action": device_consent_action(code, scopes) });
    let machine = |code: &str, print: &str| json!({ "user_code": code, "fingerprint": print, "action": machine_action(code, print) });
    json!({
        "machine": [
            machine("BCDFGHJK", "0011-2233-4455-6677-8899"),
            machine("\tbcdf-ghjk\r\n", "0011-2233-4455-6677-8899"),
            machine("BCDFGHJK", "0011-2233-4455-6677-889A"),
            machine("BCDF\u{a0}GHJK", "0011-2233-4455-6677-8899"),
        ],
        "api_key": [
            key(" deploy ", &["write", "read", "read"], 86400),
            key("\t\u{feff}deploy\u{a0}\r\n", &["read"], 172_800),
            key("deploy", &["\u{1f600}", "\u{ff61}", "a"], 604_800),
        ],
        "tenant_key": [
            of_tenant(" deploy ", &["write", "read", "read"], 86400),
            of_tenant("d\u{e9}ploy", &["\u{1f600}", "\u{ff61}"], 31_622_400),
        ],
        "owner_key": [
            of_owner("live", " deploy ", &["write", "read", "read"], 86400),
            of_owner("test", "d\u{e9}ploy", &["\u{1f600}", "\u{ff61}"], 31_622_400),
        ],
        "rotate_key": [rotation(0), rotation(86400)],
        "renew_key": [{ "id": id, "lifetime": 86400, "action": renew_key_action(id, 86400) }],
        "consent": [{ "request": "r1", "scopes": ["write", "read"], "action": consent_action("r1", &["write", "read"]) }],
        "device_consent": [
            device("BCDFGHJK", &["read", "write"]),
            device("\tbcdf-ghjk\r\n", &["write", "read"]),
            device("BCDF\u{a0}GHJK", &["read"]),
            device("BCDF\u{3000}GHJK", &["read"]),
        ],
    })
}

fn generated() -> Value {
    let namespace = "example/v1";
    let key = RecoveryKey::from_bytes(seq(0x20));
    let challenge: [u8; 32] = seq(0x40);
    let user = UserId(seq(0x60));
    let es256 = canonical(&SigningKey::es256(&seq(0x01)).unwrap().public());
    let ed25519 = canonical(&SigningKey::ed25519(&seq(0x02)).public());
    let enc = b64(&seq::<32>(0x70));
    let xwing = b64(&seq::<1216>(0x70));
    let print = |key: &str, enc: Option<&str>| {
        let suite = enc.map(|e| if unb64(e).unwrap().len() == 32 { "x25519" } else { "xwing" });
        json!({ "public_key": key, "enc_key": enc, "enc_suite": suite, "fingerprint": fingerprint(key, enc) })
    };
    json!({
        "recovery_key": {
            "namespace": namespace,
            "key": b64(key.as_bytes()),
            "text": key.display().as_str(),
            "verifier": verifier(namespace, &key),
            "challenge": b64(&challenge),
            "user": user.to_string(),
            "signature": signature(namespace, &key, &challenge, user),
            "verifier_mldsa": verifier_mldsa(namespace, &key),
            "signature_mldsa": signature_mldsa(namespace, &key, &challenge, user),
            "upgrade_signature": upgrade_signature(namespace, &key, &challenge, user),
        },
        "device_key_ed25519": ed25519_device(),
        "device_key_mldsa44": mldsa44_device(),
        "actions": actions(),
        "fingerprints": [print(&es256, None), print(&es256, Some(&enc)), print(&ed25519, None), print(&ed25519, Some(&enc)), print(&es256, Some(&xwing)), print(&ed25519, Some(&xwing))],
    })
}

#[test]
fn client_vectors() {
    let want = serde_json::to_string_pretty(&generated()).unwrap() + "\n";
    if std::env::var_os("AUTH_CHAD_BLESS").is_some() {
        std::fs::write(FILE, &want).unwrap();
    }
    let text = std::fs::read_to_string(FILE).unwrap_or_default();
    assert_eq!(text, want, "run with AUTH_CHAD_BLESS=1");

    let file: Value = serde_json::from_str(&text).unwrap();
    let r = &file["recovery_key"];
    let namespace = r["namespace"].as_str().unwrap();
    let key = RecoveryKey::parse(r["text"].as_str().unwrap()).unwrap();
    assert_eq!(b64(key.as_bytes()), r["key"].as_str().unwrap());
    assert_eq!(verifier(namespace, &key), r["verifier"].as_str().unwrap());
    let challenge = unb64_array(r["challenge"].as_str().unwrap()).unwrap();
    let user = UserId::parse(r["user"].as_str().unwrap()).unwrap();
    assert_eq!(signature(namespace, &key, &challenge, user), r["signature"].as_str().unwrap());
    let signer = auth_chad_recovery::recovery_signer(namespace, key.as_bytes()).unwrap();
    let message = auth_chad_recovery::recovery_message(namespace, &challenge, user);
    signer.public().verify(&message, &unb64(r["signature"].as_str().unwrap()).unwrap()).unwrap();
    let mldsa = auth_chad_keys::MlDsa65Key::from_bytes(&unb64(r["verifier_mldsa"].as_str().unwrap()).unwrap()).unwrap();
    let signature = unb64(r["signature_mldsa"].as_str().unwrap()).unwrap();
    assert_eq!(signature.len(), auth_chad_keys::MLDSA65_SIGNATURE_LEN);
    mldsa.verify(&message, &signature).unwrap();
    assert!(mldsa.verify(&auth_chad_recovery::upgrade_message(namespace, &challenge, user), &signature).is_err());
    let hedged = auth_chad_recovery::recovery_mldsa_signer(namespace, key.as_bytes())
        .unwrap()
        .sign(&message, &mut auth_chad_testing::SeqDraws::default())
        .unwrap();
    assert_ne!(b64(&hedged), r["signature_mldsa"].as_str().unwrap(), "hedged signatures differ");
    mldsa.verify(&message, &hedged).unwrap();
    assert_eq!(upgrade_signature(namespace, &key, &challenge, user), r["upgrade_signature"].as_str().unwrap());
    check_ed25519(&file["device_key_ed25519"]);
    check_mldsa44(&file["device_key_mldsa44"]);
    for f in file["fingerprints"].as_array().unwrap() {
        let got = fingerprint(f["public_key"].as_str().unwrap(), f["enc_key"].as_str());
        assert_eq!(got, f["fingerprint"].as_str().unwrap());
    }
}
