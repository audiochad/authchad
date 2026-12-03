//! Vectors for clients in other languages, in `tests/vectors/client.json`: the recovery key's text, composite verifier
//! and signatures, and device fingerprints. `AUTH_CHAD_BLESS=1` writes the file again.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use auth_chad_core::UserId;
use auth_chad_core::encoding::{b64, unb64, unb64_array};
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
    b64(&signer.sign(&auth_chad_recovery::recovery_message(namespace, challenge, user)))
}

fn upgrade_signature(namespace: &str, key: &RecoveryKey, challenge: &[u8; 32], user: UserId) -> String {
    let signer = auth_chad_recovery::recovery_signer(namespace, key.as_bytes()).unwrap();
    b64(&signer.sign(&auth_chad_recovery::upgrade_message(namespace, challenge, user)))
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
    for f in file["fingerprints"].as_array().unwrap() {
        let got = fingerprint(f["public_key"].as_str().unwrap(), f["enc_key"].as_str());
        assert_eq!(got, f["fingerprint"].as_str().unwrap());
    }
}
