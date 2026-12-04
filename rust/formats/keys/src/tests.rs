#![allow(clippy::unwrap_used)]

use super::*;
use auth_chad_core::encoding::{b64, unb64};
use proptest::prelude::*;

// RFC 7638, section 3.1.
const RFC7638_N: &str = "0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw";

// RFC 7515, appendix A.2.
const RFC7515_N: &str = "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ";
const RFC7515_INPUT: &str = "eyJhbGciOiJSUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
const RFC7515_SIG: &str = "cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw";

#[derive(Default)]
struct Count(u8);

impl auth_chad_core::Draws for Count {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        self.0 = self.0.wrapping_add(1);
        out.fill(self.0);
    }
}

fn rsa(n: &str) -> PublicKey {
    PublicKey::rs256(&unb64(n).unwrap(), &[1, 0, 1]).unwrap()
}

#[test]
fn rfc_thumbprints() {
    assert_eq!(b64(&rsa(RFC7638_N).thumbprint()), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs");
    let seed = *b"\x9d\x61\xb1\x9d\xef\xfd\x5a\x60\xba\x84\x4a\xf4\x92\xec\x2c\xc4\x44\x49\xc5\x69\x7b\x32\x69\x19\x70\x3b\xac\x03\x1c\xae\x7f\x60";
    let key = SigningKey::ed25519(&seed).public();
    assert_eq!(b64(&key.thumbprint()), "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k");
}

#[test]
fn rs256_signature_of_rfc7515() {
    let (key, sig) = (rsa(RFC7515_N), unb64(RFC7515_SIG).unwrap());
    assert_eq!(key.verify(RFC7515_INPUT.as_bytes(), &sig), Ok(()));
    assert_eq!(key.verify_der(RFC7515_INPUT.as_bytes(), &sig), Ok(()));
    assert!(key.verify(b"other", &sig).is_err());
    assert!(rsa(RFC7638_N).verify(RFC7515_INPUT.as_bytes(), &sig).is_err());
    for i in 0..sig.len() {
        let mut bad = sig.clone();
        *bad.get_mut(i).unwrap() ^= 1;
        assert!(key.verify(RFC7515_INPUT.as_bytes(), &bad).is_err(), "byte {i}");
    }
    assert!(key.verify(RFC7515_INPUT.as_bytes(), sig.get(1..).unwrap()).is_err());
}

#[test]
fn es256_signature_of_rfc7515() {
    let x = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU";
    let y = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0";
    let key: Jwk = serde_json::from_str(&std::format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"{y}"}}"#)).unwrap();
    let input = "eyJhbGciOiJFUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";
    let sig = unb64("DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q").unwrap();
    assert_eq!(key.key().unwrap().verify(input.as_bytes(), &sig), Ok(()));
}

#[test]
fn weak_keys_are_refused() {
    let n = unb64(RFC7638_N).unwrap();
    for e in [&[3][..], &[1], &[1, 0, 2], &[0; 20], &[1, 0, 0, 0, 0, 0, 0, 0, 1]] {
        assert!(PublicKey::rs256(&n, e).is_err(), "{e:?}");
    }
    assert!(PublicKey::rs256(n.get(..128).unwrap(), &[1, 0, 1]).is_err(), "1024 bits");
    let mut padded = std::vec![0];
    padded.extend_from_slice(&n);
    assert!(PublicKey::rs256(&padded, &[1, 0, 1]).is_err(), "leading zero");
    assert!(PublicKey::rs256(&std::vec![0xff; 513], &[1, 0, 1]).is_err(), "too long");
    assert!(PublicKey::ed25519(&[0; 32]).is_err() && PublicKey::es256(&[0; 32], &[0; 32]).is_err());
}

#[test]
fn jwks_are_strict() {
    let good = SigningKey::es256(&[7; 32]).unwrap().public().jwk();
    assert!(good.key().is_ok());
    let edit = |f: &dyn Fn(&mut serde_json::Value)| {
        let mut v = serde_json::to_value(&good).unwrap();
        f(&mut v);
        serde_json::from_value::<Jwk>(v).ok().and_then(|j| j.key().ok())
    };
    assert!(edit(&|_| ()).is_some());
    assert!(edit(&|v| v["alg"] = "ES256".into()).is_some());
    for (name, value) in
        [("d", "AA"), ("k", "AA"), ("alg", "RS256"), ("alg", "none"), ("use", "enc"), ("crv", "P-384"), ("kty", "oct")]
    {
        assert!(edit(&|v| v[name] = value.into()).is_none(), "{name} {value}");
    }
    assert!(edit(&|v| v["y"] = v["x"].clone()).is_none(), "not on the curve");
}

#[test]
fn a_key_never_accepts_another_algorithm() {
    let (ec, ed) = (SigningKey::es256(&[7; 32]).unwrap(), SigningKey::ed25519(&[7; 32]));
    assert!(ec.public().verify(b"m", &ed.sign(b"m").unwrap()).is_err());
    assert!(ed.public().verify(b"m", &ec.sign(b"m").unwrap()).is_err());
    assert!(ec.public().verify_der(b"m", &ec.sign(b"m").unwrap()).is_err());
    assert!(ec.public().verify(b"m", &ec.sign_der(b"m").unwrap()).is_err());
}

proptest! {
    #[test]
    fn signatures_round_trip(seed in any::<[u8; 32]>(), message in proptest::collection::vec(any::<u8>(), 0..64)) {
        let ed = SigningKey::ed25519(&seed);
        prop_assert!(ed.public().verify(&message, &ed.sign(&message).unwrap()).is_ok());
        prop_assert_eq!(ed.public().jwk().key(), Ok(ed.public()));
        if let Ok(ec) = SigningKey::es256(&seed) {
            prop_assert!(ec.public().verify(&message, &ec.sign(&message).unwrap()).is_ok());
            prop_assert!(ec.public().verify_der(&message, &ec.sign_der(&message).unwrap()).is_ok());
            prop_assert_eq!(ec.public().jwk().key(), Ok(ec.public()));
            prop_assert_eq!(&*ec.seed().unwrap(), &seed);
        }
    }
}

#[test]
fn ml_dsa_65_signs_hedged_and_refuses_changes() {
    use crate::{MLDSA65_PUBLIC_LEN, MLDSA65_SIGNATURE_LEN, MlDsa65Key, MlDsa65Signer};

    let signer = MlDsa65Signer::from_seed(&[7; 32]);
    let public = signer.public().to_bytes();
    assert_eq!(public.len(), MLDSA65_PUBLIC_LEN);
    assert_eq!(MlDsa65Signer::from_seed(&[7; 32]).public().to_bytes(), public, "the seed fixes the key");
    let key = MlDsa65Key::from_bytes(&public).unwrap();
    let mut draws = Count::default();
    let (a, b) = (signer.sign(b"m", &mut draws).unwrap(), signer.sign(b"m", &mut draws).unwrap());
    assert_eq!(a.len(), MLDSA65_SIGNATURE_LEN);
    assert_ne!(a, b, "hedged");
    key.verify(b"m", &a).unwrap();
    key.verify(b"m", &b).unwrap();
    key.verify(b"m", &signer.sign_deterministic(b"m").unwrap()).unwrap();
    assert_eq!(key.verify(b"n", &a), Err(KeyError::Signature));
    let mut changed = a.clone();
    changed[100] ^= 1;
    assert_eq!(key.verify(b"m", &changed), Err(KeyError::Signature));
    assert_eq!(key.verify(b"m", &a[..a.len() - 1]), Err(KeyError::Signature));
    assert_eq!(MlDsa65Key::from_bytes(&public[1..]).err(), Some(KeyError::Key));
    let other = MlDsa65Signer::from_seed(&[8; 32]).public();
    assert_eq!(other.verify(b"m", &a), Err(KeyError::Signature));
}

#[test]
fn ml_dsa_44_device_keys() {
    use crate::{MLDSA44_PUBLIC_LEN, MLDSA44_SIGNATURE_LEN};

    let signer = SigningKey::mldsa44(&[7; 32]);
    assert_eq!(signer.algorithm(), Algorithm::MlDsa44);
    assert_eq!((signer.algorithm().jose(), signer.algorithm().cose()), ("ML-DSA-44", None));
    assert!(signer.algorithm().device_only() && !Algorithm::Ed25519.device_only());
    assert_eq!(&*signer.seed().unwrap(), &[7; 32]);
    let key = signer.public();
    assert_eq!(key, SigningKey::mldsa44(&[7; 32]).public(), "the seed fixes the key");
    assert_ne!(key, SigningKey::mldsa44(&[8; 32]).public());
    let jwk = key.jwk();
    let public = unb64(jwk.public.as_deref().unwrap()).unwrap();
    assert_eq!((jwk.kty.as_str(), jwk.alg.as_deref(), public.len()), ("AKP", Some("ML-DSA-44"), MLDSA44_PUBLIC_LEN));
    let text = thumbprint_text(&key);
    assert_eq!(text, std::format!(r#"{{"alg":"ML-DSA-44","kty":"AKP","pub":"{}"}}"#, b64(&public)));
    assert_eq!(serde_json::from_str::<Jwk>(&text).unwrap(), jwk);
    assert_eq!(key.thumbprint(), auth_chad_core::crypto::sha256(text.as_bytes()));
    assert_eq!(jwk.device_key(), Ok(key.clone()));
    assert_eq!(jwk.key(), Err(KeyError::Key), "only where device keys are allowed");
    assert_eq!(from_canonical(&canonical(&key)), Ok(key.clone()));

    let mut draws = Count::default();
    let (a, b) = (signer.sign_with(b"m", &mut draws).unwrap(), signer.sign_with(b"m", &mut draws).unwrap());
    assert_eq!(a.len(), MLDSA44_SIGNATURE_LEN);
    assert_ne!(a, b, "hedged");
    assert_eq!((key.verify(b"m", &a), key.verify(b"m", &b)), (Ok(()), Ok(())));
    assert_eq!(signer.sign(b"m").unwrap(), signer.sign(b"m").unwrap(), "deterministic");
    assert_eq!(key.verify(b"m", &signer.sign(b"m").unwrap()), Ok(()));
    assert_eq!(key.verify_der(b"m", &signer.sign_der(b"m").unwrap()), Ok(()));
    assert_eq!(key.verify(b"n", &a), Err(KeyError::Signature));
    assert_eq!(SigningKey::mldsa44(&[8; 32]).public().verify(b"m", &a), Err(KeyError::Signature));
    let ed = SigningKey::ed25519(&[7; 32]);
    assert_eq!(key.verify(b"m", &ed.sign(b"m").unwrap()), Err(KeyError::Signature));
    assert_eq!(ed.public().verify(b"m", &a), Err(KeyError::Signature));
    for len in [0, 64, MLDSA44_SIGNATURE_LEN - 1, MLDSA44_SIGNATURE_LEN + 1, MLDSA65_SIGNATURE_LEN] {
        let mut sig = a.clone();
        sig.resize(len, 0);
        assert_eq!(key.verify(b"m", &sig), Err(KeyError::Signature), "{len}");
    }
    for len in [0, 32, MLDSA44_PUBLIC_LEN - 1, MLDSA44_PUBLIC_LEN + 1, MLDSA65_PUBLIC_LEN] {
        let mut bytes = public.clone();
        bytes.resize(len, 0);
        assert_eq!(PublicKey::mldsa44(&bytes).err(), Some(KeyError::Key), "{len}");
    }
}

#[test]
fn ml_dsa_44_jwks_are_strict() {
    let key = SigningKey::mldsa44(&[7; 32]).public();
    let good = serde_json::to_value(key.jwk()).unwrap();
    let edits: [fn(&mut serde_json::Value); 9] = [
        |j| j["alg"] = "ML-DSA-65".into(),
        |j| j["alg"] = "EdDSA".into(),
        |j| drop(j.as_object_mut().unwrap().remove("alg")),
        |j| j["priv"] = "AA".into(),
        |j| j["crv"] = "Ed25519".into(),
        |j| j["x"] = "AA".into(),
        |j| j["use"] = "enc".into(),
        |j| j["pub"] = b64(&[1; 1311]).into(),
        |j| j["kty"] = "OKP".into(),
    ];
    for (i, edit) in edits.iter().enumerate() {
        let mut bad = good.clone();
        edit(&mut bad);
        let jwk: Jwk = serde_json::from_value(bad).unwrap();
        assert_eq!(jwk.device_key(), Err(KeyError::Key), "edit {i}");
    }
    let mut named = good;
    named["kid"] = "d1".into();
    named["use"] = "sig".into();
    assert_eq!(serde_json::from_value::<Jwk>(named).unwrap().device_key(), Ok(key));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]
    #[test]
    fn ml_dsa_44_signs_any_message(
        seed in any::<[u8; 32]>(),
        message in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let signer = SigningKey::mldsa44(&seed);
        let sig = signer.sign_with(&message, &mut Count::default()).unwrap();
        prop_assert!(signer.public().verify(&message, &sig).is_ok());
        prop_assert_eq!(SigningKey::mldsa44(&signer.seed().unwrap()).public(), signer.public());
        let mut changed = message;
        changed.push(0);
        prop_assert!(signer.public().verify(&changed, &sig).is_err());
    }
}
