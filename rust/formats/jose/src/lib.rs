#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::UnixTime;
use auth_chad_core::encoding::{b64_into, unb64};
use auth_chad_keys::{Jwk, PublicKey, SigningKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const MAX_LEN: usize = 16 * 1024;
pub const SKEW_SECS: u64 = 60;

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum JoseError {
    #[error("malformed")]
    Malformed,
    #[error("unsupported header")]
    Header,
    #[error("bad signature")]
    Signature,
    #[error("claim mismatch")]
    Claims,
    #[error("outside the allowed time")]
    Time,
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Header {
    pub alg: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typ: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jwk: Option<Jwk>,
    /// Critical extensions: there are none that this code knows.
    #[serde(default, skip_serializing)]
    crit: Option<serde_json::Value>,
    #[serde(default, skip_serializing)]
    b64: Option<serde_json::Value>,
}

impl Header {
    pub fn new(key: &SigningKey, typ: &str) -> Self {
        Self { alg: key.algorithm().jose().into(), typ: Some(typ.into()), ..Self::default() }
    }

    #[must_use]
    pub fn with_jwk(mut self, key: &PublicKey) -> Self {
        self.jwk = Some(key.jwk());
        self
    }

    #[must_use]
    pub fn with_kid(mut self, kid: &str) -> Self {
        self.kid = Some(kid.into());
        self
    }
}

/// A compact JWS whose signature is not checked yet.
#[derive(Debug)]
pub struct Unverified<'a> {
    input: &'a str,
    header: Header,
    payload: Vec<u8>,
    signature: Vec<u8>,
}

impl<'a> Unverified<'a> {
    pub fn parse(text: &'a str) -> Result<Self, JoseError> {
        let bad = JoseError::Malformed;
        if text.len() > MAX_LEN {
            return Err(bad);
        }
        let mut parts = text.split('.');
        let (Some(h), Some(p), Some(s), None) = (parts.next(), parts.next(), parts.next(), parts.next()) else {
            return Err(bad);
        };
        let decode = |t| unb64(t).map_err(|_| bad);
        let header: Header = serde_json::from_slice(&decode(h)?).map_err(|_| bad)?;
        if header.crit.is_some() || header.b64.is_some() {
            return Err(JoseError::Header);
        }
        let input = text.get(..h.len() + 1 + p.len()).ok_or(bad)?;
        Ok(Self { input, header, payload: decode(p)?, signature: decode(s)? })
    }

    pub const fn header(&self) -> &Header {
        &self.header
    }

    /// Claims that nobody vouches for. Use them only to find the key.
    pub fn peek<T: DeserializeOwned>(&self) -> Result<T, JoseError> {
        serde_json::from_slice(&self.payload).map_err(|_| JoseError::Malformed)
    }

    pub fn verify<T: DeserializeOwned>(self, key: &PublicKey) -> Result<T, JoseError> {
        if self.header.alg != key.algorithm().jose() {
            return Err(JoseError::Header);
        }
        key.verify(self.input.as_bytes(), &self.signature).map_err(|_| JoseError::Signature)?;
        self.peek()
    }
}

pub fn sign<T: Serialize>(key: &SigningKey, header: &Header, payload: &T) -> Result<String, JoseError> {
    let header = serde_json::to_vec(header).map_err(|_| JoseError::Malformed)?;
    let payload = serde_json::to_vec(payload).map_err(|_| JoseError::Malformed)?;
    let mut out = String::with_capacity((header.len() + payload.len() + 64) * 4 / 3 + 8);
    b64_into(&header, &mut out);
    out.push('.');
    b64_into(&payload, &mut out);
    let signature = key.sign(out.as_bytes());
    out.push('.');
    b64_into(&signature, &mut out);
    Ok(out)
}

#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct KeySet {
    pub keys: Vec<Jwk>,
}

impl KeySet {
    /// The key with this ID. Without an ID, the only key.
    pub fn find(&self, kid: Option<&str>, alg: &str) -> Option<PublicKey> {
        let mut fits = self.keys.iter().filter(|k| kid.is_none() || k.kid.as_deref() == kid);
        let found = fits.find_map(|k| k.key().ok().filter(|key| key.algorithm().jose() == alg))?;
        let alone = kid.is_some() || self.keys.len() == 1;
        alone.then_some(found)
    }
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Audience {
    One(String),
    Many(Vec<String>),
}

impl Audience {
    pub fn contains(&self, aud: &str) -> bool {
        match self {
            Self::One(a) => a == aud,
            Self::Many(list) => list.iter().any(|a| a == aud),
        }
    }

    pub const fn is_single(&self) -> bool {
        match self {
            Self::One(_) => true,
            Self::Many(list) => list.len() == 1,
        }
    }
}

/// `iat` is not in the future, `exp` is, and the two are at most `max` apart.
pub fn check_time(now: UnixTime, iat: u64, exp: u64, max: u64) -> Result<(), JoseError> {
    let ok = exp > iat && exp - iat <= max && iat <= now.0.saturating_add(SKEW_SECS) && now.0 < exp;
    if ok { Ok(()) } else { Err(JoseError::Time) }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use auth_chad_core::encoding::b64;
    use serde_json::{Value, json};
    use std::{format, string::ToString};

    fn key() -> SigningKey {
        SigningKey::ed25519(&[3; 32])
    }

    fn forge(header: &Value, payload: &Value) -> String {
        let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(payload.to_string().as_bytes()));
        format!("{input}.{}", b64(&key().sign(input.as_bytes())))
    }

    #[test]
    fn round_trip_and_tampering() {
        let text = sign(&key(), &Header::new(&key(), "JWT"), &json!({ "a": 1 })).unwrap();
        let jws = Unverified::parse(&text).unwrap();
        assert_eq!(jws.header().typ.as_deref(), Some("JWT"));
        assert_eq!(jws.verify::<Value>(&key().public()).unwrap(), json!({ "a": 1 }));
        let other = SigningKey::ed25519(&[4; 32]).public();
        assert_eq!(Unverified::parse(&text).unwrap().verify::<Value>(&other), Err(JoseError::Signature));
        for (i, c) in text.char_indices().filter(|(_, c)| *c != '.') {
            let mut bad = text.clone();
            bad.replace_range(i..=i, if c == 'A' { "B" } else { "A" });
            let ok = Unverified::parse(&bad).is_ok_and(|j| j.verify::<Value>(&key().public()).is_ok());
            assert!(!ok, "character {i}");
        }
    }

    #[test]
    fn the_key_decides_the_algorithm() {
        for alg in ["none", "HS256", "ES256", "RS256", "eddsa", ""] {
            let text = forge(&json!({ "alg": alg }), &json!({}));
            let got = Unverified::parse(&text).unwrap().verify::<Value>(&key().public());
            assert_eq!(got, Err(JoseError::Header), "{alg}");
        }
    }

    #[test]
    fn critical_headers_and_shapes_are_refused() {
        for header in [json!({ "alg": "EdDSA", "crit": ["x"] }), json!({ "alg": "EdDSA", "b64": false })] {
            assert_eq!(Unverified::parse(&forge(&header, &json!({}))).err(), Some(JoseError::Header));
        }
        for bad in ["", "a", "a.b", "a.b.c.d", "..", "e30.e30.", "!.e30.AA", &"a".repeat(MAX_LEN + 1)] {
            assert!(Unverified::parse(bad).is_err());
        }
        let twice = format!("{}.e30.AA", b64(br#"{"alg":"EdDSA","alg":"none"}"#));
        assert_eq!(Unverified::parse(&twice).err(), Some(JoseError::Malformed));
    }

    #[test]
    fn key_sets() {
        let jwk = |k: &SigningKey, kid: &str| k.public().jwk().named(kid);
        let other = SigningKey::es256(&[5; 32]).unwrap();
        let set = KeySet { keys: [jwk(&key(), "a"), jwk(&other, "b")].into() };
        assert_eq!(set.find(Some("a"), "EdDSA"), Some(key().public()));
        assert_eq!(set.find(Some("b"), "ES256"), Some(other.public()));
        assert_eq!(set.find(Some("b"), "EdDSA"), None);
        assert_eq!(set.find(Some("c"), "EdDSA"), None);
        assert_eq!(set.find(None, "EdDSA"), None, "ambiguous");
        let one = KeySet { keys: [jwk(&key(), "a")].into() };
        assert_eq!(one.find(None, "EdDSA"), Some(key().public()));
    }

    #[test]
    fn time_limits_are_exact() {
        let now = UnixTime(1000);
        assert!(check_time(now, 1000, 1300, 300).is_ok());
        assert!(check_time(now, 1060, 1300, 300).is_ok() && check_time(now, 1061, 1300, 300).is_err());
        assert!(check_time(now, 1000, 1301, 300).is_err() && check_time(now, 700, 1000, 300).is_err());
        assert!(check_time(now, 1000, 1000, 300).is_err() && check_time(now, 701, 1001, 300).is_ok());
    }
}
