use alloc::borrow::ToOwned;
use alloc::format;
use alloc::string::String;

use auth_chad_core::encoding::{b64, unb64, unb64_array};
use serde::{Deserialize, Serialize};

use crate::{Algorithm, KeyError, Parts, PublicKey};

/// A public JSON Web Key. Private members make it invalid.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crv: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub x: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub y: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub n: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e: Option<String>,
    /// The public key of `kty` `AKP` (draft-ietf-cose-dilithium).
    #[serde(default, rename = "pub", skip_serializing_if = "Option::is_none")]
    pub public: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alg: Option<String>,
    #[serde(default, rename = "use", skip_serializing_if = "Option::is_none")]
    pub usage: Option<String>,
    #[serde(default, skip_serializing)]
    d: Option<serde_json::Value>,
    #[serde(default, skip_serializing)]
    k: Option<serde_json::Value>,
    #[serde(default, rename = "priv", skip_serializing)]
    private: Option<serde_json::Value>,
}

impl Jwk {
    #[must_use]
    pub fn named(mut self, kid: &str) -> Self {
        self.kid = Some(kid.to_owned());
        self
    }

    pub(crate) fn of(key: &PublicKey) -> Self {
        let text = |b: &[u8]| Some(b64(b));
        match key.parts() {
            Parts::Ec(x, y) => Self {
                kty: "EC".to_owned(),
                crv: Some("P-256".to_owned()),
                x: text(&x),
                y: text(&y),
                ..Self::default()
            },
            Parts::Okp(x) => {
                Self { kty: "OKP".to_owned(), crv: Some("Ed25519".to_owned()), x: text(&x), ..Self::default() }
            }
            Parts::Rsa(n, e) => Self { kty: "RSA".to_owned(), n: text(&n), e: text(&e), ..Self::default() },
            Parts::Akp(public) => Self {
                kty: "AKP".to_owned(),
                alg: Some(Algorithm::MlDsa44.jose().to_owned()),
                public: text(&public),
                ..Self::default()
            },
        }
    }

    /// The key, of an algorithm that every use accepts: ES256, Ed25519 or RS256. A device-only key (ML-DSA-44) is
    /// refused: see [`Jwk::device_key`].
    pub fn key(&self) -> Result<PublicKey, KeyError> {
        self.device_key().and_then(|k| if k.algorithm().device_only() { Err(KeyError::Key) } else { Ok(k) })
    }

    const fn only_akp(&self) -> bool {
        self.x.is_none() && self.y.is_none() && self.n.is_none() && self.e.is_none()
    }

    /// The key of a device: also ML-DSA-44 (`kty` `AKP`, `alg` `ML-DSA-44`, `pub`).
    pub fn device_key(&self) -> Result<PublicKey, KeyError> {
        let private = self.d.is_some() || self.k.is_some() || self.private.is_some();
        if private || self.usage.as_deref().is_some_and(|u| u != "sig") {
            return Err(KeyError::Key);
        }
        let coordinate = |v: &Option<String>| unb64_array(v.as_deref().unwrap_or_default()).map_err(|_| KeyError::Key);
        let number = |v: &Option<String>| unb64(v.as_deref().unwrap_or_default()).map_err(|_| KeyError::Key);
        let key = match (self.kty.as_str(), self.crv.as_deref()) {
            ("EC", Some("P-256")) => PublicKey::es256(&coordinate(&self.x)?, &coordinate(&self.y)?),
            ("OKP", Some("Ed25519")) => PublicKey::ed25519(&coordinate(&self.x)?),
            ("RSA", None) => PublicKey::rs256(&number(&self.n)?, &number(&self.e)?),
            ("AKP", None) if self.alg.as_deref() == Some(Algorithm::MlDsa44.jose()) && self.only_akp() => {
                PublicKey::mldsa44(&number(&self.public)?)
            }
            _ => Err(KeyError::Key),
        }?;
        let named = self.alg.as_deref();
        let same = |a: Algorithm| a.jose() == key.algorithm().jose();
        let ed = named == Some("Ed25519") && same(Algorithm::Ed25519);
        if named.is_none_or(|a| a == key.algorithm().jose()) || ed { Ok(key) } else { Err(KeyError::Key) }
    }
}

/// The input of RFC 7638: required members, in order. For `AKP` the members are `alg`, `kty` and `pub`
/// (draft-ietf-cose-dilithium, which can still change).
pub fn thumbprint_text(key: &PublicKey) -> String {
    match key.parts() {
        Parts::Ec(x, y) => format!(r#"{{"crv":"P-256","kty":"EC","x":"{}","y":"{}"}}"#, b64(&x), b64(&y)),
        Parts::Okp(x) => format!(r#"{{"crv":"Ed25519","kty":"OKP","x":"{}"}}"#, b64(&x)),
        Parts::Rsa(n, e) => format!(r#"{{"e":"{}","kty":"RSA","n":"{}"}}"#, b64(&e), b64(&n)),
        Parts::Akp(public) => {
            format!(r#"{{"alg":"{}","kty":"AKP","pub":"{}"}}"#, Algorithm::MlDsa44.jose(), b64(&public))
        }
    }
}
