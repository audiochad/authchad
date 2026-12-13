#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod jwk;
mod mldsa;

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::Draws;
use auth_chad_core::crypto::sha256;
use ed25519_dalek::Signer as _;
use p256::ecdsa::signature::Verifier as _;
use zeroize::Zeroizing;

pub use jwk::{Jwk, thumbprint_text};
pub use mldsa::{
    MLDSA44_PUBLIC_LEN, MLDSA44_SIGNATURE_LEN, MLDSA65_PUBLIC_LEN, MLDSA65_SIGNATURE_LEN, MlDsa65Key, MlDsa65Signer,
};
use mldsa::{MlDsa44Public, MlDsa44Secret};

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum KeyError {
    #[error("unsupported or malformed key")]
    Key,
    #[error("bad signature")]
    Signature,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Algorithm {
    Es256,
    Ed25519,
    Rs256,
    /// ML-DSA-44 (FIPS 204), pure, with an empty context. For device keys only.
    MlDsa44,
}

impl Algorithm {
    /// The JOSE name. A verifier compares it with the key's algorithm, never the other way.
    pub const fn jose(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Ed25519 => "EdDSA",
            Self::Rs256 => "RS256",
            Self::MlDsa44 => "ML-DSA-44",
        }
    }

    /// The COSE algorithm of a passkey. ML-DSA-44 has none here: passkeys cannot use it.
    pub const fn cose(self) -> Option<i64> {
        match self {
            Self::Es256 => Some(-7),
            Self::Ed25519 => Some(-8),
            Self::Rs256 => Some(-257),
            Self::MlDsa44 => None,
        }
    }

    /// Accepted for device keys only: device requests, device assertions and the `DPoP` proofs of device tokens.
    pub const fn device_only(self) -> bool {
        matches!(self, Self::MlDsa44)
    }
}

const RSA_BITS: core::ops::RangeInclusive<usize> = 2048..=4096;
const RSA_EXPONENT: u64 = 65_537;

#[derive(Clone, PartialEq, Eq)]
enum Inner {
    Es256(p256::ecdsa::VerifyingKey),
    Ed25519(ed25519_dalek::VerifyingKey),
    Rs256(rsa::PublicKey),
    MlDsa44(MlDsa44Public),
}

#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Inner);

impl core::fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PublicKey({})", self.algorithm().jose())
    }
}

impl PublicKey {
    pub fn es256(x: &[u8; 32], y: &[u8; 32]) -> Result<Self, KeyError> {
        let mut sec1 = [4; 65];
        for (to, from) in sec1.iter_mut().skip(1).zip(x.iter().chain(y)) {
            *to = *from;
        }
        p256::ecdsa::VerifyingKey::from_sec1_bytes(&sec1).map(|k| Self(Inner::Es256(k))).map_err(|_| KeyError::Key)
    }

    pub fn ed25519(x: &[u8; 32]) -> Result<Self, KeyError> {
        let key = ed25519_dalek::VerifyingKey::from_bytes(x).map_err(|_| KeyError::Key)?;
        if key.is_weak() { Err(KeyError::Key) } else { Ok(Self(Inner::Ed25519(key))) }
    }

    /// 2048 to 4096 bits, exponent 65537.
    pub fn rs256(n: &[u8], e: &[u8]) -> Result<Self, KeyError> {
        let exponent = e.iter().try_fold(0u64, |acc, b| (acc >> 56 == 0).then_some(acc << 8 | u64::from(*b)));
        let zeros = n.first().map_or(8, |b| b.leading_zeros() as usize);
        let size_ok = zeros < 8 && RSA_BITS.contains(&(n.len() * 8 - zeros));
        if !size_ok || exponent != Some(RSA_EXPONENT) || n.last().is_none_or(|b| b % 2 == 0) {
            return Err(KeyError::Key);
        }
        let n = rsa::BoxedUint::from_be_slice_vartime(n);
        rsa::PublicKey::new(n, rsa::BoxedUint::from(RSA_EXPONENT))
            .map(|k| Self(Inner::Rs256(k)))
            .map_err(|_| KeyError::Key)
    }

    /// The encoding of FIPS 204 (`pkEncode`): exactly 1,312 bytes.
    pub fn mldsa44(bytes: &[u8]) -> Result<Self, KeyError> {
        MlDsa44Public::from_bytes(bytes).map(|k| Self(Inner::MlDsa44(k)))
    }

    pub const fn algorithm(&self) -> Algorithm {
        match &self.0 {
            Inner::Es256(_) => Algorithm::Es256,
            Inner::Ed25519(_) => Algorithm::Ed25519,
            Inner::Rs256(_) => Algorithm::Rs256,
            Inner::MlDsa44(_) => Algorithm::MlDsa44,
        }
    }

    /// WebAuthn signatures: ECDSA is DER.
    pub fn verify_der(&self, message: &[u8], signature: &[u8]) -> Result<(), KeyError> {
        match &self.0 {
            Inner::Es256(key) => {
                let sig = p256::ecdsa::Signature::from_der(signature).map_err(|_| KeyError::Signature)?;
                key.verify(message, &sig).map_err(|_| KeyError::Signature)
            }
            _ => self.verify(message, signature),
        }
    }

    /// JOSE signatures: ECDSA is 64 bytes.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), KeyError> {
        let bad = |_| KeyError::Signature;
        match &self.0 {
            Inner::Es256(key) => {
                let sig = p256::ecdsa::Signature::from_slice(signature).map_err(|_| KeyError::Signature)?;
                key.verify(message, &sig).map_err(|_| KeyError::Signature)
            }
            Inner::Ed25519(key) => {
                let sig = ed25519_dalek::Signature::from_slice(signature).map_err(|_| KeyError::Signature)?;
                key.verify_strict(message, &sig).map_err(|_| KeyError::Signature)
            }
            Inner::Rs256(key) => {
                let sig = rsa::pkcs1v15::Signature::try_from(signature).map_err(bad)?;
                rsa::pkcs1v15::VerifyingKey::<sha2::Sha256>::new(key.clone()).verify(message, &sig).map_err(bad)
            }
            Inner::MlDsa44(key) => key.verify(message, signature),
        }
    }

    /// RFC 7638.
    pub fn thumbprint(&self) -> [u8; 32] {
        sha256(thumbprint_text(self).as_bytes())
    }

    pub fn jwk(&self) -> Jwk {
        Jwk::of(self)
    }

    pub(crate) fn parts(&self) -> Parts {
        match &self.0 {
            Inner::Es256(k) => {
                let point = k.to_sec1_point(false);
                let get = |v: Option<&p256::FieldBytes>| v.map_or_else(Vec::new, |v| v.to_vec());
                Parts::Ec(get(point.x()), get(point.y()))
            }
            Inner::Ed25519(k) => Parts::Okp(k.to_bytes()),
            Inner::Rs256(k) => {
                use rsa::traits::PublicKeyParts;
                Parts::Rsa(trim(&k.n().to_be_bytes()), trim(&k.e().to_be_bytes()))
            }
            Inner::MlDsa44(k) => Parts::Akp(k.to_bytes()),
        }
    }
}

pub(crate) enum Parts {
    Ec(Vec<u8>, Vec<u8>),
    Okp([u8; 32]),
    Rsa(Vec<u8>, Vec<u8>),
    /// draft-ietf-cose-dilithium: an ML-DSA-44 public key.
    Akp(Vec<u8>),
}

fn trim(bytes: &[u8]) -> Vec<u8> {
    bytes.iter().copied().skip_while(|b| *b == 0).collect()
}

enum Secret {
    Es256(p256::ecdsa::SigningKey),
    Ed25519(ed25519_dalek::SigningKey),
    #[cfg(feature = "rs256-sign")]
    Rs256(alloc::boxed::Box<rsa::PrivateKey>),
    MlDsa44(MlDsa44Secret),
}

/// A private key. [`SigningKey::sign`] is deterministic; [`SigningKey::sign_with`] is hedged for ML-DSA-44.
pub struct SigningKey(Secret);

impl core::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

impl SigningKey {
    /// Fails for a seed that is not a valid scalar. This happens with a probability of about 2^-32.
    pub fn es256(seed: &[u8; 32]) -> Result<Self, KeyError> {
        p256::ecdsa::SigningKey::from_slice(seed).map(|k| Self(Secret::Es256(k))).map_err(|_| KeyError::Key)
    }

    /// An ES256 key in the PEM of PKCS #8, as Apple gives it (`.p8`).
    #[cfg(feature = "pem")]
    pub fn es256_pem(text: &str) -> Result<Self, KeyError> {
        use p256::pkcs8::DecodePrivateKey;
        p256::ecdsa::SigningKey::from_pkcs8_pem(text).map(|k| Self(Secret::Es256(k))).map_err(|_| KeyError::Key)
    }

    pub fn ed25519(seed: &[u8; 32]) -> Self {
        Self(Secret::Ed25519(ed25519_dalek::SigningKey::from_bytes(seed)))
    }

    /// An ML-DSA-44 device key from a 32-byte seed (`ML-DSA.KeyGen_internal` of FIPS 204).
    pub fn mldsa44(seed: &[u8; 32]) -> Self {
        Self(Secret::MlDsa44(MlDsa44Secret::from_seed(seed)))
    }

    /// A PKCS #8 RSA key, for a provider whose clients need RS256.
    #[cfg(feature = "rs256-sign")]
    pub fn rs256(pkcs8: &[u8]) -> Result<Self, KeyError> {
        use rsa::pkcs8::DecodePrivateKey;
        let key = rsa::PrivateKey::from_pkcs8_der(pkcs8).map_err(|_| KeyError::Key)?;
        let key = Self(Secret::Rs256(alloc::boxed::Box::new(key)));
        key.public().jwk().key()?;
        Ok(key)
    }

    pub const fn algorithm(&self) -> Algorithm {
        match self.0 {
            Secret::Es256(_) => Algorithm::Es256,
            Secret::Ed25519(_) => Algorithm::Ed25519,
            #[cfg(feature = "rs256-sign")]
            Secret::Rs256(_) => Algorithm::Rs256,
            Secret::MlDsa44(_) => Algorithm::MlDsa44,
        }
    }

    pub fn public(&self) -> PublicKey {
        PublicKey(match &self.0 {
            Secret::Es256(k) => Inner::Es256(*k.verifying_key()),
            Secret::Ed25519(k) => Inner::Ed25519(k.verifying_key()),
            #[cfg(feature = "rs256-sign")]
            Secret::Rs256(k) => Inner::Rs256(k.as_public_key().clone()),
            Secret::MlDsa44(k) => Inner::MlDsa44(k.public()),
        })
    }

    /// A signature with randomness from `draws` where the algorithm uses it: hedged ML-DSA-44. The other algorithms
    /// sign as [`SigningKey::sign`].
    pub fn sign_with(&self, message: &[u8], draws: &mut impl Draws) -> Result<Vec<u8>, KeyError> {
        match &self.0 {
            Secret::MlDsa44(k) => k.sign(message, draws),
            _ => self.sign(message),
        }
    }

    /// A deterministic signature. ML-DSA-44 uses the deterministic variant of FIPS 204 here, for test vectors;
    /// JOSE signatures of a device use [`SigningKey::sign_with`]. Fails only for ML-DSA-44, if its rejection loop ends
    /// without a signature (after 16,384 tries, a negligible chance).
    pub fn sign(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        match &self.0 {
            Secret::Es256(k) => {
                let sig: p256::ecdsa::Signature = k.sign(message);
                Ok(sig.to_bytes().to_vec())
            }
            Secret::Ed25519(k) => Ok(k.sign(message).to_bytes().to_vec()),
            #[cfg(feature = "rs256-sign")]
            Secret::Rs256(k) => {
                let key = rsa::pkcs1v15::SigningKey::<sha2::Sha256>::new((**k).clone());
                Ok(rsa::signature::SignatureEncoding::to_vec(&key.sign(message)))
            }
            Secret::MlDsa44(k) => k.sign_deterministic(message),
        }
    }

    pub fn sign_der(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        match &self.0 {
            Secret::Es256(k) => {
                let sig: p256::ecdsa::Signature = k.sign(message);
                Ok(sig.to_der().as_bytes().to_vec())
            }
            Secret::Ed25519(_) | Secret::MlDsa44(_) => self.sign(message),
            #[cfg(feature = "rs256-sign")]
            Secret::Rs256(_) => self.sign(message),
        }
    }

    /// The seed, to keep the key. An RSA key has none.
    pub fn seed(&self) -> Option<Zeroizing<[u8; 32]>> {
        match &self.0 {
            Secret::Es256(k) => Some(Zeroizing::new(k.to_bytes().into())),
            Secret::Ed25519(k) => Some(Zeroizing::new(k.to_bytes())),
            #[cfg(feature = "rs256-sign")]
            Secret::Rs256(_) => None,
            Secret::MlDsa44(k) => Some(k.seed()),
        }
    }
}

/// The canonical text of a key, for storage: the input of its thumbprint.
pub fn canonical(key: &PublicKey) -> String {
    thumbprint_text(key)
}

/// A stored device key. It accepts every device key algorithm, ML-DSA-44 included.
pub fn from_canonical(text: &str) -> Result<PublicKey, KeyError> {
    let jwk: Jwk = serde_json::from_str(text).map_err(|_| KeyError::Key)?;
    jwk.device_key().and_then(|k| if canonical(&k) == text { Ok(k) } else { Err(KeyError::Key) })
}

#[cfg(test)]
mod tests;
