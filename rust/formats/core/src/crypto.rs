use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::encoding::labelled;
use crate::{Code, Error};

type HmacSha256 = Hmac<Sha256>;

pub fn sha256(input: &[u8]) -> [u8; 32] {
    Sha256::digest(input).into()
}

/// Tokens have 256 bits of entropy, so a plain hash is enough at rest.
pub fn token_hash(token: &str) -> [u8; 32] {
    sha256(token.as_bytes())
}

pub fn hkdf(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut out = Zeroizing::new([0; 32]);
    hkdf::Hkdf::<Sha256>::new(salt, ikm).expand(info, out.as_mut()).map_err(|_| Code::Backend)?;
    Ok(out)
}

/// Server secrets, all derived from one master key.
#[derive(Clone)]
pub struct Keys {
    ceremony: Zeroizing<[u8; 32]>,
    nonce: Zeroizing<[u8; 32]>,
    link: Zeroizing<[u8; 32]>,
    external: Zeroizing<[u8; 32]>,
    pepper: Zeroizing<[u8; 32]>,
    pepper_id: [u8; 32],
    totp: Zeroizing<[u8; 32]>,
    totp_id: [u8; 32],
}

impl core::fmt::Debug for Keys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Keys(..)")
    }
}

impl Keys {
    pub fn new(master: &[u8; 32], namespace: &str) -> Result<Self, Error> {
        let key = |purpose| hkdf(master, None, &labelled(&[namespace, purpose], &[]));
        Ok(Self {
            ceremony: key("/ceremony")?,
            nonce: key("/dpop-nonce")?,
            link: key("/link")?,
            external: key("/external-token")?,
            pepper: key("/password-pepper")?,
            pepper_id: *key("/password-pepper-id")?,
            totp: key("/totp-secret")?,
            totp_id: *key("/totp-secret-id")?,
        })
    }

    /// The key that encrypts the tokens of other providers, which wait to be revoked.
    pub fn external_token(&self) -> &[u8; 32] {
        &self.external
    }

    /// The pepper of password hashes: the secret input of Argon2id. It is never stored, so a stolen database alone cannot
    /// be cracked offline.
    pub fn password_pepper(&self) -> &[u8; 32] {
        &self.pepper
    }

    /// The name of [`Keys::password_pepper`], stored with each hash: 11 characters, from a key of its own. A new master
    /// key gives a new pepper with a new name, and hashes with the old name verify with a pepper of the old master key.
    pub fn password_pepper_id(&self) -> alloc::string::String {
        crate::encoding::b64(self.pepper_id.get(..8).unwrap_or_default())
    }

    /// The key that encrypts the TOTP secrets of accounts (spec 23). The database has only their ciphertexts, so it alone
    /// does not give a secret.
    pub fn totp_secret(&self) -> &[u8; 32] {
        &self.totp
    }

    /// The name of [`Keys::totp_secret`], stored with each ciphertext: 11 characters, as [`Keys::password_pepper_id`].
    pub fn totp_secret_id(&self) -> alloc::string::String {
        crate::encoding::b64(self.totp_id.get(..8).unwrap_or_default())
    }

    pub fn ceremony_mac(&self, parts: &[&[u8]]) -> Result<[u8; 32], Error> {
        mac(&self.ceremony, parts)
    }

    pub fn nonce_mac(&self, parts: &[&[u8]]) -> Result<[u8; 32], Error> {
        mac(&self.nonce, parts)
    }

    pub fn link_mac(&self, parts: &[&[u8]]) -> Result<[u8; 32], Error> {
        mac(&self.link, parts)
    }
}

fn mac(key: &[u8; 32], parts: &[&[u8]]) -> Result<[u8; 32], Error> {
    let mut m = HmacSha256::new_from_slice(key).map_err(|_| Code::Backend)?;
    m.update(&labelled(&[], parts));
    Ok(m.finalize().into_bytes().into())
}

pub fn equal(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purposes_and_namespaces_do_not_share_keys() {
        let (a, b) = (Keys::new(&[1; 32], "a/v1").unwrap(), Keys::new(&[1; 32], "b/v1").unwrap());
        let macs = [a.ceremony_mac(&[b"x"]), a.nonce_mac(&[b"x"]), a.link_mac(&[b"x"]), b.ceremony_mac(&[b"x"])];
        assert_ne!(a.password_pepper(), b.password_pepper());
        assert_ne!(a.password_pepper_id(), b.password_pepper_id());
        assert_eq!(a.password_pepper_id().len(), 11);
        assert_ne!(a.totp_secret(), b.totp_secret());
        assert_ne!(a.totp_secret(), a.password_pepper());
        assert_ne!(a.totp_secret_id(), a.password_pepper_id());
        assert_eq!(a.totp_secret_id().len(), 11);
        for (i, m) in macs.iter().enumerate() {
            assert!(macs.iter().skip(i + 1).all(|n| n != m));
        }
    }
}
