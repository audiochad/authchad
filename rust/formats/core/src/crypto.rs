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
        })
    }

    /// The key that encrypts the tokens of other providers, which wait to be revoked.
    pub fn external_token(&self) -> &[u8; 32] {
        &self.external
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
        for (i, m) in macs.iter().enumerate() {
            assert!(macs.iter().skip(i + 1).all(|n| n != m));
        }
    }
}
