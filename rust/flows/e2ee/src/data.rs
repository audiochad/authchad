//! The application's own data, sealed with a key derived from the identity secret. Only a client seals and opens it.

use alloc::vec::Vec;

use auth_chad_core::Draws;
use auth_chad_core::crypto::hkdf;
use auth_chad_core::encoding::labelled;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use zeroize::Zeroizing;

use crate::{OpenError, SECRET_LEN};

/// The first byte of sealed data: the format.
pub const DATA_VERSION: u8 = 1;
/// The longest plaintext that [`seal_data`] seals.
pub const DATA_MAX: usize = 1 << 20;
const NONCE: usize = 24;
const TAG: usize = 16;
const OVERHEAD: usize = 1 + NONCE + TAG;

/// What sealed data is bound to. `user` is the application's text form of the user, as in [`Context`](crate::Context).
/// `purpose` names the kind of data, for example `notes`. `aad` is what the data belongs to, for example a record's ID,
/// so that a sealed value cannot move to another record.
#[derive(Clone, Copy, Debug)]
pub struct DataContext<'a> {
    pub namespace: &'a str,
    pub user: &'a str,
    pub purpose: &'a str,
    pub aad: &'a [u8],
}

impl DataContext<'_> {
    /// `u32_be(len(namespace)) || namespace || purpose || parts…`: the namespace has its length, so that no namespace
    /// and purpose can join to another pair.
    fn label(&self, purpose: &str, parts: &[&[u8]]) -> Vec<u8> {
        let mut out = labelled(&[], &[self.namespace.as_bytes()]);
        out.extend_from_slice(&labelled(&[purpose], parts));
        out
    }

    fn cipher(&self, secret: &[u8; SECRET_LEN]) -> Result<XChaCha20Poly1305, OpenError> {
        let info = self.label("/app-data-key", &[self.user.as_bytes(), self.purpose.as_bytes()]);
        let key = hkdf(secret, None, &info).map_err(|_| OpenError)?;
        Ok(XChaCha20Poly1305::new((&*key).into()))
    }

    fn aad(&self) -> Vec<u8> {
        self.label("/app-data", &[self.user.as_bytes(), self.purpose.as_bytes(), self.aad])
    }
}

/// Seals `plaintext`: the version byte, a random 24-byte nonce, the ciphertext and the 16-byte tag.
pub fn seal_data(
    draws: &mut impl Draws,
    secret: &[u8; SECRET_LEN],
    context: DataContext<'_>,
    plaintext: &[u8],
) -> Result<Vec<u8>, OpenError> {
    if plaintext.len() > DATA_MAX {
        return Err(OpenError);
    }
    let nonce: [u8; NONCE] = draws.bytes("data_nonce");
    let mut body = plaintext.to_vec();
    let tag = context
        .cipher(secret)?
        .encrypt_inout_detached(&XNonce::from(nonce), &context.aad(), body.as_mut_slice().into())
        .map_err(|_| OpenError)?;
    let mut out = Vec::with_capacity(OVERHEAD + body.len());
    out.push(DATA_VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&body);
    out.extend_from_slice(&tag);
    Ok(out)
}

/// Opens what [`seal_data`] sealed with the same secret and context.
pub fn open_data(
    secret: &[u8; SECRET_LEN],
    context: DataContext<'_>,
    sealed: &[u8],
) -> Result<Zeroizing<Vec<u8>>, OpenError> {
    if sealed.len() < OVERHEAD || sealed.len() > OVERHEAD + DATA_MAX {
        return Err(OpenError);
    }
    let (version, rest) = sealed.split_first().ok_or(OpenError)?;
    let (nonce, rest) = rest.split_first_chunk::<NONCE>().ok_or(OpenError)?;
    let (body, tag) = rest.split_last_chunk::<TAG>().ok_or(OpenError)?;
    if *version != DATA_VERSION {
        return Err(OpenError);
    }
    let mut out = Zeroizing::new(body.to_vec());
    context
        .cipher(secret)?
        .decrypt_inout_detached(&XNonce::from(*nonce), &context.aad(), out.as_mut_slice().into(), tag.into())
        .map_err(|_| OpenError)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use auth_chad_testing::SeqDraws;

    const CONTEXT: DataContext<'static> = DataContext { namespace: "t/v1", user: "u", purpose: "notes", aad: b"r1" };

    #[test]
    fn seal_open_and_binding() {
        let secret = [7; SECRET_LEN];
        let sealed = seal_data(&mut SeqDraws::default(), &secret, CONTEXT, b"hello").unwrap();
        assert_eq!(sealed.len(), OVERHEAD + 5);
        assert_eq!(open_data(&secret, CONTEXT, &sealed).unwrap().as_slice(), b"hello");
        for other in [
            DataContext { namespace: "x/v1", ..CONTEXT },
            DataContext { user: "v", ..CONTEXT },
            DataContext { purpose: "files", ..CONTEXT },
            DataContext { aad: b"r2", ..CONTEXT },
        ] {
            assert!(open_data(&secret, other, &sealed).is_err(), "{other:?}");
        }
        assert!(open_data(&[8; SECRET_LEN], CONTEXT, &sealed).is_err());
        for i in 0..sealed.len() {
            let mut changed = sealed.clone();
            *changed.get_mut(i).unwrap() ^= 1;
            assert!(open_data(&secret, CONTEXT, &changed).is_err(), "byte {i}");
        }
        assert!(open_data(&secret, CONTEXT, sealed.get(..OVERHEAD - 1).unwrap()).is_err());
    }

    #[test]
    fn empty_and_largest() {
        let secret = [1; SECRET_LEN];
        let mut draws = SeqDraws::default();
        let empty = seal_data(&mut draws, &secret, CONTEXT, b"").unwrap();
        assert_eq!(open_data(&secret, CONTEXT, &empty).unwrap().len(), 0);
        let big = alloc::vec![3; DATA_MAX];
        let sealed = seal_data(&mut draws, &secret, CONTEXT, &big).unwrap();
        assert_eq!(open_data(&secret, CONTEXT, &sealed).unwrap().as_slice(), big.as_slice());
        assert!(seal_data(&mut draws, &secret, CONTEXT, &alloc::vec![0; DATA_MAX + 1]).is_err());
    }
}
