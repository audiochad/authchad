//! Each user has an identity key that the server cannot read. The client seals it once for each way to unlock it.
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod data;
mod device;
mod recovery;

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::crypto::hkdf;
use auth_chad_core::encoding::labelled;
use auth_chad_core::row::Field;
use auth_chad_core::rows::Envelope as Row;
use auth_chad_core::{Code, Ctx, Draws, Error, Reader, Stored, UserId, Write};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

pub use auth_chad_core::rows::DeviceSuite;
pub use data::{DATA_MAX, DATA_VERSION, DataContext, open_data, seal_data};
pub use device::{DEVICE_METHOD, DeviceContext, DeviceEnvelope, attach_device, device_envelope, store_device};
#[cfg(feature = "hpke")]
pub use device::{DeviceKey, open_on_device, seal_to_device};
pub use recovery::{RecoveryError, RecoveryKey, RecoveryText};

/// Length of the identity secret.
pub const SECRET_LEN: usize = 64;
const SIZE: usize = 32 + 24 + SECRET_LEN + 16;
/// The key ID of the recovery key's envelope.
pub const RECOVERY_KID: &str = "recovery";

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("the identity key does not open")]
pub struct OpenError;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Method {
    Prf,
    Recovery,
}

impl Method {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Prf => "prf",
            Self::Recovery => "recovery",
        }
    }
}

/// The input of the WebAuthn PRF extension. It is fixed, so that each login needs one prompt.
pub fn prf_input(namespace: &str) -> Vec<u8> {
    [namespace.as_bytes(), b"/passkey-prf"].concat()
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Envelope {
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub salt: [u8; 32],
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub nonce: [u8; 24],
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub ciphertext: [u8; SECRET_LEN],
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub tag: [u8; 16],
}

/// What an envelope is bound to. `user` is the application's text form of the user.
#[derive(Clone, Copy, Debug)]
pub struct Context<'a> {
    pub namespace: &'a str,
    pub user: &'a str,
    pub kid: &'a str,
    pub method: Method,
}

impl Context<'_> {
    fn cipher(&self, unlock: &[u8; 32], salt: &[u8; 32]) -> Result<XChaCha20Poly1305, OpenError> {
        let info = labelled(&[self.namespace, "/identity-wrap"], &[self.user.as_bytes()]);
        let key = hkdf(unlock, Some(salt), &info).map_err(|_| OpenError)?;
        Ok(XChaCha20Poly1305::new((&*key).into()))
    }

    fn aad(&self) -> Vec<u8> {
        let parts = [self.user.as_bytes(), self.kid.as_bytes(), self.method.as_str().as_bytes()];
        labelled(&[self.namespace, "/identity"], &parts)
    }
}

pub fn seal(
    draws: &mut impl Draws,
    unlock: &[u8; 32],
    context: Context<'_>,
    secret: &[u8; SECRET_LEN],
) -> Result<Envelope, OpenError> {
    let salt = draws.bytes("envelope_salt");
    let nonce: [u8; 24] = draws.bytes("envelope_nonce");
    let mut ciphertext = *secret;
    let cipher = context.cipher(unlock, &salt)?;
    let tag = cipher
        .encrypt_inout_detached(&XNonce::from(nonce), &context.aad(), ciphertext.as_mut_slice().into())
        .map_err(|_| OpenError)?;
    Ok(Envelope { salt, nonce, ciphertext, tag: tag.into() })
}

pub fn open(
    unlock: &[u8; 32],
    context: Context<'_>,
    envelope: &Envelope,
) -> Result<Zeroizing<[u8; SECRET_LEN]>, OpenError> {
    let mut out = Zeroizing::new(envelope.ciphertext);
    let cipher = context.cipher(unlock, &envelope.salt)?;
    let nonce = XNonce::from(envelope.nonce);
    cipher
        .decrypt_inout_detached(&nonce, &context.aad(), out.as_mut_slice().into(), (&envelope.tag).into())
        .map_err(|_| OpenError)?;
    Ok(out)
}

impl Envelope {
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.salt[..], &self.nonce, &self.ciphertext, &self.tag].concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != SIZE {
            return None;
        }
        let (salt, rest) = bytes.split_first_chunk()?;
        let (nonce, rest) = rest.split_first_chunk()?;
        let (ciphertext, rest) = rest.split_first_chunk()?;
        Some(Self { salt: *salt, nonce: *nonce, ciphertext: *ciphertext, tag: rest.try_into().ok()? })
    }
}

/// The key ID of a passkey's envelope.
pub fn passkey_kid(credential: &[u8]) -> String {
    auth_chad_core::encoding::b64(credential)
}

fn row(ctx: &Ctx<'_>, user: UserId, kid: &str, method: Method, envelope: &Envelope) -> Row {
    Row {
        user,
        kid: kid.into(),
        method: method.as_str().into(),
        envelope: envelope.to_bytes(),
        created: ctx.now,
        suite: None,
    }
}

/// The write that stores a new passkey's envelope. It belongs to the commit that adds the passkey.
pub fn attach_passkey(ctx: &Ctx<'_>, user: UserId, credential: &[u8], envelope: &Envelope) -> Write {
    Write::insert(row(ctx, user, &passkey_kid(credential), Method::Prf, envelope))
}

/// The write that stores the first recovery envelope. It belongs to the signup.
pub fn attach_recovery(ctx: &Ctx<'_>, user: UserId, envelope: &Envelope) -> Write {
    Write::insert(row(ctx, user, RECOVERY_KID, Method::Recovery, envelope))
}

async fn stored(reader: &impl Reader, user: UserId, kid: &str) -> Result<Stored<Row>, Error> {
    let key = [user.store(), String::from(kid).store()];
    reader.get::<Row>(&key).await?.ok_or_else(|| Code::NotFound.into())
}

pub async fn envelope(reader: &impl Reader, user: UserId, kid: &str) -> Result<Envelope, Error> {
    Envelope::from_bytes(&stored(reader, user, kid).await?.row.envelope).ok_or_else(|| Code::Backend.into())
}

/// Replaces the recovery envelope. The old recovery key stops working.
pub async fn replace_recovery(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    user: UserId,
    envelope: &Envelope,
) -> Result<Write, Error> {
    let old = stored(reader, user, RECOVERY_KID).await?;
    Ok(old.replace(row(ctx, user, RECOVERY_KID, Method::Recovery, envelope)))
}

/// Deletes a passkey's envelope. It belongs to the commit that removes the passkey.
pub async fn detach(reader: &impl Reader, user: UserId, credential: &[u8]) -> Result<Write, Error> {
    Ok(stored(reader, user, &passkey_kid(credential)).await?.delete())
}

/// New envelopes for a new identity key: one passkey and the recovery key. Every other envelope goes.
pub fn replace_identity(
    ctx: &Ctx<'_>,
    user: UserId,
    credential: &[u8],
    passkey: &Envelope,
    recovery: &Envelope,
) -> [Write; 3] {
    [
        Write::delete_where::<Row>("user", user.store()),
        attach_passkey(ctx, user, credential, passkey),
        attach_recovery(ctx, user, recovery),
    ]
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use auth_chad_testing::{SeqDraws, World, block_on};

    const CONTEXT: Context<'static> = Context { namespace: "t/v1", user: "u1", kid: "cred", method: Method::Prf };

    fn sealed() -> Envelope {
        seal(&mut SeqDraws::default(), &[9; 32], CONTEXT, &[5; 64]).unwrap()
    }

    #[test]
    fn round_trip_and_binding() {
        let e = sealed();
        assert_eq!(*open(&[9; 32], CONTEXT, &e).unwrap(), [5; 64]);
        assert_eq!(Envelope::from_bytes(&e.to_bytes()), Some(e));
        assert_eq!(Envelope::from_bytes(e.to_bytes().get(1..).unwrap()), None);
        assert!(open(&[8; 32], CONTEXT, &e).is_err());
        for c in [
            Context { namespace: "x/v1", ..CONTEXT },
            Context { user: "u2", ..CONTEXT },
            Context { kid: "other", ..CONTEXT },
            Context { method: Method::Recovery, ..CONTEXT },
        ] {
            assert!(open(&[9; 32], c, &e).is_err(), "{c:?}");
        }
        for i in 0..SIZE {
            let mut bytes = e.to_bytes();
            *bytes.get_mut(i).unwrap() ^= 1;
            assert!(open(&[9; 32], CONTEXT, &Envelope::from_bytes(&bytes).unwrap()).is_err(), "byte {i}");
        }
    }

    #[test]
    fn rows() {
        use auth_chad_core::Store;
        block_on(async {
            let w = World::default();
            let (ctx, user, e) = (w.ctx(), UserId([1; 16]), sealed());
            w.store
                .commit([attach_passkey(&ctx, user, b"a", &e), attach_recovery(&ctx, user, &e)].into())
                .await
                .unwrap();
            assert_eq!(envelope(&w.store, user, &passkey_kid(b"a")).await, Ok(e));
            assert_eq!(envelope(&w.store, user, RECOVERY_KID).await, Ok(e));
            assert_eq!(envelope(&w.store, user, "b").await, Err(Error(Code::NotFound)));
            let new = Envelope { tag: [1; 16], ..e };
            w.store.commit([replace_recovery(&ctx, &w.store, user, &new).await.unwrap()].into()).await.unwrap();
            assert_eq!(envelope(&w.store, user, RECOVERY_KID).await, Ok(new));
            w.store.commit(replace_identity(&ctx, user, b"c", &new, &e).into()).await.unwrap();
            assert!(envelope(&w.store, user, &passkey_kid(b"a")).await.is_err());
            assert_eq!(envelope(&w.store, user, &passkey_kid(b"c")).await, Ok(new));
            w.store.commit([detach(&w.store, user, b"c").await.unwrap()].into()).await.unwrap();
            assert!(envelope(&w.store, user, &passkey_kid(b"c")).await.is_err());
        });
    }
}
