//! The identity key, sealed to a user device by the client that approves it. HPKE (RFC 9180), base mode, with
//! DHKEM(X25519, HKDF-SHA256), HKDF-SHA256 and ChaCha20-Poly1305. The server stores the envelope and cannot open it.

use alloc::vec::Vec;

use auth_chad_core::encoding::labelled;
use auth_chad_core::row::Field;
use auth_chad_core::rows::Envelope as Row;
use auth_chad_core::{Ctx, DeviceId, Error, Reader, UserId, Write};
use serde::{Deserialize, Serialize};

use crate::SECRET_LEN;

/// The method of a device envelope's row.
pub const DEVICE_METHOD: &str = "device";
const DEVICE_SIZE: usize = 32 + SECRET_LEN + 16;

/// The identity secret, sealed to the X25519 key of one user device.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct DeviceEnvelope {
    /// The encapsulated key of HPKE.
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub enc: [u8; 32],
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub ciphertext: [u8; SECRET_LEN],
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub tag: [u8; 16],
}

impl DeviceEnvelope {
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.enc[..], &self.ciphertext, &self.tag].concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() != DEVICE_SIZE {
            return None;
        }
        let (enc, rest) = bytes.split_first_chunk()?;
        let (ciphertext, rest) = rest.split_first_chunk()?;
        Some(Self { enc: *enc, ciphertext: *ciphertext, tag: rest.try_into().ok()? })
    }
}

/// What a device envelope is bound to: the realm's namespace, the user (the application's text form, as in
/// [`Context`](crate::Context)) and the device.
#[derive(Clone, Copy, Debug)]
pub struct DeviceContext<'a> {
    pub namespace: &'a str,
    pub user: &'a str,
    pub device: DeviceId,
}

impl DeviceContext<'_> {
    /// The `info` of HPKE.
    pub fn info(&self) -> Vec<u8> {
        labelled(&[self.namespace, "/identity-to-device"], &[self.user.as_bytes(), &self.device.0])
    }
}

/// The write that stores a device's envelope. It belongs to the commit that approves the device.
pub fn attach_device(ctx: &Ctx<'_>, user: UserId, device: DeviceId, envelope: &DeviceEnvelope) -> Write {
    Write::insert(Row {
        user,
        kid: Row::device_kid(device),
        method: DEVICE_METHOD.into(),
        envelope: envelope.to_bytes(),
        created: ctx.now,
    })
}

/// The envelope that was sealed to a user device, if it has one.
pub async fn device_envelope(
    reader: &impl Reader,
    user: UserId,
    device: DeviceId,
) -> Result<Option<DeviceEnvelope>, Error> {
    let key = [user.store(), Row::device_kid(device).store()];
    let Some(found) = reader.get::<Row>(&key).await? else { return Ok(None) };
    DeviceEnvelope::from_bytes(&found.row.envelope).map(Some).ok_or_else(|| auth_chad_core::Code::Backend.into())
}

#[cfg(feature = "hpke")]
pub use sealing::{DeviceKey, open_on_device, seal_to_device};

#[cfg(feature = "hpke")]
mod sealing {
    use core::convert::Infallible;

    use auth_chad_core::Draws;
    use hpke::kem::X25519HkdfSha256;
    use hpke::{Deserializable, Kem as _, OpModeR, OpModeS, Serializable};
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    use super::{DeviceContext, DeviceEnvelope};
    use crate::{OpenError, SECRET_LEN};

    type Kem = X25519HkdfSha256;
    type Kdf = hpke::kdf::HkdfSha256;
    type Aead = hpke::aead::ChaCha20Poly1305;

    /// The random source of HPKE: the caller's draws.
    struct Rng<'a, D>(&'a mut D);

    impl<D: Draws> rand_core::TryRng for Rng<'_, D> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(u32::from_le_bytes(self.0.bytes("hpke")))
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            Ok(u64::from_le_bytes(self.0.bytes("hpke")))
        }

        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
            self.0.fill("hpke", out);
            Ok(())
        }
    }

    impl<D: Draws> rand_core::TryCryptoRng for Rng<'_, D> {}

    /// A device's X25519 private key. It never leaves the device.
    #[derive(Clone, Zeroize, ZeroizeOnDrop)]
    pub struct DeviceKey([u8; 32]);

    impl DeviceKey {
        pub fn generate(draws: &mut impl Draws) -> Self {
            Self(draws.bytes("device_enc_key"))
        }

        pub const fn from_bytes(bytes: [u8; 32]) -> Self {
            Self(bytes)
        }

        pub const fn as_bytes(&self) -> &[u8; 32] {
            &self.0
        }

        /// The public key, for the device request.
        pub fn public(&self) -> Result<[u8; 32], OpenError> {
            let secret = <Kem as hpke::Kem>::PrivateKey::from_bytes(&self.0).map_err(|_| OpenError)?;
            let mut out = [0; 32];
            out.copy_from_slice(&Kem::sk_to_pk(&secret).to_bytes());
            Ok(out)
        }
    }

    impl core::fmt::Debug for DeviceKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            f.write_str("DeviceKey(..)")
        }
    }

    /// Seals the identity secret to a device's public key. The approving client does this after the person compared
    /// the fingerprint of both device keys.
    pub fn seal_to_device(
        draws: &mut impl Draws,
        recipient: &[u8; 32],
        context: DeviceContext<'_>,
        secret: &[u8; SECRET_LEN],
    ) -> Result<DeviceEnvelope, OpenError> {
        let key = <Kem as hpke::Kem>::PublicKey::from_bytes(recipient).map_err(|_| OpenError)?;
        let mut ciphertext = *secret;
        let sealed = hpke::single_shot_seal_inout_detached_with_rng::<Aead, Kdf, Kem>(
            &OpModeS::Base,
            &key,
            &context.info(),
            ciphertext.as_mut_slice().into(),
            &[],
            &mut Rng(draws),
        );
        let Ok((encapped, tag)) = sealed else {
            ciphertext.zeroize();
            return Err(OpenError);
        };
        let (mut enc, mut tag_bytes) = ([0; 32], [0; 16]);
        enc.copy_from_slice(&encapped.to_bytes());
        tag_bytes.copy_from_slice(&tag.to_bytes());
        Ok(DeviceEnvelope { enc, ciphertext, tag: tag_bytes })
    }

    /// Opens a device's envelope with the device's private key.
    pub fn open_on_device(
        key: &[u8; 32],
        context: DeviceContext<'_>,
        envelope: &DeviceEnvelope,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, OpenError> {
        let secret = <Kem as hpke::Kem>::PrivateKey::from_bytes(key).map_err(|_| OpenError)?;
        let encapped = <Kem as hpke::Kem>::EncappedKey::from_bytes(&envelope.enc).map_err(|_| OpenError)?;
        let tag = hpke::aead::AeadTag::<Aead>::from_bytes(&envelope.tag).map_err(|_| OpenError)?;
        let mut out = Zeroizing::new(envelope.ciphertext);
        hpke::single_shot_open_inout_detached::<Aead, Kdf, Kem>(
            &OpModeR::Base,
            &secret,
            &encapped,
            &context.info(),
            out.as_mut_slice().into(),
            &[],
            &tag,
        )
        .map_err(|_| OpenError)?;
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use auth_chad_testing::{World, block_on};

    #[test]
    fn bytes_round_trip() {
        let e = DeviceEnvelope { enc: [1; 32], ciphertext: [2; SECRET_LEN], tag: [3; 16] };
        assert_eq!(DeviceEnvelope::from_bytes(&e.to_bytes()), Some(e));
        assert_eq!(DeviceEnvelope::from_bytes(e.to_bytes().get(1..).unwrap()), None);
        let a = DeviceContext { namespace: "t/v1", user: "u", device: DeviceId([4; 16]) };
        for other in [
            DeviceContext { namespace: "x/v1", ..a },
            DeviceContext { user: "v", ..a },
            DeviceContext { device: DeviceId([5; 16]), ..a },
        ] {
            assert_ne!(other.info(), a.info());
        }
    }

    #[test]
    fn rows() {
        use auth_chad_core::Store;
        block_on(async {
            let w = World::default();
            let (ctx, user, device) = (w.ctx(), UserId([1; 16]), DeviceId([2; 16]));
            let e = DeviceEnvelope { enc: [1; 32], ciphertext: [2; SECRET_LEN], tag: [3; 16] };
            assert_eq!(device_envelope(&w.store, user, device).await, Ok(None));
            w.store.commit([attach_device(&ctx, user, device, &e)].into()).await.unwrap();
            assert_eq!(device_envelope(&w.store, user, device).await, Ok(Some(e)));
            assert_eq!(device_envelope(&w.store, UserId([9; 16]), device).await, Ok(None));
        });
    }

    #[cfg(feature = "hpke")]
    #[test]
    fn seal_open_and_binding() {
        use auth_chad_testing::SeqDraws;
        let mut draws = SeqDraws::default();
        let key = DeviceKey::generate(&mut draws);
        let public = key.public().unwrap();
        let context = DeviceContext { namespace: "t/v1", user: "u", device: DeviceId([4; 16]) };
        let e = seal_to_device(&mut draws, &public, context, &[7; SECRET_LEN]).unwrap();
        assert_eq!(*open_on_device(key.as_bytes(), context, &e).unwrap(), [7; SECRET_LEN]);
        assert_ne!(e.ciphertext, [7; SECRET_LEN]);
        let other = DeviceKey::generate(&mut draws);
        assert!(open_on_device(other.as_bytes(), context, &e).is_err());
        for c in [
            DeviceContext { namespace: "x/v1", ..context },
            DeviceContext { user: "v", ..context },
            DeviceContext { device: DeviceId([5; 16]), ..context },
        ] {
            assert!(open_on_device(key.as_bytes(), c, &e).is_err(), "{c:?}");
        }
        for i in 0..DEVICE_SIZE {
            let mut bytes = e.to_bytes();
            *bytes.get_mut(i).unwrap() ^= 1;
            let changed = DeviceEnvelope::from_bytes(&bytes).unwrap();
            assert!(open_on_device(key.as_bytes(), context, &changed).is_err(), "byte {i}");
        }
        assert_eq!(std::format!("{key:?}"), "DeviceKey(..)");
    }
}
