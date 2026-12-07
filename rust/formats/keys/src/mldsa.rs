//! ML-DSA (FIPS 204): ML-DSA-65 for the composite verifier of a recovery key, ML-DSA-44 for device keys. Pure signing
//! with an empty context: the message carries the label or is a JWS signing input.

use alloc::vec::Vec;
use core::convert::Infallible;

use auth_chad_core::Draws;
use ml_dsa::signature::RandomizedSigner as _;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa44, MlDsa65, Signature, VerifyingKey};
use zeroize::{Zeroize as _, Zeroizing};

use crate::KeyError;

/// Length of an encoded ML-DSA-44 public key.
pub const MLDSA44_PUBLIC_LEN: usize = 1312;
/// Length of an encoded ML-DSA-44 signature.
pub const MLDSA44_SIGNATURE_LEN: usize = 2420;

/// Length of an encoded public key.
pub const MLDSA65_PUBLIC_LEN: usize = 1952;
/// Length of an encoded signature.
pub const MLDSA65_SIGNATURE_LEN: usize = 3309;

/// An ML-DSA-65 public key.
#[derive(Clone, PartialEq)]
pub struct MlDsa65Key(VerifyingKey<MlDsa65>);

impl core::fmt::Debug for MlDsa65Key {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlDsa65Key(..)")
    }
}

impl MlDsa65Key {
    /// The encoding of FIPS 204 (`pkEncode`): 1,952 bytes.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        let encoded = EncodedVerifyingKey::<MlDsa65>::try_from(bytes).map_err(|_| KeyError::Key)?;
        Ok(Self(VerifyingKey::decode(&encoded)))
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.encode().to_vec()
    }

    /// ML-DSA.Verify with an empty context.
    pub fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), KeyError> {
        let signature = Signature::<MlDsa65>::try_from(signature).map_err(|_| KeyError::Signature)?;
        if self.0.verify_with_context(message, &[], &signature) { Ok(()) } else { Err(KeyError::Signature) }
    }
}

/// An ML-DSA-65 private key, from a 32-byte seed (`ML-DSA.KeyGen_internal`).
pub struct MlDsa65Signer(ExpandedSigningKey<MlDsa65>);

impl core::fmt::Debug for MlDsa65Signer {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("MlDsa65Signer(..)")
    }
}

/// The random source of hedged signing: the caller's draws.
struct Rng<'a, D>(&'a mut D);

impl<D: Draws> rand_core::TryRng for Rng<'_, D> {
    type Error = Infallible;

    fn try_next_u32(&mut self) -> Result<u32, Infallible> {
        Ok(u32::from_le_bytes(self.0.bytes("ml-dsa")))
    }

    fn try_next_u64(&mut self) -> Result<u64, Infallible> {
        Ok(u64::from_le_bytes(self.0.bytes("ml-dsa")))
    }

    fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
        self.0.fill("ml-dsa", out);
        Ok(())
    }
}

impl<D: Draws> rand_core::TryCryptoRng for Rng<'_, D> {}

impl MlDsa65Signer {
    /// The expanded key zeroizes itself on drop (feature `zeroize` of `ml-dsa`); the copy of the seed is zeroized here.
    pub fn from_seed(seed: &[u8; 32]) -> Self {
        let mut xi = ml_dsa::Seed::from(*seed);
        let key = ExpandedSigningKey::from_seed(&xi);
        xi.zeroize();
        Self(key)
    }

    pub fn public(&self) -> MlDsa65Key {
        MlDsa65Key(self.0.verifying_key())
    }

    /// Hedged ML-DSA.Sign with an empty context: 32 bytes from `draws`.
    pub fn sign(&self, message: &[u8], draws: &mut impl Draws) -> Result<Vec<u8>, KeyError> {
        let signature = self.0.try_sign_with_rng(&mut Rng(draws), message).map_err(|_| KeyError::Signature)?;
        Ok(signature.encode().to_vec())
    }

    /// The deterministic variant, for test vectors.
    pub fn sign_deterministic(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        let signature = self.0.sign_deterministic(message, &[]).map_err(|_| KeyError::Signature)?;
        Ok(signature.encode().to_vec())
    }
}

/// An ML-DSA-44 public key of a device.
#[derive(Clone, PartialEq)]
pub(crate) struct MlDsa44Public(VerifyingKey<MlDsa44>);

/// Equality of the decoded key is equality of its encoding.
impl Eq for MlDsa44Public {}

impl MlDsa44Public {
    /// The encoding of FIPS 204 (`pkEncode`): 1,312 bytes.
    pub(crate) fn from_bytes(bytes: &[u8]) -> Result<Self, KeyError> {
        let encoded = EncodedVerifyingKey::<MlDsa44>::try_from(bytes).map_err(|_| KeyError::Key)?;
        Ok(Self(VerifyingKey::decode(&encoded)))
    }

    pub(crate) fn to_bytes(&self) -> Vec<u8> {
        self.0.encode().to_vec()
    }

    /// ML-DSA.Verify with an empty context.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), KeyError> {
        let signature = Signature::<MlDsa44>::try_from(signature).map_err(|_| KeyError::Signature)?;
        if self.0.verify_with_context(message, &[], &signature) { Ok(()) } else { Err(KeyError::Signature) }
    }
}

/// An ML-DSA-44 private key of a device, from a 32-byte seed (`ML-DSA.KeyGen_internal`). It keeps the seed, and
/// zeroizes the seed and the expanded key on drop (feature `zeroize` of `ml-dsa`).
pub(crate) struct MlDsa44Secret(ml_dsa::SigningKey<MlDsa44>);

impl MlDsa44Secret {
    pub(crate) fn from_seed(seed: &[u8; 32]) -> Self {
        let mut xi = ml_dsa::Seed::from(*seed);
        let key = ml_dsa::SigningKey::from_seed(&xi);
        xi.zeroize();
        Self(key)
    }

    pub(crate) fn public(&self) -> MlDsa44Public {
        MlDsa44Public(self.0.expanded_key().verifying_key())
    }

    pub(crate) fn seed(&self) -> Zeroizing<[u8; 32]> {
        let mut seed = self.0.to_seed();
        let mut out = Zeroizing::new([0; 32]);
        out.copy_from_slice(&seed);
        seed.zeroize();
        out
    }

    /// Hedged ML-DSA.Sign with an empty context: 32 bytes from `draws`.
    pub(crate) fn sign(&self, message: &[u8], draws: &mut impl Draws) -> Result<Vec<u8>, KeyError> {
        let key = self.0.expanded_key();
        let signature = key.try_sign_with_rng(&mut Rng(draws), message).map_err(|_| KeyError::Signature)?;
        Ok(signature.encode().to_vec())
    }

    /// The deterministic variant of FIPS 204, with an empty context.
    pub(crate) fn sign_deterministic(&self, message: &[u8]) -> Result<Vec<u8>, KeyError> {
        let signature = self.0.expanded_key().sign_deterministic(message, &[]).map_err(|_| KeyError::Signature)?;
        Ok(signature.encode().to_vec())
    }
}
