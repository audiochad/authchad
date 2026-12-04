//! ML-DSA-65 (FIPS 204), for the composite verifier of a recovery key. Pure signing with an empty context: the message
//! carries the label.

use alloc::vec::Vec;
use core::convert::Infallible;

use auth_chad_core::Draws;
use ml_dsa::signature::RandomizedSigner as _;
use ml_dsa::{EncodedVerifyingKey, ExpandedSigningKey, MlDsa65, Signature, VerifyingKey};
use zeroize::Zeroize as _;

use crate::KeyError;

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
