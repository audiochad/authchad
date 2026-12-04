//! The end-to-end encryption of `auth-chad-e2ee` for the TypeScript client (`@auth-chad/client/e2ee`), compiled with
//! `wasm-bindgen`. It seals and opens the identity secret and the application's data. The secret stays in this
//! module's memory as a [`Secret`], which is zeroed when it is freed. Inputs that carry key material are taken by value
//! and zeroed after use. The TypeScript code runs the flows.

use auth_chad_core::{DeviceId, Draws};
use auth_chad_e2ee::{
    self as e2ee, Context, DataContext, DeviceContext, DeviceEnvelope, DeviceKey, DeviceSuite, Envelope, Method,
    RECOVERY_KID, SECRET_LEN,
};
use wasm_bindgen::prelude::*;
use zeroize::Zeroizing;

/// The random source of the host: `crypto.getRandomValues` in a browser.
struct Random;

impl Draws for Random {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        if getrandom::fill(out).is_err() {
            std::process::abort();
        }
    }
}

fn fail(what: &str) -> JsError {
    JsError::new(what)
}

fn array<const N: usize>(bytes: &[u8], what: &str) -> Result<Zeroizing<[u8; N]>, JsError> {
    let mut fixed = Zeroizing::new([0; N]);
    if bytes.len() != N {
        return Err(fail(what));
    }
    fixed.copy_from_slice(bytes);
    Ok(fixed)
}

/// Key material that JavaScript handed over: zeroed when it is dropped.
fn owned<const N: usize>(bytes: Vec<u8>, what: &str) -> Result<Zeroizing<[u8; N]>, JsError> {
    let bytes = Zeroizing::new(bytes);
    array(&bytes, what)
}

/// The identity secret of one user, held in this module. `free()` zeroes it, and so does the garbage collector's
/// finalizer.
#[wasm_bindgen]
pub struct Secret(Zeroizing<[u8; SECRET_LEN]>);

#[wasm_bindgen]
impl Secret {
    /// A new identity secret: 64 random bytes.
    pub fn generate() -> Self {
        Self(Zeroizing::new(Random.bytes::<SECRET_LEN>("identity")))
    }

    /// A secret from its 64 bytes. The module zeroes its copy of `bytes`.
    #[wasm_bindgen(js_name = fromBytes)]
    pub fn from_bytes(bytes: Vec<u8>) -> Result<Self, JsError> {
        Ok(Self(owned(bytes, "the identity secret has 64 bytes")?))
    }

    /// The secret's bytes, for storage under the caller's own encryption. The caller zeroes them after use.
    #[wasm_bindgen(js_name = exportBytes)]
    pub fn export_bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }
}

fn envelope(bytes: &[u8]) -> Result<Envelope, JsError> {
    Envelope::from_bytes(bytes).ok_or_else(|| fail("malformed"))
}

fn suite(text: &str) -> Result<DeviceSuite, JsError> {
    DeviceSuite::parse(text).ok_or_else(|| fail("malformed"))
}

/// The key bytes are zeroed on every path: they are owned before the suite is parsed.
fn private_key(suite_text: &str, key: Vec<u8>) -> Result<DeviceKey, JsError> {
    let bytes = owned::<32>(key, "a device's private key has 32 bytes")?;
    let suite = suite(suite_text)?;
    Ok(DeviceKey::from_bytes(suite, *bytes))
}

fn device(id: &str) -> Result<DeviceId, JsError> {
    DeviceId::parse(id).ok_or_else(|| fail("malformed"))
}

fn passkey_context<'a>(namespace: &'a str, user: &'a str, kid: &'a str) -> Context<'a> {
    Context { namespace, user, kid, method: Method::Prf }
}

fn recovery_context<'a>(namespace: &'a str, user: &'a str) -> Context<'a> {
    Context { namespace, user, kid: RECOVERY_KID, method: Method::Recovery }
}

/// The input of the WebAuthn PRF extension: `<namespace>/passkey-prf`.
#[wasm_bindgen(js_name = prfInput)]
pub fn prf_input(namespace: &str) -> Vec<u8> {
    e2ee::prf_input(namespace)
}

/// Seals the identity secret with a passkey's PRF output. The answer is the envelope's bytes: salt, nonce, ciphertext, tag.
#[wasm_bindgen(js_name = sealWithPasskey)]
pub fn seal_with_passkey(
    prf: Vec<u8>,
    namespace: &str,
    user: &str,
    credential: &[u8],
    identity: &Secret,
) -> Result<Vec<u8>, JsError> {
    let prf = owned::<32>(prf, "the PRF output has 32 bytes")?;
    let kid = e2ee::passkey_kid(credential);
    let sealed = e2ee::seal(&mut Random, &prf, passkey_context(namespace, user, &kid), &identity.0);
    Ok(sealed.map_err(|_| fail("key"))?.to_bytes())
}

/// Opens a passkey's envelope (its bytes) with its PRF output.
#[wasm_bindgen(js_name = openWithPasskey)]
pub fn open_with_passkey(
    prf: Vec<u8>,
    namespace: &str,
    user: &str,
    credential: &[u8],
    sealed: &[u8],
) -> Result<Secret, JsError> {
    let prf = owned::<32>(prf, "the PRF output has 32 bytes")?;
    let kid = e2ee::passkey_kid(credential);
    let opened = e2ee::open(&prf, passkey_context(namespace, user, &kid), &envelope(sealed)?);
    Ok(Secret(opened.map_err(|_| fail("key"))?))
}

/// Seals the identity secret with a recovery key. The answer is the envelope's bytes: salt, nonce, ciphertext, tag.
#[wasm_bindgen(js_name = sealWithRecovery)]
pub fn seal_with_recovery(key: Vec<u8>, namespace: &str, user: &str, identity: &Secret) -> Result<Vec<u8>, JsError> {
    let key = owned::<32>(key, "a recovery key has 32 bytes")?;
    let sealed = e2ee::seal(&mut Random, &key, recovery_context(namespace, user), &identity.0);
    Ok(sealed.map_err(|_| fail("key"))?.to_bytes())
}

/// Opens the recovery envelope (its bytes) with the recovery key.
#[wasm_bindgen(js_name = openWithRecovery)]
pub fn open_with_recovery(key: Vec<u8>, namespace: &str, user: &str, sealed: &[u8]) -> Result<Secret, JsError> {
    let key = owned::<32>(key, "a recovery key has 32 bytes")?;
    let opened = e2ee::open(&key, recovery_context(namespace, user), &envelope(sealed)?);
    Ok(Secret(opened.map_err(|_| fail("key"))?))
}

/// The HPKE `info` of a device envelope.
#[wasm_bindgen(js_name = deviceInfo)]
pub fn device_info(namespace: &str, user: &str, device_id: &str) -> Result<Vec<u8>, JsError> {
    Ok(DeviceContext { namespace, user, device: device(device_id)? }.info())
}

/// Seals the identity secret to a user device's encryption key of `suite` (`xwing` or `x25519`). The answer is the
/// device envelope's bytes: enc, ciphertext, tag.
#[wasm_bindgen(js_name = sealToDevice)]
pub fn seal_to_device(
    suite_text: &str,
    enc_key: &[u8],
    namespace: &str,
    user: &str,
    device_id: &str,
    identity: &Secret,
) -> Result<Vec<u8>, JsError> {
    let suite = suite(suite_text)?;
    if enc_key.len() != suite.key_len() {
        return Err(fail("malformed"));
    }
    let context = DeviceContext { namespace, user, device: device(device_id)? };
    let sealed = e2ee::seal_to_device(&mut Random, suite, enc_key, context, &identity.0);
    Ok(sealed.map_err(|_| fail("key"))?.to_bytes())
}

/// Opens a device envelope (its bytes) of `suite` with the device's private key of the same suite.
#[wasm_bindgen(js_name = openOnDevice)]
pub fn open_on_device(
    suite_text: &str,
    device_key: Vec<u8>,
    namespace: &str,
    user: &str,
    device_id: &str,
    sealed: &[u8],
) -> Result<Secret, JsError> {
    let key = private_key(suite_text, device_key)?;
    let context = DeviceContext { namespace, user, device: device(device_id)? };
    let sealed = DeviceEnvelope::from_bytes(key.suite(), sealed).ok_or_else(|| fail("malformed"))?;
    Ok(Secret(e2ee::open_on_device(&key, context, &sealed).map_err(|_| fail("key"))?))
}

/// The public key of a device's private key of `suite`: 32 bytes for `x25519`, 1,216 for `xwing`.
#[wasm_bindgen(js_name = devicePublicKey)]
pub fn device_public_key(suite_text: &str, device_key: Vec<u8>) -> Result<Vec<u8>, JsError> {
    private_key(suite_text, device_key)?.public().map_err(|_| fail("key"))
}

/// Seals the application's data with the identity secret. `aad` is what the data belongs to.
#[wasm_bindgen(js_name = sealData)]
pub fn seal_data(
    identity: &Secret,
    namespace: &str,
    user: &str,
    purpose: &str,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, JsError> {
    let context = DataContext { namespace, user, purpose, aad };
    e2ee::seal_data(&mut Random, &identity.0, context, plaintext).map_err(|_| fail("key"))
}

/// Opens what [`seal_data`] sealed.
#[wasm_bindgen(js_name = openData)]
pub fn open_data(
    identity: &Secret,
    namespace: &str,
    user: &str,
    purpose: &str,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, JsError> {
    let context = DataContext { namespace, user, purpose, aad };
    Ok(e2ee::open_data(&identity.0, context, sealed).map_err(|_| fail("key"))?.to_vec())
}
