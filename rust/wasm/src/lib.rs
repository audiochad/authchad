//! The end-to-end encryption of `auth-chad-e2ee` for the TypeScript client (`@auth-chad/client/e2ee`), compiled with
//! `wasm-bindgen`. It seals and opens the identity secret and the application's data. The TypeScript code runs the
//! flows and holds the secret between calls.

use auth_chad_core::{DeviceId, Draws};
use auth_chad_e2ee::{
    self as e2ee, Context, DataContext, DeviceContext, DeviceEnvelope, DeviceKey, Envelope, Method, RECOVERY_KID,
    SECRET_LEN,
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
    let fixed: [u8; N] = bytes.try_into().map_err(|_| fail(what))?;
    Ok(Zeroizing::new(fixed))
}

fn secret(bytes: &[u8]) -> Result<Zeroizing<[u8; SECRET_LEN]>, JsError> {
    array(bytes, "the identity secret has 64 bytes")
}

fn envelope(bytes: &[u8]) -> Result<Envelope, JsError> {
    Envelope::from_bytes(bytes).ok_or_else(|| fail("malformed"))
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

/// A new identity secret: 64 random bytes.
#[wasm_bindgen(js_name = newSecret)]
pub fn new_secret() -> Vec<u8> {
    Random.bytes::<SECRET_LEN>("identity").to_vec()
}

/// Seals the identity secret with a passkey's PRF output. The answer is the envelope's bytes: salt, nonce, ciphertext, tag.
#[wasm_bindgen(js_name = sealWithPasskey)]
pub fn seal_with_passkey(
    prf: &[u8],
    namespace: &str,
    user: &str,
    credential: &[u8],
    identity: &[u8],
) -> Result<Vec<u8>, JsError> {
    let prf = array::<32>(prf, "the PRF output has 32 bytes")?;
    let kid = e2ee::passkey_kid(credential);
    let sealed = e2ee::seal(&mut Random, &prf, passkey_context(namespace, user, &kid), &*secret(identity)?);
    Ok(sealed.map_err(|_| fail("key"))?.to_bytes())
}

/// Opens a passkey's envelope (its bytes) with its PRF output.
#[wasm_bindgen(js_name = openWithPasskey)]
pub fn open_with_passkey(
    prf: &[u8],
    namespace: &str,
    user: &str,
    credential: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, JsError> {
    let prf = array::<32>(prf, "the PRF output has 32 bytes")?;
    let kid = e2ee::passkey_kid(credential);
    let opened = e2ee::open(&prf, passkey_context(namespace, user, &kid), &envelope(sealed)?);
    Ok(opened.map_err(|_| fail("key"))?.to_vec())
}

/// Seals the identity secret with a recovery key. The answer is the envelope's bytes: salt, nonce, ciphertext, tag.
#[wasm_bindgen(js_name = sealWithRecovery)]
pub fn seal_with_recovery(key: &[u8], namespace: &str, user: &str, identity: &[u8]) -> Result<Vec<u8>, JsError> {
    let key = array::<32>(key, "a recovery key has 32 bytes")?;
    let sealed = e2ee::seal(&mut Random, &key, recovery_context(namespace, user), &*secret(identity)?);
    Ok(sealed.map_err(|_| fail("key"))?.to_bytes())
}

/// Opens the recovery envelope (its bytes) with the recovery key.
#[wasm_bindgen(js_name = openWithRecovery)]
pub fn open_with_recovery(key: &[u8], namespace: &str, user: &str, sealed: &[u8]) -> Result<Vec<u8>, JsError> {
    let key = array::<32>(key, "a recovery key has 32 bytes")?;
    let opened = e2ee::open(&key, recovery_context(namespace, user), &envelope(sealed)?);
    Ok(opened.map_err(|_| fail("key"))?.to_vec())
}

/// The HPKE `info` of a device envelope.
#[wasm_bindgen(js_name = deviceInfo)]
pub fn device_info(namespace: &str, user: &str, device_id: &str) -> Result<Vec<u8>, JsError> {
    Ok(DeviceContext { namespace, user, device: device(device_id)? }.info())
}

/// Seals the identity secret to a user device's X25519 key. The answer is the device envelope's bytes: enc, ciphertext, tag.
#[wasm_bindgen(js_name = sealToDevice)]
pub fn seal_to_device(
    enc_key: &[u8],
    namespace: &str,
    user: &str,
    device_id: &str,
    identity: &[u8],
) -> Result<Vec<u8>, JsError> {
    let recipient = array::<32>(enc_key, "an X25519 key has 32 bytes")?;
    let context = DeviceContext { namespace, user, device: device(device_id)? };
    let sealed = e2ee::seal_to_device(&mut Random, &recipient, context, &*secret(identity)?);
    Ok(sealed.map_err(|_| fail("key"))?.to_bytes())
}

/// Opens a device envelope (its bytes) with the device's X25519 private key.
#[wasm_bindgen(js_name = openOnDevice)]
pub fn open_on_device(
    device_key: &[u8],
    namespace: &str,
    user: &str,
    device_id: &str,
    sealed: &[u8],
) -> Result<Vec<u8>, JsError> {
    let key = array::<32>(device_key, "an X25519 key has 32 bytes")?;
    let context = DeviceContext { namespace, user, device: device(device_id)? };
    let sealed = DeviceEnvelope::from_bytes(sealed).ok_or_else(|| fail("malformed"))?;
    Ok(e2ee::open_on_device(&key, context, &sealed).map_err(|_| fail("key"))?.to_vec())
}

/// The public key of an X25519 private key.
#[wasm_bindgen(js_name = devicePublicKey)]
pub fn device_public_key(device_key: &[u8]) -> Result<Vec<u8>, JsError> {
    let key = DeviceKey::from_bytes(*array::<32>(device_key, "an X25519 key has 32 bytes")?);
    Ok(key.public().map_err(|_| fail("key"))?.to_vec())
}

/// Seals the application's data with the identity secret. `aad` is what the data belongs to.
#[wasm_bindgen(js_name = sealData)]
pub fn seal_data(
    identity: &[u8],
    namespace: &str,
    user: &str,
    purpose: &str,
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, JsError> {
    let context = DataContext { namespace, user, purpose, aad };
    e2ee::seal_data(&mut Random, &*secret(identity)?, context, plaintext).map_err(|_| fail("key"))
}

/// Opens what [`seal_data`] sealed.
#[wasm_bindgen(js_name = openData)]
pub fn open_data(
    identity: &[u8],
    namespace: &str,
    user: &str,
    purpose: &str,
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, JsError> {
    let context = DataContext { namespace, user, purpose, aad };
    Ok(e2ee::open_data(&*secret(identity)?, context, sealed).map_err(|_| fail("key"))?.to_vec())
}
