#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod cbor;

use alloc::vec::Vec;

use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::b64;
use auth_chad_keys::PublicKey;
use serde::de::IgnoredAny;
use serde::{Deserialize, Deserializer};

use crate::cbor::{Item, lookup};

const FLAG_UP: u8 = 0x01;
const FLAG_UV: u8 = 0x04;
const FLAG_BE: u8 = 0x08;
const FLAG_BS: u8 = 0x10;
const FLAG_AT: u8 = 0x40;
const FLAG_ED: u8 = 0x80;
const MAX_CREDENTIAL_ID: usize = 1023;

/// COSE algorithms that a registration offers, best first.
pub const ALGORITHMS: [i64; 3] = [-7, -8, -257];

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum WebauthnError {
    #[error("malformed client data")]
    ClientData,
    #[error("wrong ceremony type")]
    Type,
    #[error("challenge mismatch")]
    Challenge,
    #[error("origin not allowed")]
    Origin,
    #[error("malformed authenticator data")]
    AuthenticatorData,
    #[error("RP ID mismatch")]
    RpId,
    #[error("required flags missing or inconsistent")]
    Flags,
    #[error("unsupported attestation")]
    Attestation,
    #[error("unsupported or malformed public key")]
    PublicKey,
    #[error("bad signature")]
    Signature,
    #[error("signature counter went backwards")]
    Counter,
}

#[derive(Clone, Copy, Debug)]
pub struct RelyingParty<'a> {
    pub id: &'a str,
    pub origins: &'a [&'a str],
    pub require_user_verification: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Registration {
    pub credential_id: Vec<u8>,
    pub public_key: Vec<u8>,
    pub sign_count: u32,
    pub aaguid: [u8; 16],
    /// The passkey can sync. It never changes after registration.
    pub backup_eligible: bool,
}

#[derive(Deserialize)]
struct ClientData<'a> {
    #[serde(rename = "type")]
    kind: &'a str,
    challenge: &'a str,
    origin: &'a str,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: bool,
    #[serde(rename = "topOrigin", default, deserialize_with = "present")]
    has_top_origin: bool,
}

fn present<'de, D: Deserializer<'de>>(d: D) -> Result<bool, D::Error> {
    IgnoredAny::deserialize(d).map(|_| true)
}

fn check_client_data(rp: &RelyingParty<'_>, json: &[u8], kind: &str, challenge: &[u8]) -> Result<(), WebauthnError> {
    let text = core::str::from_utf8(json).map_err(|_| WebauthnError::ClientData)?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let data: ClientData<'_> = serde_json::from_str(text).map_err(|_| WebauthnError::ClientData)?;
    if data.kind != kind {
        return Err(WebauthnError::Type);
    }
    if data.challenge != b64(challenge) {
        return Err(WebauthnError::Challenge);
    }
    if data.cross_origin || data.has_top_origin || !rp.origins.contains(&data.origin) {
        return Err(WebauthnError::Origin);
    }
    Ok(())
}

struct AuthData<'a> {
    flags: u8,
    sign_count: u32,
    rest: &'a [u8],
}

fn parse_auth_data<'a>(rp: &RelyingParty<'_>, data: &'a [u8]) -> Result<AuthData<'a>, WebauthnError> {
    if data.len() < 37 {
        return Err(WebauthnError::AuthenticatorData);
    }
    let (hash, rest) = data.split_at(32);
    if hash != sha256(rp.id.as_bytes()) {
        return Err(WebauthnError::RpId);
    }
    let (&flags, rest) = rest.split_first().ok_or(WebauthnError::AuthenticatorData)?;
    let (count, rest) = rest.split_at(4);
    let sign_count = u32::from_be_bytes(count.try_into().map_err(|_| WebauthnError::AuthenticatorData)?);
    let uv_ok = !rp.require_user_verification || flags & FLAG_UV != 0;
    let backup_ok = flags & FLAG_BE != 0 || flags & FLAG_BS == 0;
    if flags & FLAG_UP == 0 || !uv_ok || !backup_ok {
        return Err(WebauthnError::Flags);
    }
    Ok(AuthData { flags, sign_count, rest })
}

fn read_cbor<'a>(input: &mut &'a [u8]) -> Result<Item<'a>, WebauthnError> {
    cbor::item(input).ok_or(WebauthnError::AuthenticatorData)
}

fn read_extensions(flags: u8, rest: &mut &[u8]) -> Result<(), WebauthnError> {
    if flags & FLAG_ED != 0 && read_cbor(rest)?.map().is_none() {
        return Err(WebauthnError::AuthenticatorData);
    }
    if rest.is_empty() { Ok(()) } else { Err(WebauthnError::AuthenticatorData) }
}

fn bytes32(v: Option<&Item<'_>>) -> Result<[u8; 32], WebauthnError> {
    v.and_then(Item::bytes).and_then(|b| b.try_into().ok()).ok_or(WebauthnError::PublicKey)
}

/// A COSE key with exactly the required members.
pub fn parse_key(cose: &[u8]) -> Result<PublicKey, WebauthnError> {
    let refused = WebauthnError::PublicKey;
    let mut input = cose;
    let value = cbor::item(&mut input).ok_or(refused)?;
    if !input.is_empty() {
        return Err(refused);
    }
    let map = value.map().ok_or(refused)?;
    let at = |k| lookup(map, &Item::Int(k));
    let number = |k| at(k).and_then(Item::int);
    let key = match (number(1), number(3), number(-1), map.len()) {
        (Some(2), Some(-7), Some(1), 5) => PublicKey::es256(&bytes32(at(-2))?, &bytes32(at(-3))?),
        (Some(1), Some(-8), Some(6), 4) => PublicKey::ed25519(&bytes32(at(-2))?),
        (Some(3), Some(-257), None, 4) => {
            let part = |k| at(k).and_then(Item::bytes).ok_or(refused);
            PublicKey::rs256(part(-1)?, part(-2)?)
        }
        _ => return Err(refused),
    };
    key.map_err(|_| refused)
}

fn text_key<'m, 'a>(map: &'m [(Item<'a>, Item<'a>)], key: &str) -> Option<&'m Item<'a>> {
    map.iter().find(|(k, _)| k.text() == Some(key)).map(|(_, v)| v)
}

pub fn verify_registration(
    rp: &RelyingParty<'_>,
    challenge: &[u8],
    client_data_json: &[u8],
    attestation_object: &[u8],
) -> Result<Registration, WebauthnError> {
    check_client_data(rp, client_data_json, "webauthn.create", challenge)?;
    let mut input = attestation_object;
    let object = read_cbor(&mut input).map_err(|_| WebauthnError::Attestation)?;
    let map = object.map().ok_or(WebauthnError::Attestation)?;
    let fmt = text_key(map, "fmt").and_then(Item::text);
    let statement_empty = text_key(map, "attStmt").and_then(Item::map).is_some_and(<[_]>::is_empty);
    if !input.is_empty() || map.len() != 3 || fmt != Some("none") || !statement_empty {
        return Err(WebauthnError::Attestation);
    }
    let auth_data = text_key(map, "authData").and_then(Item::bytes).ok_or(WebauthnError::AuthenticatorData)?;
    let parsed = parse_auth_data(rp, auth_data)?;
    if parsed.flags & FLAG_AT == 0 || parsed.rest.len() < 18 {
        return Err(WebauthnError::AuthenticatorData);
    }
    let (aaguid, rest) = parsed.rest.split_at(16);
    let (len, rest) = rest.split_at(2);
    let len = usize::from(u16::from_be_bytes(len.try_into().map_err(|_| WebauthnError::AuthenticatorData)?));
    if len == 0 || len > MAX_CREDENTIAL_ID || rest.len() < len {
        return Err(WebauthnError::AuthenticatorData);
    }
    let (credential_id, mut rest) = rest.split_at(len);
    let key_start = rest;
    read_cbor(&mut rest)?;
    let public_key = key_start.get(..key_start.len() - rest.len()).ok_or(WebauthnError::AuthenticatorData)?;
    read_extensions(parsed.flags, &mut rest)?;
    parse_key(public_key)?;
    Ok(Registration {
        credential_id: credential_id.to_vec(),
        public_key: public_key.to_vec(),
        sign_count: parsed.sign_count,
        aaguid: aaguid.try_into().map_err(|_| WebauthnError::AuthenticatorData)?,
        backup_eligible: parsed.flags & FLAG_BE != 0,
    })
}

#[derive(Clone, Copy, Debug)]
pub struct AssertionInput<'a> {
    pub client_data_json: &'a [u8],
    pub authenticator_data: &'a [u8],
    pub signature: &'a [u8],
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Assertion {
    pub sign_count: u32,
    pub backup_eligible: bool,
}

pub fn verify_assertion(
    rp: &RelyingParty<'_>,
    challenge: &[u8],
    public_key: &[u8],
    stored_sign_count: u32,
    input: AssertionInput<'_>,
) -> Result<Assertion, WebauthnError> {
    check_client_data(rp, input.client_data_json, "webauthn.get", challenge)?;
    let mut parsed = parse_auth_data(rp, input.authenticator_data)?;
    if parsed.flags & FLAG_AT != 0 {
        return Err(WebauthnError::AuthenticatorData);
    }
    read_extensions(parsed.flags, &mut parsed.rest)?;
    let mut message = Vec::with_capacity(input.authenticator_data.len() + 32);
    message.extend_from_slice(input.authenticator_data);
    message.extend_from_slice(&sha256(input.client_data_json));
    parse_key(public_key)?.verify_der(&message, input.signature).map_err(|_| WebauthnError::Signature)?;
    let regressed = (parsed.sign_count != 0 || stored_sign_count != 0) && parsed.sign_count <= stored_sign_count;
    if regressed {
        return Err(WebauthnError::Counter);
    }
    Ok(Assertion { sign_count: parsed.sign_count, backup_eligible: parsed.flags & FLAG_BE != 0 })
}

#[cfg(test)]
mod conformance;
#[cfg(test)]
mod tests;

#[cfg(any(test, feature = "testing"))]
pub mod testing;
