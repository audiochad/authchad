//! With the `e2ee` feature.

use auth_chad_core::policy::Policy;
use auth_chad_core::{Code, Ctx, DeviceId, Error, Keys, Reader, UnixTime, UserId, Write};
use auth_chad_e2ee::{self as e2ee, DeviceSuite, SECRET_LEN};
use serde::Deserialize;

pub(crate) use auth_chad_e2ee::{DeviceEnvelope, Envelope};

/// What a signup adds with end-to-end encryption.
#[derive(Deserialize)]
pub(crate) struct SignupKeys {
    /// The identity key, sealed with the new passkey's PRF output.
    envelope: Envelope,
    /// The identity key, sealed with the recovery key. With the verifier, or neither.
    #[serde(default)]
    recovery_envelope: Option<Envelope>,
    /// The public key of the recovery key's signer.
    #[serde(default, with = "auth_chad_core::encoding::serde_b64::option_array")]
    recovery_verifier: Option<[u8; 32]>,
    /// The ML-DSA-65 public key of the composite verifier.
    #[serde(default)]
    recovery_verifier_mldsa: Option<String>,
}

impl SignupKeys {
    pub(crate) fn recovery_verifier(&self) -> Option<([u8; 32], Option<&str>)> {
        self.recovery_verifier.map(|ed25519| (ed25519, self.recovery_verifier_mldsa.as_deref()))
    }
}

/// The envelopes of a signup. The recovery key's row comes with the signup's verifier.
pub(crate) fn signup(ctx: &Ctx<'_>, user: UserId, credential: &[u8], keys: &SignupKeys) -> Result<Vec<Write>, Error> {
    let mut writes = Vec::from([e2ee::attach_passkey(ctx, user, credential, &keys.envelope)]);
    match (&keys.recovery_envelope, keys.recovery_verifier) {
        (Some(envelope), Some(_)) => writes.push(e2ee::attach_recovery(ctx, user, envelope)),
        (None, None) => {}
        _ => return Err(Code::InvalidRequest.into()),
    }
    Ok(writes)
}

/// The envelope of the passkey that was used. A passkey from before the mode has none.
pub(crate) async fn of_passkey(
    reader: &impl Reader,
    user: UserId,
    credential: &[u8],
) -> Result<Option<Envelope>, Error> {
    match e2ee::envelope(reader, user, &e2ee::passkey_kid(credential)).await {
        Err(Error(Code::NotFound)) => Ok(None),
        found => found.map(Some),
    }
}

/// The write that stores a new passkey's envelope.
#[allow(clippy::unnecessary_wraps)]
pub(crate) fn passkey(ctx: &Ctx<'_>, user: UserId, credential: &[u8], envelope: &Envelope) -> Result<Write, Error> {
    Ok(e2ee::attach_passkey(ctx, user, credential, envelope))
}

/// The write that stores the envelope that the approval of a user device sealed to it, in place of an envelope that
/// the device had. The envelope has the suite of the device's key.
pub(crate) async fn device(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    user: UserId,
    device: DeviceId,
    suite: Option<DeviceSuite>,
    envelope: &DeviceEnvelope,
) -> Result<Write, Error> {
    if suite != Some(envelope.suite) {
        return Err(Code::InvalidRequest.into());
    }
    e2ee::store_device(ctx, reader, user, device, envelope).await
}

/// The envelope that was sealed to a user device, if it has one. After the policy's end date an `x25519` envelope is
/// left out: the person approves the device again.
pub(crate) async fn of_device(
    reader: &impl Reader,
    policy: &Policy,
    now: UnixTime,
    user: UserId,
    device: DeviceId,
) -> Result<Option<DeviceEnvelope>, Error> {
    let found = e2ee::device_envelope(reader, user, device).await?;
    Ok(found.filter(|e| e.suite != DeviceSuite::X25519 || policy.allows_x25519_envelope(now)))
}

/// The write that sets the recovery envelope.
pub(crate) async fn recovery(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    user: UserId,
    envelope: &Envelope,
) -> Result<Write, Error> {
    match e2ee::replace_recovery(ctx, reader, user, envelope).await {
        Err(Error(Code::NotFound)) => Ok(e2ee::attach_recovery(ctx, user, envelope)),
        other => other,
    }
}

/// The recovery envelope of the user in a recovery's options. For an unknown name those options name a stand-in user,
/// which has no envelope: the answer is then a decoy that looks the same and is the same each time. Both cases read
/// the store once, so the time does not show which names exist.
pub(crate) async fn recovery_or_decoy(reader: &impl Reader, keys: &Keys, user: UserId) -> Result<Envelope, Error> {
    match e2ee::envelope(reader, user, e2ee::RECOVERY_KID).await {
        Err(Error(Code::NotFound)) => {}
        found => return found,
    }
    let part = |n: u8| keys.link_mac(&[b"decoy-envelope", &[n], &user.0]);
    let (a, b, c) = (part(0)?, part(1)?, part(2)?);
    let mut ciphertext = [0; SECRET_LEN];
    ciphertext[..32].copy_from_slice(&b);
    ciphertext[32..].copy_from_slice(&c);
    let (mut nonce, mut tag) = ([0; 24], [0; 16]);
    nonce.copy_from_slice(&part(3)?[..24]);
    tag.copy_from_slice(&part(4)?[..16]);
    Ok(Envelope { salt: a, nonce, ciphertext, tag })
}
