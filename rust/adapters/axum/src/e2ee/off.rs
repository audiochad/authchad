//! Without the `e2ee` feature: the mode is never on, so [`super::expect`] refuses every value of these types before the
//! functions here run. They refuse too.

use core::future::{Ready, ready};

use auth_chad_core::{Code, Ctx, Error, Keys, Reader, UserId, Write};
use serde::de::{Deserialize, Deserializer, IgnoredAny};
use serde::{Serialize, Serializer};

/// Any value. Its presence is refused. Not `Copy`: the functions here take it by reference, as the functions with the
/// feature `e2ee` take their larger envelope.
#[derive(Clone, Debug)]
pub(crate) struct Envelope;

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(d).map(|_| Self)
    }
}

impl Serialize for Envelope {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_none()
    }
}

pub(crate) type DeviceEnvelope = Envelope;

/// Any value. Its presence is refused.
pub(crate) struct SignupKeys;

impl<'de> Deserialize<'de> for SignupKeys {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        IgnoredAny::deserialize(d).map(|_| Self)
    }
}

impl SignupKeys {
    #[expect(clippy::unused_self, reason = "the same method as the keys with the feature e2ee")]
    pub(crate) const fn recovery_verifier(&self) -> Option<([u8; 32], Option<&str>)> {
        None
    }
}

fn off<T>() -> Result<T, Error> {
    Err(Code::InvalidRequest.into())
}

pub(crate) fn signup(_: &Ctx<'_>, _: UserId, _: &[u8], _: &SignupKeys) -> Result<Vec<Write>, Error> {
    off()
}

pub(crate) fn passkey(_: &Ctx<'_>, _: UserId, _: &[u8], _: &Envelope) -> Result<Write, Error> {
    off()
}

pub(crate) fn device(
    _: &Ctx<'_>,
    _: &impl Reader,
    _: UserId,
    _: auth_chad_core::DeviceId,
    _: Option<auth_chad_core::rows::DeviceSuite>,
    _: &DeviceEnvelope,
) -> Ready<Result<Write, Error>> {
    ready(off())
}

pub(crate) fn of_passkey(_: &impl Reader, _: UserId, _: &[u8]) -> Ready<Result<Option<Envelope>, Error>> {
    ready(Ok(None))
}

pub(crate) fn of_device(
    _: &impl Reader,
    _: &auth_chad_core::policy::Policy,
    _: auth_chad_core::UnixTime,
    _: UserId,
    _: auth_chad_core::DeviceId,
) -> Ready<Result<Option<DeviceEnvelope>, Error>> {
    ready(Ok(None))
}

pub(crate) fn recovery(_: &Ctx<'_>, _: &impl Reader, _: UserId, _: &Envelope) -> Ready<Result<Write, Error>> {
    ready(off())
}

pub(crate) fn recovery_or_decoy(_: &impl Reader, _: &Keys, _: UserId) -> Ready<Result<Envelope, Error>> {
    ready(off())
}
