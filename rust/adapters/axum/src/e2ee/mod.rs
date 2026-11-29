//! End-to-end encryption in the routes: the client seals the identity key, and the routes keep the envelopes in the
//! commits that add, use and remove its passkeys and user devices. Without the `e2ee` feature, the types read any value
//! and every request that carries one is refused.

use auth_chad_core::row::Field as _;
use auth_chad_core::rows::Envelope as Row;
use auth_chad_core::{Code, Error, Reader, UserId, Write};

use crate::Refused;

#[cfg_attr(feature = "e2ee", path = "on.rs")]
#[cfg_attr(not(feature = "e2ee"), path = "off.rs")]
mod imp;

pub(crate) use imp::*;

/// The fields for end-to-end encryption are there exactly when the mode is on.
pub(crate) fn expect<T>(on: bool, given: Option<&T>) -> Result<(), Refused> {
    if on == given.is_some() { Ok(()) } else { Err(Refused(Code::InvalidRequest)) }
}

/// The write that removes a passkey's envelope, if it has one. Also without the mode: it can have been on before.
pub(crate) async fn detach(reader: &impl Reader, user: UserId, credential: &[u8]) -> Result<Option<Write>, Error> {
    let key = [user.store(), auth_chad_core::encoding::b64(credential).store()];
    Ok(reader.get::<Row>(&key).await?.map(|s| s.delete()))
}
