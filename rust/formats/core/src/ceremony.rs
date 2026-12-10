use alloc::string::String;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

use crate::crypto::{equal, sha256};
use crate::encoding::{b64, b64_into, unb64, unb64_array};
use crate::row::Field;
use crate::rows::Used;
use crate::{Code, Ctx, Draws, Error, Reader, Tenant, UnixTime, Write};

#[derive(Serialize, Deserialize)]
struct State<T> {
    #[serde(with = "crate::encoding::serde_b64::array")]
    challenge: [u8; 32],
    tenant: Tenant,
    expires: u64,
    kind: String,
    data: T,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Started {
    pub ceremony: String,
    pub challenge: [u8; 32],
}

#[derive(Debug)]
pub struct Finished<T> {
    pub challenge: [u8; 32],
    pub data: T,
    /// Marks the ceremony as used. It belongs in the same commit as the result.
    pub used: Write,
}

/// State that the client carries, protected by a MAC.
pub fn start<T: Serialize>(ctx: &Ctx<'_>, draws: &mut impl Draws, kind: &str, data: T) -> Result<Started, Error> {
    start_until(ctx, draws, kind, data, ctx.now.plus(ctx.config.limits.ceremony))
}

/// [`start`] with an end of its own, for a state that waits for a mail.
pub fn start_until<T: Serialize>(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    kind: &str,
    data: T,
    expires: UnixTime,
) -> Result<Started, Error> {
    let challenge = draws.bytes("challenge");
    let state = State { challenge, tenant: ctx.tenant, expires: expires.0, kind: kind.into(), data };
    let json = serde_json::to_vec(&state).map_err(|_| Code::Backend)?;
    let tag = ctx.keys.ceremony_mac(&[&json])?;
    let mut ceremony = b64(&json);
    ceremony.push('.');
    b64_into(&tag, &mut ceremony);
    Ok(Started { ceremony, challenge })
}

/// Is the ceremony with this challenge used up? The commit of [`Finished::used`] decides: this only lets a flow go on
/// without it.
pub async fn is_used(reader: &impl Reader, challenge: &[u8; 32]) -> Result<bool, Error> {
    Ok(reader.get::<Used>(&[sha256(challenge).store()]).await?.is_some())
}

pub fn finish<T: DeserializeOwned>(ctx: &Ctx<'_>, kind: &str, ceremony: &str) -> Result<Finished<T>, Error> {
    let refused = || Error(Code::Ceremony);
    if ceremony.len() > 8192 {
        return Err(refused());
    }
    let (body, tag) = ceremony.split_once('.').ok_or_else(refused)?;
    let json = unb64(body).map_err(|_| refused())?;
    let tag = unb64_array(tag).map_err(|_| refused())?;
    if !equal(&ctx.keys.ceremony_mac(&[&json])?, &tag) {
        return Err(refused());
    }
    let state: State<T> = serde_json::from_slice(&json).map_err(|_| refused())?;
    if state.kind != kind || state.tenant != ctx.tenant || state.expires <= ctx.now.0 {
        return Err(refused());
    }
    let used = Used { hash: sha256(&state.challenge), expires: UnixTime(state.expires) };
    Ok(Finished { challenge: state.challenge, data: state.data, used: Write::insert(used) })
}
