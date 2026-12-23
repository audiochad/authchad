//! Device tokens, after OWASP's "device cookies": the count of one identifier does not block the devices that signed in
//! with it before (spec 22).
//!
//! A right password gets a device token: a sealed state of its own kind that names the lookup key of the identifier, for
//! [`DEVICE_SECS`]. A sign-in that sends a valid token of the same identifier counts for the pair of the token and the
//! identifier ([`PER_DEVICE_PER_HOUR`](crate::PER_DEVICE_PER_HOUR)), and not for the identifier. Every other token counts
//! as no token. So a person who knows an identifier can block only sign-ins from new devices for it, an hour at a time.
//!
//! The check of a token is one MAC for every identifier, and a token is only issued after a right password: it shows
//! nothing about other accounts.

use alloc::format;
use alloc::string::String;

use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::b64;
use auth_chad_core::{Ctx, Draws, Error, ceremony};
use serde::{Deserialize, Serialize};

const KIND: &str = "password_device";
/// How long a device token works: 180 days. Each good sign-in gives a new one.
pub const DEVICE_SECS: u64 = 180 * 24 * 60 * 60;

/// A device token. Its value is no secret of the account, but it is the client's own: keep it out of logs.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceToken(String);

impl core::fmt::Debug for DeviceToken {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("DeviceToken(..)")
    }
}

impl DeviceToken {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

#[derive(Serialize, Deserialize)]
struct Device {
    /// SHA-256 of the lookup key, so the token does not carry the identifier.
    identifier: String,
}

fn of(key: &str) -> String {
    b64(&sha256(key.as_bytes()))
}

/// A new token for the lookup key `key`.
pub(crate) fn issue(ctx: &Ctx<'_>, draws: &mut impl Draws, key: &str) -> Result<DeviceToken, Error> {
    let data = Device { identifier: of(key) };
    let started = ceremony::start_until(ctx, draws, KIND, data, ctx.now.plus(DEVICE_SECS))?;
    Ok(DeviceToken(started.ceremony))
}

/// The place of the count of a try for the lookup key `key`: of the pair if `token` is a valid token of `key`, else of the
/// identifier ([`crate::identifier_place`]), with the most tries of each.
pub(crate) fn place(ctx: &Ctx<'_>, name: &str, key: &str, token: Option<&str>) -> (String, usize) {
    let identifier = of(key);
    let valid = token.and_then(|t| ceremony::finish::<Device>(ctx, KIND, t).ok());
    match valid.filter(|v| v.data.identifier == identifier) {
        Some(v) => {
            let pair = sha256(&[v.challenge.as_slice(), identifier.as_bytes()].concat());
            (format!("{name}_device.{}", b64(&pair)), crate::PER_DEVICE_PER_HOUR)
        }
        None => (crate::identifier_place(name, key), crate::PER_IDENTIFIER_PER_HOUR),
    }
}
