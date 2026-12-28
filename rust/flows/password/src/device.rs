//! Device tokens, after OWASP's "device cookies": the count of one identifier does not block the devices that signed in
//! with it before (spec 22).
//!
//! A right password gets a device token: a sealed state of its own kind that names the lookup key of the identifier, the
//! account and the time of the last change of its password, for [`DEVICE_SECS`]. A sign-in that sends a token counts for
//! the pair of the token and the identifier ([`PER_DEVICE_PER_HOUR`](crate::PER_DEVICE_PER_HOUR)), and not for the
//! identifier, if the token is valid, of the same identifier, and the lookup finds the same account, not disabled, with a
//! password of the same change. Every other token counts as no token. So a change of the password, a deletion, a disable
//! and an identifier that another account has now revoke the tokens. A person who knows an identifier can block only
//! sign-ins from new devices for it, an hour at a time.
//!
//! The check of a token is one MAC and the same comparisons for every identifier, an unknown one included, and a token is
//! only issued after a right password: it shows nothing about other accounts.

use alloc::format;
use alloc::string::String;

use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::b64;
use auth_chad_core::{Ctx, Draws, Error, UnixTime, UserId, ceremony};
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
pub(crate) struct Device {
    /// SHA-256 of the lookup key, so the token does not carry the identifier.
    identifier: String,
    user: UserId,
    /// The `changed` time of the password row when the token was issued.
    changed: UnixTime,
}

fn of(key: &str) -> String {
    b64(&sha256(key.as_bytes()))
}

/// A new token for the lookup key `key` of `user`, whose password row has this `changed` time.
pub(crate) fn issue(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    key: &str,
    user: UserId,
    changed: UnixTime,
) -> Result<DeviceToken, Error> {
    let data = Device { identifier: of(key), user, changed };
    let started = ceremony::start_until(ctx, draws, KIND, data, ctx.now.plus(DEVICE_SECS))?;
    Ok(DeviceToken(started.ceremony))
}

/// A token whose seal, kind and end are right, with its challenge. Nothing more is checked yet.
pub(crate) fn opened(ctx: &Ctx<'_>, token: Option<&str>) -> Option<([u8; 32], Device)> {
    let found = ceremony::finish::<Device>(ctx, KIND, token?).ok()?;
    Some((found.challenge, found.data))
}

/// What the lookup found for the identifier: the account ID (one of nobody if none), whether it is disabled, and the
/// `changed` time of its password row (none without one).
pub(crate) struct Looked {
    pub(crate) user: UserId,
    pub(crate) disabled: bool,
    pub(crate) changed: Option<UnixTime>,
}

/// The place of the count of a try for the lookup key `key`, with the most tries: of the pair if `token` holds `key`, the
/// account and the password change that the lookup found, else of the identifier ([`crate::identifier_place`]). The
/// comparisons are the same for every identifier.
pub(crate) fn place(name: &str, key: &str, token: Option<&([u8; 32], Device)>, looked: &Looked) -> (String, usize) {
    let identifier = of(key);
    let valid = token.filter(|(_, d)| {
        // Every comparison runs, also after one that fails.
        let checks =
            [d.identifier == identifier, d.user == looked.user, Some(d.changed) == looked.changed, !looked.disabled];
        checks.iter().all(|c| *c)
    });
    match valid {
        Some((challenge, _)) => {
            let pair = sha256(&[challenge.as_slice(), identifier.as_bytes()].concat());
            (format!("{name}_device.{}", b64(&pair)), crate::PER_DEVICE_PER_HOUR)
        }
        None => (crate::identifier_place(name, key), crate::PER_IDENTIFIER_PER_HOUR),
    }
}
