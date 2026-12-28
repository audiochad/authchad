//! TOTP as a second factor after a password, as an opt-in (spec 23, decision 013). Passkeys stay the recommendation: a
//! code that a person types into a false site works for the thief at once.
//!
//! The profile is fixed: RFC 6238 with HMAC-SHA1, steps of 30 seconds from the Unix epoch, and 6 digits. A code of the
//! current step or of one step either side is accepted, once: the account keeps the last accepted step, and a code of that
//! step or of an earlier one is refused. The secrets are 20 random bytes, encrypted at rest under a key from the master
//! key, so a stolen database alone does not give them.
//!
//! [`enrol`] adds and removes TOTP, [`sign_in`] is the second step of a sign-in with a password, and [`import`] moves
//! secrets of another system into the table.
#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod enrol;
pub mod import;
pub mod sign_in;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::encoding::labelled;
use auth_chad_core::rows::Totp as Row;
use auth_chad_core::shared::{ip_bucket, place};
use auth_chad_core::{Code, Ctx, Draws, Error, Keys, Reader, Totp, UnixTime, UserId, Write};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hmac::{Hmac, Mac};
use sha1::Sha1;
use zeroize::Zeroizing;

pub use auth_chad_core::outbox::{TOTP_CHANGED, TOTP_FAILED};

/// The length of a time step, in seconds.
pub const STEP_SECS: u64 = 30;
/// The digits of a code.
pub const DIGITS: usize = 6;
/// Steps that a code may be away from the current one, either side.
pub const WINDOW: u64 = 1;
/// The length of a new secret, in bytes: 160 bits, as RFC 4226 recommends.
pub const SECRET_LEN: usize = 20;
/// The shortest imported secret, in bytes (RFC 4226: at least 128 bits).
pub const IMPORT_MIN_LEN: usize = 16;
/// The longest imported secret, in bytes.
pub const IMPORT_MAX_LEN: usize = 64;
/// Codes for one account in an hour, from all its sign-in states and enrolments together.
pub const PER_ACCOUNT_PER_HOUR: usize = 5;
/// Codes from one client address in an hour, for all accounts together.
pub const PER_CLIENT_PER_HOUR: usize = 30;
/// The action that a proof must name to add TOTP.
pub const SET_ACTION: &str = "set_totp";
/// The action that a proof must name to remove TOTP.
pub const REMOVE_ACTION: &str = "remove_totp";

const HOUR: u64 = 60 * 60;
const NONCE_LEN: usize = 24;
const TAG_LEN: usize = 16;

/// The settings, or `not_found` while TOTP or passwords are off.
pub fn settings(ctx: &Ctx<'_>) -> Result<Totp, Error> {
    ctx.config.totp().ok_or_else(|| Code::NotFound.into())
}

/// The time step of `now`.
pub const fn step(now: UnixTime) -> u64 {
    now.0 / STEP_SECS
}

/// HOTP (RFC 4226) of `counter`: HMAC-SHA1, then the dynamic truncation, as a number below `10^digits`. `digits` is 1 to 9.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> Result<u32, Error> {
    let mut mac = <Hmac<Sha1> as KeyInit>::new_from_slice(secret).map_err(|_| Code::Backend)?;
    mac.update(&counter.to_be_bytes());
    let hash = mac.finalize().into_bytes();
    let offset = usize::from(hash.last().copied().unwrap_or_default() & 0x0f);
    let four: [u8; 4] = hash.get(offset..offset + 4).and_then(|b| b.try_into().ok()).ok_or(Code::Backend)?;
    let binary = u32::from_be_bytes(four) & 0x7fff_ffff;
    let modulus = 10u32.checked_pow(digits).filter(|_| (1..=9).contains(&digits)).ok_or(Code::Backend)?;
    Ok(binary % modulus)
}

/// The code of the profile for time step `step`, as its digits.
pub fn code(secret: &[u8], step: u64) -> Result<[u8; DIGITS], Error> {
    let mut value = hotp(secret, step, 6)?;
    let mut out = [b'0'; DIGITS];
    for digit in out.iter_mut().rev() {
        *digit = b'0' + u8::try_from(value % 10).map_err(|_| Code::Backend)?;
        value /= 10;
    }
    Ok(out)
}

/// The digits that a person typed, without spaces. Anything else is no code.
fn typed(text: &str) -> Option<[u8; DIGITS]> {
    let mut out = [0; DIGITS];
    let mut digits = text.bytes().filter(|b| *b != b' ');
    for slot in &mut out {
        *slot = digits.next().filter(u8::is_ascii_digit)?;
    }
    digits.next().is_none().then_some(out)
}

fn same(a: [u8; DIGITS], b: [u8; DIGITS]) -> bool {
    a.iter().zip(b).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// The step of the window around `now` whose code `text` is, if that step is after `last`. Every step of the window is
/// computed and compared in constant time, whatever matches, so the time does not show which one did.
pub fn matching(secret: &[u8], text: &str, now: UnixTime, last: Option<u64>) -> Result<Option<u64>, Error> {
    let given = typed(text);
    let current = step(now);
    let mut found = None;
    for candidate in current.saturating_sub(WINDOW)..=current.saturating_add(WINDOW) {
        let right = code(secret, candidate)?;
        let hit = given.is_some_and(|g| same(g, right));
        let fresh = last.is_none_or(|l| candidate > l);
        if hit && fresh && found.is_none() {
            found = Some(candidate);
        }
    }
    Ok(found)
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Base32 of RFC 4648 without padding, as authenticator apps read it.
pub fn base32(bytes: &[u8]) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len().div_ceil(5) * 8));
    let (mut buffer, mut bits) = (0u16, 0u32);
    for byte in bytes {
        buffer = (buffer << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(BASE32.get(usize::from((buffer >> bits) & 31)).copied().unwrap_or(b'A')));
        }
        buffer &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(BASE32.get(usize::from((buffer << (5 - bits)) & 31)).copied().unwrap_or(b'A')));
    }
    out
}

/// The bytes of base32 text (RFC 4648), strictly. Lower case reads as upper case, and ASCII spaces are left out. Padding
/// is optional, but if there is any it is only at the end and of the right amount. A length of digits whose remainder
/// modulo 8 is 1, 3 or 6, unused bits that are not zero, and any other character are `None`.
pub fn unbase32(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let digits = Zeroizing::new(text.bytes().filter(|b| *b != b' ').collect::<Vec<u8>>());
    let end = digits.iter().position(|b| *b == b'=').unwrap_or(digits.len());
    let (body, padding) = digits.split_at(end);
    let pad = match body.len() % 8 {
        0 => 0,
        2 => 6,
        4 => 4,
        5 => 3,
        7 => 1,
        _ => return None,
    };
    if !padding.is_empty() && (padding.len() != pad || padding.iter().any(|b| *b != b'=')) {
        return None;
    }
    let mut out = Zeroizing::new(Vec::with_capacity(body.len() * 5 / 8));
    let (mut buffer, mut bits) = (0u16, 0u32);
    for c in body {
        let value = BASE32.iter().position(|v| *v == c.to_ascii_uppercase())?;
        buffer = (buffer << 5) | u16::try_from(value).ok()?;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(u8::try_from(buffer >> bits).ok()?);
            buffer &= (1 << bits) - 1;
        }
    }
    (buffer == 0).then_some(out)
}

fn percent(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let hex = |n: u8| char::from(b"0123456789ABCDEF".get(usize::from(n)).copied().unwrap_or(b'0'));
            out.extend(['%', hex(b >> 4), hex(b & 15)]);
        }
    }
    out
}

/// The `otpauth://` URI of a secret, which authenticator apps read from a QR code. `issuer` names the service and
/// `account` the account, both shown in the app.
pub fn uri(issuer: &str, account: &str, secret: &[u8]) -> Zeroizing<String> {
    let (issuer, account) = (percent(issuer), percent(account));
    let secret = base32(secret);
    Zeroizing::new(format!(
        "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        secret.as_str()
    ))
}

fn aad(namespace: &str, user: UserId) -> Vec<u8> {
    labelled(&[namespace, "/totp-secret"], &[&user.0])
}

/// A secret, encrypted for the row of `user` under the current key, with a fresh nonce.
pub(crate) struct Sealed {
    secret: Vec<u8>,
    nonce: Vec<u8>,
    key: String,
}

pub(crate) fn seal(ctx: &Ctx<'_>, draws: &mut impl Draws, user: UserId, secret: &[u8]) -> Result<Sealed, Error> {
    let nonce: [u8; NONCE_LEN] = draws.bytes("totp_nonce");
    let mut text = Zeroizing::new(Vec::with_capacity(secret.len() + TAG_LEN));
    text.extend_from_slice(secret);
    let tag = XChaCha20Poly1305::new(ctx.keys.totp_secret().into())
        .encrypt_inout_detached(&XNonce::from(nonce), &aad(&ctx.config.namespace, user), text.as_mut_slice().into())
        .map_err(|_| Code::Backend)?;
    let mut out = text.to_vec();
    out.extend_from_slice(&tag);
    Ok(Sealed { secret: out, nonce: nonce.to_vec(), key: ctx.keys.totp_secret_id() })
}

/// The secret of a row, and whether its key is an older one, so that the commit encrypts it again under the current key.
/// A row of an unknown key, or one that does not decrypt, is `backend`: the server lacks a previous master key.
pub(crate) fn open(ctx: &Ctx<'_>, previous: &[Keys], row: &Row) -> Result<(Zeroizing<Vec<u8>>, bool), Error> {
    let current = ctx.keys.totp_secret_id() == row.key;
    let keys =
        core::iter::once(ctx.keys).chain(previous).find(|k| k.totp_secret_id() == row.key).ok_or(Code::Backend)?;
    let nonce: [u8; NONCE_LEN] = row.nonce.as_slice().try_into().map_err(|_| Code::Backend)?;
    let end = row.secret.len().checked_sub(TAG_LEN).ok_or(Code::Backend)?;
    let mut text = Zeroizing::new(row.secret.clone());
    let (body, tag) = text.split_at_mut(end);
    let tag = <[u8; TAG_LEN]>::try_from(&*tag).map_err(|_| Code::Backend)?;
    XChaCha20Poly1305::new(keys.totp_secret().into())
        .decrypt_inout_detached(&XNonce::from(nonce), &aad(&ctx.config.namespace, row.user), body.into(), (&tag).into())
        .map_err(|_| Code::Backend)?;
    text.truncate(end);
    Ok((text, !current))
}

impl Sealed {
    pub(crate) fn row(
        self,
        user: UserId,
        last_step: Option<u64>,
        confirmed: Option<UnixTime>,
        created: UnixTime,
    ) -> Row {
        Row { user, secret: self.secret, nonce: self.nonce, key: self.key, last_step, confirmed, created }
    }
}

/// `row` after an accepted code of `step`: encrypted again under the current key if it was of an older one.
pub(crate) fn accepted(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    row: &Row,
    secret: &[u8],
    stale: bool,
    step: u64,
) -> Result<Row, Error> {
    let confirmed = Some(row.confirmed.unwrap_or(ctx.now));
    if stale {
        return Ok(seal(ctx, draws, row.user, secret)?.row(row.user, Some(step), confirmed, row.created));
    }
    Ok(Row { last_step: Some(step), confirmed, ..row.clone() })
}

/// Counts a code for the account and for the client address before its check. Full is `rate_limited`. The flag says that
/// this code takes the last place of the account's count.
pub(crate) async fn tries(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    user: UserId,
    client: &str,
) -> Result<([Write; 2], bool), Error> {
    let account = format!("totp_user.{}", auth_chad_core::encoding::b64(&user.0));
    let address = format!("totp_ip.{}", ip_bucket(Some(client)));
    let by_account = place(reader, &account, ctx.now, HOUR, PER_ACCOUNT_PER_HOUR).await?;
    let full = place(reader, &account, ctx.now, HOUR, PER_ACCOUNT_PER_HOUR - 1).await?.is_none();
    let by_address = place(reader, &address, ctx.now, HOUR, PER_CLIENT_PER_HOUR).await?;
    match (by_account, by_address) {
        (Some(a), Some(b)) => Ok(([a, b], full)),
        _ => Err(Code::RateLimited.into()),
    }
}

#[cfg(test)]
mod tests;
