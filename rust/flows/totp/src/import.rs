//! Confirmed TOTP of another system, moved into the table (spec 23). There is no route: it is server code, for example a
//! task that runs once for each account.
//!
//! Only the fixed profile imports: HMAC-SHA1, 30 seconds, 6 digits. A secret of another profile would give other codes,
//! and the person would be locked out.

use alloc::vec::Vec;

use auth_chad_core::owner;
use auth_chad_core::row::Field;
use auth_chad_core::rows::User;
use auth_chad_core::{Code, Ctx, Decision, Draws, Error, Keys, Reader, UserId, Write};

use crate::enrol::row_of;
use crate::{IMPORT_MAX_LEN, IMPORT_MIN_LEN, open, seal, settings, unbase32};

/// Imports the base32 secret of `user` as confirmed TOTP, encrypted at once. `last_step` is the last step that the old
/// system accepted, if it kept one. The account needs a password (`not_found` otherwise). A secret that is no base32, or
/// shorter than [`IMPORT_MIN_LEN`] or longer than [`IMPORT_MAX_LEN`] bytes, is `invalid_request`. The answer is `false`
/// and has no writes when the account has this secret already, so a second run changes nothing; another secret replaces
/// the old one. One commit for each account.
pub async fn import(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    previous: &[Keys],
    user: UserId,
    base32: &str,
    last_step: Option<u64>,
) -> Result<Decision<bool>, Error> {
    settings(ctx)?;
    let secret = unbase32(base32).ok_or(Code::InvalidRequest)?;
    if !(IMPORT_MIN_LEN..=IMPORT_MAX_LEN).contains(&secret.len()) {
        return Err(Code::InvalidRequest.into());
    }
    let account = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let password = owner::password(ctx, reader, user).await?.ok_or(Code::NotFound)?;
    let old = row_of(ctx, reader, user).await?;
    if let Some(old) = &old
        && old.row.confirmed.is_some()
        && open(ctx, previous, &old.row).is_ok_and(|(same, _)| same.as_slice() == secret.as_slice())
    {
        return Ok(Decision { out: false, writes: Vec::new() });
    }
    let row = seal(ctx, draws, user, &secret)?.row(user, last_step, Some(ctx.now), ctx.now);
    let mut writes = Vec::from([account.touch(), password.require()]);
    writes.push(match old {
        Some(old) => old.replace(row),
        None => Write::insert(row),
    });
    Ok(Decision { out: true, writes })
}
