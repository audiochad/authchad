//! Hashes of another system, moved into the table so that their people need no reset (spec 22). Server code only, like a
//! carry-over (spec 21): there is no route.
//!
//! Only Argon2 PHC strings import, with any parameters from 8 MiB and 1 pass, and without a pepper. Other schemes are not
//! supported: their people reset with an emailed proof. The next good sign-in rehashes an imported hash to the profile with
//! the pepper, in the commit of the session. Declare a sample of each set of parameters that the table still has
//! ([`Argon2id::with_imports`](crate::Argon2id::with_imports)), so that every sign-in does the same work.

use alloc::string::String;

use auth_chad_core::row::{Field, Row as _};
use auth_chad_core::rows::{Password as Row, User};
use auth_chad_core::store::Query;
use auth_chad_core::{Code, Ctx, Decision, Draws, Error, PasswordSignIn, Reader, UserId, Write};

use crate::hash::{Phc, Shape};
use crate::{IMPORTED, PROFILE};

/// Stores the imported hash `hash` of `user`. A text that is no Argon2 PHC string, or one below 8 MiB or 1 pass, is
/// `invalid_request`; an unknown user is `not_found`. The answer is `false`, without writes, if the user has a password
/// already: a second run changes nothing, and never takes back a rehash. Commit one account at a time; a conflict means
/// that the user changed at the same moment, so decide again.
pub async fn import(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    hash: &str,
) -> Result<Decision<bool>, Error> {
    let writes = first(ctx, draws, user, hash)?;
    let owner = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    if reader.get::<Row>(&[user.store()]).await?.is_some() {
        return Ok(Decision { out: false, writes: alloc::vec::Vec::new() });
    }
    Ok(Decision { out: true, writes: [owner.touch()].into_iter().chain(writes).collect() })
}

/// [`import`] for an account that the same commit makes. It does not check that: commit it only with the insert of the
/// user.
#[doc(hidden)]
pub fn first(ctx: &Ctx<'_>, draws: &mut impl Draws, user: UserId, hash: &str) -> Result<[Write; 2], Error> {
    Phc::parse(hash).filter(|p| p.shape().importable()).ok_or(Code::InvalidRequest)?;
    let row =
        Row { user, scheme: IMPORTED.into(), hash: hash.into(), pepper: None, created: ctx.now, changed: ctx.now };
    Ok([Write::insert(row), Write::insert(ctx.event(draws, Some(user), "password_import"))])
}

/// How many imported hashes wait for their rehash. At 0, remove the samples of [`Argon2id::with_imports`](crate::Argon2id::with_imports):
/// each sign-in then does one Argon2 run less for each.
pub async fn imported_remaining(reader: &impl Reader) -> Result<u64, Error> {
    count(reader, IMPORTED, |_| true).await
}

/// How many hashes of the profile have other costs than `settings` now, so that each waits for its rehash at the next good
/// sign-in. Declare their costs with [`Argon2id::with_previous_costs`](crate::Argon2id::with_previous_costs) until this is
/// 0. A hash of an older pepper with the current costs does not count: its time is the same.
pub async fn older_costs_remaining(reader: &impl Reader, settings: &PasswordSignIn) -> Result<u64, Error> {
    let settings = settings.bounded();
    let now = Shape::profile(settings.memory_kib, settings.passes);
    count(reader, PROFILE, |row| Phc::parse(&row.hash).is_none_or(|p| *p.shape() != now)).await
}

/// The rows of `scheme` that `with` takes, in pages of 1000.
async fn count(reader: &impl Reader, scheme: &str, with: impl Fn(&Row) -> bool) -> Result<u64, Error> {
    let mut count = 0;
    let mut after = None;
    loop {
        let query = Query {
            table: Row::TABLE,
            column: "scheme",
            value: String::from(scheme).store(),
            descending: false,
            after: after.clone(),
            limit: 1000,
        };
        let page = reader.find::<Row>(query).await?;
        count += page.iter().filter(|r| with(&r.row)).count() as u64;
        match page.last() {
            Some(last) if page.len() == 1000 => after = Some(last.row.user.store()),
            _ => return Ok(count),
        }
    }
}
