//! What the functions that carry over an old login share (spec 21).

use crate::crypto::sha256;
use crate::encoding::labelled;
use crate::row::Field;
use crate::rows::{Passkey, Used, User};
use crate::{Code, Ctx, Error, Reader, Stored, UnixTime, UserId};

/// The single-use mark of one old session or grant. It stays when the new one is ended, so that a second run does not
/// bring it back.
pub fn mark(kind: &'static str, id: &[u8], expires: UnixTime) -> Used {
    Used { hash: sha256(&labelled(&["carried over ", kind], &[id])), expires }
}

/// The account that gets an old login. Commit [`Stored::touch`] of it.
///
/// Refused for an account that is disabled, or that was recovered: a recovery ends every login, and it does not know the old
/// ones. With `before_passkey`, refused for an account with a passkey too.
pub async fn owner(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    user: UserId,
    before_passkey: bool,
) -> Result<Stored<User>, Error> {
    let found = reader.get::<User>(&[user.store()]).await?;
    let usable = |u: &Stored<User>| !u.row.disabled && u.row.recovered_at.is_none();
    let owner = found.filter(usable).ok_or(Code::Forbidden)?;
    if before_passkey
        && ctx.config.first_passkey_replaces()
        && !reader.find_by::<Passkey>("user", user.store()).await?.is_empty()
    {
        return Err(Code::PasskeyRequired.into());
    }
    Ok(owner)
}
