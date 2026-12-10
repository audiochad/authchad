//! What the functions that carry over an old login share (spec 21).

use crate::crypto::sha256;
use crate::encoding::labelled;
use crate::member;
use crate::row::Field;
use crate::rows::{Membership, Passkey, Used, User};
use crate::{Code, Ctx, Error, Reader, Stored, Tenant, UnixTime, UserId, Write};

/// Marks of a carry-over never expire: an old login that a run read once, or that an account closed, stays used for ever.
pub const FOREVER: UnixTime = UnixTime(i64::MAX.unsigned_abs());

/// The single-use mark of one old session or grant. It stays when the new one is ended, so that a later run does not bring
/// it back.
pub fn mark(kind: &'static str, id: &[u8]) -> Used {
    Used { hash: sha256(&labelled(&["carried over ", kind], &[id])), expires: FOREVER }
}

/// The mark of an account that takes no old login any more, while [`crate::Config::with_carry_over`] was on. In the root
/// tenant: it was disabled, recovered or logged out everywhere, or its first passkey ended the other logins. In another
/// tenant: its membership there was suspended or ended.
fn closed(tenant: Tenant, user: UserId) -> Used {
    if tenant == Tenant::ROOT {
        return mark("closed", &user.0);
    }
    mark("closed in tenant", &[tenant.0, user.0].concat())
}

/// For a flow that ends every login of an account, with [`Tenant::ROOT`], or its access to one tenant: the write that also
/// ends the old logins that wait to be carried over there. Nothing if the setting is off, or if the mark is there.
pub async fn close(ctx: &Ctx<'_>, reader: &impl Reader, tenant: Tenant, user: UserId) -> Result<Option<Write>, Error> {
    if !ctx.config.carry_over {
        return Ok(None);
    }
    let mark = closed(tenant, user);
    Ok(reader.get::<Used>(&[mark.hash.store()]).await?.is_none().then(|| Write::insert(mark)))
}

/// The account that gets an old login, and in a tenant its active membership. Commit [`Stored::touch`] of the account and
/// [`Stored::require`] of the membership: each flow that closes an account changes one of them.
///
/// Refused with `forbidden` for an account that is unknown, disabled or recovered, or in a tenant without an active
/// membership, and with `unauthenticated` for one that [`close`] closed. With `before_passkey`, refused for an account with a passkey too, while a first passkey ends the other
/// logins.
pub async fn owner(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    user: UserId,
    before_passkey: bool,
) -> Result<(Stored<User>, Option<Stored<Membership>>), Error> {
    if !ctx.config.carry_over {
        return Err(Code::NotFound.into());
    }
    let found = reader.get::<User>(&[user.store()]).await?;
    let usable = |u: &Stored<User>| !u.row.disabled && u.row.recovered_at.is_none();
    let owner = found.filter(usable).ok_or(Code::Forbidden)?;
    let member = member::active(ctx, reader, user).await.map_err(|e| match e.code() {
        Code::NotFound => Code::Forbidden.into(),
        _ => e,
    })?;
    for tenant in [Tenant::ROOT, ctx.tenant] {
        if reader.get::<Used>(&[closed(tenant, user).hash.store()]).await?.is_some() {
            return Err(Code::Unauthenticated.into());
        }
    }
    if before_passkey
        && ctx.config.first_passkey_replaces()
        && !reader.find_by::<Passkey>("user", user.store()).await?.is_empty()
    {
        return Err(Code::PasskeyRequired.into());
    }
    Ok((owner, member))
}
