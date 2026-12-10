use auth_chad_core::row::Field as _;
use auth_chad_core::rows::Used;
use auth_chad_core::{
    Code, Ctx, Decision, Draws, Error, Proved, Reader, UnixTime, UserId, WithoutPasskey, Write, carry,
};

use crate::{Bind, Opened, open};

/// A session of the login that the application had before. To make one is a promise of the application:
///
/// - It checked the secret of the old session in this request, and that the session is not over and not ended.
/// - `user` is the account of the person who opened it, and that person proved the address of the account, if it has one.
///
/// The library cannot check this. Whoever can choose `user` logs in as anybody.
#[derive(Clone, Copy, Debug)]
pub struct CheckedOldSession<'a> {
    pub user: UserId,
    /// Names the old session and no other one, for ever: the hash of its token, or its row ID if it is never used again.
    /// One old session opens one new one.
    pub id: &'a [u8],
    /// The last moment of the old session. The new one does not live longer.
    pub ends: UnixTime,
}

/// Opens a session without a passkey in exchange for a session of the application's old login
/// ([`Config::with_carry_over`](auth_chad_core::Config::with_carry_over)). It is never fresh.
///
/// Delete the old session in the same transaction as the writes. A second exchange of it is `unauthenticated`.
pub async fn carry_over(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    old: CheckedOldSession<'_>,
    bind: Bind,
) -> Result<Decision<Opened>, Error> {
    if !ctx.config.carry_over {
        return Err(Code::NotFound.into());
    }
    let last = ctx.now.plus(ctx.config.limits.without_passkey_absolute);
    if old.id.is_empty() || old.ends > last {
        return Err(Code::InvalidRequest.into());
    }
    let mark = carry::mark("session", old.id);
    if old.ends <= ctx.now || reader.get::<Used>(&[mark.hash.store()]).await?.is_some() {
        return Err(Code::Unauthenticated.into());
    }
    // In a tenant, the session needs the membership, and `open` requires it.
    let (owner, _) = carry::owner(ctx, reader, old.user, true).await?;
    let proved = Proved::without_passkey(old.user, WithoutPasskey::CarriedOver { ends: old.ends });
    let mut event = ctx.event(draws, Some(old.user), "login");
    event.target = Some("carried_over".into());
    let opened = open(ctx, reader, draws, &proved, bind).await?;
    Ok(opened.and([owner.touch(), Write::insert(mark), Write::insert(event)]))
}
