//! A new account with a password, and a password that a person adds, changes or removes.
//!
//! The adapter checks the rules of a new password ([`check_new`](crate::check_new)) and hashes it on a blocking thread
//! first: these functions take the [`NewHash`]. For a signup it calls [`may_sign_up`] and commits its count before the hash. Adding or changing needs a passkey use in the last minutes, or a proof of
//! [`SET_ACTION`] by email, by another provider or by the current password. Removing needs one of [`REMOVE_ACTION`].

use alloc::vec::Vec;

use auth_chad_core::email;
use auth_chad_core::outbox::queue;
use auth_chad_core::owner;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{ExternalIdentity, Passkey, Password as Row, Session, Token, User};
use auth_chad_core::shared::{ip_bucket, place};
use auth_chad_core::{
    Approval, Code, Ctx, Decision, Draws, Error, Method, Reader, SessionId, Stored, UnixTime, UserId, WithoutPasskey,
    Write,
};
use auth_chad_signup::{Created, Permission};

use crate::{HOUR, NewHash, PASSWORD_CHANGED, SIGNUPS_PER_CLIENT_PER_HOUR, client, settings};

/// The action that a proof must name to add or change the password.
pub const SET_ACTION: &str = "set_password";
/// The action that a proof must name to remove the password.
pub const REMOVE_ACTION: &str = "remove_password";

/// The user and the session of an approval, and whether it is a proof without a passkey.
fn approver<const S: u64>(approval: Approval<'_, S>, action: &str) -> Result<(UserId, Option<SessionId>, bool), Error> {
    match approval {
        Approval::Passkey(fresh) => Ok((fresh.user(), fresh.session(), false)),
        Approval::Proof(proof) if proof.action() == action => Ok((proof.user(), Some(proof.session()), true)),
        Approval::Proof(_) | Approval::SignIn(_) => Err(Code::StepUp.into()),
    }
}

async fn passkeys(reader: &impl Reader, user: UserId) -> Result<bool, Error> {
    Ok(!reader.find_by::<Passkey>("user", user.store()).await?.is_empty())
}

/// The session and the sessions above it, which stay.
pub async fn chain(reader: &impl Reader, session: Option<SessionId>) -> Result<Vec<SessionId>, Error> {
    let mut out = Vec::new();
    let mut next = session;
    while let Some(id) = next {
        out.push(id);
        next = reader.get::<Session>(&[id.store()]).await?.and_then(|s| s.row.parent);
    }
    Ok(out)
}

/// A session that a password opened, with a TOTP code or without.
pub(crate) const fn by_password(method: Method) -> bool {
    matches!(method, Method::Password | Method::PasswordTotp)
}

/// Ends the sessions that a password opened, with their tokens, except those in `keep` and their sessions in tenants.
pub async fn end_sessions(reader: &impl Reader, user: UserId, keep: &[SessionId]) -> Result<Vec<Write>, Error> {
    let mut writes = Vec::new();
    for s in reader.find_by::<Session>("user", user.store()).await? {
        let kept = keep.contains(&s.row.id) || s.row.parent.is_some_and(|p| keep.contains(&p));
        if by_password(s.row.method) && s.row.actor.is_none() && !kept {
            writes.push(Write::delete_where::<Token>("session", s.row.id.store()));
            writes.push(s.delete());
        }
    }
    Ok(writes)
}

/// Adds or changes the password of the approver. An account with a passkey gets one only while "with passkey" is on
/// (`passkey_required`), and only with a passkey use: a proof without a passkey is `step_up_required` there. A change ends
/// the other sessions that a password opened. `notify` gets the notice [`PASSWORD_CHANGED`].
pub async fn set<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    approval: Approval<'_, S>,
    new: &NewHash,
    notify: Option<&str>,
) -> Result<Decision<()>, Error> {
    let settings = settings(ctx)?;
    let (user, session, by_proof) = approver(approval, SET_ACTION)?;
    let owner = owner::adding(reader, user, session).await?;
    let has_passkey = passkeys(reader, user).await?;
    if has_passkey && by_proof {
        return Err(Code::StepUp.into());
    }
    if has_passkey && !settings.with_passkey {
        return Err(Code::PasskeyRequired.into());
    }
    let old = reader.get::<Row>(&[user.store()]).await?;
    let row = new.row(user, old.as_ref().map_or(ctx.now, |o| o.row.created), ctx.now);
    let mut writes = Vec::from([owner.touch()]);
    let (action, change) = match &old {
        Some(old) => (old.replace(row), "changed"),
        None => (Write::insert(row), "added"),
    };
    writes.push(action);
    writes.extend(end_sessions(reader, user, &chain(reader, session).await?).await?);
    let name = if old.is_some() { "password_change" } else { "password_add" };
    writes.push(Write::insert(ctx.event(draws, Some(user), name)));
    writes.extend(notify.map(|to| queue(ctx, draws, PASSWORD_CHANGED, to, change.into())));
    Ok(Decision { out: (), writes })
}

/// Can the account sign in in another way than its password? A passkey, an address that gets email links, or an identity
/// of a provider that signs in. The write requires that identity, so two removals at once cannot take the last two.
async fn other_way(ctx: &Ctx<'_>, reader: &impl Reader, user: &User) -> Result<Option<Option<Write>>, Error> {
    if passkeys(reader, user.id).await? {
        return Ok(Some(None));
    }
    let mail = ctx.config.email_links.is_some() && ctx.config.email_identity;
    if mail && user.identifier.as_deref().and_then(email::parse).is_some() {
        return Ok(Some(None));
    }
    let identities = reader.find_by::<ExternalIdentity>("user", user.id.store()).await?;
    let live = |i: &&Stored<ExternalIdentity>| {
        i.row.revoked.is_none_or(|at| i.row.checked > at) && ctx.config.signs_in(&i.row.issuer).is_some()
    };
    Ok(identities.iter().find(live).map(|i| Some(i.require())))
}

/// Removes the password of the approver, and ends every session that a password opened. The last way in stays:
/// `last_sign_in`. The answer says whether the approver's own session ended.
pub async fn remove<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    approval: Approval<'_, S>,
    notify: Option<&str>,
) -> Result<Decision<bool>, Error> {
    settings(ctx)?;
    let (user, session, by_proof) = approver(approval, REMOVE_ACTION)?;
    let owner = owner::adding(reader, user, session).await?;
    if by_proof && passkeys(reader, user).await? {
        return Err(Code::StepUp.into());
    }
    let row = reader.get::<Row>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let other = other_way(ctx, reader, &owner.row).await?.ok_or(Code::LastSignIn)?;
    let mut writes = Vec::from([owner.touch(), row.delete()]);
    writes.extend(other);
    // TOTP goes with the password (spec 23).
    writes.extend(auth_chad_core::owner::forget_totp(reader, user).await?);
    let ended = end_sessions(reader, user, &[]).await?;
    let own = match session {
        Some(id) => reader.get::<Session>(&[id.store()]).await?.is_some_and(|s| by_password(s.row.method)),
        None => false,
    };
    writes.extend(ended);
    writes.push(Write::insert(ctx.event(draws, Some(user), "password_remove")));
    writes.extend(notify.map(|to| queue(ctx, draws, PASSWORD_CHANGED, to, "removed".into())));
    Ok(Decision { out: own, writes })
}

/// The checks of a signup with a password before its hash: "new accounts" on (else `signup_closed`), the rules of
/// [`auth_chad_signup::may_sign_up_without_passkey`], and room for one more signup of the client address in its hour
/// ([`SIGNUPS_PER_CLIENT_PER_HOUR`], else `rate_limited`). Without a client address the answer is `backend`, before any read.
/// It reads nothing of an identifier, so a taken one is found only by [`signup`]. Check the new password, commit the
/// writes, then hash.
pub async fn may_sign_up(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    address: Option<&str>,
    permission: Permission<'_>,
    identifier: Option<&str>,
    display_name: &str,
) -> Result<Decision<()>, Error> {
    if !settings(ctx)?.new_accounts {
        return Err(Code::SignupClosed.into());
    }
    let address = client(address)?;
    auth_chad_signup::may_sign_up_without_passkey(ctx, reader, permission, identifier, display_name).await?;
    let key = alloc::format!("password_signup_ip.{}", ip_bucket(Some(address)));
    let count = place(reader, &key, ctx.now, HOUR, SIGNUPS_PER_CLIENT_PER_HOUR).await?.ok_or(Code::RateLimited)?;
    Ok(Decision { out: (), writes: Vec::from([count]) })
}

/// A new account with a password, with "new accounts" on (else `signup_closed`) and the rules of
/// [`auth_chad_signup::without_passkey`]. `proved` of the answer opens a session in the same commit.
#[allow(clippy::too_many_arguments)]
pub async fn signup(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    permission: Permission<'_>,
    identifier: Option<&str>,
    display_name: &str,
    new: &NewHash,
) -> Result<Decision<Created>, Error> {
    if !settings(ctx)?.new_accounts {
        return Err(Code::SignupClosed.into());
    }
    let method = WithoutPasskey::Password;
    let made =
        auth_chad_signup::without_passkey(ctx, reader, draws, permission, identifier, display_name, method).await?;
    let row = new.row(made.out.user.id, ctx.now, ctx.now);
    Ok(made.and([Write::insert(row)]))
}

/// What a person sees of the password of the account.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize)]
pub struct Status {
    pub created: UnixTime,
    pub changed: UnixTime,
}

/// The password of `user`, without its hash. `None` without one, also while passwords are off.
pub async fn status(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId) -> Result<Option<Status>, Error> {
    let found = owner::password(ctx, reader, user).await?;
    Ok(found.map(|p| Status { created: p.row.created, changed: p.row.changed }))
}
