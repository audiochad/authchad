//! TOTP that a person adds, confirms and removes (spec 23).
//!
//! [`start`] needs a passkey use in the last minutes, or a proof of [`SET_ACTION`](crate::SET_ACTION): it makes a pending
//! secret and answers its `otpauth://` URI, once. [`confirm`] takes a right code of the app, which confirms it: from then
//! on a sign-in with the password needs a code. [`remove`] needs a proof of [`REMOVE_ACTION`](crate::REMOVE_ACTION), for
//! example by email, so a person who lost the device can remove it. Adding and removing end the other sessions that a
//! password opened, and `notify` gets the notice [`TOTP_CHANGED`](crate::TOTP_CHANGED).

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::outbox::queue;
use auth_chad_core::owner;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Passkey, Session, SessionKind, Totp as Row};
use auth_chad_core::schema::Feature;
use auth_chad_core::store::missing;
use auth_chad_core::{
    Approval, Authenticated, Code, Ctx, Decision, Draws, Error, Keys, Method, Proved, Reader, SessionId, Stored,
    Tenant, UnixTime, UserId, WithoutPasskey, Write,
};
use auth_chad_password::manage::{chain, end_sessions};
use auth_chad_session::{self as session, Bind, Opened};
use zeroize::Zeroizing;

use crate::{REMOVE_ACTION, SECRET_LEN, SET_ACTION, TOTP_CHANGED, accepted, matching, open, seal, settings, tries};

/// A new secret, for the authenticator app: shown once, never again.
pub struct Enrolment {
    /// The `otpauth://` URI, for a QR code.
    pub uri: Zeroizing<String>,
    /// The secret in base32, for a person who types it into the app.
    pub secret: Zeroizing<String>,
}

impl core::fmt::Debug for Enrolment {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Enrolment(..)")
    }
}

/// What a person sees of the TOTP of the account.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize)]
pub struct Status {
    pub created: UnixTime,
    /// `None` while it waits for its first code.
    pub confirmed: Option<UnixTime>,
}

/// The user and the session of an approval, and whether it is a proof without a passkey.
fn approver<const S: u64>(approval: Approval<'_, S>, action: &str) -> Result<(UserId, Option<SessionId>, bool), Error> {
    match approval {
        Approval::Passkey(fresh) => Ok((fresh.user(), fresh.session(), false)),
        Approval::Proof(proof) if proof.action() == action => Ok((proof.user(), Some(proof.session()), true)),
        Approval::Proof(_) | Approval::SignIn(_) => Err(Code::StepUp.into()),
    }
}

/// The TOTP row of `user`, pending or confirmed, while TOTP is on and the database has its table.
pub(crate) async fn row_of(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId) -> Result<Option<Stored<Row>>, Error> {
    if ctx.config.totp().is_none() || missing(reader, &[Feature::Totp]).await?.is_some() {
        return Ok(None);
    }
    Ok(reader.get::<Row>(&[user.store()]).await?)
}

/// A proof without a passkey does not do for an account with one: its passkey is needed.
async fn by_passkey_if_any(reader: &impl Reader, user: UserId, by_proof: bool) -> Result<(), Error> {
    if by_proof && !reader.find_by::<Passkey>("user", user.store()).await?.is_empty() {
        return Err(Code::StepUp.into());
    }
    Ok(())
}

/// Makes a pending secret for the approver: 20 random bytes, encrypted at once. The account needs a password (else
/// `not_found`), and a confirmed TOTP must be removed first (`invalid_request`). A pending one is replaced. The answer
/// has the URI with the name of the service and the identifier of the account.
pub async fn start<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    approval: Approval<'_, S>,
) -> Result<Decision<Enrolment>, Error> {
    settings(ctx)?;
    let (user, session, by_proof) = approver(approval, SET_ACTION)?;
    let owner = owner::adding(reader, user, session).await?;
    by_passkey_if_any(reader, user, by_proof).await?;
    let password = owner::password(ctx, reader, user).await?.ok_or(Code::NotFound)?;
    let old = row_of(ctx, reader, user).await?;
    if old.as_ref().is_some_and(|o| o.row.confirmed.is_some()) {
        return Err(Code::InvalidRequest.into());
    }
    let secret = Zeroizing::new(draws.bytes::<SECRET_LEN>("totp_secret"));
    let row = seal(ctx, draws, user, secret.as_slice())?.row(user, None, None, ctx.now);
    let account = owner.row.identifier.as_deref().unwrap_or("account");
    let enrolment =
        Enrolment { uri: crate::uri(&ctx.config.rp_name, account, secret.as_slice()), secret: crate::base32(&*secret) };
    let mut writes = Vec::from([owner.touch(), password.require()]);
    writes.push(match old {
        Some(old) => old.replace(row),
        None => Write::insert(row),
    });
    Ok(Decision { out: enrolment, writes })
}

/// The answer of [`confirm`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Confirm {
    /// A wrong code: commit the writes, which are the counts, and refuse with `wrong_totp`.
    Wrong,
    /// Confirmed. The caller's session stays.
    Done,
    /// Confirmed, and the caller's password session is replaced by a session of the method `password_totp`, with the
    /// same binding: give it to the client. The old one ended.
    Session { opened: Opened, bind: Bind },
}

/// Confirms the pending secret of the caller with a code of the app (`not_found` without one). The code counts first, for
/// the account and for the client address (`rate_limited` when full; `backend` without an address). A right one confirms
/// it, and its step becomes the last accepted one. The other sessions that a password opened end. When the caller's own
/// session is one of them, it ends too, and a new one with the method `password_totp` opens in the same commit, as a
/// first passkey replaces a session. `previous` are the keys of earlier master keys.
#[allow(clippy::too_many_arguments)]
pub async fn confirm(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    previous: &[Keys],
    address: Option<&str>,
    who: &Authenticated,
    code: &str,
    notify: Option<&str>,
) -> Result<Decision<Confirm>, Error> {
    settings(ctx)?;
    let address = auth_chad_password::client(address)?;
    let user = who.in_person()?;
    let owner = owner::adding(reader, user, who.session()).await?;
    let row = row_of(ctx, reader, user).await?.ok_or(Code::NotFound)?;
    if row.row.confirmed.is_some() {
        return Err(Code::InvalidRequest.into());
    }
    let (counted, _) = tries(ctx, reader, user, address).await?;
    let (secret, stale) = open(ctx, previous, &row.row)?;
    let Some(step) = matching(&secret, code, ctx.now, None)? else {
        return Ok(Decision { out: Confirm::Wrong, writes: counted.into() });
    };
    let new = accepted(ctx, draws, &row.row, &secret, stale, step)?;
    let mut writes = Vec::from(counted);
    writes.extend([owner.touch(), row.replace(new)]);
    let chain = chain(reader, who.session()).await?;
    let root = match chain.last() {
        Some(id) => reader.get::<Session>(&[id.store()]).await?,
        None => None,
    };
    let replaced = root.filter(|r| r.row.method == Method::Password && r.row.actor.is_none());
    let out = if let Some(root) = replaced {
        let bind = match (root.row.kind, root.row.jkt) {
            (SessionKind::Cookie, _) => Bind::Cookie,
            (kind, Some(jkt)) => Bind::Key { jkt, native: kind == SessionKind::Native },
            (_, None) => return Err(Code::Forbidden.into()),
        };
        writes.extend(end_sessions(reader, user, &[]).await?);
        let proved = Proved::without_passkey(user, WithoutPasskey::PasswordTotp);
        let root_ctx = Ctx { tenant: Tenant::ROOT, ..*ctx };
        let next = session::open(&root_ctx, reader, draws, &proved, bind).await?;
        writes.extend(next.writes);
        Confirm::Session { opened: next.out, bind }
    } else {
        writes.extend(end_sessions(reader, user, &chain).await?);
        Confirm::Done
    };
    writes.push(Write::insert(ctx.event(draws, Some(user), "totp_add")));
    writes.extend(notify.map(|to| queue(ctx, draws, TOTP_CHANGED, to, "added".into())));
    Ok(Decision { out, writes })
}

/// Removes the TOTP of the approver, pending or confirmed (`not_found` without one), and ends the other sessions that a
/// password opened. The password stays.
pub async fn remove<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    approval: Approval<'_, S>,
    notify: Option<&str>,
) -> Result<Decision<()>, Error> {
    settings(ctx)?;
    let (user, session, by_proof) = approver(approval, REMOVE_ACTION)?;
    let owner = owner::adding(reader, user, session).await?;
    by_passkey_if_any(reader, user, by_proof).await?;
    let row = row_of(ctx, reader, user).await?.ok_or(Code::NotFound)?;
    let was_on = row.row.confirmed.is_some();
    let mut writes = Vec::from([owner.touch(), row.delete()]);
    writes.extend(end_sessions(reader, user, &chain(reader, session).await?).await?);
    writes.push(Write::insert(ctx.event(draws, Some(user), "totp_remove")));
    if was_on {
        writes.extend(notify.map(|to| queue(ctx, draws, TOTP_CHANGED, to, "removed".into())));
    }
    Ok(Decision { out: (), writes })
}

/// The TOTP of `user`, without its secret. `None` without one, also while TOTP is off.
pub async fn status(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId) -> Result<Option<Status>, Error> {
    let found = row_of(ctx, reader, user).await?;
    Ok(found.map(|t| Status { created: t.row.created, confirmed: t.row.confirmed }))
}
