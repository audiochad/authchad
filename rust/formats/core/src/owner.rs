//! The owner of a new credential.

use alloc::string::ToString;
use alloc::vec::Vec;

use crate::row::{Field, Row};
use crate::rows::{Device, DeviceKind, Passkey, Password, Session, Token, Totp, User};
use crate::schema::Feature;
use crate::store::missing;
use crate::{ActionProof, Authenticated, Code, Ctx, Draws, Error, Method, Reader, SessionId, Stored, UserId, Write};

/// How long a sign-in without a passkey approves what [`approving`] approves, in the session that it opened.
pub const SIGN_IN_APPROVES_SECS: u64 = 300;

/// The user who adds a credential in `session`. Commit [`Stored::touch`] of it with the new credential.
///
/// A flow that removes credentials in bulk, such as the undo of a recovery, reads a list and changes the user in its commit.
/// If it commits after this read, one of the two commits is stale. If it committed before, the session that it ended is
/// gone. This is why the session is read after the user.
pub async fn adding(reader: &impl Reader, user: UserId, session: Option<SessionId>) -> Result<Stored<User>, Error> {
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    let mut next = Some(session.ok_or(Code::Forbidden)?);
    while let Some(id) = next {
        next = reader.get::<Session>(&[id.store()]).await?.ok_or(Code::Unauthenticated)?.row.parent;
    }
    Ok(owner)
}

/// As [`adding`], for a caller who can also be on a user device, which has no session. The device must not be revoked.
pub async fn acting(reader: &impl Reader, who: &Authenticated) -> Result<Stored<User>, Error> {
    let user = who.in_person()?;
    let Some(device) = who.device().filter(|_| who.session().is_none()) else {
        return adding(reader, user, who.session()).await;
    };
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    reader.get::<Device>(&[device.store()]).await?.filter(|d| !d.row.revoked).ok_or(Code::Unauthenticated)?;
    Ok(owner)
}

/// As [`adding`], for a person without a passkey who proved `action` ([`crate::proof::action_for`]) by a method that
/// [`ActionProof::approves_access`]. Otherwise `step_up_required`. The first passkey changes the user's version, so a commit
/// with [`Stored::touch`] of the answer fails if one came after the read.
pub async fn approving(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    proof: ActionProof<'_>,
    action: &str,
) -> Result<Stored<User>, Error> {
    if proof.action() != action || !proof.approves_access(ctx.config) {
        return Err(Code::StepUp.into());
    }
    let owner = adding(reader, proof.user(), Some(proof.session())).await?;
    without_passkey(reader, owner).await
}

/// As [`approving`], without a proof of the action: the person signed in to this session at most
/// [`SIGN_IN_APPROVES_SECS`] ago, and no longer than the fresh limit, by a method that
/// [`ActionProof::approves_access`]. A session in a tenant counts from the sign-in of its root session. Otherwise
/// `step_up_required`.
pub async fn signed_in(ctx: &Ctx<'_>, reader: &impl Reader, who: &Authenticated) -> Result<Stored<User>, Error> {
    let user = who.in_person()?;
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    let mut next = who.session().ok_or(Code::StepUp)?;
    let root = loop {
        let session = reader.get::<Session>(&[next.store()]).await?.ok_or(Code::Unauthenticated)?.row;
        match session.parent {
            Some(parent) => next = parent,
            None => break session,
        }
    };
    let window = SIGN_IN_APPROVES_SECS.min(ctx.config.limits.fresh);
    let recent = root.created <= ctx.now && root.created.age(ctx.now) <= window;
    let approves = match root.method {
        Method::EmailLink => ctx.config.email_links.is_some_and(|l| l.approve_access),
        Method::External => ctx.config.signed_in_by(&root.credential).is_some_and(|s| s.approve_access),
        Method::Password | Method::PasswordTotp => ctx.config.passwords().is_some_and(|p| p.approve_access),
        Method::Passkey | Method::CarriedOver => false,
    };
    if !recent || !approves || root.user != user || root.actor.is_some() {
        return Err(Code::StepUp.into());
    }
    without_passkey(reader, owner).await
}

/// How a person without a fresh login approves `action`, for a consent and for a machine: with a `proof` of it in the
/// caller's own session ([`approving`]), or, without a proof, by a recent sign-in to that session ([`signed_in`]).
/// Otherwise `step_up_required`. Commit [`Stored::touch`] of the answer.
pub async fn by_proof(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    who: &Authenticated,
    proof: Option<ActionProof<'_>>,
    action: &str,
) -> Result<Stored<User>, Error> {
    let Some(proof) = proof else { return signed_in(ctx, reader, who).await };
    if Ok(proof.user()) != who.in_person() || Some(proof.session()) != who.session() {
        return Err(Code::StepUp.into());
    }
    approving(ctx, reader, proof, action).await
}

/// The owner, if the account has no passkey. Otherwise `step_up_required`. The caller commits [`Stored::touch`] of it.
async fn without_passkey(reader: &impl Reader, owner: Stored<User>) -> Result<Stored<User>, Error> {
    if reader.find_by::<Passkey>("user", owner.row.id.store()).await?.is_empty() {
        Ok(owner)
    } else {
        Err(Code::StepUp.into())
    }
}

/// The writes that revoke the machines of an account that had no passkey, with their tokens and an event for each: the
/// mailbox alone could approve one ([`by_proof`]). The first passkey and a recovery commit them, with a change of the user,
/// so that an approval at the same moment fails. None without
/// [`Config::with_machine_proofs`](crate::Config::with_machine_proofs).
pub async fn revoke_machines(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
) -> Result<Vec<Write>, Error> {
    let mut writes = Vec::new();
    if !ctx.config.machine_proofs {
        return Ok(writes);
    }
    for device in reader.find_by::<Device>("user", user.store()).await? {
        if device.row.kind != DeviceKind::Machine || device.row.revoked {
            continue;
        }
        let mut event = ctx.event(draws, Some(user), "device_revoke");
        event.target = Some(device.row.id.to_string());
        writes.push(device.replace(Device { revoked: true, ..device.row.clone() }));
        writes.push(Write::delete_where::<Token>("device", device.row.id.store()));
        writes.push(Write::insert(event));
    }
    Ok(writes)
}

/// The devices that `writes` revoke, for an application that keeps rows of its own for each.
pub fn revoked_devices(writes: &[Write]) -> Result<Vec<Device>, Error> {
    let mut revoked = Vec::new();
    for write in writes {
        let Write::Replace { table, values, .. } = write else { continue };
        if table.name == Device::TABLE.name {
            revoked.push(Device::from_values(values.clone())?);
        }
    }
    revoked.retain(|device| device.revoked);
    Ok(revoked)
}

/// The writes that delete the password of `user` (spec 22) and its TOTP (spec 23), for each table feature that the database
/// has. TOTP goes with the password. A recovery, the deletion of the account, a first passkey that replaces the other
/// methods and the removal of the password commit them.
pub async fn forget_password(reader: &impl Reader, user: UserId) -> Result<Vec<Write>, Error> {
    let mut writes = Vec::new();
    if missing(reader, &[Feature::Passwords]).await?.is_none() {
        writes.push(Write::delete_where::<Password>("user", user.store()));
    }
    writes.extend(forget_totp(reader, user).await?);
    Ok(writes)
}

/// The write that deletes the TOTP of `user` (spec 23), if the database has the table feature `totp`.
pub async fn forget_totp(reader: &impl Reader, user: UserId) -> Result<Option<Write>, Error> {
    let has = missing(reader, &[Feature::Totp]).await?.is_none();
    Ok(has.then(|| Write::delete_where::<Totp>("user", user.store())))
}

/// The confirmed TOTP of `user`, while TOTP is on and the database has its table (spec 23).
pub async fn totp(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId) -> Result<Option<Stored<Totp>>, Error> {
    if ctx.config.totp().is_none() || missing(reader, &[Feature::Totp]).await?.is_some() {
        return Ok(None);
    }
    Ok(reader.get::<Totp>(&[user.store()]).await?.filter(|t| t.row.confirmed.is_some()))
}

/// The password of `user`, while password sign-in is on and the database has its table. A way in for the rule of the last
/// one: require its version in the commit that removes another.
pub async fn password(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId) -> Result<Option<Stored<Password>>, Error> {
    if ctx.config.passwords().is_none() || missing(reader, &[Feature::Passwords]).await?.is_some() {
        return Ok(None);
    }
    Ok(reader.get::<Password>(&[user.store()]).await?)
}
