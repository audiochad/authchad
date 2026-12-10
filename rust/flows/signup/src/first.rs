//! The first passkey of an account that was made without one (spec 19).

use alloc::vec::Vec;

use auth_chad_core::ceremony;
use auth_chad_core::outbox::{PASSKEY_CHANGED, queue};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Recovery, RecoveryKey, Session, SessionKind, Token, User};
use auth_chad_core::{
    Authenticated, Code, Ctx, Decision, Draws, EmailProof, Error, Proved, Reader, SessionId, Stored, UserId, Write,
};
use auth_chad_passkey::{CreationOptions, Names, NewCredential, check_new, creation_options};
use auth_chad_recovery::Verifier;
use auth_chad_session::{self as session, Bind, Opened};
use serde::{Deserialize, Serialize};

/// The action that an emailed proof must name to add the first passkey.
pub const FIRST_PASSKEY: &str = "add_passkey";
const KIND: &str = "first_passkey";

#[derive(Serialize, Deserialize)]
struct Data {
    user: UserId,
    session: SessionId,
}

/// Does sign-in by email link stop with the first passkey?
fn replaces(ctx: &Ctx<'_>) -> bool {
    ctx.config.email_links.is_none_or(|l| !l.with_passkey)
}

/// Must the first passkey come with a recovery key? As at a signup, if the mailbox stops to be a way in.
pub async fn needs_recovery_key(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId) -> Result<bool, Error> {
    let wanted = ctx.config.policy.recovery_key_required && replaces(ctx);
    Ok(wanted && reader.get::<RecoveryKey>(&[user.store()]).await?.is_none())
}

/// Starts the first passkey of an account, with an emailed proof of [`FIRST_PASSKEY`]. An account that has a passkey uses
/// [`auth_chad_passkey::add_start`]: its mailbox alone must not add one.
pub async fn first_passkey_start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    proof: &EmailProof,
    names: Names<'_>,
) -> Result<CreationOptions, Error> {
    let user = proof.user();
    if proof.action() != FIRST_PASSKEY || !auth_chad_passkey::list(reader, user).await?.is_empty() {
        return Err(Code::StepUp.into());
    }
    // What the last step needs, before the browser makes a passkey.
    root_session(reader, proof.session()).await?;
    session::recent_external(ctx, reader, user, None).await?;
    let started = ceremony::start(ctx, draws, KIND, Data { user, session: proof.session() })?;
    Ok(creation_options(ctx, started, user, names, &[]))
}

/// The session that replaces the one that added the first passkey. `bind` is the binding of both.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Added {
    pub session: Opened,
    pub bind: Bind,
}

/// Adds the first passkey, in the session that started it. That session ends, and a new one opens with the passkey, as after
/// a signup. Unless `EmailLinks::with_passkey` is on, sign-in by email link stops for the account, and everything that the
/// mailbox alone could open ends: the other sessions, the connected apps with their tokens, the codes and the recoveries that wait.
/// `recovery` is then the verifier of a recovery key if [`needs_recovery_key`]. `notify` is the address that gets the notice
/// of a new passkey.
#[allow(clippy::too_many_arguments)]
pub async fn first_passkey_finish(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
    ceremony: &str,
    new: &NewCredential,
    recovery: Option<&Verifier>,
    notify: Option<&str>,
) -> Result<Decision<Added>, Error> {
    let state = ceremony::finish::<Data>(ctx, KIND, ceremony)?;
    let user = who.in_person()?;
    if state.data.user != user || Some(state.data.session) != who.session() {
        return Err(Code::Ceremony.into());
    }
    if recovery.is_none() && needs_recovery_key(ctx, reader, user).await? {
        return Err(Code::RecoveryKeyRequired.into());
    }
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    if !auth_chad_passkey::list(reader, user).await?.is_empty() {
        return Err(Code::StepUp.into());
    }
    let own = root_session(reader, state.data.session).await?;
    let bind = match (own.row.kind, own.row.jkt) {
        (SessionKind::Cookie, _) => Bind::Cookie,
        (kind, Some(jkt)) => Bind::Key { jkt, native: kind == SessionKind::Native },
        (_, None) => return Err(Code::Forbidden.into()),
    };
    let row = check_new(ctx, &state.challenge, new, user)?;
    let proved = Proved::assert(user, row.id.clone(), ctx.now);
    // A sign-in, a consent and another first passkey at the same moment depend on the user's version.
    let mut writes = Vec::from([state.used, owner.touch(), Write::insert(row)]);
    if let Some(verifier) = recovery {
        writes.push(auth_chad_recovery::first_key(ctx, user, verifier)?);
    }
    writes.push(own.delete());
    if replaces(ctx) {
        writes.extend(session::end_everything(user));
        // A link that the mailbox asked for before would otherwise take the account from the passkey, without a new wait.
        writes.push(Write::delete_where::<Recovery>("user", user.store()));
    } else {
        writes.push(Write::delete_where::<Token>("session", own.row.id.store()));
        for child in reader.find_by::<Session>("parent", own.row.id.store()).await? {
            writes.push(Write::delete_where::<Token>("session", child.row.id.store()));
            writes.push(child.delete());
        }
    }
    let next = session::open(ctx, reader, draws, &proved, bind).await?;
    writes.extend(next.writes);
    writes.push(Write::insert(ctx.event(draws, Some(user), "passkey_add")));
    writes.extend(notify.map(|to| queue(ctx, draws, PASSKEY_CHANGED, to, "added".into())));
    Ok(Decision { out: Added { session: next.out, bind }, writes })
}

/// A session of the realm. One in a tenant ends with it and cannot be replaced alone.
async fn root_session(reader: &impl Reader, id: SessionId) -> Result<Stored<Session>, Error> {
    let found = reader.get::<Session>(&[id.store()]).await?.ok_or(Code::Unauthenticated)?;
    if found.row.parent.is_none() { Ok(found) } else { Err(Code::Forbidden.into()) }
}
