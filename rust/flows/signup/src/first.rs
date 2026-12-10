//! The first passkey of an account that was made without one (spec 19).

use alloc::vec::Vec;

use auth_chad_core::ceremony;
use auth_chad_core::outbox::{PASSKEY_CHANGED, queue};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{RecoveryKey, Session, Token, User};
use auth_chad_core::{
    Authenticated, Code, Ctx, Decision, Draws, EmailProof, Error, Method, Reader, SessionId, UserId, Write,
};
use auth_chad_passkey::{CreationOptions, Names, NewCredential, check_new, creation_options};
use auth_chad_recovery::Verifier;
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
    let started = ceremony::start(ctx, draws, KIND, Data { user, session: proof.session() })?;
    Ok(creation_options(ctx, started, user, names, &[]))
}

/// Adds the first passkey, in the session that started it. Unless `EmailLinks::with_passkey` is on, sign-in by email link
/// stops for the account: its other sessions without a passkey end, and `recovery` is the verifier of a recovery key if
/// [`needs_recovery_key`]. `notify` is the address that gets the notice of a new passkey.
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
) -> Result<Decision<()>, Error> {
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
    let row = check_new(ctx, &state.challenge, new, user)?;
    // A sign-in and another first passkey at the same moment depend on the user's version.
    let mut writes = Vec::from([state.used, owner.touch(), Write::insert(row)]);
    if let Some(verifier) = recovery {
        writes.push(auth_chad_recovery::first_key(ctx, user, verifier)?);
    }
    if replaces(ctx) {
        let all = reader.find_by::<Session>("user", user.store()).await?;
        let own = all.iter().find(|s| s.row.id == state.data.session).ok_or(Code::Unauthenticated)?;
        let root = own.row.parent.unwrap_or(own.row.id);
        let ends = |s: &Session| {
            s.actor.is_none()
                && Method::of(&s.credential) != Some(Method::Passkey)
                && s.id != root
                && s.parent != Some(root)
        };
        for s in all.iter().filter(|s| ends(&s.row)) {
            writes.push(Write::delete_where::<Token>("session", s.row.id.store()));
            writes.push(Write::delete_where::<Session>("id", s.row.id.store()));
        }
    }
    writes.push(Write::insert(ctx.event(draws, Some(user), "passkey_add")));
    writes.extend(notify.map(|to| queue(ctx, draws, PASSKEY_CHANGED, to, "added".into())));
    Ok(Decision { out: (), writes })
}
