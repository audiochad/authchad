//! The first passkey of an account that was made without one (spec 19 and 20).

use alloc::format;
use alloc::vec::Vec;

use auth_chad_core::ceremony;
use auth_chad_core::outbox::{IDENTITY_CHANGED, PASSKEY_CHANGED, queue};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{ExternalIdentity, Recovery, RecoveryKey, Session, SessionKind, Token, User};
use auth_chad_core::{
    ActionProof, Authenticated, Code, Ctx, Decision, Draws, Error, Method, Proved, Reader, SessionId, Stored, UserId,
    Write, external_credential,
};
use auth_chad_passkey::{CreationOptions, Names, NewCredential, check_new, creation_options};
use auth_chad_recovery::Verifier;
use auth_chad_session::{self as session, Bind, Opened};
use serde::{Deserialize, Serialize};

/// The action that the proof must name to add the first passkey.
pub const FIRST_PASSKEY: &str = "add_passkey";
const KIND: &str = "first_passkey";

#[derive(Serialize, Deserialize)]
struct Data {
    user: UserId,
    session: SessionId,
    /// The external identity that proved the action.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    identity: Option<Vec<u8>>,
}

/// Must the first passkey come with a recovery key? As at a signup, if it replaces the way in without a passkey.
pub async fn needs_recovery_key(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId) -> Result<bool, Error> {
    let wanted = ctx.config.policy.recovery_key_required && ctx.config.first_passkey_replaces();
    Ok(wanted && reader.get::<RecoveryKey>(&[user.store()]).await?.is_none())
}

/// Starts the first passkey of an account, with a proof of [`FIRST_PASSKEY`] by email or by another provider. An account
/// that has a passkey uses [`auth_chad_passkey::add_start`]: a mailbox or a provider alone must not add one.
pub async fn first_passkey_start<'p>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    proof: impl Into<ActionProof<'p>>,
    names: Names<'_>,
) -> Result<CreationOptions, Error> {
    let proof = proof.into();
    let user = proof.user();
    if proof.action() != FIRST_PASSKEY || !auth_chad_passkey::list(reader, user).await?.is_empty() {
        return Err(Code::StepUp.into());
    }
    // What the last step needs, before the browser makes a passkey.
    root_session(reader, proof.session()).await?;
    session::recent_external(ctx, reader, user, None).await?;
    let identity = match proof {
        ActionProof::Email(_) | ActionProof::Password(_) => None,
        ActionProof::Provider(p) => Some(p.credential().to_vec()),
    };
    let started = ceremony::start(ctx, draws, KIND, Data { user, session: proof.session(), identity })?;
    Ok(creation_options(ctx, started, user, names, &[]))
}

/// The session that replaces the one that added the first passkey. `bind` is the binding of both.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Added {
    pub session: Opened,
    pub bind: Bind,
}

/// Adds the first passkey, in the session that started it. That session ends, and a new one opens with the passkey, as after
/// a signup. Unless `with_passkey` is on for each method without a passkey, everything that the mailbox, the password or the
/// provider alone could open ends: the other sessions, the connected apps with their tokens, the codes, the recoveries that
/// wait, the password, and with [`Config::with_machine_proofs`](auth_chad_core::Config::with_machine_proofs) the machines:
/// [`owner::revoked_devices`](auth_chad_core::owner::revoked_devices) of the writes names them.
/// The other identities that could sign in are unlinked then, each with a notice.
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
    if ctx.config.first_passkey_replaces() {
        writes.extend(session::end_everything(user));
        writes.extend(auth_chad_core::carry::close(ctx, reader, auth_chad_core::Tenant::ROOT, user).await?);
        // A link that the mailbox asked for before would otherwise take the account from the passkey, without a new wait.
        writes.push(Write::delete_where::<Recovery>("user", user.store()));
        writes.extend(auth_chad_core::owner::forget_password(reader, user).await?);
        writes.extend(auth_chad_core::owner::revoke_machines(ctx, reader, draws, user).await?);
        let opened = (own.row.method == Method::External).then_some(&own.row.credential);
        let keep = [opened, state.data.identity.as_ref()];
        writes.extend(unlink_others(ctx, reader, draws, user, keep, notify).await?);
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

/// Unlinks the identities that could sign in, except those in `keep`: a thief can have linked one, and it would open
/// the account again if the application later turns `with_passkey` on. A company login of the policy is no sign-in, and
/// stays.
async fn unlink_others(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    keep: [Option<&Vec<u8>>; 2],
    notify: Option<&str>,
) -> Result<Vec<Write>, Error> {
    let mut writes = Vec::new();
    for found in reader.find_by::<ExternalIdentity>("user", user.store()).await? {
        let credential = external_credential(&found.row.issuer, &found.row.subject);
        if ctx.config.signs_in(&found.row.issuer).is_none() || keep.contains(&Some(&credential)) {
            continue;
        }
        writes.push(found.delete());
        writes.push(Write::insert(ctx.event(draws, Some(user), "identity_unlink")));
        let data = || format!("removed {}", found.row.issuer);
        writes.extend(notify.map(|to| queue(ctx, draws, IDENTITY_CHANGED, to, data())));
    }
    Ok(writes)
}

/// A session of the realm. One in a tenant ends with it and cannot be replaced alone.
async fn root_session(reader: &impl Reader, id: SessionId) -> Result<Stored<Session>, Error> {
    let found = reader.get::<Session>(&[id.store()]).await?.ok_or(Code::Unauthenticated)?;
    if found.row.parent.is_none() { Ok(found) } else { Err(Code::Forbidden.into()) }
}
