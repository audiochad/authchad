//! Sign-in with another provider, for the issuers of `Config::with_provider_sign_in` (spec 20).
//!
//! An account is found by issuer and subject, never by an address. [`finish`] opens a linked account or makes a new one.
//! [`to_confirm`] and [`confirm`] are the proof of one action for a person who has no passkey: a new login at the provider.

use alloc::vec::Vec;

use auth_chad_core::row::Field;
use auth_chad_core::rows::{ExternalIdentity, Passkey, Session, Token, User};
use auth_chad_core::{
    ActionProof, Authenticated, Code, Ctx, Decision, Draws, Error, Method, Proved, ProviderProof, ProviderSignIn,
    Reader, SignupMode, Stored, UnixTime, UserId, WithoutPasskey, Write, email, external_credential,
};

use crate::{Bound, Identity, Purpose, Revocation, UNLINK_ACTION, checked_again, find, linked, new_row, stored};

/// The purpose of a login that signs a person in. Its identity can also be linked to an account that the person proves.
pub const SIGN_IN: &str = "sign_in";
/// The purpose of a login that confirms an action.
pub const CONFIRM: &str = "confirm";

/// The settings of the provider, or `not_found` while it does not sign people in.
pub fn settings(ctx: &Ctx<'_>, issuer: &str) -> Result<ProviderSignIn, Error> {
    ctx.config.signs_in(issuer).ok_or_else(|| Code::NotFound.into())
}

pub(crate) async fn has_passkey(reader: &impl Reader, user: UserId) -> Result<bool, Error> {
    Ok(!reader.find_by::<Passkey>("user", user.store()).await?.is_empty())
}

/// A person who signed in with another provider. `proved` opens a session in the same commit.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedIn {
    pub user: User,
    /// What the provider said about the person.
    pub identity: Identity,
    /// The account is new, in the same commit. It has no identifier: an address from a provider is not proved here.
    pub created: bool,
    pub proved: Proved,
}

/// Signs a person in. An identity that is not linked gets a new account if `new_accounts` is on and the policy allows
/// [`SignupMode::External`]: `signup_closed` otherwise. An account with a passkey answers `passkey_required` unless
/// `with_passkey` is on. Only the owner of the identity gets these answers. Commit the writes of [`carried`](crate::carried)
/// with these, so that the identity works once.
pub async fn finish(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: Identity,
) -> Result<Decision<SignedIn>, Error> {
    let on = settings(ctx, who.issuer())?;
    let mut writes = Vec::new();
    let found = stored(reader, &who).await?;
    let created = found.is_none();
    let user = if let Some(linked) = found {
        let owner = reader.get::<User>(&[linked.row.user.store()]).await?.filter(|u| !u.row.disabled);
        let owner = owner.ok_or(Code::External)?;
        if !on.with_passkey && has_passkey(reader, owner.row.id).await? {
            return Err(Code::PasskeyRequired.into());
        }
        let email = who.0.email.clone();
        writes.push(linked.replace(ExternalIdentity { email, ..checked_again(ctx, &linked.row, &who)? }));
        // Not `require`: a first passkey at the same moment ends the sessions that it sees.
        writes.push(owner.touch());
        owner.row
    } else {
        if !on.new_accounts || !ctx.config.policy.allows(SignupMode::External) {
            return Err(Code::SignupClosed.into());
        }
        let user = User {
            id: UserId(draws.bytes("user")),
            identifier: None,
            created: ctx.now,
            disabled: false,
            hold_until: None,
            recovered_at: None,
        };
        // Two first sign-ins at the same moment insert the same identity, so one commit fails.
        writes.extend([Write::insert(user.clone()), Write::insert(new_row(ctx, user.id, &who))]);
        user
    };
    let mut event = ctx.event(draws, Some(user.id), if created { "signup" } else { "login" });
    event.target = Some("external".into());
    writes.push(Write::insert(event));
    let method = WithoutPasskey::External { issuer: who.issuer(), subject: who.subject() };
    let proved = Proved::without_passkey(user.id, method);
    Ok(Decision { out: SignedIn { user, identity: who, created, proved }, writes })
}

/// Does the account have an address that can get an emailed proof? Then a provider alone confirms nothing.
fn mailable(ctx: &Ctx<'_>, user: &User) -> bool {
    let on = ctx.config.email_links.is_some() && ctx.config.email_identity;
    on && user.identifier.as_deref().and_then(email::parse).is_some()
}

async fn live_owner(reader: &impl Reader, user: UserId) -> Result<Stored<User>, Error> {
    let found = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled);
    found.ok_or_else(|| Code::Forbidden.into())
}

/// Can a login at this provider prove an action? Not for an account that has a stronger proof: a passkey, or an address that
/// can get an emailed proof.
async fn proves(ctx: &Ctx<'_>, reader: &impl Reader, owner: &User, issuer: &str) -> Result<bool, Error> {
    Ok(settings(ctx, issuer).is_ok() && !mailable(ctx, owner) && !has_passkey(reader, owner.id).await?)
}

/// The purpose of a login that confirms `action` in the session of the caller, at a provider that the caller linked.
/// [`Purpose::proves`] says if it can be the proof of the action. If not, the account has a passkey or an address for that, and the login
/// only gives a token to revoke.
pub async fn to_confirm(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    who: &Authenticated,
    issuer: &str,
    action: &str,
) -> Result<Purpose, Error> {
    let user = who.in_person()?;
    let session = who.session().ok_or(Code::Forbidden)?;
    let letters = action.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if !(1..=64).contains(&action.len()) || !letters {
        return Err(Code::InvalidRequest.into());
    }
    let owner = live_owner(reader, user).await?;
    if !linked(reader, user).await?.iter().any(|i| i.row.issuer == issuer) {
        return Err(Code::NotFound.into());
    }
    let proves = proves(ctx, reader, &owner.row, issuer).await?;
    Ok(Purpose { name: CONFIRM.into(), bound: Some(Bound { user, session, action: action.into() }), proves })
}

/// A new login at a provider, in the session that asked for it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Confirmed {
    /// The proof of the action. `None` if the account has a passkey, or an address that can get an emailed proof: then the
    /// action needs that.
    pub proof: Option<ProviderProof>,
    /// A token to revoke in the commit of the action.
    pub revocation: Option<Revocation>,
}

/// Takes the identity of a login that confirms an action, in the session of the caller. The identity must be linked to the caller. Commit the writes of [`carried`](crate::carried)
/// with these before the proof is used, so that the login works once.
pub async fn confirm(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    who: &Authenticated,
    identity: &Identity,
) -> Result<Decision<Confirmed>, Error> {
    let user = who.in_person()?;
    let bound = identity.0.bound.as_ref().filter(|_| identity.purpose() == CONFIRM).ok_or(Code::Ceremony)?;
    if bound.user != user || Some(bound.session) != who.session() {
        return Err(Code::Ceremony.into());
    }
    let owner = live_owner(reader, user).await?;
    let found = stored(reader, identity).await?.filter(|i| i.row.user == user).ok_or(Code::External)?;
    let next = checked_again(ctx, &found.row, identity)?;
    let proves = proves(ctx, reader, &owner.row, identity.issuer()).await?;
    let proof = proves
        .then(|| ProviderProof::assert(user, bound.session, &bound.action, identity.issuer(), identity.subject()));
    let revocation = identity.0.token.as_ref().map(|token| Revocation::new(identity, &bound.action, token));
    Ok(Decision { out: Confirmed { proof, revocation }, writes: [found.replace(next), owner.require()].into() })
}

/// The provider did not take the identity back since its last login.
fn live(row: &ExternalIdentity) -> bool {
    row.revoked.is_none_or(|at| row.checked > at)
}

/// [`unlink`](crate::unlink) for a person without a passkey, with a proof of [`UNLINK_ACTION`] by email or by a provider. Refused with `last_sign_in` unless
/// another way in stays: another identity that signs in, an address that gets email links, or a password.
pub async fn unlink_confirmed<'p>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    proof: impl Into<ActionProof<'p>>,
    issuer: &str,
    subject: &str,
) -> Result<Decision<()>, Error> {
    let proof = proof.into();
    let user = proof.user();
    if proof.action() != UNLINK_ACTION || has_passkey(reader, user).await? {
        return Err(Code::StepUp.into());
    }
    let removed = remove(ctx, reader, draws, user, issuer, subject).await?;
    if mailable(ctx, &live_owner(reader, user).await?.row) {
        return Ok(removed);
    }
    if let Some(password) = auth_chad_core::owner::password(ctx, reader, user).await? {
        return Ok(removed.and([password.require()]));
    }
    let all = linked(reader, user).await?;
    let other = all.iter().find(|i| {
        let same = i.row.issuer == issuer && i.row.subject == subject;
        !same && live(&i.row) && ctx.config.signs_in(&i.row.issuer).is_some()
    });
    Ok(removed.and([other.ok_or(Code::LastSignIn)?.require()]))
}

/// Every removal changes the user's version, so two at the same moment cannot take the last two ways in.
pub(crate) async fn remove(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    issuer: &str,
    subject: &str,
) -> Result<Decision<()>, Error> {
    let owner = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let found = find(reader, issuer, subject).await?.filter(|s| s.row.user == user).ok_or(Code::NotFound)?;
    let held = owner.row.hold_until.is_some_and(|until| ctx.now < until);
    let before = owner.row.recovered_at.is_some_and(|at| found.row.linked < at);
    if held && before && ctx.config.signs_in(issuer).is_some() {
        return Err(Code::OnHold.into());
    }
    let mut writes = Vec::from([owner.touch(), found.delete()]);
    writes.extend(end_sessions(reader, issuer, subject, None).await?);
    writes.push(Write::insert(ctx.event(draws, Some(user), "identity_unlink")));
    Ok(Decision { out: (), writes })
}

/// Ends the sessions that the identity opened, all of them or those until a time. A passkey can have the same bytes as its ID, which a client
/// chooses, so the method counts too.
pub(crate) async fn end_sessions(
    reader: &impl Reader,
    issuer: &str,
    subject: &str,
    until: Option<UnixTime>,
) -> Result<Vec<Write>, Error> {
    let mut writes = Vec::new();
    for s in reader.find_by::<Session>("credential", external_credential(issuer, subject).store()).await? {
        if s.row.method == Method::External && until.is_none_or(|at| s.row.created <= at) {
            writes.push(Write::delete_where::<Token>("session", s.row.id.store()));
            writes.push(s.delete());
        }
    }
    Ok(writes)
}
