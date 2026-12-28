#![no_std]

extern crate alloc;

mod first;

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::ceremony;
use auth_chad_core::row::{Field, Row};
use auth_chad_core::rows::{ExternalIdentity, Invite, MemberState, Membership, User};
use auth_chad_core::store::Query;
use auth_chad_core::{
    Code, Ctx, Decision, Draws, Error, Method, Proved, Reader, SignupMode, Stored, Tenant, UnixTime, UserId,
    WithoutPasskey, Write, token_hash,
};
use auth_chad_passkey::{CreationOptions, Names, NewCredential, check_new, creation_options};
use auth_chad_recovery::Verifier;
use serde::{Deserialize, Serialize};

pub use first::{Added, FIRST_PASSKEY, first_passkey_finish, first_passkey_start, needs_recovery_key};

const MAX_IDENTIFIER: usize = 254;
const MAX_NAME: usize = 64;

/// Why this person may sign up.
#[derive(Clone, Copy, Debug)]
pub enum Permission<'a> {
    Open,
    Invite(&'a str),
    /// A checked login at another provider.
    External {
        issuer: &'a str,
        subject: &'a str,
        email: Option<&'a str>,
    },
    /// The application decided, for example after it checked an old password.
    App,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NewInvite {
    pub token: String,
    pub expires: UnixTime,
}

/// The application decides who may call this. The token is shown once. The row keeps the identifier as written. With
/// email identity, [`invite`] and a signup read an address as its lookup key.
pub fn create_invite(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    creator: Option<UserId>,
    identifier: Option<&str>,
    data: &str,
) -> Decision<NewInvite> {
    let token = draws.token("invite");
    let expires = ctx.now.plus(ctx.config.limits.invite);
    let row = Invite {
        hash: token_hash(&token),
        tenant: ctx.tenant,
        creator,
        identifier: identifier.map(Into::into),
        data: data.into(),
        created: ctx.now,
        expires,
    };
    let writes = [Write::insert(row), Write::insert(ctx.event(draws, creator, "invite_create"))].into();
    Decision { out: NewInvite { token, expires }, writes }
}

pub async fn invites(ctx: &Ctx<'_>, reader: &impl Reader) -> Result<Vec<Invite>, Error> {
    let query = Query {
        table: Invite::TABLE,
        column: "tenant",
        value: ctx.tenant.store(),
        descending: false,
        after: None,
        limit: 1000,
    };
    let mut open: Vec<Invite> =
        reader.find::<Invite>(query).await?.into_iter().map(|i| i.row).filter(|i| i.expires > ctx.now).collect();
    open.sort_unstable_by_key(|i| (i.expires, i.hash));
    Ok(open)
}

async fn as_written(ctx: &Ctx<'_>, reader: &impl Reader, hash: [u8; 32]) -> Result<Stored<Invite>, Error> {
    let found = reader.get::<Invite>(&[hash.store()]).await?;
    found.filter(|i| i.row.tenant == ctx.tenant && i.row.expires > ctx.now).ok_or_else(|| Code::NotFound.into())
}

/// No account has this identifier. With email identity, an account from before can have an address as written: it is the
/// same person, so that text is refused too. New accounts have the lookup key, whose unique index decides a race.
async fn free(ctx: &Ctx<'_>, reader: &impl Reader, text: &str) -> Result<(), Error> {
    let key = ctx.config.identifier(text);
    let written = Some(text).filter(|t| *t != key);
    for text in [Some(key.as_str()), written].into_iter().flatten() {
        if !reader.find_by::<User>("identifier", text.to_owned_value()).await?.is_empty() {
            return Err(Code::Taken.into());
        }
    }
    Ok(())
}

/// Checks an identifier for an account that another flow makes, and answers it as an account stores it. `taken` if an
/// account has it. The unique index decides a race.
pub async fn free_identifier(ctx: &Ctx<'_>, reader: &impl Reader, text: &str) -> Result<String, Error> {
    if !text_ok(text, MAX_IDENTIFIER) {
        return Err(Code::InvalidRequest.into());
    }
    free(ctx, reader, text).await?;
    Ok(ctx.config.identifier(text))
}

pub async fn invite(ctx: &Ctx<'_>, reader: &impl Reader, hash: [u8; 32]) -> Result<Stored<Invite>, Error> {
    let mut found = as_written(ctx, reader, hash).await?;
    found.row.identifier = found.row.identifier.map(|i| ctx.config.identifier(&i));
    Ok(found)
}

pub async fn cancel_invite(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    by: UserId,
    hash: [u8; 32],
) -> Result<Decision<()>, Error> {
    let found = invite(ctx, reader, hash).await?;
    let event = ctx.event(draws, Some(by), "invite_cancel");
    Ok(Decision { out: (), writes: [found.delete(), Write::insert(event)].into() })
}

#[derive(Serialize, Deserialize)]
struct External {
    issuer: String,
    subject: String,
    email: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct Data {
    user: UserId,
    identifier: Option<String>,
    display_name: String,
    mode: SignupMode,
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    invite: Vec<u8>,
    external: Option<External>,
}

fn text_ok(text: &str, max: usize) -> bool {
    !text.trim().is_empty() && text.len() <= max && !text.chars().any(char::is_control)
}

/// The identifier of a signup: the one that its invite names, else the given one. For a check of the application before
/// [`start`].
pub async fn identifier(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    permission: Permission<'_>,
    given: Option<&str>,
) -> Result<Option<String>, Error> {
    let fixed = match permission {
        Permission::Invite(token) => invite(ctx, reader, token_hash(token)).await?.row.identifier,
        _ => None,
    };
    Ok(fixed.or_else(|| given.map(|i| ctx.config.identifier(i))))
}

/// Starts a signup. `identifier` is unique in the realm, if the application uses one. An invite for an identifier gives
/// it: the signup can leave it out, and the passkey's user name is that identifier.
pub async fn start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    permission: Permission<'_>,
    identifier: Option<&str>,
    names: Names<'_>,
) -> Result<CreationOptions, Error> {
    let (mode, hash, external) = match permission {
        Permission::Open => (SignupMode::Open, None, None),
        Permission::App => (SignupMode::App, None, None),
        Permission::Invite(token) => (SignupMode::Invite, Some(token_hash(token)), None),
        Permission::External { issuer, subject, email } => {
            let who = External { issuer: issuer.into(), subject: subject.into(), email: email.map(Into::into) };
            (SignupMode::External, None, Some(who))
        }
    };
    if !ctx.config.policy.allows(mode) || (ctx.tenant != Tenant::ROOT && hash.is_none()) {
        return Err(Code::SignupClosed.into());
    }
    let names_ok = text_ok(names.user_name, MAX_NAME * 4) && text_ok(names.display_name, MAX_NAME * 4);
    if !names_ok || identifier.is_some_and(|i| !text_ok(i, MAX_IDENTIFIER)) {
        return Err(Code::InvalidRequest.into());
    }
    let fixed = match hash {
        Some(hash) => as_written(ctx, reader, hash).await?.row.identifier,
        None => None,
    };
    let form = |i: &str| ctx.config.identifier(i);
    if let (Some(a), Some(b)) = (fixed.as_deref(), identifier)
        && form(a) != form(b)
    {
        return Err(Code::Forbidden.into());
    }
    if let Some(e) = &external {
        let key = [e.issuer.clone().store(), e.subject.clone().store()];
        if reader.get::<ExternalIdentity>(&key).await?.is_some() {
            return Err(Code::Taken.into());
        }
    }
    for text in [fixed.as_deref(), identifier].into_iter().flatten() {
        free(ctx, reader, text).await?;
    }
    let user = UserId(draws.bytes("user"));
    let data = Data {
        user,
        identifier: fixed.clone().or_else(|| identifier.map(Into::into)),
        display_name: names.display_name.into(),
        mode,
        invite: hash.map_or_else(Vec::new, Vec::from),
        external,
    };
    let started = ceremony::start(ctx, draws, "signup", data)?;
    let fixed = fixed.as_deref().map(form);
    let names = Names { user_name: fixed.as_deref().unwrap_or(names.user_name), ..names };
    Ok(creation_options(ctx, started, user, names, &[]))
}

trait ToValue {
    fn to_owned_value(&self) -> auth_chad_core::Value;
}

impl ToValue for str {
    fn to_owned_value(&self) -> auth_chad_core::Value {
        String::from(self).store()
    }
}

/// A created user. `proved` opens a session in the same commit.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Created {
    pub user: User,
    /// What the person typed. The library does not store it.
    pub display_name: String,
    pub proved: Proved,
    /// The invite that was used, with the application's data.
    pub invite: Option<Invite>,
}

/// Creates the user. `recovery` is the verifier of the recovery key: required while the policy
/// `recovery_key_required` is on (`recovery_key_required` otherwise), and stored in the same commit. Add a session and
/// the application's own rows to the same commit. In a tenant,
/// only an invite of that tenant gives the permission, and the user becomes its member.
pub async fn finish(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    ceremony: &str,
    credential: &NewCredential,
    recovery: Option<&Verifier>,
) -> Result<Decision<Created>, Error> {
    let state = ceremony::finish::<Data>(ctx, "signup", ceremony)?;
    let data = state.data;
    if !ctx.config.policy.allows(data.mode) {
        return Err(Code::SignupClosed.into());
    }
    if recovery.is_none() && ctx.config.policy.recovery_key_required {
        return Err(Code::RecoveryKeyRequired.into());
    }
    let passkey = check_new(ctx, &state.challenge, credential, data.user)?;
    if let Some(text) = &data.identifier {
        free(ctx, reader, text).await?;
    }
    let user = User {
        id: data.user,
        identifier: data.identifier.map(|i| ctx.config.identifier(&i)),
        created: ctx.now,
        disabled: false,
        hold_until: None,
        recovered_at: None,
    };
    let mut writes = Vec::from([state.used, Write::insert(user.clone())]);
    let used = match <[u8; 32]>::try_from(data.invite) {
        Ok(hash) => {
            let found = invite(ctx, reader, hash).await?;
            writes.push(found.delete());
            Some(found.row)
        }
        Err(_) => None,
    };
    let mut proved = Proved::assert(user.id, passkey.id.clone(), ctx.now);
    if let Some(e) = data.external {
        proved = proved.with_external(&e.issuer);
        writes.push(Write::insert(ExternalIdentity {
            issuer: e.issuer,
            subject: e.subject,
            user: user.id,
            email: e.email,
            linked: ctx.now,
            checked: ctx.now,
            revoked: None,
        }));
    }
    if ctx.tenant != Tenant::ROOT {
        if used.is_none() {
            return Err(Code::SignupClosed.into());
        }
        writes.push(Write::insert(Membership { tenant: ctx.tenant, user: user.id, state: MemberState::Active }));
        proved = proved.with_membership(ctx.tenant);
    }
    writes.push(Write::insert(passkey));
    if let Some(verifier) = recovery {
        writes.push(auth_chad_recovery::first_key(ctx, user.id, verifier)?);
    }
    writes.push(Write::insert(ctx.event(draws, Some(user.id), "signup")));
    Ok(Decision { out: Created { user, display_name: data.display_name, proved, invite: used }, writes })
}

/// The permission of a signup without a passkey, and the invite that gives it.
struct Allowed {
    found: Option<Stored<Invite>>,
    fixed: Option<String>,
}

async fn allowed(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    permission: Permission<'_>,
    identifier: Option<&str>,
    display_name: &str,
) -> Result<Allowed, Error> {
    let (mode, hash) = match permission {
        Permission::Open => (SignupMode::Open, None),
        Permission::App => (SignupMode::App, None),
        Permission::Invite(token) => (SignupMode::Invite, Some(token_hash(token))),
        Permission::External { .. } => return Err(Code::InvalidRequest.into()),
    };
    if !ctx.config.policy.allows(mode) || (ctx.tenant != Tenant::ROOT && hash.is_none()) {
        return Err(Code::SignupClosed.into());
    }
    if !text_ok(display_name, MAX_NAME * 4) || identifier.is_some_and(|i| !text_ok(i, MAX_IDENTIFIER)) {
        return Err(Code::InvalidRequest.into());
    }
    let found = match hash {
        Some(hash) => Some(as_written(ctx, reader, hash).await?),
        None => None,
    };
    let fixed = found.as_ref().and_then(|i| i.row.identifier.clone());
    let form = |i: &str| ctx.config.identifier(i);
    if let (Some(a), Some(b)) = (fixed.as_deref(), identifier)
        && form(a) != form(b)
    {
        return Err(Code::Forbidden.into());
    }
    if ctx.config.email_identity && fixed.is_none() {
        return Err(Code::SignupClosed.into());
    }
    if fixed.is_none() && identifier.is_none() {
        return Err(Code::InvalidRequest.into());
    }
    Ok(Allowed { found, fixed })
}

/// The checks of [`without_passkey`] before its work: the policy, the tenant, the names and the invite. It writes nothing,
/// and [`without_passkey`] checks again. A method with costly work, such as a password hash, runs it only after this check.
/// A taken identifier is found only by [`without_passkey`].
pub async fn may_sign_up_without_passkey(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    permission: Permission<'_>,
    identifier: Option<&str>,
    display_name: &str,
) -> Result<(), Error> {
    allowed(ctx, reader, permission, identifier, display_name).await.map(|_| ())
}

/// Creates a user without a passkey, for a method that opens a session at once, such as a password (spec 22). The same
/// rules as [`start`] and [`finish`]: the policy allows the mode of `permission`, an invite of the tenant in a tenant, the
/// identifier that an invite names, and a free identifier. `identifier` is required. With email identity, only an invite
/// that names the identifier gives the permission: nobody proved the address otherwise. A login at another provider is
/// `invalid_request`: it has its own signup. The policy `recovery_key_required` does not apply, as for the other methods
/// without a passkey. Add the credential, a session and the application's rows to the same commit.
pub async fn without_passkey(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    permission: Permission<'_>,
    identifier: Option<&str>,
    display_name: &str,
    method: WithoutPasskey<'_>,
) -> Result<Decision<Created>, Error> {
    let Allowed { found, fixed } = allowed(ctx, reader, permission, identifier, display_name).await?;
    let form = |i: &str| ctx.config.identifier(i);
    let text = fixed.as_deref().or(identifier).ok_or(Code::InvalidRequest)?;
    free(ctx, reader, text).await?;
    let user = User {
        id: UserId(draws.bytes("user")),
        identifier: Some(form(text)),
        created: ctx.now,
        disabled: false,
        hold_until: None,
        recovered_at: None,
    };
    let mut writes = Vec::from([Write::insert(user.clone())]);
    let mut proved = Proved::without_passkey(user.id, method);
    if let Some(found) = &found {
        writes.push(found.delete());
    }
    if ctx.tenant != Tenant::ROOT {
        writes.push(Write::insert(Membership { tenant: ctx.tenant, user: user.id, state: MemberState::Active }));
        proved = proved.with_membership(ctx.tenant);
    }
    let mut event = ctx.event(draws, Some(user.id), "signup");
    event.target = Some(Method::from(method).as_str().into());
    writes.push(Write::insert(event));
    let invite = found.map(|f| f.row);
    Ok(Decision { out: Created { user, display_name: display_name.into(), proved, invite }, writes })
}
