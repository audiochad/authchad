//! Moves a person of the login that the application had before into a new account, in one commit (spec 21): the
//! identifier, the password hash, the TOTP secret and the logins at other providers.
//!
//! Server code only, like every carry-over: there is no route. It needs
//! [`Config::with_carry_over`](auth_chad_core::Config::with_carry_over), which the task that imports can set
//! alone if the application carries over no sessions and no connected apps. Never for an application with end-to-end
//! encryption.
#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::row::Field;
use auth_chad_core::rows::{ExternalIdentity, Used, User};
use auth_chad_core::{Code, Ctx, Decision, Draws, Error, Reader, Tenant, UnixTime, UserId, Write, carry, email};

const MAX_ISSUER: usize = 512;
const MAX_SUBJECT: usize = 255;

/// A person of the old login. To make one is a promise of the application:
///
/// - The person proved `identifier`, if it is an address, for example with a mailed link. An address that the person only
///   typed can belong to somebody else, who can then open the account.
/// - The hash, the secret and the identities are the ones of this person, and the person did not remove any of them.
/// - The old account was not disabled. Leave such an account out.
///
/// The library cannot check this. Whoever can choose these values logs in as anybody.
#[derive(Clone, Copy, Default)]
pub struct CheckedPerson<'a> {
    /// Names the old account and no other one, for ever, for example its row ID. One old account gives one new account.
    pub id: &'a [u8],
    /// The ID of the new account, for an application that keeps its own. `None` draws one. Not all zero.
    pub user: Option<UserId>,
    /// The name to sign in with. With email identity, an address; its lookup key is stored. `None` for a person who has
    /// only logins at other providers.
    pub identifier: Option<&'a str>,
    /// When the old account was made. `None`: now.
    pub created: Option<UnixTime>,
    /// An Argon2 hash as a PHC string, with the rules of [`import`](auth_chad_password::import::import). It needs an
    /// identifier.
    pub password: Option<&'a str>,
    /// It needs a password.
    pub totp: Option<OldTotp<'a>>,
    pub identities: &'a [OldIdentity<'a>],
}

impl core::fmt::Debug for CheckedPerson<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("CheckedPerson").field("user", &self.user).finish_non_exhaustive()
    }
}

/// A confirmed TOTP secret, with the rules of [`import`](auth_chad_totp::import::import).
#[derive(Clone, Copy)]
pub struct OldTotp<'a> {
    /// In clear. It is encrypted before it is stored.
    pub base32: &'a str,
    /// The last step that the old login accepted, if it kept one: the Unix time divided by 30. Not in the future.
    pub last_step: Option<u64>,
}

impl core::fmt::Debug for OldTotp<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OldTotp(..)")
    }
}

/// A login at another provider that opened the old account.
#[derive(Clone, Copy)]
pub struct OldIdentity<'a> {
    /// Exactly as the ID tokens of the provider write it. The configuration must have it as a provider that signs
    /// people in, or in [`Policy::external`](auth_chad_core::policy::Policy::external).
    pub issuer: &'a str,
    /// The `sub` of the person there. Never an address.
    pub subject: &'a str,
    /// The address, only if the provider is trusted to verify it. The next login replaces it.
    pub email: Option<&'a str>,
}

impl core::fmt::Debug for OldIdentity<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("OldIdentity").field("issuer", &self.issuer).finish_non_exhaustive()
    }
}

#[derive(Clone, PartialEq, Eq)]
pub enum Imported {
    Now(User),
    /// An earlier run imported this old account. Nothing changes, whatever the person did with the new one since.
    Before,
}

impl core::fmt::Debug for Imported {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::Now(user) => f.debug_tuple("Now").field(&user.id).finish(),
            Self::Before => f.write_str("Before"),
        }
    }
}

/// Makes the account of `old`, in the root tenant. It opens no session and sends no mail. Add the application's own rows,
/// for example the name of the person, to the same commit. An application that places its data by user adds the writes of
/// `place::create` too: a later run does not.
///
/// `taken`: an account has the identifier, the ID or one of the identities already. The library never adds a way in to an
/// account that exists: its person signs in and adds it. `invalid_request`: a part is not as [`CheckedPerson`] says.
/// `not_found`: the carry-over is off, or `old` has a password or TOTP whose setting is off. Every refusal changes nothing. Commit one person
/// at a time; after a conflict, decide again.
pub async fn person(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    old: CheckedPerson<'_>,
) -> Result<Decision<Imported>, Error> {
    if !ctx.config.carry_over {
        return Err(Code::NotFound.into());
    }
    let refused = Error(Code::InvalidRequest);
    if old.id.is_empty() || ctx.tenant != Tenant::ROOT {
        return Err(refused);
    }
    let mark = carry::mark("account", old.id);
    if reader.get::<Used>(&[mark.hash.store()]).await?.is_some() {
        return Ok(Decision { out: Imported::Before, writes: Vec::new() });
    }
    let nobody = old.user == Some(UserId([0; 16]));
    let created = old.created.unwrap_or(ctx.now);
    let no_way_in = old.identifier.is_none() && old.identities.is_empty();
    let part_alone =
        (old.password.is_some() && old.identifier.is_none()) || (old.totp.is_some() && old.password.is_none());
    if nobody || no_way_in || part_alone || created > ctx.now {
        return Err(refused);
    }
    let identifier = match old.identifier {
        Some(text) if ctx.config.email_identity && email::parse(text).is_none() => return Err(refused),
        Some(text) => Some(auth_chad_signup::free_identifier(ctx, reader, text).await?),
        None => None,
    };
    let id = match old.user {
        Some(id) if reader.get::<User>(&[id.store()]).await?.is_some() => return Err(Code::Taken.into()),
        Some(id) => id,
        None => UserId(draws.bytes("user")),
    };
    let user = User { id, identifier, created, disabled: false, hold_until: None, recovered_at: None };
    let event = ctx.event(draws, Some(id), "account_import");
    let mut writes = Vec::from([Write::insert(user.clone()), Write::insert(mark), Write::insert(event)]);
    if let Some(hash) = old.password {
        ctx.config.passwords().ok_or(Code::NotFound)?;
        writes.extend(auth_chad_password::import::first(ctx, draws, id, hash)?);
    }
    if let Some(totp) = old.totp {
        writes.push(auth_chad_totp::import::first(ctx, draws, id, totp.base32, totp.last_step)?);
    }
    for (i, one) in old.identities.iter().enumerate() {
        let twice = old.identities.iter().take(i).any(|o| (o.issuer, o.subject) == (one.issuer, one.subject));
        let company = ctx.config.policy.external.iter().any(|i| i.as_ref() == one.issuer);
        if twice || !(company || ctx.config.signs_in(one.issuer).is_some()) {
            return Err(refused);
        }
        writes.push(Write::insert(identity(ctx, reader, id, one).await?));
    }
    Ok(Decision { out: Imported::Now(user), writes })
}

async fn identity(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    user: UserId,
    old: &OldIdentity<'_>,
) -> Result<ExternalIdentity, Error> {
    let ok =
        |text: &str, max| (1..=max).contains(&text.len()) && text.trim() == text && !text.chars().any(char::is_control);
    if !ok(old.issuer, MAX_ISSUER) || !ok(old.subject, MAX_SUBJECT) {
        return Err(Code::InvalidRequest.into());
    }
    let email = match old.email {
        Some(text) => Some(email::parse(text).ok_or(Code::InvalidRequest)?.display),
        None => None,
    };
    let (issuer, subject) = (String::from(old.issuer), String::from(old.subject));
    if reader.get::<ExternalIdentity>(&[issuer.clone().store(), subject.clone().store()]).await?.is_some() {
        return Err(Code::Taken.into());
    }
    // No login at the provider was checked here, so no policy may count one.
    Ok(ExternalIdentity { issuer, subject, user, email, linked: ctx.now, checked: UnixTime(0), revoked: None })
}
