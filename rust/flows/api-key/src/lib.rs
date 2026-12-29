//! Secrets that a user makes for a program that can only send a fixed header.
//!
//! Whoever has an API key can use it. Prefer a device key, or a connected app.
#![no_std]

extern crate alloc;

mod change;
pub mod owner;
pub mod tenant;

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use auth_chad_core::proof::{Claims, api_key_action};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{ApiKey, User};
use auth_chad_core::{
    Approval, Authenticated, Binding, Code, Ctx, Decision, Draws, Error, KeyId, Level, Reader, Stored, Subject,
    UnixTime, UserId, Write, member, owner as account, token_hash,
};
use serde::{Deserialize, Serialize};

pub use auth_chad_core::proof::{renew_key_action, rotate_key_action};
pub use change::{Renewed, Rotated};
use change::{after, caller, held};

/// The use of a key is recorded at most this often.
const TOUCH_SECS: u64 = 300;
const MAX_NAME: usize = 64;
const MAX_SCOPES: usize = 64;
const MAX_PREFIX: usize = 16;
/// 32 bytes in base64url.
const SECRET_LEN: usize = 43;

/// What the application offers. Without it, no API key works.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ApiKeys {
    prefix: Box<str>,
    scopes: Vec<Box<str>>,
    /// The scope that lets a key rotate other keys.
    rotation: Option<Box<str>>,
}

impl ApiKeys {
    /// `prefix` starts every key, for example `example_`, so that scanners find keys in code. Never change it: existing
    /// keys stop working.
    pub fn new(prefix: &str, scopes: &[&str]) -> Result<Self, Error> {
        let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
        let prefix_ok = prefix.len() <= MAX_PREFIX
            && prefix.starts_with(|c: char| c.is_ascii_lowercase())
            && prefix.ends_with('_')
            && prefix.bytes().all(word);
        let scope_ok = |s: &&str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic() && b != b'"' && b != b'\\');
        let scopes_ok = !scopes.is_empty() && scopes.len() <= MAX_SCOPES && scopes.iter().all(scope_ok);
        if !prefix_ok || !scopes_ok {
            return Err(Code::InvalidRequest.into());
        }
        Ok(Self { prefix: prefix.into(), scopes: scopes.iter().map(|s| (*s).into()).collect(), rotation: None })
    }

    /// A key with `scope`, one of the offered scopes, can rotate the other keys of its owner, never itself. The answer has
    /// the new secret, so whoever has a key with this scope can use every other key of that owner. Off by default.
    pub fn with_rotation(mut self, scope: &str) -> Result<Self, Error> {
        if !self.offers(scope) {
            return Err(Code::InvalidScope.into());
        }
        self.rotation = Some(scope.into());
        Ok(self)
    }

    /// The scope of [`Self::with_rotation`].
    pub fn rotation(&self) -> Option<&str> {
        self.rotation.as_deref()
    }

    /// Has the text the shape of a key? No other token has it.
    pub fn is_key(&self, text: &str) -> bool {
        text.strip_prefix(self.prefix.as_ref()).is_some_and(|secret| secret.len() == SECRET_LEN)
    }

    pub fn scopes(&self) -> impl Iterator<Item = &str> {
        self.scopes.iter().map(AsRef::as_ref)
    }

    /// Do both start their keys with the same prefix? Then nothing tells a key of one from a key of the other.
    pub fn same_prefix(&self, other: &Self) -> bool {
        self.prefix == other.prefix
    }

    fn secret(&self, draws: &mut impl Draws) -> String {
        let mut secret = String::with_capacity(self.prefix.len() + SECRET_LEN);
        secret.push_str(&self.prefix);
        secret.push_str(&draws.token("api_key"));
        secret
    }

    fn offers(&self, scope: &str) -> bool {
        self.scopes().any(|s| s == scope)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub name: &'a str,
    pub scopes: &'a [&'a str],
    /// Seconds. A key without an end does not exist.
    pub lifetime: u64,
}

/// A new key. `secret` is shown once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Created {
    pub id: KeyId,
    pub secret: String,
    pub expires: UnixTime,
}

impl core::fmt::Debug for Created {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Created({})", self.id)
    }
}

/// The scopes of a request, sorted and without repeats.
fn sorted<'a>(request: &Request<'a>) -> Vec<&'a str> {
    let mut scopes = request.scopes.to_vec();
    scopes.sort_unstable();
    scopes.dedup();
    scopes
}

/// The action that an emailed proof or a new login at a provider confirms for this key: `api_key_` and a digest of the name
/// without the spaces around it, the sorted scopes with one space between them, and the lifetime in seconds.
pub fn action(request: &Request<'_>) -> String {
    api_key_action(request.name, request.scopes, request.lifetime)
}

/// Checks a request as [`create`] does: the policy, the name, the lifetime and the offered scopes. Answers the scopes,
/// sorted and without repeats.
pub fn check<'a>(ctx: &Ctx<'_>, keys: &ApiKeys, request: &Request<'a>) -> Result<Vec<&'a str>, Error> {
    checked(ctx, keys, request, ctx.config.limits.api_key)
}

/// No key works under a policy that needs key-bound sessions, so nothing makes, rotates or renews one.
fn allowed(ctx: &Ctx<'_>) -> Result<(), Error> {
    if ctx.config.policy.key_bound { Err(Code::Forbidden.into()) } else { Ok(()) }
}

/// The user and the user's row of an [`Approval`] of `action`. Commit [`Stored::touch`] of the row.
async fn approved<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    approval: Approval<'_, S>,
    action: &str,
) -> Result<(UserId, Stored<User>), Error> {
    Ok(match approval {
        Approval::Passkey(fresh) => (fresh.user(), account::adding(reader, fresh.user(), fresh.session()).await?),
        Approval::Proof(proof) => (proof.user(), account::approving(ctx, reader, proof, action).await?),
        Approval::SignIn(who) => (who.in_person()?, account::signed_in(ctx, reader, who).await?),
    })
}

fn checked<'a>(ctx: &Ctx<'_>, keys: &ApiKeys, request: &Request<'a>, longest: u64) -> Result<Vec<&'a str>, Error> {
    allowed(ctx)?;
    let name = request.name.trim_ascii();
    let name_ok = !name.is_empty() && name.chars().count() <= MAX_NAME && !name.chars().any(char::is_control);
    let lifetime_ok = (1..=longest).contains(&request.lifetime);
    if !name_ok || !lifetime_ok {
        return Err(Code::InvalidRequest.into());
    }
    let scopes = sorted(request);
    if scopes.is_empty() || !scopes.iter().all(|s| keys.offers(s)) {
        return Err(Code::InvalidScope.into());
    }
    Ok(scopes)
}

/// Makes a key, with a passkey use or, for a person without a passkey, a proof of [`action`] or a recent sign-in
/// ([`account::signed_in`]). The application decides first who may.
pub async fn create<'p, const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &ApiKeys,
    approval: impl Into<Approval<'p, S>>,
    request: Request<'_>,
) -> Result<Decision<Created>, Error> {
    let scopes = check(ctx, keys, &request)?;
    let name = request.name.trim_ascii();
    let (user, person) = approved(ctx, reader, approval.into(), &action(&request)).await?;
    let secret = keys.secret(draws);
    let row = ApiKey {
        hash: token_hash(&secret),
        id: KeyId(draws.bytes("api_key_id")),
        tenant: ctx.tenant,
        user,
        name: name.into(),
        scope: scopes.join(" "),
        created: ctx.now,
        expires: ctx.now.plus(request.lifetime),
        last_used: None,
        last_ip: None,
        replaced: None,
    };
    let mut event = ctx.event(draws, Some(user), "api_key_create");
    event.target = Some(row.id.to_string());
    let out = Created { id: row.id, secret, expires: row.expires };
    let mut writes = Vec::from([person.touch(), Write::insert(row), Write::insert(event)]);
    writes.extend(member::active(ctx, reader, user).await?.map(|m| m.require()));
    Ok(Decision { out, writes })
}

/// `Authorization: Bearer <key>`. The decision can record the use, and an event for a new address.
pub async fn authenticate(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &ApiKeys,
    secret: &str,
) -> Result<Decision<Authenticated>, Error> {
    let refused = Error(Code::Unauthenticated);
    if !keys.is_key(secret) || ctx.config.policy.key_bound {
        return Err(refused);
    }
    let found = reader.get::<ApiKey>(&[token_hash(secret).store()]).await?;
    let found = found.filter(|k| k.row.tenant == ctx.tenant && k.row.expires > ctx.now).ok_or(refused)?;
    let row = &found.row;
    member::active(ctx, reader, row.user).await.map_err(|_| refused)?;
    let out = Authenticated::assert(Claims {
        subject: Subject::User(row.user),
        tenant: row.tenant,
        level: Level::ApiKey(row.id),
        binding: Binding::Bearer,
        session: None,
        device: None,
        proved_at: None,
        method: None,
        scopes: row.scope.split(' ').filter(|s| keys.offers(s)).map(Into::into).collect(),
        view: None,
    })
    .with_old_secret(row.replaced.is_some());
    let mut writes = Vec::new();
    if row.last_used.is_none_or(|at| at.age(ctx.now) >= TOUCH_SECS) {
        let last_ip = ctx.ip.map(Into::into);
        if row.last_ip != last_ip {
            let mut event = ctx.event(draws, Some(row.user), "api_key_use");
            event.target = Some(row.id.to_string());
            writes.push(Write::insert(event));
        }
        writes.push(found.replace(ApiKey { last_used: Some(ctx.now), last_ip, ..row.clone() }));
    }
    Ok(Decision { out, writes })
}

/// The new secret of a key of the caller, with the approval of a new key for [`rotate_key_action`]. The key keeps its ID, its
/// name, its scopes and its end. Every older secret works for `overlap` seconds more, and never longer than before: 0 ends
/// them with the commit, for a secret that leaked.
#[allow(clippy::too_many_arguments, reason = "the sources of a flow, then the request")]
pub async fn rotate<'p, const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &ApiKeys,
    approval: impl Into<Approval<'p, S>>,
    id: KeyId,
    overlap: u64,
) -> Result<Decision<Rotated>, Error> {
    allowed(ctx)?;
    let (user, person) = approved(ctx, reader, approval.into(), &rotate_key_action(id, overlap)).await?;
    let key = held::<ApiKey>(ctx, reader, id, |k| k.user == user && k.tenant == ctx.tenant).await?;
    let mut event = ctx.event(draws, Some(user), "api_key_rotate");
    event.target = Some(id.to_string());
    let member = member::active(ctx, reader, user).await?.map(|m| m.require());
    let next = key.rotate(ctx, keys.secret(draws), overlap)?.and([Write::insert(event)]).and(member);
    Ok(after([person.touch()], next))
}

/// [`rotate`] by another key of the same person, whose scopes have the one of [`ApiKeys::with_rotation`]. No person approves
/// it. A key cannot rotate itself: `forbidden`.
pub async fn rotate_by_key(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &ApiKeys,
    who: &Authenticated,
    id: KeyId,
    overlap: u64,
) -> Result<Decision<Rotated>, Error> {
    allowed(ctx)?;
    let by = caller(keys, who, id)?;
    let Subject::User(user) = who.subject() else { return Err(Code::Forbidden.into()) };
    let mine = |k: &ApiKey| k.user == user && k.tenant == ctx.tenant;
    // Touched in the commit: "log out everywhere" and each end of the account change this row, and then delete the keys.
    let person = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    let by = held::<ApiKey>(ctx, reader, by, mine).await.map_err(|_| Code::Unauthenticated)?;
    let key = held::<ApiKey>(ctx, reader, id, mine).await?;
    let mut event = ctx.event(draws, Some(user), "api_key_rotate_by_key");
    event.target = Some(id.to_string());
    let member = member::active(ctx, reader, user).await?.map(|m| m.require());
    let next = key.rotate(ctx, keys.secret(draws), overlap)?.and([by.require(), Write::insert(event)]).and(member);
    Ok(after([person.touch()], next))
}

/// The new end of a key of the caller, `lifetime` seconds from now, with the approval of a new key for [`renew_key_action`].
/// The lifetime has the limit of a new key. A secret that a rotation replaced keeps its end, and an ended key stays ended.
/// No request with a key renews one.
pub async fn renew<'p, const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    approval: impl Into<Approval<'p, S>>,
    id: KeyId,
    lifetime: u64,
) -> Result<Decision<Renewed>, Error> {
    allowed(ctx)?;
    let (user, person) = approved(ctx, reader, approval.into(), &renew_key_action(id, lifetime)).await?;
    let key = held::<ApiKey>(ctx, reader, id, |k| k.user == user && k.tenant == ctx.tenant).await?;
    let mut event = ctx.event(draws, Some(user), "api_key_renew");
    event.target = Some(id.to_string());
    let member = member::active(ctx, reader, user).await?.map(|m| m.require());
    let renewed = key.renew(ctx, lifetime, ctx.config.limits.api_key)?;
    Ok(renewed.and([person.touch(), Write::insert(event)]).and(member))
}

/// The keys of all people that end in the next `within` seconds, the first end first, so that the application can warn their
/// owners. A secret that a rotation replaced is not among them.
pub async fn ending(ctx: &Ctx<'_>, reader: &impl Reader, within: u64) -> Result<Vec<ApiKey>, Error> {
    change::ending(ctx, reader, within).await
}

/// The rows of the caller's keys: one for each secret. A rotated key has more than one, with the same ID, and
/// [`ApiKey::replaced`] is `None` in the current one.
pub async fn list(reader: &impl Reader, who: &Authenticated) -> Result<Vec<ApiKey>, Error> {
    Ok(reader.find_by::<ApiKey>("user", who.in_person()?.store()).await?.into_iter().map(|k| k.row).collect())
}

/// Ends a key of the caller, with all its secrets. It needs no fresh login: that would only help a thief.
pub async fn revoke(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
    id: KeyId,
) -> Result<Decision<()>, Error> {
    let user = who.in_person()?;
    let found = reader.find_by::<ApiKey>("id", id.store()).await?;
    found.iter().find(|k| k.row.user == user).ok_or(Code::NotFound)?;
    let mut event = ctx.event(draws, Some(user), "api_key_revoke");
    event.target = Some(id.to_string());
    Ok(Decision { out: (), writes: change::end::<ApiKey>(id).chain([Write::insert(event)]).collect() })
}
