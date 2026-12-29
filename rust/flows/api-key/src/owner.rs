//! API keys of an owner that only the application knows (spec 13), with the optional table feature `owner_keys`: an account, a
//! customer or a project with its own ID. No person is behind such a key. Nothing here knows when the owner ends:
//! the application commits [`end_all`] then.

use alloc::boxed::Box;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use auth_chad_core::proof::{Claims, owner_key_action};
use auth_chad_core::row::Field;
use auth_chad_core::rows::OwnerKey;
use auth_chad_core::{
    Approval, Authenticated, Binding, Code, Ctx, Decision, Draws, Error, KeyId, KeyNote, Level, OwnerId, Reader,
    Subject, Tenant, UnixTime, UserId, Write, Writes, token_hash,
};

use crate::change::{self, after, caller, held, lock};
use crate::{
    ApiKeys, Created, Renewed, Request, Rotated, TOUCH_SECS, allowed, approved, checked, renew_key_action,
    rotate_key_action,
};

const MAX_LABEL: usize = 32;

/// What the application offers for its owners: a prefix for each label, and the scopes. The label of a key never changes.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OwnerKeys {
    labels: Vec<(Box<str>, ApiKeys)>,
}

impl OwnerKeys {
    /// `labels` has each label with its prefix, for example `[("live", "shop_live_"), ("test", "shop_test_")]`. A label has 1
    /// to 32 lower-case letters, digits and `_`. Never remove or change a prefix: its keys stop working. [`ApiKeys::new`] has
    /// the rules of a prefix and of the scopes.
    pub fn new(labels: &[(&str, &str)], scopes: &[&str]) -> Result<Self, Error> {
        let mut out: Vec<(Box<str>, ApiKeys)> = Vec::new();
        for (label, prefix) in labels {
            let word = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
            let keys = ApiKeys::new(prefix, scopes)?;
            let twice = out.iter().any(|(l, k)| l.as_ref() == *label || k.same_prefix(&keys));
            if twice || !(1..=MAX_LABEL).contains(&label.len()) || !label.bytes().all(word) {
                return Err(Code::InvalidRequest.into());
            }
            out.push(((*label).into(), keys));
        }
        if out.is_empty() { Err(Code::InvalidRequest.into()) } else { Ok(Self { labels: out }) }
    }

    /// [`ApiKeys::with_rotation`]. A key rotates only keys of its own owner and with its own label.
    pub fn with_rotation(self, scope: &str) -> Result<Self, Error> {
        let labels = self.labels.into_iter().map(|(label, keys)| Ok((label, keys.with_rotation(scope)?)));
        Ok(Self { labels: labels.collect::<Result<_, Error>>()? })
    }

    pub fn labels(&self) -> impl Iterator<Item = &str> {
        self.labels.iter().map(|(label, _)| label.as_ref())
    }

    /// The offer of a label.
    pub fn label(&self, label: &str) -> Option<&ApiKeys> {
        self.labels.iter().find(|(l, _)| l.as_ref() == label).map(|(_, keys)| keys)
    }

    /// The label and the offer of a text with the shape of a key.
    fn of(&self, text: &str) -> Option<(&str, &ApiKeys)> {
        self.labels.iter().find(|(_, keys)| keys.is_key(text)).map(|(label, keys)| (label.as_ref(), keys))
    }

    /// Has the text the shape of a key of any label?
    pub fn is_key(&self, text: &str) -> bool {
        self.of(text).is_some()
    }

    /// Does one of the labels have the prefix of `other`?
    pub fn same_prefix(&self, other: &ApiKeys) -> bool {
        self.labels.iter().any(|(_, keys)| keys.same_prefix(other))
    }

    /// A new secret for [`add`], when the application gives the key out in steps of its own. Nothing is stored.
    pub fn draw(&self, label: &str, draws: &mut impl Draws) -> Result<Drawn, Error> {
        let secret = self.label(label).ok_or(Code::InvalidRequest)?.secret(draws);
        Ok(Drawn { hash: token_hash(&secret), secret })
    }
}

/// A secret and what the store keeps of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Drawn {
    pub secret: String,
    pub hash: [u8; 32],
}

impl core::fmt::Debug for Drawn {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Drawn")
    }
}

/// The action that a proof without a passkey confirms for this key: `owner_key_` and a digest of the owner, the label and the
/// details of [`crate::action`].
pub fn action(owner: OwnerId, label: &str, request: &Request<'_>) -> String {
    owner_key_action(owner, label, request.name, request.scopes, request.lifetime)
}

/// [`crate::check`] for a key of an owner, with [`Limits::owner_key`](auth_chad_core::Limits::owner_key). An unknown label is
/// `invalid_request`.
pub fn check<'a>(ctx: &Ctx<'_>, keys: &OwnerKeys, label: &str, request: &Request<'a>) -> Result<Vec<&'a str>, Error> {
    let offer = keys.label(label).ok_or(Code::InvalidRequest)?;
    checked(ctx, offer, request, ctx.config.limits.owner_key)
}

/// The writes that delete the expired secrets of `owner`: the shared cleanup does not know the table of a feature.
async fn over(ctx: &Ctx<'_>, reader: &impl Reader, owner: OwnerId) -> Result<Vec<Write>, Error> {
    let rows = reader.find_by::<OwnerKey>("owner", owner.store()).await?;
    let old = rows.iter().filter(|k| k.row.expires <= ctx.now);
    Ok(old.map(|k| Write::delete_where::<OwnerKey>("hash", k.row.hash.store())).collect())
}

/// Makes a key of `owner`, with the same approval as a key of a person, for the action [`action`]. The application decides
/// first who may, and adds the rows that its decision depends on to the commit.
#[allow(clippy::too_many_arguments, reason = "the sources of a flow, then the request")]
pub async fn create<'p, const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &OwnerKeys,
    approval: impl Into<Approval<'p, S>>,
    owner: OwnerId,
    label: &str,
    request: Request<'_>,
) -> Result<Decision<Created>, Error> {
    let scopes = check(ctx, keys, label, &request)?;
    let (user, person) = approved(ctx, reader, approval.into(), &action(owner, label, &request)).await?;
    let drawn = keys.draw(label, draws)?;
    let expires = ctx.now.plus(request.lifetime);
    let new =
        Add { hash: drawn.hash, owner, label, name: request.name, scopes: &scopes, created_by: Some(user), expires };
    let made = insert(ctx, draws, new, "owner_key_create");
    let writes = over(ctx, reader, owner).await?;
    let out = Created { id: made.out, secret: drawn.secret, expires };
    Ok(Decision { out, writes: made.writes }.and([person.touch()]).and(writes))
}

/// A key that the application adds itself, for [`add`].
#[derive(Clone, Copy, Debug)]
pub struct Add<'a> {
    /// SHA-256 of the whole secret, with its prefix ([`auth_chad_core::token_hash`]). The secret MUST have 32 random bytes
    /// after the prefix of `label`, in base64url: [`OwnerKeys::draw`] makes one.
    pub hash: [u8; 32],
    pub owner: OwnerId,
    pub label: &'a str,
    pub name: &'a str,
    pub scopes: &'a [&'a str],
    /// The person whom the application names as the maker, if there is one. Nothing checks it.
    pub created_by: Option<UserId>,
    pub expires: UnixTime,
}

/// Adds a key by its hash, for server code of the application: a program that asks for a key and gets it in steps, or keys
/// from before. **Nothing here asks a person: the application did, or decided that none is needed.** The end is required, and
/// at most [`Limits::owner_key`](auth_chad_core::Limits::owner_key) from now. Commit the writes with rows of your own in one
/// transaction. A hash that is there already fails the commit as a duplicate.
pub async fn add(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &OwnerKeys,
    new: Add<'_>,
) -> Result<Decision<KeyId>, Error> {
    let lifetime = new.expires.0.saturating_sub(ctx.now.0);
    let scopes = check(ctx, keys, new.label, &Request { name: new.name, scopes: new.scopes, lifetime })?;
    let writes = over(ctx, reader, new.owner).await?;
    Ok(insert(ctx, draws, Add { scopes: &scopes, ..new }, "owner_key_add").and(writes))
}

/// `new` is checked, and its scopes are sorted.
fn insert(ctx: &Ctx<'_>, draws: &mut impl Draws, new: Add<'_>, action: &'static str) -> Decision<KeyId> {
    let id = KeyId(draws.bytes("api_key_id"));
    let row = OwnerKey {
        hash: new.hash,
        id,
        owner: new.owner,
        label: new.label.into(),
        created_by: new.created_by,
        name: new.name.trim_ascii().into(),
        scope: new.scopes.join(" "),
        created: ctx.now,
        expires: new.expires,
        last_used: None,
        last_ip: None,
        replaced: None,
    };
    let mut event = ctx.event(draws, new.created_by, action);
    event.target = Some(id.to_string());
    Decision { out: id, writes: Vec::from([Write::insert(row), Write::insert(event)]) }
}

/// `Authorization: Bearer <key>`, on a request that names no tenant. The decision can record the use, and an event for a new
/// address. [`Authenticated::key_note`] has the label and the maker.
pub async fn authenticate(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &OwnerKeys,
    secret: &str,
) -> Result<Decision<Authenticated>, Error> {
    let refused = Error(Code::Unauthenticated);
    let (label, offer) = keys.of(secret).ok_or(refused)?;
    if ctx.config.policy.key_bound || ctx.tenant != Tenant::ROOT {
        return Err(refused);
    }
    let found = reader.get::<OwnerKey>(&[token_hash(secret).store()]).await?;
    // `add` gets no secret, so only here the prefix and the label can meet.
    let found = found.filter(|k| k.row.label == label && k.row.expires > ctx.now).ok_or(refused)?;
    let row = &found.row;
    let out = Authenticated::assert(Claims {
        subject: Subject::Owner(row.owner),
        tenant: Tenant::ROOT,
        level: Level::ApiKey(row.id),
        binding: Binding::Bearer,
        session: None,
        device: None,
        proved_at: None,
        method: None,
        scopes: row.scope.split(' ').filter(|s| offer.offers(s)).map(Into::into).collect(),
        view: None,
    })
    .with_key_note(KeyNote { label: row.label.clone(), created_by: row.created_by })
    .with_old_secret(row.replaced.is_some());
    let mut writes = Vec::new();
    if row.last_used.is_none_or(|at| at.age(ctx.now) >= TOUCH_SECS) {
        let last_ip = ctx.ip.map(Into::into);
        if row.last_ip != last_ip {
            let mut event = ctx.event(draws, None, "owner_key_use");
            event.target = Some(row.id.to_string());
            writes.push(Write::insert(event));
        }
        writes.push(found.replace(OwnerKey { last_used: Some(ctx.now), last_ip, ..row.clone() }));
    }
    Ok(Decision { out, writes })
}

/// [`crate::rotate`] for a key of `owner`. The application decides first who may, as for [`create`].
#[allow(clippy::too_many_arguments, reason = "the sources of a flow, then the request")]
pub async fn rotate<'p, const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &OwnerKeys,
    approval: impl Into<Approval<'p, S>>,
    owner: OwnerId,
    id: KeyId,
    overlap: u64,
) -> Result<Decision<Rotated>, Error> {
    allowed(ctx)?;
    let (user, person) = approved(ctx, reader, approval.into(), &rotate_key_action(id, overlap)).await?;
    let label = find(ctx, reader, owner, id).await?.label;
    let key = held::<OwnerKey>(ctx, reader, id, |k| k.owner == owner).await?;
    let offer = keys.label(&label).ok_or(Code::NotFound)?;
    let mut event = ctx.event(draws, Some(user), "owner_key_rotate");
    event.target = Some(id.to_string());
    let next = key.rotate(ctx, offer.secret(draws), overlap)?.and([person.touch(), Write::insert(event)]);
    Ok(after(lock("owner", owner.as_str()), next))
}

/// [`crate::rotate_by_key`] for the keys of an owner: also the label must be the same, so a test key never gets the secret of
/// a live one.
pub async fn rotate_by_key(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &OwnerKeys,
    who: &Authenticated,
    id: KeyId,
    overlap: u64,
) -> Result<Decision<Rotated>, Error> {
    allowed(ctx)?;
    let (Subject::Owner(owner), Some(note)) = (who.subject(), who.key_note()) else {
        return Err(Code::Forbidden.into());
    };
    let offer = keys.label(&note.label).ok_or(Code::Forbidden)?;
    let by = caller(offer, who, id)?;
    let mine = |k: &OwnerKey| k.owner == owner && k.label == note.label;
    let by = held::<OwnerKey>(ctx, reader, by, mine).await.map_err(|_| Code::Unauthenticated)?;
    let key = held::<OwnerKey>(ctx, reader, id, mine).await?;
    let mut event = ctx.event(draws, None, "owner_key_rotate_by_key");
    event.target = Some(id.to_string());
    let next = key.rotate(ctx, offer.secret(draws), overlap)?.and([by.require(), Write::insert(event)]);
    Ok(after(lock("owner", owner.as_str()), next))
}

/// [`crate::renew`] for a key of `owner`, with [`Limits::owner_key`](auth_chad_core::Limits::owner_key). The application
/// decides first who may. [`OwnerKey::created_by`] stays the person who made the key.
pub async fn renew<'p, const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    approval: impl Into<Approval<'p, S>>,
    owner: OwnerId,
    id: KeyId,
    lifetime: u64,
) -> Result<Decision<Renewed>, Error> {
    allowed(ctx)?;
    let (user, person) = approved(ctx, reader, approval.into(), &renew_key_action(id, lifetime)).await?;
    let key = held::<OwnerKey>(ctx, reader, id, |k| k.owner == owner).await?;
    let mut event = ctx.event(draws, Some(user), "owner_key_renew");
    event.target = Some(id.to_string());
    Ok(key.renew(ctx, lifetime, ctx.config.limits.owner_key)?.and([person.touch(), Write::insert(event)]))
}

/// [`crate::ending`] for the keys of all owners.
pub async fn ending(ctx: &Ctx<'_>, reader: &impl Reader, within: u64) -> Result<Vec<OwnerKey>, Error> {
    change::ending(ctx, reader, within).await
}

/// The keys of the owner that still work: one row for each secret, as [`crate::list`]. The application decides first who may
/// see them.
pub async fn list(ctx: &Ctx<'_>, reader: &impl Reader, owner: OwnerId) -> Result<Vec<OwnerKey>, Error> {
    let found = reader.find_by::<OwnerKey>("owner", owner.store()).await?;
    Ok(found.into_iter().map(|k| k.row).filter(|k| k.expires > ctx.now).collect())
}

/// The current secret of a key of the owner that still works, or `not_found`.
pub async fn find(ctx: &Ctx<'_>, reader: &impl Reader, owner: OwnerId, id: KeyId) -> Result<OwnerKey, Error> {
    let found = list(ctx, reader, owner).await?;
    found.into_iter().find(|k| k.id == id && k.replaced.is_none()).ok_or_else(|| Code::NotFound.into())
}

/// [`crate::revoke`] for a key of the owner. `by` is the person, for the log. The application decides first who may.
pub async fn revoke(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    by: Option<UserId>,
    owner: OwnerId,
    id: KeyId,
) -> Result<Decision<()>, Error> {
    let found = reader.find_by::<OwnerKey>("id", id.store()).await?;
    found.iter().find(|k| k.row.owner == owner).ok_or(Code::NotFound)?;
    let mut event = ctx.event(draws, by, "owner_key_revoke");
    event.target = Some(id.to_string());
    Ok(Decision { out: (), writes: change::end::<OwnerKey>(id).chain([Write::insert(event)]).collect() })
}

/// Ends every key of the owner, for the commit in which the application closes the account. A rotation at the same moment does
/// not stop it, and no secret of it stays. A key that is made at the same moment can come after it: let the commit of a new
/// key lock your row of the account.
pub fn end_all(ctx: &Ctx<'_>, draws: &mut impl Draws, by: Option<UserId>, owner: OwnerId) -> Writes {
    let mut event = ctx.event(draws, by, "owner_keys_end");
    event.target = Some(owner.to_string());
    let end = [Write::delete_where::<OwnerKey>("owner", owner.store()), Write::insert(event)];
    lock("owner", owner.as_str()).into_iter().chain(end).collect()
}
