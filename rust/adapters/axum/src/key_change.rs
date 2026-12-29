//! Rotation, renewal and the list, the same for each kind of API key (spec 13).

use std::sync::Arc;

use auth_chad_api_key::{self as api_key, Renewed, Rotated};
use auth_chad_core::rows::{ApiKey, OwnerKey, TenantKey};
use auth_chad_core::{Authenticated, Code, KeyId, OwnerId, Subject, Tenant, UnixTime, UserId, Write};
use axum::extract::{Path, State};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::api_key::approval;
use crate::extract::{Caller, InPerson, Seen};
use crate::{By, ChangedKey, Hooks, KeyChange, Parts, Refusal, Refused, Service};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refusal>;

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/keys/rotate", post(rotate_by_key::<A>))
        .route("/keys/{id}/rotate", post(rotate_own::<A>))
        .route("/keys/{id}/renew", post(renew_own::<A>))
        .route("/tenants/{name}/keys/{id}/rotate", post(rotate_tenant::<A>))
        .route("/tenants/{name}/keys/{id}/renew", post(renew_tenant::<A>))
        .route("/owners/{owner}/keys/{id}/rotate", post(rotate_owner::<A>))
        .route("/owners/{owner}/keys/{id}/renew", post(renew_owner::<A>))
}

/// Whose key a request names.
#[derive(Clone, Copy)]
pub(crate) enum Whose<'a> {
    Own,
    /// The name of a tenant.
    Tenant(&'a str),
    Owner(&'a str),
}

/// A key that the person may change.
pub(crate) struct Target {
    pub(crate) id: KeyId,
    of: Subject,
    label: Option<String>,
    /// The name of the tenant or the ID of the owner, for a mail. Empty for a key of the person.
    pub(crate) owner: String,
    pub(crate) name: String,
    pub(crate) scope: String,
    guard: Option<Write>,
}

/// The key `id`, if the person may change it, with the hook of a new key for its scopes. Otherwise `not_found`, and
/// `forbidden` for a key of the person that the application would not let the person make now.
pub(crate) async fn target<A: Service>(
    p: &Parts<'_, A>,
    who: &InPerson,
    whose: Whose<'_>,
    id: &str,
) -> core::result::Result<Target, Refused> {
    let gone = Refused(Code::NotFound);
    let id = KeyId::parse(id).ok_or(gone)?;
    match whose {
        Whose::Own => {
            p.api_keys.ok_or(gone)?;
            let rows = api_key::list(p.store, &who.0).await?;
            let key = rows
                .into_iter()
                .find(|k| k.id == id && k.replaced.is_none() && k.expires > p.now && k.tenant == who.0.tenant())
                .ok_or(gone)?;
            let scopes: Vec<&str> = key.scope.split(' ').collect();
            if !p.hooks.may_create_key(&who.0, &scopes).await {
                return Err(Refused(Code::Forbidden));
            }
            let (of, owner) = (Subject::User(key.user), String::new());
            Ok(Target { id, of, label: None, owner, name: key.name, scope: key.scope, guard: None })
        }
        Whose::Tenant(name) => {
            p.tenant_keys.ok_or(gone)?;
            let (_, t, _) = crate::tenant_key::manager(p, who, name, &[]).await?;
            let rows = api_key::tenant::list(&p.ctx(Tenant::ROOT, None), p.store, t.id).await?;
            let key = rows.into_iter().find(|k| k.id == id && k.replaced.is_none()).ok_or(gone)?;
            let scopes: Vec<&str> = key.scope.split(' ').collect();
            let (_, t, guard) = crate::tenant_key::manager(p, who, name, &scopes).await?;
            let of = Subject::Tenant(t.id);
            Ok(Target { id, of, label: None, owner: t.name, name: key.name, scope: key.scope, guard })
        }
        Whose::Owner(owner) => {
            let owner = crate::owner_key::manager(p, who, owner, &[]).await?;
            let key = api_key::owner::find(&p.ctx(Tenant::ROOT, None), p.store, owner, id).await?;
            let scopes: Vec<&str> = key.scope.split(' ').collect();
            crate::owner_key::manager(p, who, owner.as_str(), &scopes).await?;
            let (of, label) = (Subject::Owner(owner), Some(key.label));
            Ok(Target { id, of, label, owner: owner.to_string(), name: key.name, scope: key.scope, guard: None })
        }
    }
}

#[derive(Deserialize)]
struct Rotation {
    /// The seconds that the older secrets still work. 0 ends them now.
    overlap: u64,
}

#[derive(Deserialize)]
struct Renewal {
    /// Seconds from now.
    lifetime: u64,
}

/// A [`ChangedKey`] before its scopes are a list.
#[allow(clippy::struct_field_names, reason = "the names of `ChangedKey`")]
struct Change<'a> {
    of: Subject,
    label: Option<&'a str>,
    id: KeyId,
    name: &'a str,
    scope: &'a str,
    expires: UnixTime,
    change: KeyChange,
}

async fn commit<A: Service>(p: &Parts<'_, A>, by: By<'_>, c: Change<'_>, writes: Vec<Write>) -> Result<()> {
    let scopes: Vec<&str> = c.scope.split(' ').collect();
    let Change { of, label, id, name, expires, change, .. } = c;
    let key = ChangedKey { id, of, label, name, scopes: &scopes, expires, change };
    p.hooks.commit_key_change(p.store, by, &key, writes).await
}

async fn rotate<A: Service>(
    auth: &A,
    seen: &Seen,
    who: &InPerson,
    caller: &Caller,
    whose: Whose<'_>,
    id: &str,
    overlap: u64,
) -> Result<Json<Rotated>> {
    let p = auth.auth();
    let t = target(&p, who, whose, id).await?;
    let approval = approval(caller, who).await?;
    let gone = Refused(Code::NotFound);
    let mut draws = p.draws();
    let made = match t.of {
        Subject::Tenant(tenant) => {
            let (ctx, keys) = (seen.ctx(&p, Tenant::ROOT), p.tenant_keys.ok_or(gone)?);
            api_key::tenant::rotate(&ctx, p.store, &mut draws, keys, approval, tenant, t.id, overlap).await?
        }
        Subject::Owner(owner) => {
            let (ctx, keys) = (seen.ctx(&p, Tenant::ROOT), p.owner_keys.ok_or(gone)?);
            api_key::owner::rotate(&ctx, p.store, &mut draws, keys, approval, owner, t.id, overlap).await?
        }
        Subject::User(_) | Subject::Machine(_) => {
            let (ctx, keys) = (seen.ctx(&p, who.0.tenant()), p.api_keys.ok_or(gone)?);
            api_key::rotate(&ctx, p.store, &mut draws, keys, approval, t.id, overlap).await?
        }
    };
    let made = made.and(t.guard);
    let change = rotated(t.of, t.label.as_deref(), &made.out);
    let ctx = seen.ctx(&p, Tenant::ROOT);
    commit(&p, By { who: &who.0, ip: ctx.ip }, change, made.writes).await?;
    Ok(Json(made.out))
}

const fn rotated<'a>(of: Subject, label: Option<&'a str>, made: &'a Rotated) -> Change<'a> {
    let change = KeyChange::Rotated { overlap_until: made.overlap_until };
    Change {
        of,
        label,
        id: made.id,
        name: made.name.as_str(),
        scope: made.scope.as_str(),
        expires: made.expires,
        change,
    }
}

async fn renew<A: Service>(
    auth: &A,
    seen: &Seen,
    who: &InPerson,
    caller: &Caller,
    whose: Whose<'_>,
    id: &str,
    lifetime: u64,
) -> Result<Json<Renewed>> {
    let p = auth.auth();
    let t = target(&p, who, whose, id).await?;
    let approval = approval(caller, who).await?;
    let mut draws = p.draws();
    let made = match t.of {
        Subject::Tenant(tenant) => {
            let ctx = seen.ctx(&p, Tenant::ROOT);
            api_key::tenant::renew(&ctx, p.store, &mut draws, approval, tenant, t.id, lifetime).await?
        }
        Subject::Owner(owner) => {
            let ctx = seen.ctx(&p, Tenant::ROOT);
            api_key::owner::renew(&ctx, p.store, &mut draws, approval, owner, t.id, lifetime).await?
        }
        Subject::User(_) | Subject::Machine(_) => {
            let ctx = seen.ctx(&p, who.0.tenant());
            api_key::renew(&ctx, p.store, &mut draws, approval, t.id, lifetime).await?
        }
    };
    let made = made.and(t.guard);
    let (label, out) = (t.label.as_deref(), &made.out);
    let change = Change {
        of: t.of,
        label,
        id: out.id,
        name: &out.name,
        scope: &out.scope,
        expires: out.expires,
        change: KeyChange::Renewed,
    };
    let ctx = seen.ctx(&p, Tenant::ROOT);
    commit(&p, By { who: &who.0, ip: ctx.ip }, change, made.writes).await?;
    Ok(Json(made.out))
}

async fn rotate_own<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Path(id): Path<String>,
    Json(b): Json<Rotation>,
) -> Result<Json<Rotated>> {
    rotate(auth.as_ref(), &seen, &who, &caller, Whose::Own, &id, b.overlap).await
}

async fn rotate_tenant<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Path((name, id)): Path<(String, String)>,
    Json(b): Json<Rotation>,
) -> Result<Json<Rotated>> {
    rotate(auth.as_ref(), &seen, &who, &caller, Whose::Tenant(&name), &id, b.overlap).await
}

async fn rotate_owner<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Path((owner, id)): Path<(String, String)>,
    Json(b): Json<Rotation>,
) -> Result<Json<Rotated>> {
    rotate(auth.as_ref(), &seen, &who, &caller, Whose::Owner(&owner), &id, b.overlap).await
}

async fn renew_own<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Path(id): Path<String>,
    Json(b): Json<Renewal>,
) -> Result<Json<Renewed>> {
    renew(auth.as_ref(), &seen, &who, &caller, Whose::Own, &id, b.lifetime).await
}

async fn renew_tenant<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Path((name, id)): Path<(String, String)>,
    Json(b): Json<Renewal>,
) -> Result<Json<Renewed>> {
    renew(auth.as_ref(), &seen, &who, &caller, Whose::Tenant(&name), &id, b.lifetime).await
}

async fn renew_owner<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Path((owner, id)): Path<(String, String)>,
    Json(b): Json<Renewal>,
) -> Result<Json<Renewed>> {
    renew(auth.as_ref(), &seen, &who, &caller, Whose::Owner(&owner), &id, b.lifetime).await
}

#[derive(Deserialize)]
struct Other {
    id: String,
    overlap: u64,
}

/// The one route of the account API that takes an API key, and no person: a key with the scope of
/// [`ApiKeys::with_rotation`](auth_chad_api_key::ApiKeys::with_rotation) rotates another key of the same owner.
async fn rotate_by_key<A: Service>(
    seen: Seen,
    caller: Caller,
    State(auth): St<A>,
    Json(b): Json<Other>,
) -> Result<Json<Rotated>> {
    let who: &Authenticated = caller.any_key()?;
    let p = auth.auth();
    let (gone, mut draws) = (Refused(Code::NotFound), p.draws());
    let id = KeyId::parse(&b.id).ok_or(gone)?;
    let made = match who.subject() {
        Subject::Tenant(_) => {
            let (ctx, keys) = (seen.ctx(&p, Tenant::ROOT), p.tenant_keys.ok_or(gone)?);
            api_key::tenant::rotate_by_key(&ctx, p.store, &mut draws, keys, who, id, b.overlap).await?
        }
        Subject::Owner(_) => {
            let (ctx, keys) = (seen.ctx(&p, Tenant::ROOT), p.owner_keys.ok_or(gone)?);
            api_key::owner::rotate_by_key(&ctx, p.store, &mut draws, keys, who, id, b.overlap).await?
        }
        Subject::User(_) | Subject::Machine(_) => {
            let (ctx, keys) = (seen.ctx(&p, who.tenant()), p.api_keys.ok_or(gone)?);
            api_key::rotate_by_key(&ctx, p.store, &mut draws, keys, who, id, b.overlap).await?
        }
    };
    let label = who.key_note().map(|n| n.label.as_str());
    let ctx = seen.ctx(&p, Tenant::ROOT);
    commit(&p, By { who, ip: ctx.ip }, rotated(who.subject(), label, &made.out), made.writes).await?;
    Ok(Json(made.out))
}

/// A key in a list. `created` and the last use are those of its current secret.
#[derive(Serialize)]
pub(crate) struct KeyRow {
    id: KeyId,
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<String>,
    name: String,
    scopes: Vec<String>,
    /// Who made it. The user can be gone.
    #[serde(skip_serializing_if = "Option::is_none")]
    created_by: Option<UserId>,
    created: UnixTime,
    expires: UnixTime,
    last_used: Option<UnixTime>,
    last_ip: Option<String>,
    /// The secrets that a rotation replaced and that still work. Their last use shows if a program has the old one.
    older: Vec<OlderSecret>,
}

#[derive(Serialize)]
struct OlderSecret {
    created: UnixTime,
    replaced: UnixTime,
    expires: UnixTime,
    last_used: Option<UnixTime>,
    last_ip: Option<String>,
}

/// The rows of keys, one for each secret, as one entry for each key.
pub(crate) struct Rows {
    pub(crate) key: KeyRow,
    replaced: Option<UnixTime>,
}

macro_rules! rows {
    ($($row:ty, $k:ident => ($label:expr, $by:expr)),* $(,)?) => {$(
        impl From<$row> for Rows {
            fn from($k: $row) -> Self {
                let (label, created_by) = ($label, $by);
                let scopes = $k.scope.split(' ').map(Into::into).collect();
                let key = KeyRow {
                    id: $k.id,
                    label,
                    name: $k.name,
                    scopes,
                    created_by,
                    created: $k.created,
                    expires: $k.expires,
                    last_used: $k.last_used,
                    last_ip: $k.last_ip,
                    older: Vec::new(),
                };
                Self { key, replaced: $k.replaced }
            }
        }
    )*};
}

rows! {
    ApiKey, k => (None, None),
    TenantKey, k => (None, Some(k.created_by)),
    OwnerKey, k => (Some(k.label.clone()), k.created_by),
}

pub(crate) fn listed<T: Into<Rows>>(rows: Vec<T>, now: UnixTime) -> Vec<KeyRow> {
    let (current, older): (Vec<Rows>, Vec<Rows>) = rows.into_iter().map(Into::into).partition(|k| k.replaced.is_none());
    let mut out: Vec<KeyRow> = current.into_iter().map(|k| k.key).collect();
    for Rows { key: k, replaced } in older.into_iter().filter(|k| k.key.expires > now) {
        if let (Some(key), Some(replaced)) = (out.iter_mut().find(|o| o.id == k.id), replaced) {
            let KeyRow { created, expires, last_used, last_ip, .. } = k;
            key.older.push(OlderSecret { created, replaced, expires, last_used, last_ip });
        }
    }
    out
}

/// The owner in a path or a body, for [`OwnerId`]: a text that no key can have is `not_found`.
pub(crate) fn owner_id(text: &str) -> core::result::Result<OwnerId, Refused> {
    OwnerId::parse(text).ok_or(Refused(Code::NotFound))
}
