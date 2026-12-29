//! API keys of a tenant (spec 13), with the optional table feature `tenant_keys`. Such a key acts as the tenant and as no
//! person, so it lives on when the person who made it leaves. It ends at its date, when someone revokes it, and with the
//! tenant.

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use auth_chad_core::proof::{Claims, tenant_key_action};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{TenantKey, TenantRow};
use auth_chad_core::{
    Approval, Authenticated, Binding, Code, Ctx, Decision, Draws, Error, KeyId, Level, Reader, Stored, Subject, Tenant,
    Write, token_hash,
};

use crate::change::{self, caller, held};
use crate::{
    ApiKeys, Created, Renewed, Request, Rotated, TOUCH_SECS, allowed, approved, checked, renew_key_action,
    rotate_key_action,
};

/// The action that a proof without a passkey confirms for this key: `tenant_key_` and a digest of the ID of the tenant and
/// the details of [`crate::action`].
pub fn action(tenant: Tenant, request: &Request<'_>) -> String {
    tenant_key_action(tenant, request.name, request.scopes, request.lifetime)
}

/// [`crate::check`] for a key of a tenant, with [`Limits::tenant_key`](auth_chad_core::Limits::tenant_key).
pub fn check<'a>(ctx: &Ctx<'_>, keys: &ApiKeys, request: &Request<'a>) -> Result<Vec<&'a str>, Error> {
    checked(ctx, keys, request, ctx.config.limits.tenant_key)
}

async fn alive(reader: &impl Reader, tenant: Tenant) -> Result<Stored<TenantRow>, Error> {
    let found = reader.get::<TenantRow>(&[tenant.store()]).await?;
    found.filter(|_| tenant != Tenant::ROOT).ok_or_else(|| Code::NotFound.into())
}

/// Makes a key of `tenant`, with the same approval as a key of a person, for the action [`action`]. The application decides
/// first who may, and adds the rows that its decision depends on to the commit. It deletes the expired keys of the tenant.
pub async fn create<'p, const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &ApiKeys,
    approval: impl Into<Approval<'p, S>>,
    tenant: Tenant,
    request: Request<'_>,
) -> Result<Decision<Created>, Error> {
    let scopes = check(ctx, keys, &request)?;
    let (user, person) = approved(ctx, reader, approval.into(), &action(tenant, &request)).await?;
    let home = alive(reader, tenant).await?;
    let secret = keys.secret(draws);
    let row = TenantKey {
        hash: token_hash(&secret),
        id: KeyId(draws.bytes("api_key_id")),
        tenant,
        created_by: user,
        name: request.name.trim_ascii().into(),
        scope: scopes.join(" "),
        created: ctx.now,
        expires: ctx.now.plus(request.lifetime),
        last_used: None,
        last_ip: None,
        replaced: None,
    };
    let mut event = Ctx { tenant, ..*ctx }.event(draws, Some(user), "tenant_key_create");
    event.target = Some(row.id.to_string());
    let out = Created { id: row.id, secret, expires: row.expires };
    let mut writes = Vec::from([person.touch(), home.require(), Write::insert(row), Write::insert(event)]);
    let old = reader.find_by::<TenantKey>("tenant", tenant.store()).await?;
    let over = old.iter().filter(|k| k.row.expires <= ctx.now);
    // By hash: another secret of the same key can still work.
    writes.extend(over.map(|k| Write::delete_where::<TenantKey>("hash", k.row.hash.store())));
    Ok(Decision { out, writes })
}

/// [`crate::rotate`] for a key of `tenant`. The application decides first who may, as for [`create`].
#[allow(clippy::too_many_arguments, reason = "the sources of a flow, then the request")]
pub async fn rotate<'p, const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    keys: &ApiKeys,
    approval: impl Into<Approval<'p, S>>,
    tenant: Tenant,
    id: KeyId,
    overlap: u64,
) -> Result<Decision<Rotated>, Error> {
    allowed(ctx)?;
    let (user, person) = approved(ctx, reader, approval.into(), &rotate_key_action(id, overlap)).await?;
    let home = alive(reader, tenant).await?;
    let key = held::<TenantKey>(ctx, reader, id, |k| k.tenant == tenant).await?;
    let mut event = Ctx { tenant, ..*ctx }.event(draws, Some(user), "tenant_key_rotate");
    event.target = Some(id.to_string());
    let writes = [person.touch(), home.require(), Write::insert(event)];
    Ok(key.rotate(ctx, keys.secret(draws), overlap)?.and(writes))
}

/// [`crate::rotate_by_key`] for the keys of a tenant.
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
    let Subject::Tenant(tenant) = who.subject() else { return Err(Code::Forbidden.into()) };
    let home = alive(reader, tenant).await?;
    let by = held::<TenantKey>(ctx, reader, by, |k| k.tenant == tenant).await.map_err(|_| Code::Unauthenticated)?;
    let key = held::<TenantKey>(ctx, reader, id, |k| k.tenant == tenant).await?;
    let mut event = Ctx { tenant, ..*ctx }.event(draws, None, "tenant_key_rotate_by_key");
    event.target = Some(id.to_string());
    let writes = [by.require(), home.require(), Write::insert(event)];
    Ok(key.rotate(ctx, keys.secret(draws), overlap)?.and(writes))
}

/// [`crate::renew`] for a key of `tenant`, with [`Limits::tenant_key`](auth_chad_core::Limits::tenant_key). The application
/// decides first who may.
pub async fn renew<'p, const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    approval: impl Into<Approval<'p, S>>,
    tenant: Tenant,
    id: KeyId,
    lifetime: u64,
) -> Result<Decision<Renewed>, Error> {
    allowed(ctx)?;
    let (user, person) = approved(ctx, reader, approval.into(), &renew_key_action(id, lifetime)).await?;
    let home = alive(reader, tenant).await?;
    let key = held::<TenantKey>(ctx, reader, id, |k| k.tenant == tenant).await?;
    let mut event = Ctx { tenant, ..*ctx }.event(draws, Some(user), "tenant_key_renew");
    event.target = Some(id.to_string());
    let writes = [person.touch(), home.require(), Write::insert(event)];
    Ok(key.renew(ctx, lifetime, ctx.config.limits.tenant_key)?.and(writes))
}

/// [`crate::ending`] for the keys of all tenants.
pub async fn ending(ctx: &Ctx<'_>, reader: &impl Reader, within: u64) -> Result<Vec<TenantKey>, Error> {
    change::ending(ctx, reader, within).await
}

/// `Authorization: Bearer <key>`. The key names its tenant: a request inside another tenant is refused, and one outside a
/// tenant (`Tenant::ROOT` in `ctx`) is not. The decision can record the use, and an event for a new address.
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
    let here = |tenant| ctx.tenant == Tenant::ROOT || ctx.tenant == tenant;
    let found = reader.get::<TenantKey>(&[token_hash(secret).store()]).await?;
    let found = found.filter(|k| here(k.row.tenant) && k.row.expires > ctx.now).ok_or(refused)?;
    let row = &found.row;
    // The row of a removed tenant is gone, so a key that its removal missed ends here.
    reader.get::<TenantRow>(&[row.tenant.store()]).await?.ok_or(refused)?;
    let out = Authenticated::assert(Claims {
        subject: Subject::Tenant(row.tenant),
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
            let mut event = Ctx { tenant: row.tenant, ..*ctx }.event(draws, None, "tenant_key_use");
            event.target = Some(row.id.to_string());
            writes.push(Write::insert(event));
        }
        writes.push(found.replace(TenantKey { last_used: Some(ctx.now), last_ip, ..row.clone() }));
    }
    Ok(Decision { out, writes })
}

/// The keys of the tenant that still work: one row for each secret, as [`crate::list`]. The application decides first who may see them.
pub async fn list(ctx: &Ctx<'_>, reader: &impl Reader, tenant: Tenant) -> Result<Vec<TenantKey>, Error> {
    let found = reader.find_by::<TenantKey>("tenant", tenant.store()).await?;
    Ok(found.into_iter().map(|k| k.row).filter(|k| k.expires > ctx.now).collect())
}

/// [`crate::revoke`] for a key of the tenant. The application decides first who may.
pub async fn revoke(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
    tenant: Tenant,
    id: KeyId,
) -> Result<Decision<()>, Error> {
    let user = who.in_person()?;
    let found = reader.find_by::<TenantKey>("id", id.store()).await?;
    found.iter().find(|k| k.row.tenant == tenant).ok_or(Code::NotFound)?;
    let mut event = Ctx { tenant, ..*ctx }.event(draws, Some(user), "tenant_key_revoke");
    event.target = Some(id.to_string());
    Ok(Decision { out: (), writes: change::end::<TenantKey>(id).chain([Write::insert(event)]).collect() })
}
