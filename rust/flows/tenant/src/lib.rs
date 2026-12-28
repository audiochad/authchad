//! Tenants and memberships. A membership says who may enter a tenant. It has no roles: the application adds its own
//! columns to the table, and decides what a member may do.
#![no_std]

extern crate alloc;

use alloc::string::ToString;
use alloc::vec::Vec;

use auth_chad_core::row::Field;
use auth_chad_core::rows::{Invite, MemberState, Membership, TenantKey, TenantRow, User};
use auth_chad_core::schema::Feature;
use auth_chad_core::store::missing;
use auth_chad_core::{Authenticated, Code, Ctx, Decision, Draws, Error, Reader, Stored, Tenant, UserId, Write};
use auth_chad_core::{carry, token_hash};

const MAX_NAME: usize = 32;

/// A name is the tag in a host name or a path: lower-case letters, digits and inner hyphens, at most 32.
pub fn valid_name(name: &str) -> bool {
    let b = name.as_bytes();
    let inner = |c: &u8| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-';
    let edge = |c: Option<&u8>| c.is_some_and(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
    b.len() <= MAX_NAME && edge(b.first()) && edge(b.last()) && b.iter().all(inner)
}

pub async fn by_name(reader: &impl Reader, name: &str) -> Result<Option<TenantRow>, Error> {
    if !valid_name(name) {
        return Ok(None);
    }
    let found = reader.find_by::<TenantRow>("name", name.to_string().store()).await?;
    Ok(found.into_iter().next().map(|t| t.row))
}

async fn active_user(reader: &impl Reader, user: UserId) -> Result<Stored<User>, Error> {
    let found = reader.get::<User>(&[user.store()]).await?;
    found.filter(|u| !u.row.disabled).ok_or_else(|| Code::NotFound.into())
}

async fn tenant(reader: &impl Reader, id: Tenant) -> Result<Stored<TenantRow>, Error> {
    let found = reader.get::<TenantRow>(&[id.store()]).await?;
    found.filter(|_| id != Tenant::ROOT).ok_or_else(|| Code::NotFound.into())
}

fn event(ctx: &Ctx<'_>, draws: &mut impl Draws, by: Option<UserId>, action: &'static str, target: UserId) -> Write {
    let mut e = ctx.event(draws, by, action);
    e.target = Some(target.to_string());
    Write::insert(e)
}

/// Creates a tenant. `owner` becomes its first member. The application decides who may call this.
pub async fn create(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    name: &str,
    owner: Option<UserId>,
) -> Result<Decision<TenantRow>, Error> {
    if !valid_name(name) {
        return Err(Code::InvalidRequest.into());
    }
    if by_name(reader, name).await?.is_some() {
        return Err(Code::Taken.into());
    }
    let row = TenantRow { id: Tenant(draws.bytes("tenant")), name: name.into(), created: ctx.now };
    let mut writes = Vec::from([Write::insert(row.clone())]);
    let mut e = ctx.event(draws, owner, "tenant_create");
    e.target = Some(row.id.to_string());
    writes.push(Write::insert(e));
    if let Some(owner) = owner {
        writes.push(active_user(reader, owner).await?.require());
        writes.push(Write::insert(Membership { tenant: row.id, user: owner, state: MemberState::Active }));
    }
    Ok(Decision { out: row, writes })
}

/// Makes `user` a member of the tenant of `ctx`. The application decides who may call this.
pub async fn join(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    by: Option<UserId>,
    user: UserId,
) -> Result<Decision<()>, Error> {
    let t = tenant(reader, ctx.tenant).await?;
    let u = active_user(reader, user).await?;
    let writes = [
        t.require(),
        u.require(),
        Write::insert(Membership { tenant: ctx.tenant, user, state: MemberState::Active }),
        event(ctx, draws, by, "member_join", user),
    ];
    Ok(Decision { out: (), writes: writes.into() })
}

/// A user with an account accepts an invite of the tenant of `ctx`. A new user joins with signup instead.
pub async fn accept(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
    token: &str,
) -> Result<Decision<Invite>, Error> {
    let user = who.in_person()?;
    let found = reader.get::<Invite>(&[token_hash(token).store()]).await?;
    let found = found.filter(|i| i.row.tenant == ctx.tenant && i.row.expires > ctx.now).ok_or(Code::NotFound)?;
    let u = active_user(reader, user).await?;
    let named = found.row.identifier.as_deref().map(|i| ctx.config.identifier(i));
    if named.is_some() && named != u.row.identifier.as_deref().map(|i| ctx.config.identifier(i)) {
        return Err(Code::Forbidden.into());
    }
    if reader.get::<Membership>(&[ctx.tenant.store(), user.store()]).await?.is_some() {
        return Err(Code::Taken.into());
    }
    let joined = join(ctx, reader, draws, Some(user), user).await?;
    Ok(Decision { out: found.row.clone(), writes: joined.writes }.and([found.delete()]))
}

async fn membership(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId) -> Result<Stored<Membership>, Error> {
    let found = reader.get::<Membership>(&[ctx.tenant.store(), user.store()]).await?;
    found.ok_or_else(|| Code::NotFound.into())
}

/// Suspends or resumes a membership. Suspending ends the user's access to the tenant in the same commit.
pub async fn set_state(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    by: Option<UserId>,
    user: UserId,
    state: MemberState,
) -> Result<Decision<()>, Error> {
    let found = membership(ctx, reader, user).await?;
    let mut writes = Vec::from([found.replace(Membership { state, ..found.row.clone() })]);
    let action = match state {
        MemberState::Suspended => {
            writes.extend(auth_chad_session::end_in_tenant(reader, ctx.tenant, user).await?);
            writes.extend(carry::close(ctx, reader, ctx.tenant, user).await?);
            "member_suspend"
        }
        MemberState::Active => "member_resume",
    };
    writes.push(event(ctx, draws, by, action, user));
    Ok(Decision { out: (), writes })
}

/// Ends a membership, and the user's access to the tenant, in the same commit. Add the application's own changes, for
/// example of its rows about the member, to the same transaction.
pub async fn end(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    by: Option<UserId>,
    user: UserId,
) -> Result<Decision<()>, Error> {
    let found = membership(ctx, reader, user).await?;
    let mut writes = Vec::from([found.delete()]);
    writes.extend(auth_chad_session::end_in_tenant(reader, ctx.tenant, user).await?);
    writes.extend(carry::close(ctx, reader, ctx.tenant, user).await?);
    writes.push(event(ctx, draws, by, "member_end", user));
    Ok(Decision { out: (), writes })
}

/// The members of a tenant, in key order.
pub async fn members(reader: &impl Reader, tenant: Tenant) -> Result<Vec<Membership>, Error> {
    Ok(reader.find_by::<Membership>("tenant", tenant.store()).await?.into_iter().map(|m| m.row).collect())
}

/// The tenants that a user is a member of, with the state of each membership.
pub async fn tenants_of(reader: &impl Reader, user: UserId) -> Result<Vec<(TenantRow, MemberState)>, Error> {
    let mut out = Vec::new();
    for m in reader.find_by::<Membership>("user", user.store()).await? {
        if let Some(t) = reader.get::<TenantRow>(&[m.row.tenant.store()]).await? {
            out.push((t.row, m.row.state));
        }
    }
    out.sort_unstable_by(|a, b| a.0.name.cmp(&b.0.name));
    Ok(out)
}

/// Deletes a tenant with its memberships, invites, API keys and everything that its members had in it. With places by tenant,
/// add `place::remove` to the same commit.
pub async fn remove(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    by: Option<UserId>,
    id: Tenant,
) -> Result<Decision<()>, Error> {
    let t = tenant(reader, id).await?;
    let mut writes = Vec::from([t.delete()]);
    for m in reader.find_by::<Membership>("tenant", id.store()).await? {
        writes.extend(auth_chad_session::end_in_tenant(reader, id, m.row.user).await?);
        writes.push(m.delete());
    }
    writes.push(Write::delete_where::<Invite>("tenant", id.store()));
    if missing(reader, &[Feature::TenantKeys]).await?.is_none() {
        writes.push(Write::delete_where::<TenantKey>("tenant", id.store()));
    }
    let mut e = ctx.event(draws, by, "tenant_remove");
    e.target = Some(id.to_string());
    writes.push(Write::insert(e));
    Ok(Decision { out: (), writes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        for ok in ["a", "acme", "acme-2", "0", "a-b-c", "abcdefghijklmnopqrstuvwxyz012345"] {
            assert!(valid_name(ok), "{ok}");
        }
        for bad in ["", "-a", "a-", "Acme", "a_b", "a.b", "a b", "ä", "abcdefghijklmnopqrstuvwxyz0123456"] {
            assert!(!valid_name(bad), "{bad}");
        }
    }
}
