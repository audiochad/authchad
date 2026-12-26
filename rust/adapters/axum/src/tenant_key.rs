use std::sync::Arc;

use auth_chad_api_key::{self as api_key, Created, Request};
use auth_chad_core::row::Field as _;
use auth_chad_core::rows::{MemberState, Membership, TenantRow};
use auth_chad_core::{Code, KeyId, Reader as _, Store, Tenant, UnixTime, UserId, Write};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Serialize;

use crate::api_key::{Body, approval, sorted};
use crate::extract::{Caller, InPerson, Seen};
use crate::tenant::{named, root};
use crate::{By, Hooks, NewKey, Parts, Refusal, Refused, Service};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/tenants/{name}/keys", get(list::<A>).post(create::<A>))
        .route("/tenants/{name}/keys/{id}", delete(revoke::<A>))
}

/// The tenant, for a person who may manage its keys, and the guard of the person's own membership: the decision of the hook
/// can depend on it. For anyone else there is no such tenant. A suspended member is one of them, whatever the hook says: the
/// root session of a suspended member stays open, and a key would outlive the suspension.
pub(crate) async fn manager<A: Service>(
    p: &Parts<'_, A>,
    who: &InPerson,
    name: &str,
    scopes: &[&str],
) -> Result<(UserId, TenantRow, Option<Write>)> {
    let user = root(who)?;
    let t = named(p, name).await?;
    // The guard is read first: a change after it, also during the hook, stops the commit.
    let member = p.store.get::<Membership>(&[t.id.store(), user.store()]).await?;
    if member.as_ref().is_some_and(|m| m.row.state != MemberState::Active) {
        return Err(Refused(Code::NotFound));
    }
    let guard = member.map(|m| m.require());
    if !p.hooks.may_manage_keys(p.store, &who.0, t.id, scopes).await {
        return Err(Refused(Code::NotFound));
    }
    Ok((user, t, guard))
}

async fn create<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Path(name): Path<String>,
    Json(b): Json<Body>,
) -> core::result::Result<(StatusCode, Json<Created>), Refusal> {
    let p = auth.auth();
    let keys = p.tenant_keys.ok_or(Code::NotFound)?;
    let scopes: Vec<&str> = b.scopes.iter().map(String::as_str).collect();
    let (_, t, guard) = manager(&p, &who, &name, &scopes).await?;
    let approval = approval(&caller, &who).await?;
    let request = Request { name: &b.name, scopes: &scopes, lifetime: b.lifetime };
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let made = api_key::tenant::create(&ctx, p.store, &mut p.draws(), keys, approval, t.id, request).await?;
    let made = made.and(guard);
    let sorted = sorted(&scopes);
    let key = NewKey { id: made.out.id, name: b.name.trim_ascii(), scopes: &sorted, expires: made.out.expires };
    p.hooks.commit_tenant_key(p.store, By { who: &who.0, ip: ctx.ip }, t.id, &key, made.writes).await?;
    Ok((StatusCode::CREATED, Json(made.out)))
}

#[derive(Serialize)]
struct KeyRow {
    id: KeyId,
    name: String,
    scopes: Vec<String>,
    /// Who made it. The user can be gone.
    created_by: UserId,
    created: UnixTime,
    expires: UnixTime,
    last_used: Option<UnixTime>,
    last_ip: Option<String>,
}

async fn list<A: Service>(who: InPerson, State(auth): St<A>, Path(name): Path<String>) -> Result<Json<Vec<KeyRow>>> {
    let p = auth.auth();
    p.tenant_keys.ok_or(Code::NotFound)?;
    let (_, t, _) = manager(&p, &who, &name, &[]).await?;
    let rows = api_key::tenant::list(&p.ctx(Tenant::ROOT, None), p.store, t.id).await?;
    let row = |k: auth_chad_core::rows::TenantKey| KeyRow {
        id: k.id,
        name: k.name,
        scopes: k.scope.split(' ').map(Into::into).collect(),
        created_by: k.created_by,
        created: k.created,
        expires: k.expires,
        last_used: k.last_used,
        last_ip: k.last_ip,
    };
    Ok(Json(rows.into_iter().map(row).collect()))
}

async fn revoke<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path((name, id)): Path<(String, String)>,
) -> Result<StatusCode> {
    let p = auth.auth();
    p.tenant_keys.ok_or(Code::NotFound)?;
    let id = KeyId::parse(&id).ok_or(Code::NotFound)?;
    let (_, t, guard) = manager(&p, &who, &name, &[]).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let done = api_key::tenant::revoke(&ctx, p.store, &mut p.draws(), &who.0, t.id, id).await?;
    p.store.commit(done.and(guard).writes).await?;
    Ok(StatusCode::NO_CONTENT)
}
