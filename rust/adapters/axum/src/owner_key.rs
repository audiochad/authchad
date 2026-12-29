use std::sync::Arc;

use auth_chad_api_key::{self as api_key, Created, Request};
use auth_chad_core::{Code, KeyId, OwnerId, Store, Tenant};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Deserialize;

use crate::api_key::{Body, approval, sorted};
use crate::extract::{Caller, InPerson, Seen};
use crate::key_change::{KeyRow, listed, owner_id};
use crate::tenant::root;
use crate::{By, Hooks, NewKey, Parts, Refusal, Refused, Service};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/owners/{owner}/keys", get(list::<A>).post(create::<A>))
        .route("/owners/{owner}/keys/{id}", delete(revoke::<A>))
}

/// The owner, for a person who may manage its keys, with a session outside tenants. For anyone else there is no such owner.
pub(crate) async fn manager<A: Service>(
    p: &Parts<'_, A>,
    who: &InPerson,
    owner: &str,
    scopes: &[&str],
) -> Result<OwnerId> {
    p.owner_keys.ok_or(Code::NotFound)?;
    root(who)?;
    let owner = owner_id(owner)?;
    if p.hooks.may_manage_owner_keys(p.store, &who.0, owner, scopes).await {
        Ok(owner)
    } else {
        Err(Refused(Code::NotFound))
    }
}

#[derive(Deserialize)]
struct New {
    label: String,
    #[serde(flatten)]
    key: Body,
}

async fn create<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Path(owner): Path<String>,
    Json(New { label, key: b }): Json<New>,
) -> core::result::Result<(StatusCode, Json<Created>), Refusal> {
    let p = auth.auth();
    let keys = p.owner_keys.ok_or(Code::NotFound)?;
    let scopes: Vec<&str> = b.scopes.iter().map(String::as_str).collect();
    let owner = manager(&p, &who, &owner, &scopes).await?;
    let approval = approval(&caller, &who).await?;
    let request = Request { name: &b.name, scopes: &scopes, lifetime: b.lifetime };
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let made = api_key::owner::create(&ctx, p.store, &mut p.draws(), keys, approval, owner, &label, request).await?;
    let sorted = sorted(&scopes);
    let key = NewKey { id: made.out.id, name: b.name.trim_ascii(), scopes: &sorted, expires: made.out.expires };
    let by = By { who: &who.0, ip: ctx.ip };
    p.hooks.commit_owner_key(p.store, by, owner, &label, &key, made.writes).await?;
    Ok((StatusCode::CREATED, Json(made.out)))
}

async fn list<A: Service>(who: InPerson, State(auth): St<A>, Path(owner): Path<String>) -> Result<Json<Vec<KeyRow>>> {
    let p = auth.auth();
    let owner = manager(&p, &who, &owner, &[]).await?;
    let rows = api_key::owner::list(&p.ctx(Tenant::ROOT, None), p.store, owner).await?;
    Ok(Json(listed(rows, p.now)))
}

async fn revoke<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path((owner, id)): Path<(String, String)>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let owner = manager(&p, &who, &owner, &[]).await?;
    let id = KeyId::parse(&id).ok_or(Code::NotFound)?;
    let (ctx, by) = (seen.ctx(&p, Tenant::ROOT), who.user()?);
    let done = api_key::owner::revoke(&ctx, p.store, &mut p.draws(), Some(by), owner, id).await?;
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}
