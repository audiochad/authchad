use std::sync::Arc;

use auth_chad_api_key::{self as api_key, Created, Request};
use auth_chad_core::{Approval, Code, KeyId, Store, UnixTime};
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::extract::{Caller, InPerson, Seen};
use crate::routes::SENSITIVE;
use crate::{By, Hooks, NewKey, Refusal, Refused, Service};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router.route("/keys", get(list::<A>).post(create::<A>)).route("/keys/{id}", delete(revoke::<A>))
}

#[derive(Deserialize)]
struct Body {
    name: String,
    scopes: Vec<String>,
    /// Seconds.
    lifetime: u64,
}

async fn create<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Json(b): Json<Body>,
) -> core::result::Result<(StatusCode, Json<Created>), Refusal> {
    let approval: Approval<'_, SENSITIVE> = match caller.fresh::<SENSITIVE>() {
        Ok(fresh) => fresh.into(),
        Err(Refused(Code::StepUp)) => caller.action_proof().await?.map_or_else(|| (&who.0).into(), Into::into),
        Err(e) => return Err(e.into()),
    };
    let p = auth.auth();
    let keys = p.api_keys.ok_or(Code::NotFound)?;
    let scopes: Vec<&str> = b.scopes.iter().map(String::as_str).collect();
    if !p.hooks.may_create_key(&who.0, &scopes).await {
        return Err(Code::Forbidden.into());
    }
    let request = Request { name: &b.name, scopes: &scopes, lifetime: b.lifetime };
    let ctx = seen.ctx(&p, who.0.tenant());
    let made = api_key::create(&ctx, p.store, &mut p.draws(), keys, approval, request).await?;
    let mut sorted = scopes.clone();
    sorted.sort_unstable();
    sorted.dedup();
    let key = NewKey { id: made.out.id, name: b.name.trim_ascii(), scopes: &sorted, expires: made.out.expires };
    p.hooks.commit_api_key(p.store, By { who: &who.0, ip: ctx.ip }, &key, made.writes).await?;
    Ok((StatusCode::CREATED, Json(made.out)))
}

#[derive(Serialize)]
struct KeyRow {
    id: KeyId,
    name: String,
    scopes: Vec<String>,
    created: UnixTime,
    expires: UnixTime,
    last_used: Option<UnixTime>,
    last_ip: Option<String>,
}

async fn list<A: Service>(who: InPerson, State(auth): St<A>) -> Result<Json<Vec<KeyRow>>> {
    let rows = api_key::list(auth.auth().store, &who.0).await?;
    let row = |k: auth_chad_core::rows::ApiKey| KeyRow {
        id: k.id,
        name: k.name,
        scopes: k.scope.split(' ').map(Into::into).collect(),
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
    Path(id): Path<String>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let id = KeyId::parse(&id).ok_or(Code::NotFound)?;
    let done = api_key::revoke(&seen.ctx(&p, who.0.tenant()), p.store, &mut p.draws(), &who.0, id).await?;
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}
