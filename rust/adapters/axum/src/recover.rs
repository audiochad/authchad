use std::sync::Arc;

use auth_chad_core::encoding::{serde_b64, unb64_array};
use auth_chad_core::{Code, Decision, Proved, Store, Tenant, UserId};
use auth_chad_passkey::{CreationOptions, Names, NewCredential};
use auth_chad_recovery::{self as recovery, Account, Status};
use auth_chad_session as session;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::extract::{FirstParty, FreshLogin, MaybeProof, Public};
use crate::routes::{Finish, SENSITIVE, opened, page};
use crate::{Hooks, Parts, Refused, Service, deliver};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/recovery", get(status::<A>))
        .route("/recovery/email", post(email::<A>))
        .route("/recovery/link/start", post(link_start::<A>))
        .route("/recovery/link/finish", post(link_finish::<A>))
        .route("/recovery/key", put(set_key::<A>))
        .route("/recovery/key/start", post(key_start::<A>))
        .route("/recovery/key/finish", post(key_finish::<A>))
        .route("/recovery/owner", post(owner::<A>))
        .route("/recovery/cancel", post(cancel::<A>))
        .route("/recovery/undo", post(undo::<A>))
}

#[derive(Serialize)]
struct StatusBody {
    #[serde(flatten)]
    status: Status,
    namespace: Box<str>,
}

async fn status<A: Service>(who: FirstParty, State(auth): St<A>) -> Result<Json<StatusBody>> {
    let p = auth.auth();
    let status = recovery::status(&p.ctx(who.0.tenant(), None), p.store, &who.0).await?;
    Ok(Json(StatusBody { status, namespace: p.config.namespace.clone() }))
}

#[derive(Deserialize)]
struct Address {
    address: String,
}

async fn start_email<A: Service>(auth: &A, ip: Option<&str>, address: &str) -> Result<()> {
    let p = auth.auth();
    let user = p.hooks.verified_address(p.store, address).await;
    let account = user.map(|user| Account { user, address });
    let ctx = p.ctx(Tenant::ROOT, ip);
    let decided = recovery::email_start(&ctx, p.store, &mut p.draws(), account).await?;
    p.store.commit(decided.writes).await?;
    deliver(auth).await?;
    Ok(())
}

/// Answers before the work, so that neither the answer nor its time shows if there is an account.
async fn email<A: Service>(State(auth): St<A>, Public(ip): Public, Json(b): Json<Address>) -> Result<StatusCode> {
    let p = auth.auth();
    if !p.config.email_recovery {
        return Err(Refused(Code::Forbidden));
    }
    let worker = Arc::clone(&auth);
    tokio::spawn(async move { start_email(worker.as_ref(), ip.as_deref(), &b.address).await.ok() });
    Ok(StatusCode::ACCEPTED)
}

async fn finish<A: Service>(
    p: &Parts<'_, A>,
    ip: Option<&str>,
    bind: session::Bind,
    done: Decision<Proved>,
) -> Result<Response> {
    let ctx = p.ctx(Tenant::ROOT, ip);
    let user = done.out.user();
    if !p.hooks.may_enter(user, ctx.tenant).await {
        return Err(Refused(Code::Forbidden));
    }
    let next = session::open(&ctx, p.store, &mut p.draws(), &done.out, bind).await?;
    // First the recovery: it ends every session of the user.
    let mut writes = done.writes;
    writes.extend(next.writes);
    p.hooks.commit_recovery(p.store, user, writes).await?;
    Ok(opened(p, user, next.out, bind))
}

#[derive(Deserialize)]
struct LinkStart {
    token: String,
    user_name: String,
    display_name: String,
}

async fn link_start<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Json(b): Json<LinkStart>,
) -> Result<Json<CreationOptions>> {
    let p = auth.auth();
    let names = Names { user_name: &b.user_name, display_name: &b.display_name };
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    Ok(Json(recovery::link_start(&ctx, p.store, &mut p.draws(), &b.token, names).await?))
}

async fn link_finish<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<Finish<NewCredential>>,
) -> Result<Response> {
    let p = auth.auth();
    let bind = page(&p, &headers, &proof)?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let done = recovery::link_finish(&ctx, p.store, &mut p.draws(), &b.ceremony, &b.credential).await?;
    finish(&p, ip.as_deref(), bind, done).await
}

#[derive(Deserialize)]
struct Verifier {
    verifier: String,
}

async fn set_key<A: Service>(
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<Verifier>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let verifier = unb64_array(&b.verifier).map_err(|_| Code::InvalidRequest)?;
    let ctx = p.ctx(Tenant::ROOT, None);
    let done = recovery::set_key(&ctx, p.store, &mut p.draws(), fresh.0, verifier).await?;
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct KeyStart {
    identifier: String,
    display_name: String,
}

#[derive(Serialize)]
struct KeyOptions {
    #[serde(flatten)]
    options: CreationOptions,
    namespace: Box<str>,
}

async fn key_start<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Json(b): Json<KeyStart>,
) -> Result<Json<KeyOptions>> {
    let p = auth.auth();
    let user = p.hooks.find_account(p.store, &b.identifier).await;
    let names = Names { user_name: &b.identifier, display_name: &b.display_name };
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let options = recovery::key_start(&ctx, p.store, &mut p.draws(), user, names).await?;
    Ok(Json(KeyOptions { options, namespace: p.config.namespace.clone() }))
}

#[derive(Deserialize)]
struct KeyFinish {
    ceremony: String,
    credential: NewCredential,
    #[serde(with = "serde_b64")]
    signature: Vec<u8>,
}

async fn key_finish<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<KeyFinish>,
) -> Result<Response> {
    let p = auth.auth();
    let bind = page(&p, &headers, &proof)?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let done = recovery::key_finish(&ctx, p.store, &mut p.draws(), &b.ceremony, &b.signature, &b.credential).await?;
    finish(&p, ip.as_deref(), bind, done).await
}

#[derive(Deserialize)]
struct Whose {
    user: UserId,
}

#[derive(Serialize)]
struct Token {
    token: String,
}

async fn owner<A: Service>(
    who: FirstParty,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<Whose>,
) -> Result<Json<Token>> {
    let p = auth.auth();
    if !p.hooks.may_recover(&who.0, b.user).await {
        return Err(Refused(Code::Forbidden));
    }
    let ctx = p.ctx(Tenant::ROOT, None);
    let done = recovery::owner_start(&ctx, p.store, &mut p.draws(), fresh.0, b.user).await?;
    p.store.commit(done.writes).await?;
    Ok(Json(Token { token: done.out }))
}

async fn cancel<A: Service>(who: FirstParty, State(auth): St<A>) -> Result<StatusCode> {
    let p = auth.auth();
    let done = recovery::cancel(&p.ctx(Tenant::ROOT, None), &mut p.draws(), &who.0)?;
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn undo<A: Service>(who: FirstParty, State(auth): St<A>) -> Result<StatusCode> {
    let p = auth.auth();
    let ctx = p.ctx(Tenant::ROOT, None);
    let done = recovery::undo(&ctx, p.store, &mut p.draws(), &who.0).await?;
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}
