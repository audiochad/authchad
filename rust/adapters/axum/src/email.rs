use std::sync::Arc;

use auth_chad_core::Tenant;
use auth_chad_core::{Code, Store as _};
use auth_chad_email::{self as email, CODE_MINUTES, Checked, Outbox, SIGNUP_INVITE_MINUTES};
use axum::extract::State;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::extract::{FreshLogin, InPerson, Public, Seen};
use crate::routes::SENSITIVE;
use crate::{Hooks, Refusal, Refused, Service};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/me/identifier/start", post(start::<A>))
        .route("/me/identifier", post(finish::<A>))
        .route("/signup/code/start", post(signup_start::<A>))
        .route("/signup/code", post(signup_finish::<A>))
}

#[derive(Deserialize)]
struct StartBody {
    address: String,
}

#[derive(Serialize)]
struct Started {
    state: String,
    minutes: u64,
}

async fn start<A: Service>(
    seen: Seen,
    who: InPerson,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<StartBody>,
) -> Result<Json<Started>> {
    let p = auth.auth();
    if p.email.is_none() {
        return Err(Refused(Code::NotFound));
    }
    let ctx = seen.ctx(&p, who.0.tenant());
    let made = email::change_start(&ctx, p.store, &mut p.draws(), &Outbox, fresh.0, seen.ip(), &b.address).await?;
    p.store.commit(made.writes).await?;
    Ok(Json(Started { state: made.out, minutes: CODE_MINUTES }))
}

#[derive(Deserialize)]
struct FinishBody {
    state: String,
    code: String,
}

#[derive(Serialize)]
struct Changed {
    identifier: String,
}

async fn finish<A: Service>(
    seen: Seen,
    who: InPerson,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<FinishBody>,
) -> core::result::Result<Json<Changed>, Refusal> {
    let p = auth.auth();
    if p.email.is_none() {
        return Err(Code::NotFound.into());
    }
    let ctx = seen.ctx(&p, who.0.tenant());
    let done =
        email::change_finish(&ctx, p.store, &mut p.draws(), &Outbox, fresh.0, seen.ip(), &b.state, &b.code).await?;
    match done.out {
        Checked::Wrong => {
            p.store.commit(done.writes).await?;
            Err(Code::WrongCode.into())
        }
        Checked::Right(address) => {
            let user = who.0.in_person()?;
            p.hooks.commit_identifier(p.store, user, &address, done.writes).await?;
            Ok(Json(Changed { identifier: address.key }))
        }
    }
}

async fn signup_start<A: Service>(ip: Public, State(auth): St<A>, Json(b): Json<StartBody>) -> Result<Json<Started>> {
    let p = auth.auth();
    let settings = p.email.and_then(|e| e.signup.as_ref()).ok_or(Code::SignupClosed)?;
    let ctx = p.ctx(Tenant::ROOT, ip.0.as_deref());
    let made =
        email::signup_start(&ctx, p.store, &mut p.draws(), &Outbox, settings, ip.0.as_deref(), &b.address).await?;
    p.store.commit(made.writes).await?;
    Ok(Json(Started { state: made.out, minutes: CODE_MINUTES }))
}

#[derive(Serialize)]
struct Invited {
    invite: String,
    minutes: u64,
}

async fn signup_finish<A: Service>(ip: Public, State(auth): St<A>, Json(b): Json<FinishBody>) -> Result<Json<Invited>> {
    let p = auth.auth();
    p.email.and_then(|e| e.signup.as_ref()).ok_or(Code::SignupClosed)?;
    let ctx = p.ctx(Tenant::ROOT, ip.0.as_deref());
    let data = |a: &auth_chad_core::email::Address| p.hooks.open_invite_data(a);
    let done = email::signup_finish(&ctx, p.store, &mut p.draws(), ip.0.as_deref(), &b.state, &b.code, data).await?;
    p.store.commit(done.writes).await?;
    match done.out {
        Checked::Wrong => Err(Refused(Code::WrongCode)),
        Checked::Right(invite) => Ok(Json(Invited { invite, minutes: SIGNUP_INVITE_MINUTES })),
    }
}
