use std::sync::Arc;

use auth_chad_account::{self as account, DELETE_FRESH, Export};
use auth_chad_core::Code;
use axum::extract::State;
use axum::response::Response;
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::extract::{Action, Caller, Confirmation, Confirmed, FirstParty, InPerson, Seen};
use crate::routes::forget;
use crate::tenant::Here;
use crate::{By, Deletion, Export as Exports, Hooks, Refusal, Refused, Service};

type St<A> = State<Arc<A>>;

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router.route("/me/delete", post(delete::<A>)).route("/me/export", get(export::<A>))
}

struct DeleteAccount;

impl Action for DeleteAccount {
    const NAME: &'static str = account::DELETE_ACTION;
}

#[derive(Deserialize)]
struct DeleteBody {
    confirm: String,
    #[serde(default)]
    app: serde_json::Value,
}

async fn delete<A: Service>(
    seen: Seen,
    who: InPerson,
    here: Here,
    confirmed: Confirmed<DeleteAccount, DELETE_FRESH>,
    State(auth): St<A>,
    axum::Extension(caller): axum::Extension<Caller>,
    Json(b): Json<DeleteBody>,
) -> Result<Response, Refusal> {
    let p = auth.auth();
    if p.deletion == Deletion::Off {
        return Err(Code::NotFound.into());
    }
    let ctx = seen.ctx(&p, who.0.tenant());
    let mut draws = p.draws();
    let mut made = match confirmed.0 {
        Confirmation::Passkey(fresh) => account::delete(&ctx, p.store, &mut draws, fresh, &b.confirm).await?,
        Confirmation::Email(proof) => account::delete_confirmed(&ctx, p.store, &mut draws, &proof, &b.confirm).await?,
        Confirmation::Provider(proof) => {
            account::delete_confirmed(&ctx, p.store, &mut draws, &proof, &b.confirm).await?
        }
        Confirmation::Password(proof) => {
            account::delete_confirmed(&ctx, p.store, &mut draws, &proof, &b.confirm).await?
        }
    };
    made.writes.extend(caller.revocation().and_then(|r| r.queue(&ctx, &mut draws, account::DELETE_ACTION)));
    let by = By { who: &who.0, ip: ctx.ip };
    p.hooks.commit_delete(p.store, by, &made.out, &b.app, made.writes).await?;
    Ok(forget(&p, &here))
}

#[derive(Serialize)]
struct ExportBody {
    #[serde(flatten)]
    library: Export,
    app: serde_json::Value,
}

async fn export<A: Service>(_: FirstParty, who: InPerson, State(auth): St<A>) -> Result<Json<ExportBody>, Refused> {
    let p = auth.auth();
    if p.export == Exports::Off {
        return Err(Refused(Code::NotFound));
    }
    let user = who.0.in_person()?;
    let library = account::export(p.store, user).await?;
    Ok(Json(ExportBody { library, app: p.hooks.export_data(p.store, user).await }))
}
