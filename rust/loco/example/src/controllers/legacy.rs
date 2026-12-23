//! Moves an account with a password to a passkey.
//!
//! The old password gives a single-use invite. The browser then signs up with it, and `Accounts::commit_signup` links
//! the old row. Remove this endpoint when the move is done.
//!
//! Every request does the same work: the tries count for the client address and for the address that was typed, before
//! the hash, and [`Legacy::verify`] runs exactly one Argon2 for an unknown address, a row without a hash and a wrong
//! password alike. So neither the answer nor its time shows which addresses have an old account.

use std::sync::LazyLock;

use auth_chad::axum::{Caller, Service};
use auth_chad::password::legacy::{self, Legacy};
use auth_chad::{Store, Tenant, signup};
use auth_chad_loco::refused;
use axum::extract::State;
use axum::routing::post;
use axum::{Extension, Json};
use loco_rs::app::AppContext;
use loco_rs::controller::Routes;
use loco_rs::{Error, Result};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde::{Deserialize, Serialize};

use crate::accounts::AppAuth;
use crate::models::users;

/// The parameters of `loco_rs::hash::hash_password`, with a zero salt and output: the shape of the old hashes.
const SAMPLE: &str =
    "$argon2id$v=19$m=19456,t=2,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

static OLD: LazyLock<Option<Legacy>> = LazyLock::new(|| Legacy::new(SAMPLE).ok());

#[derive(Deserialize)]
struct Old {
    email: String,
    password: String,
}

#[derive(Serialize)]
struct Invite {
    invite: String,
}

async fn start(
    State(ctx): State<AppContext>,
    Extension(caller): Extension<Caller>,
    Json(old): Json<Old>,
) -> Result<Json<Invite>> {
    let auth = auth_chad_loco::get::<AppAuth>(&ctx)?;
    let p = auth.auth();
    let tries = legacy::tries(&p.ctx(Tenant::ROOT, None), p.store, caller.ip(), &old.email).await.map_err(refused)?;
    p.store.commit(tries.writes).await.map_err(refused)?;
    let found = users::Entity::find()
        .filter(users::Column::Email.eq(old.email))
        .filter(users::Column::Pid.is_null())
        .one(&ctx.db)
        .await?;
    let hash = found.as_ref().and_then(|u| u.password_hash.clone());
    let checker = OLD.clone().ok_or_else(|| Error::string("the sample hash does not parse"))?;
    let right = tokio::task::spawn_blocking(move || checker.verify(hash.as_deref(), &old.password))
        .await
        .map_err(|_| Error::string("the hash stopped"))?
        .map_err(refused)?;
    let Some(user) = found.filter(|_| right) else {
        return Err(Error::Unauthorized("wrong email or password".into()));
    };
    let data = format!("legacy:{}", user.id);
    let made = signup::create_invite(&p.ctx(Tenant::ROOT, None), &mut p.draws(), None, None, &data);
    p.store.commit(made.writes).await.map_err(refused)?;
    Ok(Json(Invite { invite: made.out.token }))
}

pub fn routes() -> Routes {
    Routes::new().add("/api/legacy/start", post(start))
}
