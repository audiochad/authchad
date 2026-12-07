//! Moves an account with a password to a passkey.
//!
//! The old password gives a single-use invite. The browser then signs up with it, and `Accounts::commit_signup` links
//! the old row. The application limits the rate of this endpoint and removes it when the move is done.

use auth_chad::axum::Service;
use auth_chad::{Store, Tenant, signup};
use auth_chad_loco::refused;
use axum::Json;
use axum::extract::State;
use axum::routing::post;
use loco_rs::app::AppContext;
use loco_rs::controller::Routes;
use loco_rs::{Error, Result};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};
use serde::{Deserialize, Serialize};

use crate::accounts::AppAuth;
use crate::models::users;

#[derive(Deserialize)]
struct Old {
    email: String,
    password: String,
}

#[derive(Serialize)]
struct Invite {
    invite: String,
}

async fn start(State(ctx): State<AppContext>, Json(old): Json<Old>) -> Result<Json<Invite>> {
    let found = users::Entity::find()
        .filter(users::Column::Email.eq(old.email))
        .filter(users::Column::Pid.is_null())
        .one(&ctx.db)
        .await?;
    let wrong = || Error::Unauthorized("wrong email or password".into());
    let Some(user) = found else {
        // As slow as a wrong password, so that the time does not show which addresses exist.
        loco_rs::hash::hash_password(&old.password).ok();
        return Err(wrong());
    };
    if !user.password_hash.as_deref().is_some_and(|hash| loco_rs::hash::verify_password(&old.password, hash)) {
        return Err(wrong());
    }
    let auth = auth_chad_loco::get::<AppAuth>(&ctx)?;
    let p = auth.auth();
    let data = format!("legacy:{}", user.id);
    let made = signup::create_invite(&p.ctx(Tenant::ROOT, None), &mut p.draws(), None, None, &data);
    p.store.commit(made.writes).await.map_err(refused)?;
    Ok(Json(Invite { invite: made.out.token }))
}

pub fn routes() -> Routes {
    Routes::new().add("/api/legacy/start", post(start))
}
