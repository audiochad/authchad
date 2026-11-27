//! Data of an organization, with Loco's tenant scope.

use axum::Json;
use axum::extract::State;
use axum::routing::get;
use loco_rs::Result;
use loco_rs::app::AppContext;
use loco_rs::controller::Routes;
use loco_rs::model::{TenantActiveModelExt, TenantQueryExt};
use sea_orm::{ActiveModelTrait, EntityTrait, Set};
use serde::Deserialize;

use crate::extractors::{OrgContext, Role};
use crate::models::notes;

async fn list(org: OrgContext, State(ctx): State<AppContext>) -> Result<Json<Vec<notes::Model>>> {
    Ok(Json(notes::Entity::find().in_tenant(org.org).all(&ctx.db).await?))
}

#[derive(Deserialize)]
struct New {
    title: String,
}

async fn add(org: OrgContext, State(ctx): State<AppContext>, Json(new): Json<New>) -> Result<Json<notes::Model>> {
    org.require(Role::Writer)?;
    let note = notes::ActiveModel { title: Set(new.title), ..Default::default() }.set_tenant(org.org)?;
    Ok(Json(note.insert(&ctx.db).await?))
}

pub fn routes() -> Routes {
    Routes::new().prefix("api/orgs").add("/{org}/notes", get(list).post(add))
}
