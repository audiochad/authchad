//! Both kinds of checks in one handler: who may (the application), and how sure we are (auth-chad).

use auth_chad::axum::FreshLogin;
use axum::Json;
use axum::extract::State;
use axum::http::StatusCode;
use axum::routing::{delete, get};
use loco_rs::Result;
use loco_rs::app::AppContext;
use loco_rs::controller::Routes;
use loco_rs::model::TenantQueryExt;
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

use crate::extractors::{CurrentUser, OrgContext, Role};
use crate::models::{memberships, notes, orgs};

async fn mine(CurrentUser(user): CurrentUser, State(ctx): State<AppContext>) -> Result<Json<Vec<i64>>> {
    let rows = memberships::Entity::find().filter(memberships::Column::UserId.eq(user.id)).all(&ctx.db).await?;
    Ok(Json(rows.into_iter().map(|m| m.org_id).collect()))
}

async fn remove(org: OrgContext, _: FreshLogin<300>, State(ctx): State<AppContext>) -> Result<StatusCode> {
    org.require(Role::Owner)?;
    notes::Entity::delete_many().in_tenant(org.org).exec(&ctx.db).await?;
    memberships::Entity::delete_many().filter(memberships::Column::OrgId.eq(org.org)).exec(&ctx.db).await?;
    orgs::Entity::delete_by_id(org.org).exec(&ctx.db).await?;
    Ok(StatusCode::NO_CONTENT)
}

pub fn routes() -> Routes {
    Routes::new().prefix("api/orgs").add("/", get(mine)).add("/{org}", delete(remove))
}
