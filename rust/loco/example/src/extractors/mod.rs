//! What a user may do is the application's decision. These extractors start from what auth-chad proved.
//!
//! They reject with a response, not with a Loco error: that would lose the `WWW-Authenticate` header, and log each
//! visitor as an error.

use auth_chad::Code;
use auth_chad::axum::{Caller, Refused};
use auth_chad_loco::refused;
use axum::extract::{FromRef, FromRequestParts, RawPathParams};
use axum::http::request::Parts;
use axum::response::{IntoResponse, Response};
use loco_rs::app::AppContext;
use loco_rs::{Error, Result};
use sea_orm::{ColumnTrait, EntityTrait, QueryFilter};

use crate::accounts::pid;
use crate::models::{memberships, users};

/// The user's row.
#[derive(Clone, Debug)]
pub struct CurrentUser(pub users::Model);

type Rejected<T> = core::result::Result<T, Response>;

fn fail(e: impl Into<Error>) -> Response {
    e.into().into_response()
}

#[allow(clippy::result_large_err)]
async fn current(ctx: &AppContext, parts: &Parts) -> Rejected<users::Model> {
    let caller = Caller::of(parts).map_err(IntoResponse::into_response)?;
    let user = caller.first_party().and_then(|who| who.user().map_err(Refused::from));
    let pid = pid(user.map_err(IntoResponse::into_response)?);
    let row = users::Entity::find().filter(users::Column::Pid.eq(pid)).one(&ctx.db).await.map_err(fail)?;
    row.ok_or_else(|| Refused(Code::Unauthenticated).into_response())
}

impl<S> FromRequestParts<S> for CurrentUser
where
    S: Send + Sync,
    AppContext: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Rejected<Self> {
        current(&AppContext::from_ref(state), parts).await.map(Self)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Role {
    Reader,
    Writer,
    Owner,
}

impl Role {
    fn parse(text: &str) -> Option<Self> {
        match text {
            "reader" => Some(Self::Reader),
            "writer" => Some(Self::Writer),
            "owner" => Some(Self::Owner),
            _ => None,
        }
    }
}

/// A member of the organization in the path (`{org}`). One place decides it for every route.
#[derive(Clone, Debug)]
pub struct OrgContext {
    pub org: i64,
    pub user: users::Model,
    role: Role,
}

impl OrgContext {
    pub fn require(&self, role: Role) -> Result<()> {
        if self.role >= role { Ok(()) } else { Err(refused(Code::Forbidden)) }
    }
}

impl<S> FromRequestParts<S> for OrgContext
where
    S: Send + Sync,
    AppContext: FromRef<S>,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Rejected<Self> {
        let ctx = AppContext::from_ref(state);
        let user = current(&ctx, parts).await?;
        let params = RawPathParams::from_request_parts(parts, state).await.map_err(|_| fail(Error::NotFound))?;
        let org = params.iter().find(|(k, _)| *k == "org").and_then(|(_, v)| v.parse().ok());
        let org: i64 = org.ok_or_else(|| fail(Error::NotFound))?;
        let member = memberships::Entity::find()
            .filter(memberships::Column::OrgId.eq(org))
            .filter(memberships::Column::UserId.eq(user.id))
            .one(&ctx.db)
            .await
            .map_err(fail)?;
        // An organization of others looks like one that does not exist.
        let role = member.and_then(|m| Role::parse(&m.role)).ok_or_else(|| fail(Error::NotFound))?;
        Ok(Self { org, user, role })
    }
}
