//! The application's side of its accounts: one row in `users` for each auth-chad user.

use auth_chad::axum::Hooks;
use auth_chad::core::CommitError;
use auth_chad::core::config::SignupMode;
use auth_chad::provider::{Provider, Scope};
use auth_chad::sea_orm::{SeaOrmStore, apply};
use auth_chad::signup::Created;
use auth_chad::{UserId, Write};
use auth_chad_loco::LocoAuth;
use loco_rs::Result;
use loco_rs::app::AppContext;
use sea_orm::prelude::Uuid;
use sea_orm::{ActiveModelTrait, ColumnTrait, DatabaseTransaction, DbErr, EntityTrait, QueryFilter, Set};

use crate::models::{memberships, orgs, users};

pub type AppAuth = LocoAuth<Accounts>;

/// Loco's `users.pid` is the auth-chad user ID.
pub const fn pid(user: UserId) -> Uuid {
    Uuid::from_bytes(user.0)
}

#[derive(Clone, Copy, Debug)]
pub struct Accounts;

pub fn build(ctx: &AppContext) -> Result<AppAuth> {
    let mcp = format!("{}/mcp", auth_chad_loco::Settings::load(ctx)?.issuer);
    let provider = Provider {
        scopes: vec![Scope {
            name: "notes:read".into(),
            description: "Read your notes".into(),
            connected: true,
            write: false,
        }],
        audiences: vec![mcp],
        id_token_keys: vec![],
        dynamic_registration: true,
    };
    let auth = auth_chad_loco::build(ctx, Accounts, |mut config| {
        config.policy.signup = vec![SignupMode::Open, SignupMode::Invite];
        config
    })?;
    Ok(auth.with_provider(provider))
}

async fn add_user(tx: &DatabaseTransaction, created: &Created) -> Result<(), DbErr> {
    let pid = pid(created.user.id);
    // An invite from `controllers::legacy`: this person has proved that the old account is theirs.
    let old = created.invite.as_ref().and_then(|i| i.data.strip_prefix("legacy:")).and_then(|id| id.parse().ok());
    if let Some(id) = old {
        let found = users::Entity::find_by_id::<i64>(id).filter(users::Column::Pid.is_null()).one(tx).await?;
        let mut user: users::ActiveModel = found.ok_or(DbErr::RecordNotUpdated)?.into();
        user.pid = Set(Some(pid));
        user.password_hash = Set(None);
        user.update(tx).await?;
        return Ok(());
    }
    let name = created.display_name.clone();
    let user = users::ActiveModel { pid: Set(Some(pid)), name: Set(name.clone()), ..Default::default() };
    let user = user.insert(tx).await?;
    let org = orgs::ActiveModel { name: Set(name), ..Default::default() }.insert(tx).await?;
    let member = memberships::ActiveModel {
        org_id: Set(org.id),
        user_id: Set(user.id),
        role: Set("owner".into()),
        ..Default::default()
    };
    member.insert(tx).await?;
    Ok(())
}

impl Hooks<SeaOrmStore> for Accounts {
    /// The passkey, the session, the user row and the first organization: all or nothing.
    async fn commit_signup(
        &self,
        store: &SeaOrmStore,
        created: &Created,
        writes: Vec<Write>,
    ) -> Result<(), CommitError> {
        let tx = store.begin().await?;
        apply(&tx, store.sql(), writes).await?;
        add_user(&tx, created).await.map_err(|_| CommitError::Backend)?;
        tx.commit().await.map_err(|_| CommitError::Backend)
    }
}
