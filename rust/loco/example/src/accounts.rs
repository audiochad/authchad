//! The application's side of its accounts: one row in `users` for each authchad user.

use auth_chad::axum::{Hooks, Mail, Refusal, ViewMode};
use auth_chad::core::CommitError;
use auth_chad::core::config::SignupMode;
use auth_chad::provider::{Provider, Scope};
use auth_chad::sea_orm::{SeaOrmStore, apply};
use auth_chad::signup::Created;
use auth_chad::{Authenticated, UserId, Write};
use auth_chad_loco::LocoAuth;
use loco_rs::Result;
use loco_rs::app::AppContext;
use loco_rs::mailer::{Email, EmailSender};
use sea_orm::prelude::Uuid;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, DatabaseConnection, DatabaseTransaction, DbErr, EntityTrait, QueryFilter, Set,
};

use crate::models::{memberships, orgs, users};

pub type AppAuth = LocoAuth<Accounts>;

/// Loco's `users.pid` is the authchad user ID.
pub const fn pid(user: UserId) -> Uuid {
    Uuid::from_bytes(user.0)
}

pub struct Accounts {
    db: DatabaseConnection,
    mailer: Option<EmailSender>,
}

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
    let accounts = Accounts { db: ctx.db.clone(), mailer: ctx.mailer.clone() };
    let auth = auth_chad_loco::build(ctx, accounts, |config| {
        let mut config = config.with_email_recovery();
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
        _app: &serde_json::Value,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        let tx = store.begin().await?;
        apply(&tx, store.sql(), writes).await?;
        add_user(&tx, created).await.map_err(|_| CommitError::Backend)?;
        tx.commit().await.map_err(|_| CommitError::Backend)?;
        Ok(())
    }

    /// Support staff can see the application as a user, and change what that user can change.
    async fn may_view(&self, who: &Authenticated, _: UserId) -> Option<ViewMode> {
        let id = pid(who.in_person().ok()?);
        let user = users::Entity::find().filter(users::Column::Pid.eq(id)).one(&self.db).await.ok()??;
        user.support.then_some(ViewMode::Write)
    }

    async fn verified_address(&self, store: &SeaOrmStore, address: &str) -> Option<UserId> {
        let user = users::Entity::find().filter(users::Column::Email.eq(address)).one(store.db()).await.ok()??;
        user.pid.map(|pid| UserId(pid.into_bytes()))
    }

    async fn send(&self, mail: Mail<'_>) -> bool {
        let (to, subject, text) = match mail {
            Mail::Link { to, token } => {
                let link = format!("http://localhost:5150/recover#{token}");
                (to, "Your new passkey", format!("It works after one day: {link}"))
            }
            Mail::Notice { to, ready_at } => {
                (to, "Someone asked for a new passkey", format!("Log in to cancel it. It works at {}.", ready_at.0))
            }
            Mail::App { .. } | Mail::Code { .. } | Mail::Known { .. } | Mail::Changed { .. } => return false,
        };
        let email = Email { to: to.into(), subject: subject.into(), html: text.clone(), text, ..Default::default() };
        let Some(mailer) = &self.mailer else { return false };
        mailer.mail(&email).await.is_ok()
    }
}
