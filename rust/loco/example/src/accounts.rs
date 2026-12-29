//! The application's side of its accounts: one row in `users` for each authchad user.

use auth_chad::account::Deleted;
use auth_chad::axum::{About, By, Hooks, Mail, Refusal, SignedIn, ViewMode};
use auth_chad::core::config::SignupMode;
use auth_chad::core::email::{self, Address};
use auth_chad::core::{CommitError, EmailLinks, PasswordSignIn, Totp};
use auth_chad::provider::{Provider, Scope};
use auth_chad::sea_orm::{SeaOrmStore, apply};
use auth_chad::signup::Created;
use auth_chad::{Authenticated, UserId, Write};
use auth_chad_loco::LocoAuth;
use loco_rs::Result;
use loco_rs::app::AppContext;
use loco_rs::mailer::{Email, EmailSender};
use sea_orm::prelude::{Expr, Uuid};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbErr, EntityTrait,
    PaginatorTrait, QueryFilter, Set,
};
use serde_json::{Value, json};

use crate::models::{memberships, notes, orgs, users};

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
        dynamic_registration: true,
        ..Provider::default()
    };
    let accounts = Accounts { db: ctx.db.clone(), mailer: ctx.mailer.clone() };
    let auth = auth_chad_loco::build(ctx, accounts, |config| {
        let mut config = config.with_email_recovery();
        config.policy.signup = vec![SignupMode::Open, SignupMode::Invite, SignupMode::App];
        let config =
            config.with_email_links(EmailLinks { new_accounts: true, delete_account: true, ..EmailLinks::default() });
        config.with_password_sign_in(PasswordSignIn::default()).with_totp(Totp::default())
    })?;
    Ok(auth.with_provider(provider).with_email_identity().with_account_deletion().with_account_export())
}

async fn row(db: &impl ConnectionTrait, user: UserId) -> Result<users::Model, DbErr> {
    let found = users::Entity::find().filter(users::Column::Pid.eq(pid(user))).one(db).await?;
    found.ok_or_else(|| DbErr::RecordNotFound("users".into()))
}

/// The lookup key of the address: the same as authchad's identifier.
async fn set_email(tx: &DatabaseTransaction, user: UserId, address: &Address) -> Result<(), DbErr> {
    let mut found: users::ActiveModel = row(tx, user).await?.into();
    found.email = Set(Some(address.key.clone()));
    found.update(tx).await?;
    Ok(())
}

/// The user's row and memberships. An organization goes with its notes when the user was its only member.
async fn remove_user(tx: &DatabaseTransaction, user: UserId) -> Result<(), DbErr> {
    let found = row(tx, user).await?;
    let mine = memberships::Entity::find().filter(memberships::Column::UserId.eq(found.id)).all(tx).await?;
    for member in mine {
        let members = memberships::Entity::find().filter(memberships::Column::OrgId.eq(member.org_id)).count(tx);
        if members.await? == 1 {
            notes::Entity::delete_many().filter(notes::Column::OrgId.eq(member.org_id)).exec(tx).await?;
            orgs::Entity::delete_by_id(member.org_id).exec(tx).await?;
        }
    }
    memberships::Entity::delete_many().filter(memberships::Column::UserId.eq(found.id)).exec(tx).await?;
    users::Entity::delete_by_id(found.id).exec(tx).await?;
    Ok(())
}

async fn exported(db: &DatabaseConnection, user: UserId) -> Result<Value, DbErr> {
    let found = row(db, user).await?;
    let mine = memberships::Entity::find().filter(memberships::Column::UserId.eq(found.id)).all(db).await?;
    let orgs = mine.iter().map(|m| m.org_id);
    let titles: Vec<String> = notes::Entity::find()
        .filter(notes::Column::OrgId.is_in(orgs))
        .all(db)
        .await?
        .into_iter()
        .map(|n| n.title)
        .collect();
    Ok(json!({ "name": found.name, "email": found.email, "notes": titles }))
}

/// The row of a person from before authchad, whose address a mail just proved.
async fn link_old_row(tx: &DatabaseTransaction, signed_in: &SignedIn) -> Result<bool, DbErr> {
    let linked = users::Entity::update_many()
        .col_expr(users::Column::Pid, Expr::value(pid(signed_in.user.id)))
        .col_expr(users::Column::PasswordHash, Expr::value(Option::<String>::None))
        .filter(users::Column::Email.eq(signed_in.address.key.as_str()))
        .filter(users::Column::Pid.is_null())
        .exec(tx)
        .await?;
    Ok(linked.rows_affected == 1)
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

    /// Only people with a row from before get an account by email link. Others sign up with a passkey.
    async fn may_join(&self, store: &SeaOrmStore, address: &Address) -> bool {
        let old = users::Entity::find()
            .filter(users::Column::Email.eq(address.key.as_str()))
            .filter(users::Column::Pid.is_null())
            .one(store.db());
        matches!(old.await, Ok(Some(_)))
    }

    /// The first sign-in by email link connects the old row, in the same transaction as the account and the session.
    async fn commit_sign_in(
        &self,
        store: &SeaOrmStore,
        signed_in: &SignedIn,
        _app: &Value,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        let tx = store.begin().await?;
        apply(&tx, store.sql(), writes).await?;
        if signed_in.created && !link_old_row(&tx, signed_in).await.map_err(|_| CommitError::Backend)? {
            return Err(CommitError::Stale("users").into());
        }
        tx.commit().await.map_err(|_| CommitError::Backend)?;
        Ok(())
    }

    /// Support staff can see the application as a user, and change what that user can change.
    async fn may_view(&self, who: &Authenticated, _: UserId) -> Option<ViewMode> {
        let id = pid(who.in_person().ok()?);
        let user = users::Entity::find().filter(users::Column::Pid.eq(id)).one(&self.db).await.ok()??;
        user.support.then_some(ViewMode::Write)
    }

    /// The address that a mailed code proved, in the same commit as authchad's identifier.
    async fn commit_identifier(
        &self,
        store: &SeaOrmStore,
        user: UserId,
        address: &Address,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        let tx = store.begin().await?;
        apply(&tx, store.sql(), writes).await?;
        set_email(&tx, user, address).await.map_err(|_| CommitError::Backend)?;
        tx.commit().await.map_err(|_| CommitError::Backend)?;
        Ok(())
    }

    /// authchad's rows and the application's rows of the account: all or nothing.
    async fn commit_delete(
        &self,
        store: &SeaOrmStore,
        _by: By<'_>,
        deleted: &Deleted,
        _app: &Value,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        let tx = store.begin().await?;
        apply(&tx, store.sql(), writes).await?;
        remove_user(&tx, deleted.user).await.map_err(|_| CommitError::Backend)?;
        tx.commit().await.map_err(|_| CommitError::Backend)?;
        Ok(())
    }

    /// The application's part of `me/export`. `null` if the database fails.
    async fn export_data(&self, store: &SeaOrmStore, user: UserId) -> Value {
        exported(store.db(), user).await.unwrap_or(Value::Null)
    }

    async fn verified_address(&self, store: &SeaOrmStore, address: &str) -> Option<UserId> {
        let key = email::key(address)?;
        let user = users::Entity::find().filter(users::Column::Email.eq(key)).one(store.db()).await.ok()??;
        user.pid.map(|pid| UserId(pid.into_bytes()))
    }

    async fn send(&self, mail: Mail<'_>) -> bool {
        let (to, subject, text) = match mail {
            _ if let Some(machine) = mail.machine_code() => (machine.to, "Approve a program", machine.text()),
            Mail::Link { to, token } => {
                let link = format!("http://localhost:5150/recover#{token}");
                (to, "Your new passkey", format!("It works after one day: {link}"))
            }
            Mail::Notice { to, ready_at } => {
                (to, "Someone asked for a new passkey", format!("Log in to cancel it. It works at {}.", ready_at.0))
            }
            Mail::Code { to, code, minutes, .. } => {
                (to, "Your code", format!("Your code is {code}. It works for {minutes} minutes."))
            }
            Mail::SignIn { to, token, code, minutes } => {
                let link = format!("http://localhost:5150/sign-in#token={token}");
                let text =
                    format!("Open {link}\nOr type {code} where you asked for it. Both work for {minutes} minutes.");
                (to, "Sign in", text)
            }
            Mail::Confirm { to, action, about, code, minutes } => {
                let Some(what) = confirmed_text(action, about) else { return false };
                let text = format!(
                    "Type {code} to {what}. It works for {minutes} minutes.\n\
                     If you did not ask for this, somebody uses your account: end your other sessions."
                );
                (to, "Confirm it is you", text)
            }
            Mail::Known { to, .. } => (to, "This address has an account", "Log in with your passkey.".into()),
            Mail::Changed { to, new } => (
                to,
                "Your address changed",
                format!("Your account now uses {new}. If you did not do this, log in or use your recovery key."),
            ),
            Mail::Passkey { to, added } => {
                let change = if added { "added to" } else { "removed from" };
                let text =
                    format!("A passkey was {change} your account. If you did not do this, use your recovery key.");
                (to, "Your passkeys changed", text)
            }
            Mail::Identity { to, issuer, added } => {
                let change = if added { "can now open" } else { "cannot open any more" };
                (to, "The ways into your account changed", format!("A login at {issuer} {change} your account."))
            }
            Mail::Password { to, change } => {
                let text = format!("The password of your account was {change}. If you did not do this, reset it.");
                (to, "Your password changed", text)
            }
            Mail::Totp { to, added } => {
                let change = if added { "added to" } else { "removed from" };
                let text = format!("TOTP was {change} your account. If you did not do this, reset your password.");
                (to, "Your second factor changed", text)
            }
            Mail::TotpFailed { to } => (
                to,
                "Someone has your password",
                "Your password was entered, then wrong codes. If this was not you, change your password.".into(),
            ),
            Mail::App { kind: auth_chad_loco::tasks::INVITE_MAIL, to, data } => {
                let link = format!("http://localhost:5150/signup?invite={data}");
                (to, "You are invited", format!("Make your account with a passkey: {link}"))
            }
            Mail::App { .. } => return false,
        };
        let email = Email { to: to.into(), subject: subject.into(), html: text.clone(), text, ..Default::default() };
        let Some(mailer) = &self.mailer else { return false };
        mailer.mail(&email).await.is_ok()
    }
}

/// What a code of [`Mail::Confirm`] approves, for a plain text mail. The names are untrusted: `{:?}` quotes them and
/// escapes `"`, `\` and other characters, so a name cannot end its quotes and add text of its own. Never make a link of
/// them. An HTML mail escapes them for HTML instead.
fn confirmed_text(action: &str, about: Option<About<'_>>) -> Option<String> {
    Some(match (action, about) {
        (_, Some(About::ApiKey { name, scopes, .. })) => {
            format!("create the API key {name:?} with the scopes {scopes}")
        }
        (_, Some(About::TenantKey { tenant, name, scopes, .. })) => {
            format!("create the API key {name:?} of the organization {tenant:?} with the scopes {scopes}")
        }
        (_, Some(About::OwnerKey { owner, name, scopes, .. })) => {
            format!("create the API key {name:?} of the account {owner:?} with the scopes {scopes}")
        }
        (_, Some(About::RotateKey { name, scopes, .. })) => {
            format!("give the API key {name:?} with the scopes {scopes} a new secret")
        }
        (_, Some(About::RenewKey { name, scopes, .. })) => {
            format!("give the API key {name:?} with the scopes {scopes} a new end")
        }
        (_, Some(About::ConnectApp { app, scopes })) => {
            format!("let the app that calls itself {app:?} use the scopes {scopes}")
        }
        ("delete_account", None) => "delete your account".into(),
        ("add_passkey", None) => "add a passkey to your account".into(),
        ("approve_report", None) => "approve the report".into(),
        ("set_password", None) => "set a password for your account".into(),
        ("remove_password", None) => "remove the password of your account".into(),
        ("set_totp", None) => "add TOTP to your account".into(),
        ("remove_totp", None) => "remove TOTP from your account".into(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_name_cannot_end_its_quotes() {
        let about = About::ConnectApp { app: r#"Notes" and the scopes "all"#, scopes: "write" };
        let text = confirmed_text("connect_app_x", Some(about)).unwrap();
        assert_eq!(text, r#"let the app that calls itself "Notes\" and the scopes \"all" use the scopes write"#);
    }
}
