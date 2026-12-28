use auth_chad::Prefix;
use sea_orm_migration::prelude::*;
use sea_orm_migration::schema::{big_integer, boolean, pk_auto, string, string_null, uuid_null};

pub struct Migrator;

#[async_trait::async_trait]
impl MigratorTrait for Migrator {
    fn migrations() -> Vec<Box<dyn MigrationTrait>> {
        vec![
            Box::new(Auth),
            Box::new(Tables),
            Box::new(AuthUpgrade),
            Box::new(AuthMethod),
            Box::new(AuthPasswords),
            Box::new(AuthTotp),
        ]
    }
}

struct Auth;

impl MigrationName for Auth {
    fn name(&self) -> &'static str {
        "m20261124_000001_auth_chad"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for Auth {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        let prefix = Prefix::new("auth_").map_err(|e| DbErr::Custom(e.to_string()))?;
        auth_chad::sea_orm::create(m.get_connection(), &prefix, &[]).await
    }
}

/// Brings tables of an older authchad release to the current schema version. On a new database it changes nothing.
struct AuthUpgrade;

impl MigrationName for AuthUpgrade {
    fn name(&self) -> &'static str {
        "m20261205_000003_auth_chad_upgrade"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for AuthUpgrade {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        let prefix = Prefix::new("auth_").map_err(|e| DbErr::Custom(e.to_string()))?;
        auth_chad::sea_orm::upgrade(m.get_connection(), &prefix, &[]).await.map_err(|e| DbErr::Custom(e.to_string()))
    }
}

/// Schema version 10: the method of a session and the revocation of an identity. A migration that ran does not run again, so each release that changes the
/// schema needs its own.
struct AuthMethod;

impl MigrationName for AuthMethod {
    fn name(&self) -> &'static str {
        "m20261209_000004_auth_chad_upgrade"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for AuthMethod {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        AuthUpgrade.up(m).await
    }
}

/// Adds the table of the feature `passwords`: `upgrade` adds the missing tables of the features in its list.
struct AuthPasswords;

impl MigrationName for AuthPasswords {
    fn name(&self) -> &'static str {
        "m20261223_000005_auth_chad_passwords"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for AuthPasswords {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        let prefix = Prefix::new("auth_").map_err(|e| DbErr::Custom(e.to_string()))?;
        let features = [auth_chad::Feature::Passwords];
        auth_chad::sea_orm::upgrade(m.get_connection(), &prefix, &features)
            .await
            .map_err(|e| DbErr::Custom(e.to_string()))
    }
}

/// Adds the table of the feature `totp`.
struct AuthTotp;

impl MigrationName for AuthTotp {
    fn name(&self) -> &'static str {
        "m20261223_000006_auth_chad_totp"
    }
}

#[async_trait::async_trait]
impl MigrationTrait for AuthTotp {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        let prefix = Prefix::new("auth_").map_err(|e| DbErr::Custom(e.to_string()))?;
        let features = [auth_chad::Feature::Totp];
        auth_chad::sea_orm::upgrade(m.get_connection(), &prefix, &features)
            .await
            .map_err(|e| DbErr::Custom(e.to_string()))
    }
}

struct Tables;

impl MigrationName for Tables {
    fn name(&self) -> &'static str {
        "m20261124_000002_tables"
    }
}

fn table(name: &'static str) -> TableCreateStatement {
    Table::create().table(Alias::new(name)).to_owned()
}

#[async_trait::async_trait]
impl MigrationTrait for Tables {
    async fn up(&self, m: &SchemaManager) -> Result<(), DbErr> {
        let id = || pk_auto("id").big_integer().to_owned();
        let mut users = table("users");
        users.col(id()).col(uuid_null("pid").unique_key()).col(string("name"));
        users.col(string_null("email").unique_key()).col(string_null("password_hash"));
        users.col(boolean("support").default(false));
        m.create_table(users).await?;
        m.create_table(table("orgs").col(id()).col(string("name")).to_owned()).await?;
        let mut members = table("memberships");
        members.col(id()).col(big_integer("org_id")).col(big_integer("user_id")).col(string("role"));
        members.index(Index::create().unique().name("memberships_one").col("org_id").col("user_id"));
        m.create_table(members).await?;
        let mut notes = table("notes");
        m.create_table(notes.col(id()).col(big_integer("org_id")).col(string("title")).to_owned()).await?;
        let mut audit = table("audit");
        audit
            .col(id())
            .col(uuid_null("actor"))
            .col(uuid_null("viewer"))
            .col(string("action"))
            .col(big_integer("status"));
        m.create_table(audit).await?;
        Ok(())
    }
}
