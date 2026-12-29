//! `SeaORM` storage, on the connection of the application: SQLite or PostgreSQL.
//!
//! The application shares a transaction: it calls [`apply`] with its own, next to its entities.

use std::sync::Arc;

use auth_chad_core::row::{Field as _, Kind, Row as _, Table};
use auth_chad_core::rows::FeatureRow;
use auth_chad_core::schema::{Dialect, Feature, VERSION};
use auth_chad_core::sql::{Sql, parameters};
use auth_chad_core::store::{Between, Query, RawRow};
use auth_chad_core::{CommitError, Prefix, Reader, Store, StoreError, UnixTime, Value, Write, Writes};
use sea_orm::{
    ConnectionTrait, DatabaseConnection, DatabaseTransaction, DbBackend, DbErr, QueryResult, SqlErr,
    SqliteTransactionMode, Statement, TransactionOptions, TransactionTrait,
};

pub use sea_orm;

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("database: {0}")]
    Database(#[from] DbErr),
    /// Opening never creates tables: a wrong prefix must not start an empty user database.
    #[error("no auth tables with the prefix {0:?}: run the migration first, or correct the prefix")]
    SchemaMissing(String),
    #[error("the database has schema version {0}, and this program knows {VERSION}")]
    Version(i64),
    #[error("only SQLite and PostgreSQL")]
    Backend,
}

/// The tables are found like the application's own: by the `search_path` of the connection.
pub fn sql(backend: DbBackend, prefix: &Prefix) -> Result<Sql, OpenError> {
    match backend {
        DbBackend::Sqlite => Ok(Sql::new(Dialect::Sqlite, "", prefix)),
        DbBackend::Postgres => Ok(Sql::new(Dialect::Postgres, "", prefix)),
        _ => Err(OpenError::Backend),
    }
}

fn bound(value: Value, kind: Kind) -> sea_orm::Value {
    match (value, kind) {
        (Value::Int(n), _) => n.into(),
        (Value::Text(t), _) => t.into(),
        (Value::Blob(b), _) => b.into(),
        (Value::Null, Kind::Int) => None::<i64>.into(),
        (Value::Null, Kind::Text) => None::<String>.into(),
        (Value::Null, Kind::Blob) => None::<Vec<u8>>.into(),
    }
}

fn statement(
    conn: &impl ConnectionTrait,
    text: &str,
    values: Vec<Value>,
    columns: impl Iterator<Item = Kind>,
) -> Statement {
    let kinds = columns.chain(core::iter::repeat(Kind::Int));
    let values = values.into_iter().zip(kinds).map(|(v, k)| bound(v, k));
    Statement::from_sql_and_values(conn.get_database_backend(), text, values)
}

fn raw(table: &Table, row: &QueryResult) -> Result<RawRow, DbErr> {
    let mut values = Vec::with_capacity(table.columns.len());
    for (i, c) in table.columns.iter().enumerate() {
        values.push(match c.kind {
            Kind::Int => row.try_get_by_index::<Option<i64>>(i)?.map_or(Value::Null, Value::Int),
            Kind::Text => row.try_get_by_index::<Option<String>>(i)?.map_or(Value::Null, Value::Text),
            Kind::Blob => row.try_get_by_index::<Option<Vec<u8>>>(i)?.map_or(Value::Null, Value::Blob),
        });
    }
    let version: i64 = row.try_get_by_index(table.columns.len())?;
    Ok((values, u64::try_from(version).unwrap_or(0)))
}

pub async fn get(
    conn: &impl ConnectionTrait,
    sql: &Sql,
    table: &'static Table,
    key: &[Value],
) -> Result<Option<RawRow>, StoreError> {
    let query = statement(conn, sql.get(table), key.to_vec(), table.columns.iter().map(|c| c.kind));
    let row = conn.query_one_raw(query).await.map_err(|_| StoreError)?;
    row.map(|r| raw(table, &r)).transpose().map_err(|_| StoreError)
}

pub async fn find(conn: &impl ConnectionTrait, sql: &Sql, query: &Query) -> Result<Vec<RawRow>, StoreError> {
    let values = core::iter::once(query.value.clone()).chain(query.after.clone()).collect();
    let text = statement(conn, &sql.find(query), values, core::iter::empty());
    let rows = conn.query_all_raw(text).await.map_err(|_| StoreError)?;
    rows.iter().map(|r| raw(query.table, r)).collect::<Result<_, _>>().map_err(|_| StoreError)
}

pub async fn between(conn: &impl ConnectionTrait, sql: &Sql, range: &Between) -> Result<Vec<RawRow>, StoreError> {
    let times = vec![range.after.store(), range.until.store()];
    let text = statement(conn, &sql.between(range), times, core::iter::empty());
    let rows = conn.query_all_raw(text).await.map_err(|_| StoreError)?;
    rows.iter().map(|r| raw(range.table, r)).collect::<Result<_, _>>().map_err(|_| StoreError)
}

/// The database refused because of another transaction. The caller can try again.
fn contended(e: &DbErr) -> bool {
    #[cfg(any(feature = "sqlite", feature = "postgres"))]
    if let DbErr::Exec(sea_orm::RuntimeErr::SqlxError(e))
    | DbErr::Query(sea_orm::RuntimeErr::SqlxError(e))
    | DbErr::Conn(sea_orm::RuntimeErr::SqlxError(e)) = e
        && let Some(code) = e.as_database_error().and_then(sea_orm::sqlx::error::DatabaseError::code)
    {
        return matches!(code.as_ref(), "40001" | "40P01" | "5" | "6" | "517");
    }
    let _ = e;
    false
}

fn commit_error(e: &DbErr, table: &'static str) -> CommitError {
    match e.sql_err() {
        Some(SqlErr::UniqueConstraintViolation(_)) => CommitError::Duplicate(table),
        _ if contended(e) => CommitError::Stale(table),
        _ => CommitError::Backend,
    }
}

/// Applies writes in the caller's transaction ([`begin`]). On an error, the caller rolls back.
pub async fn apply(tx: &DatabaseTransaction, sql: &Sql, writes: Writes) -> Result<(), CommitError> {
    for write in writes {
        let table = write.table();
        let text = sql.write(&write);
        let (reads, counted) = match &write {
            Write::Require { .. } => (true, true),
            Write::Insert { .. } | Write::Replace { .. } | Write::Delete { .. } => (false, true),
            Write::DeleteWhere { .. } => (false, false),
        };
        let take = match &write {
            Write::DeleteWhere { .. } => 0,
            Write::Delete { .. } | Write::Require { .. } => table.key,
            Write::Insert { .. } | Write::Replace { .. } => table.columns.len(),
        };
        let query = statement(tx, &text, parameters(write), table.columns.iter().take(take).map(|c| c.kind));
        let done = if reads {
            tx.query_all_raw(query).await.map(|rows| rows.len() as u64)
        } else {
            tx.execute_raw(query).await.map(|r| r.rows_affected())
        };
        match done {
            Ok(1) => {}
            Ok(_) if !counted => {}
            Ok(_) => return Err(CommitError::Stale(table.name)),
            Err(e) => return Err(commit_error(&e, table.name)),
        }
    }
    Ok(())
}

/// Starts a transaction for [`apply`]. In SQLite it takes the write lock first, so that it cannot fail halfway.
pub async fn begin(db: &DatabaseConnection) -> Result<DatabaseTransaction, CommitError> {
    let options = TransactionOptions {
        sqlite_transaction_mode: (db.get_database_backend() == DbBackend::Sqlite)
            .then_some(SqliteTransactionMode::Immediate),
        ..Default::default()
    };
    db.begin_with_options(options).await.map_err(|e| commit_error(&e, ""))
}

async fn version(conn: &impl ConnectionTrait, sql: &Sql) -> Result<Option<i64>, DbErr> {
    let name = sql.prefix().name("meta");
    let exists = match conn.get_database_backend() {
        DbBackend::Sqlite => "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1",
        _ => "SELECT 1 WHERE to_regclass(quote_ident($1)) IS NOT NULL",
    };
    let exists = Statement::from_sql_and_values(conn.get_database_backend(), exists, [name.into()]);
    if conn.query_one_raw(exists).await?.is_none() {
        return Ok(None);
    }
    let row = conn.query_one_raw(statement(conn, &sql.version(), vec![], core::iter::empty())).await?;
    row.map(|r| r.try_get_by_index(0)).transpose()
}

/// Creates the tables with the tables of `features`, for a migration of the application.
pub async fn create(conn: &impl ConnectionTrait, prefix: &Prefix, features: &[Feature]) -> Result<(), DbErr> {
    let sql = sql(conn.get_database_backend(), prefix).map_err(|e| DbErr::Custom(e.to_string()))?;
    conn.execute_unprepared(&sql.create(features)).await.map(|_| ())
}

/// Adds the tables of newer versions, the newer level of each feature that the database has, and the tables of `features`
/// that are missing, for a migration of the application. Never removes a feature.
pub async fn upgrade(conn: &impl ConnectionTrait, prefix: &Prefix, features: &[Feature]) -> Result<(), OpenError> {
    let sql = sql(conn.get_database_backend(), prefix)?;
    match version(conn, &sql).await? {
        None => return Err(OpenError::SchemaMissing(prefix.as_str().into())),
        Some(v) if v == i64::from(VERSION) => {}
        Some(v) => {
            let up = sql.upgrade(v).ok_or(OpenError::Version(v))?;
            conn.execute_unprepared(&up).await?;
        }
    }
    let rows = conn.query_all_raw(statement(conn, &sql.features(), vec![], core::iter::empty())).await?;
    let level = |r: &QueryResult| Ok::<(String, i64), DbErr>((r.try_get_by_index(0)?, r.try_get_by_index(1)?));
    let have: Vec<(String, i64)> = rows.iter().map(level).collect::<Result<_, _>>()?;
    for step in sql.migrate_features(&have, features) {
        conn.execute_unprepared(&step).await?;
    }
    Ok(())
}

/// Are the tables there, and does this program know them?
pub async fn check(conn: &impl ConnectionTrait, sql: &Sql) -> Result<(), OpenError> {
    match version(conn, sql).await? {
        None => Err(OpenError::SchemaMissing(sql.prefix().as_str().into())),
        Some(v) if v == i64::from(VERSION) => Ok(()),
        Some(v) => Err(OpenError::Version(v)),
    }
}

pub async fn prune(conn: &impl ConnectionTrait, sql: &Sql, now: UnixTime) -> Result<u64, StoreError> {
    let now = i64::try_from(now.0).map_err(|_| StoreError)?;
    let mut removed = 0;
    for text in sql.prune() {
        let query = statement(conn, text, vec![Value::Int(now)], core::iter::empty());
        removed += conn.execute_raw(query).await.map_err(|_| StoreError)?.rows_affected();
    }
    Ok(removed)
}

/// How [`after_restore`] runs. The default deletes, and ends the API keys of owners too.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Restore {
    /// Counts the rows and deletes nothing.
    pub dry_run: bool,
    /// Leaves the API keys of owners (feature `owner_keys`) as the copy has them. For a copy of a moment ago only: a key that
    /// was revoked, or a secret that was replaced, after the copy works again.
    pub keep_owner_keys: bool,
}

/// What [`after_restore`] did, or would do: the rows of each table.
#[derive(Clone, PartialEq, Eq, Default, Debug)]
pub struct Restored {
    pub ended: Vec<(&'static str, u64)>,
    /// The API keys of owners with [`Restore::keep_owner_keys`].
    pub kept: Vec<(&'static str, u64)>,
}

/// Empties the tables of [`Sql::after_restore`], for a database that was restored from a copy, in one transaction. It finds
/// the optional tables itself.
pub async fn after_restore(db: &DatabaseConnection, sql: &Sql, how: Restore) -> Result<Restored, DbErr> {
    let tx = db.begin().await?;
    let mut features = Vec::new();
    for feature in [Feature::TenantKeys, Feature::OwnerKeys] {
        let name = vec![Value::Text(feature.name().into())];
        let row = statement(&tx, sql.get(FeatureRow::TABLE), name, core::iter::empty());
        if tx.query_one_raw(row).await?.is_some() {
            features.push(feature);
        }
    }
    let mut out = Restored::default();
    if how.keep_owner_keys && features.contains(&Feature::OwnerKeys) {
        features.retain(|f| *f != Feature::OwnerKeys);
        let keys = sql.owner_keys();
        out.kept.push((keys.table, counted(&tx, &keys.count).await?));
    }
    for step in sql.after_restore_steps(&features) {
        let rows = if how.dry_run {
            counted(&tx, &step.count).await?
        } else {
            tx.execute_raw(statement(&tx, &step.delete, vec![], core::iter::empty())).await?.rows_affected()
        };
        out.ended.push((step.table, rows));
    }
    tx.commit().await?;
    Ok(out)
}

async fn counted(conn: &impl ConnectionTrait, count: &str) -> Result<u64, DbErr> {
    let found = conn.query_one_raw(statement(conn, count, vec![], core::iter::empty())).await?;
    let count: i64 = found.map(|r| r.try_get_by_index(0)).transpose()?.unwrap_or(0);
    Ok(u64::try_from(count).unwrap_or(0))
}

/// The counts of [`Sql::classical_steps`]: rows without post-quantum protection yet. Call [`check`] first.
pub async fn classical(conn: &impl ConnectionTrait, sql: &Sql) -> Result<Vec<(&'static str, u64)>, DbErr> {
    let mut out = Vec::new();
    for step in sql.classical_steps() {
        let found = conn.query_one_raw(statement(conn, &step.count, vec![], core::iter::empty())).await?;
        let count: i64 = found.map(|r| r.try_get_by_index(0)).transpose()?.unwrap_or(0);
        out.push((step.name, u64::try_from(count).unwrap_or(0)));
    }
    Ok(out)
}

/// Removes account events before `events`, and the addresses of events before `ips`.
pub async fn prune_events(
    conn: &impl ConnectionTrait,
    sql: &Sql,
    events: UnixTime,
    ips: UnixTime,
) -> Result<(), StoreError> {
    for (text, time) in sql.prune_events().iter().zip([events, ips]) {
        let time = i64::try_from(time.0).map_err(|_| StoreError)?;
        let query = statement(conn, text, vec![Value::Int(time)], core::iter::empty());
        conn.execute_raw(query).await.map_err(|_| StoreError)?;
    }
    Ok(())
}

#[derive(Clone)]
pub struct SeaOrmStore {
    db: DatabaseConnection,
    sql: Arc<Sql>,
}

impl core::fmt::Debug for SeaOrmStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SeaOrmStore({:?})", self.sql)
    }
}

impl SeaOrmStore {
    /// Does not use the database: an application makes its store before its migrations run. Call [`Self::check`] after
    /// them.
    pub fn new(db: DatabaseConnection, prefix: &Prefix) -> Result<Self, OpenError> {
        let sql = Arc::new(sql(db.get_database_backend(), prefix)?);
        Ok(Self { db, sql })
    }

    pub async fn check(&self) -> Result<(), OpenError> {
        check(&self.db, &self.sql).await
    }

    pub fn sql(&self) -> &Sql {
        &self.sql
    }

    pub const fn db(&self) -> &DatabaseConnection {
        &self.db
    }

    /// A transaction for [`apply`] and the application's entities.
    pub async fn begin(&self) -> Result<DatabaseTransaction, CommitError> {
        begin(&self.db).await
    }
}

impl Reader for SeaOrmStore {
    async fn get_raw(&self, table: &'static Table, key: &[Value]) -> Result<Option<RawRow>, StoreError> {
        get(&self.db, &self.sql, table, key).await
    }

    async fn find_raw(&self, query: &Query) -> Result<Vec<RawRow>, StoreError> {
        find(&self.db, &self.sql, query).await
    }

    async fn between_raw(&self, range: &Between) -> Result<Vec<RawRow>, StoreError> {
        between(&self.db, &self.sql, range).await
    }
}

impl Store for SeaOrmStore {
    async fn commit(&self, writes: Writes) -> Result<(), CommitError> {
        let tx = self.begin().await?;
        apply(&tx, &self.sql, writes).await?;
        tx.commit().await.map_err(|e| commit_error(&e, ""))
    }

    async fn prune(&self, now: UnixTime) -> Result<u64, StoreError> {
        prune(&self.db, &self.sql, now).await
    }
}

#[cfg(test)]
mod tests;
