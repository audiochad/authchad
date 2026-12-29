//! PostgreSQL storage. [`PostgresStore`] uses a small pool. An application with its own transactions calls [`get`],
//! [`find`] and [`apply`] with them instead.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use auth_chad_core::row::{Field as _, Kind, Table};
use auth_chad_core::schema::{Dialect, Feature, VERSION};
use auth_chad_core::sql::{Sql, parameters};
use auth_chad_core::store::{Between, Query, RawRow};
use auth_chad_core::{CommitError, Prefix, Reader, Store, StoreError, UnixTime, Value, Write, Writes};
use tokio::sync::{Mutex, MutexGuard};
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, GenericClient, Row, Transaction};

pub use tokio_postgres;

const MIGRATION_LOCK: i64 = 0x6175_7468_6368_6164;

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("postgres: {0}")]
    Postgres(#[from] tokio_postgres::Error),
    /// Opening never creates tables: a wrong prefix must not start an empty user database.
    #[error("no auth tables with the prefix {0:?}: run the migration first, or correct the prefix")]
    SchemaMissing(String),
    #[error("the database has schema version {0}, and this program knows {VERSION}")]
    Version(i64),
    #[error("a schema name is a lower-case word")]
    SchemaName,
    #[error("the pool needs a client")]
    NoClient,
}

/// `schema` is the PostgreSQL schema that has the tables, for example `public`.
pub fn sql(schema: &str, prefix: &Prefix) -> Result<Sql, OpenError> {
    let bytes = schema.as_bytes();
    let ok = bytes.first().is_some_and(u8::is_ascii_lowercase)
        && bytes.len() <= 63
        && !schema.starts_with("pg_")
        && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_');
    if ok { Ok(Sql::new(Dialect::Postgres, &format!("\"{schema}\"."), prefix)) } else { Err(OpenError::SchemaName) }
}

enum Param {
    Int(Option<i64>),
    Text(String),
    Blob(Vec<u8>),
    NullText(Option<String>),
    NullBlob(Option<Vec<u8>>),
}

impl Param {
    fn of(value: Value, kind: Kind) -> Self {
        match (value, kind) {
            (Value::Int(n), _) => Self::Int(Some(n)),
            (Value::Text(t), _) => Self::Text(t),
            (Value::Blob(b), _) => Self::Blob(b),
            (Value::Null, Kind::Int) => Self::Int(None),
            (Value::Null, Kind::Text) => Self::NullText(None),
            (Value::Null, Kind::Blob) => Self::NullBlob(None),
        }
    }

    fn sql(&self) -> &(dyn ToSql + Sync) {
        match self {
            Self::Int(v) => v,
            Self::Text(v) => v,
            Self::Blob(v) => v,
            Self::NullText(v) => v,
            Self::NullBlob(v) => v,
        }
    }
}

fn kinds(values: Vec<Value>, columns: impl Iterator<Item = Kind>) -> Vec<Param> {
    let kinds = columns.chain(core::iter::repeat(Kind::Int));
    values.into_iter().zip(kinds).map(|(v, k)| Param::of(v, k)).collect()
}

fn refs(params: &[Param]) -> Vec<&(dyn ToSql + Sync)> {
    params.iter().map(Param::sql).collect()
}

fn raw(table: &Table, row: &Row) -> Result<RawRow, tokio_postgres::Error> {
    let mut values = Vec::with_capacity(table.columns.len());
    for (i, c) in table.columns.iter().enumerate() {
        values.push(match c.kind {
            Kind::Int => row.try_get::<_, Option<i64>>(i)?.map_or(Value::Null, Value::Int),
            Kind::Text => row.try_get::<_, Option<String>>(i)?.map_or(Value::Null, Value::Text),
            Kind::Blob => row.try_get::<_, Option<Vec<u8>>>(i)?.map_or(Value::Null, Value::Blob),
        });
    }
    let version: i64 = row.try_get(table.columns.len())?;
    Ok((values, u64::try_from(version).unwrap_or(0)))
}

pub async fn get(
    client: &impl GenericClient,
    sql: &Sql,
    table: &'static Table,
    key: &[Value],
) -> Result<Option<RawRow>, StoreError> {
    let params = kinds(key.to_vec(), table.columns.iter().map(|c| c.kind));
    let row = client.query_opt(sql.get(table), &refs(&params)).await.map_err(|_| StoreError)?;
    row.map(|r| raw(table, &r)).transpose().map_err(|_| StoreError)
}

pub async fn find(client: &impl GenericClient, sql: &Sql, query: &Query) -> Result<Vec<RawRow>, StoreError> {
    let values: Vec<Value> = core::iter::once(query.value.clone()).chain(query.after.clone()).collect();
    let params = kinds(values, core::iter::empty());
    let rows = client.query(sql.find(query).as_str(), &refs(&params)).await.map_err(|_| StoreError)?;
    rows.iter().map(|r| raw(query.table, r)).collect::<Result<_, _>>().map_err(|_| StoreError)
}

pub async fn between(client: &impl GenericClient, sql: &Sql, range: &Between) -> Result<Vec<RawRow>, StoreError> {
    let params = kinds([range.after.store(), range.until.store()].into(), core::iter::empty());
    let rows = client.query(sql.between(range).as_str(), &refs(&params)).await.map_err(|_| StoreError)?;
    rows.iter().map(|r| raw(range.table, r)).collect::<Result<_, _>>().map_err(|_| StoreError)
}

/// Applies writes in the caller's transaction. On an error, the caller rolls back.
pub async fn apply(tx: &Transaction<'_>, sql: &Sql, writes: Writes) -> Result<(), CommitError> {
    for write in writes {
        let table = write.table();
        let text = sql.write(&write);
        let (reads, counted) = match &write {
            Write::Require { .. } => (true, true),
            Write::Insert { .. } | Write::Replace { .. } | Write::Delete { .. } => (false, true),
            Write::DeleteWhere { .. } => (false, false),
        };
        let params = match &write {
            Write::DeleteWhere { .. } => kinds(parameters(write), core::iter::empty()),
            Write::Delete { .. } | Write::Require { .. } => {
                kinds(parameters(write), table.columns.iter().take(table.key).map(|c| c.kind))
            }
            _ => kinds(parameters(write), table.columns.iter().map(|c| c.kind)),
        };
        let params = refs(&params);
        let done = if reads {
            tx.query(text.as_str(), &params).await.map(|rows| rows.len() as u64)
        } else {
            tx.execute(text.as_str(), &params).await
        };
        match done {
            Ok(1) => {}
            Ok(_) if !counted => {}
            Ok(_) => return Err(CommitError::Stale(table.name)),
            Err(e) if e.code() == Some(&SqlState::UNIQUE_VIOLATION) => {
                return Err(CommitError::Duplicate(table.name));
            }
            Err(e)
                if e.code() == Some(&SqlState::T_R_DEADLOCK_DETECTED)
                    || e.code() == Some(&SqlState::T_R_SERIALIZATION_FAILURE) =>
            {
                return Err(CommitError::Stale(table.name));
            }
            Err(_) => return Err(CommitError::Backend),
        }
    }
    Ok(())
}

async fn version(client: &impl GenericClient, sql: &Sql) -> Result<Option<i64>, OpenError> {
    match client.query_opt(sql.version().as_str(), &[]).await {
        Ok(Some(row)) => Ok(Some(row.try_get(0)?)),
        Ok(None) => Ok(None),
        Err(e) if e.code() == Some(&SqlState::UNDEFINED_TABLE) || e.code() == Some(&SqlState::INVALID_SCHEMA_NAME) => {
            Ok(None)
        }
        Err(e) => Err(e.into()),
    }
}

/// Creates the tables, or adds the tables of newer versions and the newer level of each feature that the database has, and
/// adds the tables of `features` that are missing. Never removes a feature. Several servers can run it at once.
pub async fn migrate(client: &mut Client, sql: &Sql, features: &[Feature]) -> Result<(), OpenError> {
    client.execute("SELECT pg_advisory_lock($1)", &[&MIGRATION_LOCK]).await?;
    let result = migrate_locked(client, sql, features).await;
    client.execute("SELECT pg_advisory_unlock($1)", &[&MIGRATION_LOCK]).await?;
    result
}

async fn migrate_locked(client: &mut Client, sql: &Sql, features: &[Feature]) -> Result<(), OpenError> {
    let text = match version(client, sql).await? {
        None => sql.create(features),
        Some(v) if v == i64::from(VERSION) => String::new(),
        Some(v) => sql.upgrade(v).ok_or(OpenError::Version(v))?,
    };
    let tx = client.transaction().await?;
    if !text.is_empty() {
        tx.batch_execute(&text).await?;
    }
    let have = tx.query(sql.features().as_str(), &[]).await?;
    let have: Vec<(String, i64)> = have.iter().map(|r| (r.get(0), r.get(1))).collect();
    let text = sql.migrate_features(&have, features).concat();
    if !text.is_empty() {
        tx.batch_execute(&text).await?;
    }
    tx.commit().await.map_err(OpenError::from)
}

pub async fn prune(client: &impl GenericClient, sql: &Sql, now: UnixTime) -> Result<u64, StoreError> {
    let now = i64::try_from(now.0).map_err(|_| StoreError)?;
    let mut removed = 0;
    for text in sql.prune() {
        removed += client.execute(text.as_str(), &[&now]).await.map_err(|_| StoreError)?;
    }
    Ok(removed)
}

/// Removes account events before `events`, and the addresses of events before `ips`.
pub async fn prune_events(
    client: &impl GenericClient,
    sql: &Sql,
    events: UnixTime,
    ips: UnixTime,
) -> Result<(), StoreError> {
    for (text, time) in sql.prune_events().iter().zip([events, ips]) {
        let time = i64::try_from(time.0).map_err(|_| StoreError)?;
        client.execute(text.as_str(), &[&time]).await.map_err(|_| StoreError)?;
    }
    Ok(())
}

struct Inner {
    sql: Sql,
    clients: Vec<Mutex<Client>>,
    next: AtomicUsize,
}

#[derive(Clone)]
pub struct PostgresStore {
    inner: Arc<Inner>,
}

impl core::fmt::Debug for PostgresStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "PostgresStore({:?})", self.inner.sql)
    }
}

impl PostgresStore {
    /// Takes connected clients: the application chooses TLS. Fails if the tables do not exist.
    pub async fn new(clients: Vec<Client>, schema: &str, prefix: &Prefix) -> Result<Self, OpenError> {
        let sql = sql(schema, prefix)?;
        let first = clients.first().ok_or(OpenError::NoClient)?;
        match version(first, &sql).await? {
            None => return Err(OpenError::SchemaMissing(prefix.as_str().into())),
            Some(v) if v != i64::from(VERSION) => return Err(OpenError::Version(v)),
            Some(_) => {}
        }
        let clients = clients.into_iter().map(Mutex::new).collect();
        Ok(Self { inner: Arc::new(Inner { sql, clients, next: AtomicUsize::new(0) }) })
    }

    pub fn sql(&self) -> &Sql {
        &self.inner.sql
    }

    /// A client, for the application's own transaction with [`apply`].
    pub async fn client(&self) -> Result<MutexGuard<'_, Client>, StoreError> {
        let i = self.inner.next.fetch_add(1, Ordering::Relaxed) % self.inner.clients.len();
        Ok(self.inner.clients.get(i).ok_or(StoreError)?.lock().await)
    }
}

impl Reader for PostgresStore {
    async fn get_raw(&self, table: &'static Table, key: &[Value]) -> Result<Option<RawRow>, StoreError> {
        let client = self.client().await?;
        get(&*client, &self.inner.sql, table, key).await
    }

    async fn find_raw(&self, query: &Query) -> Result<Vec<RawRow>, StoreError> {
        let client = self.client().await?;
        find(&*client, &self.inner.sql, query).await
    }

    async fn between_raw(&self, range: &Between) -> Result<Vec<RawRow>, StoreError> {
        let client = self.client().await?;
        between(&*client, &self.inner.sql, range).await
    }
}

impl Store for PostgresStore {
    async fn commit(&self, writes: Writes) -> Result<(), CommitError> {
        let mut client = self.client().await?;
        let tx = client.transaction().await.map_err(|_| CommitError::Backend)?;
        apply(&tx, &self.inner.sql, writes).await?;
        tx.commit().await.map_err(|_| CommitError::Backend)
    }

    async fn prune(&self, now: UnixTime) -> Result<u64, StoreError> {
        let client = self.client().await?;
        prune(&*client, &self.inner.sql, now).await
    }
}

#[cfg(test)]
mod tests;
