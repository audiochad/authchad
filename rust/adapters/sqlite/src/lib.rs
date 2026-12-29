//! SQLite storage. [`SqliteStore`] owns its connections. An application with its own connections and transactions calls
//! [`get`], [`find`] and [`apply`] with them instead.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use auth_chad_core::row::{Field as _, Kind, Table};
use auth_chad_core::schema::{Dialect, Feature, VERSION};
use auth_chad_core::sql::{Sql, parameters};
use auth_chad_core::store::{Between, Query, RawRow};
use auth_chad_core::{CommitError, Prefix, Reader, Store, StoreError, UnixTime, Value, Write, Writes};
use rusqlite::types::{ToSqlOutput, ValueRef};
use rusqlite::{Connection, ErrorCode, OpenFlags, OptionalExtension, ToSql, Transaction, TransactionBehavior};

pub use rusqlite;

#[derive(Debug, thiserror::Error)]
pub enum OpenError {
    #[error("sqlite: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Opening never creates tables: a wrong prefix must not start an empty user database.
    #[error("no auth tables with the prefix {0:?}: run the migration first, or correct the prefix")]
    SchemaMissing(String),
    #[error("the database has schema version {0}, and this program knows {VERSION}")]
    Version(i64),
}

pub fn sql(prefix: &Prefix) -> Sql {
    Sql::new(Dialect::Sqlite, "", prefix)
}

struct Param<'a>(&'a Value);

impl ToSql for Param<'_> {
    fn to_sql(&self) -> rusqlite::Result<ToSqlOutput<'_>> {
        Ok(ToSqlOutput::Borrowed(match self.0 {
            Value::Null => ValueRef::Null,
            Value::Int(n) => ValueRef::Integer(*n),
            Value::Text(t) => ValueRef::Text(t.as_bytes()),
            Value::Blob(b) => ValueRef::Blob(b),
        }))
    }
}

fn params(values: &[Value]) -> impl rusqlite::Params + '_ {
    rusqlite::params_from_iter(values.iter().map(Param))
}

fn raw(table: &Table, row: &rusqlite::Row<'_>) -> rusqlite::Result<RawRow> {
    let mut values = Vec::with_capacity(table.columns.len());
    for (i, c) in table.columns.iter().enumerate() {
        values.push(match row.get_ref(i)? {
            ValueRef::Null => Value::Null,
            ValueRef::Integer(n) if c.kind == Kind::Int => Value::Int(n),
            ValueRef::Text(t) if c.kind == Kind::Text => {
                Value::Text(core::str::from_utf8(t).map_err(|e| rusqlite::Error::Utf8Error(i, e))?.to_owned())
            }
            ValueRef::Blob(b) if c.kind == Kind::Blob => Value::Blob(b.to_vec()),
            other => return Err(rusqlite::Error::InvalidColumnType(i, c.name.into(), other.data_type())),
        });
    }
    let version: i64 = row.get(table.columns.len())?;
    Ok((values, u64::try_from(version).unwrap_or(0)))
}

pub fn get(conn: &Connection, sql: &Sql, table: &'static Table, key: &[Value]) -> Result<Option<RawRow>, StoreError> {
    let mut stmt = conn.prepare_cached(sql.get(table)).map_err(|_| StoreError)?;
    stmt.query_row(params(key), |r| raw(table, r)).optional().map_err(|_| StoreError)
}

pub fn find(conn: &Connection, sql: &Sql, query: &Query) -> Result<Vec<RawRow>, StoreError> {
    let mut stmt = conn.prepare_cached(&sql.find(query)).map_err(|_| StoreError)?;
    let values: Vec<Value> = core::iter::once(query.value.clone()).chain(query.after.clone()).collect();
    let rows = stmt.query_map(params(&values), |r| raw(query.table, r)).map_err(|_| StoreError)?;
    rows.collect::<rusqlite::Result<_>>().map_err(|_| StoreError)
}

pub fn between(conn: &Connection, sql: &Sql, range: &Between) -> Result<Vec<RawRow>, StoreError> {
    let mut stmt = conn.prepare_cached(&sql.between(range)).map_err(|_| StoreError)?;
    let times = [range.after.store(), range.until.store()];
    let rows = stmt.query_map(params(&times), |r| raw(range.table, r)).map_err(|_| StoreError)?;
    rows.collect::<rusqlite::Result<_>>().map_err(|_| StoreError)
}

/// Applies writes in the caller's transaction. On an error, the caller rolls back.
pub fn apply(tx: &Transaction<'_>, sql: &Sql, writes: Writes) -> Result<(), CommitError> {
    for write in writes {
        let table = write.table().name;
        let text = sql.write(&write);
        let (reads, counted) = match &write {
            Write::Require { .. } => (true, true),
            Write::Insert { .. } | Write::Replace { .. } | Write::Delete { .. } => (false, true),
            Write::DeleteWhere { .. } => (false, false),
        };
        let values = parameters(write);
        let mut stmt = tx.prepare_cached(&text).map_err(|_| CommitError::Backend)?;
        let done = if reads { stmt.exists(params(&values)).map(usize::from) } else { stmt.execute(params(&values)) };
        match done {
            Ok(1) => {}
            Ok(_) if !counted => {}
            Ok(_) => return Err(CommitError::Stale(table)),
            Err(e) if e.sqlite_error_code() == Some(ErrorCode::ConstraintViolation) => {
                return Err(CommitError::Duplicate(table));
            }
            Err(_) => return Err(CommitError::Backend),
        }
    }
    Ok(())
}

/// Creates the tables, or adds the tables of newer versions and the newer level of each feature that the database has, and
/// adds the tables of `features` that are missing. Never removes a feature.
pub fn migrate(tx: &Transaction<'_>, sql: &Sql, features: &[Feature]) -> Result<(), OpenError> {
    match version(tx, sql)? {
        None => return Ok(tx.execute_batch(&sql.create(features))?),
        Some(v) if v == i64::from(VERSION) => {}
        Some(v) => tx.execute_batch(&sql.upgrade(v).ok_or(OpenError::Version(v))?)?,
    }
    let have: Vec<(String, i64)> =
        tx.prepare(&sql.features())?.query_map([], |r| Ok((r.get(0)?, r.get(1)?)))?.collect::<Result<_, _>>()?;
    for step in sql.migrate_features(&have, features) {
        tx.execute_batch(&step)?;
    }
    Ok(())
}

/// The counts of [`Sql::classical_steps`]: rows without post-quantum protection yet. Refuses a database of another
/// schema version.
pub fn classical(conn: &Connection, sql: &Sql) -> Result<Vec<(&'static str, u64)>, OpenError> {
    match version(conn, sql)? {
        None => return Err(OpenError::SchemaMissing(sql.prefix().as_str().into())),
        Some(v) if v != i64::from(VERSION) => return Err(OpenError::Version(v)),
        Some(_) => {}
    }
    let mut out = Vec::new();
    for step in sql.classical_steps() {
        let n: i64 = conn.query_row(&step.count, [], |r| r.get(0))?;
        out.push((step.name, u64::try_from(n).unwrap_or(0)));
    }
    Ok(out)
}

fn version(conn: &Connection, sql: &Sql) -> Result<Option<i64>, OpenError> {
    let name = sql.prefix().name("meta");
    let exists: bool =
        conn.prepare("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?1")?.exists([&name])?;
    if exists { Ok(Some(conn.query_row(&sql.version(), [], |r| r.get(0))?)) } else { Ok(None) }
}

pub fn prune(conn: &Connection, sql: &Sql, now: UnixTime) -> Result<u64, StoreError> {
    let now = i64::try_from(now.0).map_err(|_| StoreError)?;
    let mut removed = 0;
    for text in sql.prune() {
        removed += conn.execute(text, [now]).map_err(|_| StoreError)? as u64;
    }
    Ok(removed)
}

/// Removes account events before `events`, and the addresses of events before `ips`.
pub fn prune_events(conn: &Connection, sql: &Sql, events: UnixTime, ips: UnixTime) -> Result<(), StoreError> {
    for (text, time) in sql.prune_events().iter().zip([events, ips]) {
        let time = i64::try_from(time.0).map_err(|_| StoreError)?;
        conn.execute(text, [time]).map_err(|_| StoreError)?;
    }
    Ok(())
}

struct Inner {
    sql: Sql,
    writer: Mutex<Connection>,
    readers: Vec<Mutex<Connection>>,
    next: AtomicUsize,
}

#[derive(Clone)]
pub struct SqliteStore {
    inner: Arc<Inner>,
}

impl core::fmt::Debug for SqliteStore {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "SqliteStore({:?})", self.inner.sql)
    }
}

fn configure(conn: &Connection, wal: bool) -> rusqlite::Result<()> {
    if wal {
        conn.pragma_update(None, "journal_mode", "WAL")?;
    }
    conn.pragma_update(None, "synchronous", "FULL")?;
    conn.pragma_update(None, "foreign_keys", "ON")?;
    conn.set_prepared_statement_cache_capacity(64);
    conn.busy_timeout(std::time::Duration::from_secs(5))
}

impl SqliteStore {
    /// Opens a database that has the tables.
    pub fn open(path: &Path, prefix: &Prefix, readers: usize) -> Result<Self, OpenError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Self::build(|| Connection::open_with_flags(path, flags), prefix, readers, true, None)
    }

    /// Creates the file and the tables, if they do not exist, with the tables of `features`. A deployment runs it as an
    /// explicit step.
    pub fn create(path: &Path, prefix: &Prefix, readers: usize, features: &[Feature]) -> Result<Self, OpenError> {
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Self::build(|| Connection::open_with_flags(path, flags), prefix, readers, true, Some(features))
    }

    /// For tests, with every feature.
    pub fn in_memory(prefix: &Prefix) -> Result<Self, OpenError> {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let uri = format!("file:auth-chad-{}?mode=memory&cache=shared", NEXT.fetch_add(1, Ordering::Relaxed));
        let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_URI
            | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        Self::build(|| Connection::open_with_flags(&uri, flags), prefix, 1, false, Some(&Feature::ALL))
    }

    fn build(
        open: impl Fn() -> rusqlite::Result<Connection>,
        prefix: &Prefix,
        readers: usize,
        wal: bool,
        create: Option<&[Feature]>,
    ) -> Result<Self, OpenError> {
        let sql = sql(prefix);
        let mut writer = open()?;
        configure(&writer, wal)?;
        if let Some(features) = create {
            let tx = writer.transaction_with_behavior(TransactionBehavior::Immediate)?;
            migrate(&tx, &sql, features)?;
            tx.commit()?;
        }
        match version(&writer, &sql)? {
            None => return Err(OpenError::SchemaMissing(prefix.as_str().into())),
            Some(v) if v != i64::from(VERSION) => return Err(OpenError::Version(v)),
            Some(_) => {}
        }
        let mut pool = Vec::with_capacity(readers.max(1));
        for _ in 0..readers.max(1) {
            let conn = open()?;
            configure(&conn, false)?;
            pool.push(Mutex::new(conn));
        }
        let inner = Inner { sql, writer: Mutex::new(writer), readers: pool, next: AtomicUsize::new(0) };
        Ok(Self { inner: Arc::new(inner) })
    }

    async fn read<T: Send + 'static>(
        &self,
        f: impl FnOnce(&Connection, &Sql) -> Result<T, StoreError> + Send + 'static,
    ) -> Result<T, StoreError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let i = inner.next.fetch_add(1, Ordering::Relaxed) % inner.readers.len();
            let conn = inner.readers.get(i).ok_or(StoreError)?.lock().map_err(|_| StoreError)?;
            f(&conn, &inner.sql)
        })
        .await
        .map_err(|_| StoreError)?
    }

    /// Commits writes and the application's own changes in one transaction.
    pub async fn commit_with<T: Send + 'static>(
        &self,
        writes: Writes,
        app: impl FnOnce(&Transaction<'_>) -> Result<T, CommitError> + Send + 'static,
    ) -> Result<T, CommitError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let mut conn = inner.writer.lock().map_err(|_| CommitError::Backend)?;
            let tx =
                conn.transaction_with_behavior(TransactionBehavior::Immediate).map_err(|_| CommitError::Backend)?;
            apply(&tx, &inner.sql, writes)?;
            let out = app(&tx)?;
            tx.commit().map_err(|_| CommitError::Backend)?;
            Ok(out)
        })
        .await
        .map_err(|_| CommitError::Backend)?
    }
}

impl Reader for SqliteStore {
    async fn get_raw(&self, table: &'static Table, key: &[Value]) -> Result<Option<RawRow>, StoreError> {
        let key = key.to_vec();
        self.read(move |conn, sql| get(conn, sql, table, &key)).await
    }

    async fn find_raw(&self, query: &Query) -> Result<Vec<RawRow>, StoreError> {
        let query = query.clone();
        self.read(move |conn, sql| find(conn, sql, &query)).await
    }

    async fn between_raw(&self, range: &Between) -> Result<Vec<RawRow>, StoreError> {
        let range = *range;
        self.read(move |conn, sql| between(conn, sql, &range)).await
    }
}

impl Store for SqliteStore {
    async fn commit(&self, writes: Writes) -> Result<(), CommitError> {
        self.commit_with(writes, |_| Ok(())).await
    }

    async fn prune(&self, now: UnixTime) -> Result<u64, StoreError> {
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || {
            let conn = inner.writer.lock().map_err(|_| StoreError)?;
            prune(&conn, &inner.sql, now)
        })
        .await
        .map_err(|_| StoreError)?
    }
}

#[cfg(test)]
mod tests;
