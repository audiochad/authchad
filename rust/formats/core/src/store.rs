use alloc::string::String;
use alloc::vec::Vec;
use core::future::Future;

use crate::row::{Field as _, Row, Table, Value};
use crate::rows::FeatureRow;
use crate::schema::Feature;
use crate::{Error, UnixTime};

/// The database failed, or a stored row does not have the expected shape.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("storage failed")]
pub struct StoreError;

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum CommitError {
    /// A row with this key or unique column exists, in this table.
    #[error("{0} has this row")]
    Duplicate(&'static str),
    /// A row of this table changed or is gone.
    #[error("{0} changed")]
    Stale(&'static str),
    #[error("storage failed")]
    Backend,
}

impl From<StoreError> for CommitError {
    fn from(_: StoreError) -> Self {
        Self::Backend
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Stored<T> {
    pub row: T,
    /// Grows with each change of the row.
    pub version: u64,
}

pub type RawRow = (Vec<Value>, u64);

/// Rows where `column = value`, in key order.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Query {
    pub table: &'static Table,
    pub column: &'static str,
    pub value: Value,
    pub descending: bool,
    /// Start after this key (single-column keys only).
    pub after: Option<Value>,
    pub limit: u32,
}

/// Rows whose time in `column` is after `after` and at most `until`, in the order of that time. All of them: choose a short
/// window. `column` has an index.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Between {
    pub table: &'static Table,
    pub column: &'static str,
    pub after: UnixTime,
    pub until: UnixTime,
}

/// A change that the store applies only if its precondition holds. Plain data: an application can add it to its own
/// transaction.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Write {
    /// No row has this key.
    Insert { table: &'static Table, values: Vec<Value> },
    /// The stored row has this version.
    Replace { table: &'static Table, values: Vec<Value>, expect: u64 },
    /// The stored row has this version.
    Delete { table: &'static Table, key: Vec<Value>, expect: u64 },
    /// The stored row has this version. It does not change.
    Require { table: &'static Table, key: Vec<Value>, expect: u64 },
    /// No precondition.
    DeleteWhere { table: &'static Table, column: &'static str, value: Value, except: Option<Value> },
}

impl Write {
    pub fn insert<T: Row>(row: T) -> Self {
        Self::Insert { table: T::TABLE, values: row.into_values() }
    }

    /// Deletes every row of the table with this value.
    pub fn delete_where<T: Row>(column: &'static str, value: Value) -> Self {
        Self::DeleteWhere { table: T::TABLE, column, value, except: None }
    }

    pub const fn table(&self) -> &'static Table {
        match self {
            Self::Insert { table, .. }
            | Self::Replace { table, .. }
            | Self::Delete { table, .. }
            | Self::Require { table, .. }
            | Self::DeleteWhere { table, .. } => table,
        }
    }
}

impl<T: Row> Stored<T> {
    /// Changes nothing but the version, so that two commits that depend on this row cannot both succeed.
    pub fn touch(&self) -> Write {
        self.replace(self.row.clone())
    }

    pub fn replace(&self, row: T) -> Write {
        Write::Replace { table: T::TABLE, values: row.into_values(), expect: self.version }
    }

    pub fn delete(&self) -> Write {
        Write::Delete { table: T::TABLE, key: self.row.key(), expect: self.version }
    }

    pub fn require(&self) -> Write {
        Write::Require { table: T::TABLE, key: self.row.key(), expect: self.version }
    }
}

pub type Writes = Vec<Write>;

/// What a flow decided. Nothing has happened yet: commit `writes`, then use `out`.
#[derive(Clone, PartialEq, Eq, Debug)]
#[must_use = "a decision has no effect until its writes are committed"]
pub struct Decision<T> {
    pub out: T,
    pub writes: Writes,
}

impl<T> Decision<T> {
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Decision<U> {
        Decision { out: f(self.out), writes: self.writes }
    }

    pub fn and(mut self, writes: impl IntoIterator<Item = Write>) -> Self {
        self.writes.extend(writes);
        self
    }
}

pub trait Reader: Send + Sync {
    fn get_raw(
        &self,
        table: &'static Table,
        key: &[Value],
    ) -> impl Future<Output = Result<Option<RawRow>, StoreError>> + Send;

    fn find_raw(&self, query: &Query) -> impl Future<Output = Result<Vec<RawRow>, StoreError>> + Send;

    fn between_raw(&self, range: &Between) -> impl Future<Output = Result<Vec<RawRow>, StoreError>> + Send;

    fn get<T: Row>(&self, key: &[Value]) -> impl Future<Output = Result<Option<Stored<T>>, StoreError>> + Send {
        async move {
            let row = self.get_raw(T::TABLE, key).await?;
            row.map(|(values, version)| Ok(Stored { row: T::from_values(values)?, version })).transpose()
        }
    }

    fn find<T: Row>(&self, query: Query) -> impl Future<Output = Result<Vec<Stored<T>>, StoreError>> + Send {
        async move {
            let rows = self.find_raw(&query).await?;
            rows.into_iter().map(|(v, version)| Ok(Stored { row: T::from_values(v)?, version })).collect()
        }
    }

    fn find_by<T: Row>(
        &self,
        column: &'static str,
        value: Value,
    ) -> impl Future<Output = Result<Vec<Stored<T>>, StoreError>> + Send {
        self.find(Query { table: T::TABLE, column, value, descending: false, after: None, limit: 1000 })
    }

    fn between<T: Row>(
        &self,
        column: &'static str,
        after: UnixTime,
        until: UnixTime,
    ) -> impl Future<Output = Result<Vec<Stored<T>>, StoreError>> + Send {
        async move {
            let rows = self.between_raw(&Between { table: T::TABLE, column, after, until }).await?;
            rows.into_iter().map(|(v, version)| Ok(Stored { row: T::from_values(v)?, version })).collect()
        }
    }
}

pub trait Store: Reader {
    /// All or nothing, in order.
    fn commit(&self, writes: Writes) -> impl Future<Output = Result<(), CommitError>> + Send;

    /// Removes expired rows, a batch at a time. Returns how many. A session that expired goes with all its tokens. An
    /// expired token whose session has not expired stays: it still renews the session. An expired token whose session is
    /// gone goes too, in a later call if there are many tokens. With nothing to delete, the time of a call MUST NOT grow
    /// with the number of rows: [`crate::sql::Sql::prune`].
    fn prune(&self, now: UnixTime) -> impl Future<Output = Result<u64, StoreError>> + Send;
}

/// The first of `needed` whose tables the database does not have.
pub async fn missing(reader: &impl Reader, needed: &[Feature]) -> Result<Option<Feature>, StoreError> {
    for feature in needed {
        let name = String::from(feature.name()).store();
        if reader.get::<FeatureRow>(&[name]).await?.is_none() {
            return Ok(Some(*feature));
        }
    }
    Ok(None)
}

/// The first of `needed` whose tables the database does not have, or has at an older level.
pub async fn outdated(reader: &impl Reader, needed: &[Feature]) -> Result<Option<Feature>, StoreError> {
    for feature in needed {
        let name = String::from(feature.name()).store();
        if reader.get::<FeatureRow>(&[name]).await?.is_none_or(|f| f.row.level < feature.level()) {
            return Ok(Some(*feature));
        }
    }
    Ok(None)
}

/// Commits a decision and returns its result.
pub async fn settle<S: Store, T>(store: &S, decision: Decision<T>) -> Result<T, Error> {
    store.commit(decision.writes).await?;
    Ok(decision.out)
}
