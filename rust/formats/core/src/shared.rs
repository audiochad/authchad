//! State that every server process shares through the store: single-use marks, call limits and leases.

use alloc::format;
use alloc::string::String;

use crate::crypto::sha256;
use crate::row::{Field as _, Row as _};
use crate::rows::{Lease, Limit, Used};
use crate::store::Query;
use crate::{Code, CommitError, Draws, Error, Store, UnixTime, Write};

/// A checked value that is good only once. [`Once::first_use`] records its mark and gives the value.
#[must_use = "the value is good only after first_use"]
#[derive(Debug)]
pub struct Once<T> {
    value: T,
    mark: Option<Used>,
    refused: Code,
}

impl<T> Once<T> {
    /// `id` names the use. It is hashed, and kept until `expires`.
    pub fn new(value: T, id: &str, expires: UnixTime, refused: Code) -> Self {
        Self { value, mark: Some(Used { hash: sha256(id.as_bytes()), expires }), refused }
    }

    /// A value without a mark, for example a client that has no keys.
    pub const fn unmarked(value: T) -> Self {
        Self { value, mark: None, refused: Code::Backend }
    }

    /// `refused` when the mark is in the store.
    pub async fn first_use(self, store: &impl Store) -> Result<T, Error> {
        let Some(mark) = self.mark else { return Ok(self.value) };
        match store.commit([Write::insert(mark)].into()).await {
            Ok(()) => Ok(self.value),
            Err(CommitError::Duplicate(_)) => Err(self.refused.into()),
            Err(e) => Err(e.into()),
        }
    }
}

/// Counts a call for `key` in the current minute. `false` when the key had `per_minute` calls in it. Each counted call is
/// one row, so calls at the same time never conflict; they can pass the limit by the number of calls at that moment. A
/// refused call writes nothing, so a key has at most `per_minute` rows, pruned after the minute.
pub async fn allow(
    store: &impl Store,
    draws: &mut impl Draws,
    key: &str,
    now: UnixTime,
    per_minute: u32,
) -> Result<bool, Error> {
    let minute = now.0 / 60;
    let hash = sha256(format!("{minute}.{key}").as_bytes());
    let query = Query {
        table: Limit::TABLE,
        column: "hash",
        value: hash.store(),
        descending: false,
        after: None,
        limit: per_minute,
    };
    if store.find_raw(&query).await?.len() >= usize::try_from(per_minute).unwrap_or(usize::MAX) {
        return Ok(false);
    }
    let row = Limit { hash, id: draws.bytes("limit"), expires: UnixTime((minute + 1) * 60) };
    store.commit([Write::insert(row)].into()).await?;
    Ok(true)
}

/// The write that takes the lease `name` until `expires`, to commit with the work's first change. `None` while another
/// holder has it.
pub async fn lease(store: &impl Store, name: &str, now: UnixTime, expires: UnixTime) -> Result<Option<Write>, Error> {
    let row = Lease { name: name.into(), expires };
    Ok(match store.get::<Lease>(&[row.name.clone().store()]).await? {
        None => Some(Write::insert(row)),
        Some(s) if s.row.expires <= now => Some(s.replace(row)),
        Some(_) => None,
    })
}

/// The write that gives the lease `name` back.
pub fn release(name: &str) -> Write {
    Write::delete_where::<Lease>("name", String::from(name).store())
}
