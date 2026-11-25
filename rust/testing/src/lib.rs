//! Test support. Nothing here is for production.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::unused_async, clippy::unused_async_trait_impl)]

pub mod conformance;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use auth_chad_core::row::Table;
use auth_chad_core::rows::TABLES;
use auth_chad_core::store::{Query, RawRow};
use auth_chad_core::{
    Clock, CommitError, Config, Ctx, Draws, Keys, Reader, Replay, Store, StoreError, Tenant, UnixTime, Value, Write,
    Writes,
};

pub use auth_chad_webauthn::testing::SoftAuthenticator;

pub const NOW: UnixTime = UnixTime(1_800_000_000);
pub const ISSUER: &str = "https://api.example.com";
pub const ORIGIN: &str = "https://login.example.com";
pub const RP_ID: &str = "login.example.com";

type Rows = BTreeMap<Vec<Value>, RawRow>;

#[derive(Clone, Default, Debug)]
pub struct MemStore {
    tables: Arc<Mutex<HashMap<&'static str, Rows>>>,
}

impl MemStore {
    pub fn count(&self, table: &str) -> usize {
        self.tables.lock().unwrap().get(table).map_or(0, BTreeMap::len)
    }
}

fn apply(tables: &mut HashMap<&'static str, Rows>, write: Write) -> Result<(), CommitError> {
    let table = write.table();
    let (duplicate, stale) = (CommitError::Duplicate(table.name), CommitError::Stale(table.name));
    let rows = tables.entry(table.name).or_default();
    let clash = |rows: &Rows, values: &[Value], own: Option<&[Value]>| {
        table.indexes.iter().filter(|i| i.unique).filter_map(|i| table.position(i.column)).any(|at| {
            let new = &values[at];
            *new != Value::Null && rows.iter().any(|(k, (v, _))| v[at] == *new && Some(k.as_slice()) != own)
        })
    };
    match write {
        Write::Insert { values, .. } => {
            let key = values[..table.key].to_vec();
            if rows.contains_key(&key) || clash(rows, &values, None) {
                return Err(duplicate);
            }
            rows.insert(key, (values, 1));
        }
        Write::Replace { values, expect, .. } => {
            let key = values[..table.key].to_vec();
            if rows.get(&key).is_none_or(|(_, v)| *v != expect) {
                return Err(stale);
            }
            if clash(rows, &values, Some(&key)) {
                return Err(duplicate);
            }
            rows.insert(key, (values, expect + 1));
        }
        Write::Delete { key, expect, .. } => {
            if rows.get(&key).is_none_or(|(_, v)| *v != expect) {
                return Err(stale);
            }
            rows.remove(&key);
        }
        Write::Require { key, expect, .. } => {
            if rows.get(&key).is_none_or(|(_, v)| *v != expect) {
                return Err(stale);
            }
        }
        Write::DeleteWhere { column, value, except, .. } => {
            let at = table.position(column).unwrap();
            rows.retain(|k, (v, _)| v[at] != value || except.as_ref().is_some_and(|e| k[0] == *e));
        }
    }
    Ok(())
}

/// Columns that the application added have their default, here `NULL`.
fn padded(table: &Table, (mut values, version): RawRow) -> RawRow {
    values.resize(table.columns.len().max(values.len()), Value::Null);
    values.truncate(table.columns.len());
    (values, version)
}

impl Reader for MemStore {
    async fn get_raw(&self, table: &'static Table, key: &[Value]) -> Result<Option<RawRow>, StoreError> {
        let found = self.tables.lock().unwrap().get(table.name).and_then(|rows| rows.get(key).cloned());
        Ok(found.map(|r| padded(table, r)))
    }

    async fn find_raw(&self, q: &Query) -> Result<Vec<RawRow>, StoreError> {
        let tables = self.tables.lock().unwrap();
        let Some(rows) = tables.get(q.table.name) else { return Ok(Vec::new()) };
        let at = q.table.position(q.column).ok_or(StoreError)?;
        let after = |k: &[Value]| q.after.as_ref().is_none_or(|a| if q.descending { k[0] < *a } else { k[0] > *a });
        let mut found: Vec<RawRow> = rows
            .iter()
            .filter(|(k, (v, _))| v[at] == q.value && after(k))
            .map(|(_, r)| padded(q.table, r.clone()))
            .collect();
        if q.descending {
            found.reverse();
        }
        found.truncate(q.limit as usize);
        Ok(found)
    }
}

impl Store for MemStore {
    async fn commit(&self, writes: Writes) -> Result<(), CommitError> {
        let mut tables = self.tables.lock().unwrap();
        let mut next = tables.clone();
        for write in writes {
            apply(&mut next, write)?;
        }
        *tables = next;
        Ok(())
    }

    async fn prune(&self, now: UnixTime) -> Result<u64, StoreError> {
        let mut tables = self.tables.lock().unwrap();
        let mut removed = 0;
        for table in TABLES {
            let (Some(at), Some(rows)) = (table.position("expires"), tables.get_mut(table.name)) else { continue };
            let before = rows.len();
            rows.retain(|_, (v, _)| !matches!(v[at], Value::Int(e) if e <= i64::try_from(now.0).unwrap()));
            removed += (before - rows.len()) as u64;
        }
        Ok(removed)
    }
}

#[derive(Clone, Debug)]
pub struct FakeClock(Arc<AtomicU64>);

impl Default for FakeClock {
    fn default() -> Self {
        Self(Arc::new(AtomicU64::new(NOW.0)))
    }
}

impl FakeClock {
    pub fn advance(&self, secs: u64) {
        self.0.fetch_add(secs, Ordering::Relaxed);
    }
}

impl Clock for FakeClock {
    fn now(&self) -> UnixTime {
        UnixTime(self.0.load(Ordering::Relaxed))
    }
}

/// Different bytes for each draw, the same in each run.
#[derive(Clone, Default, Debug)]
pub struct SeqDraws(Arc<AtomicU64>);

impl Draws for SeqDraws {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        let n = self.0.fetch_add(1, Ordering::Relaxed) + 1;
        for (i, chunk) in out.chunks_mut(8).enumerate() {
            let mixed = (n ^ (i as u64) << 48).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            chunk.copy_from_slice(&mixed.to_be_bytes()[..chunk.len()]);
        }
    }
}

#[derive(Default, Debug)]
pub struct MemReplay(Mutex<HashMap<String, UnixTime>>);

impl Replay for MemReplay {
    fn first_use(&self, id: &str, now: UnixTime, until: UnixTime) -> bool {
        let mut seen = self.0.lock().unwrap();
        let fresh = seen.get(id).is_none_or(|u| *u <= now);
        if fresh {
            seen.insert(id.into(), until);
        }
        fresh
    }
}

/// One realm in memory.
#[derive(Debug)]
pub struct World {
    pub store: MemStore,
    pub clock: FakeClock,
    pub draws: SeqDraws,
    pub replay: MemReplay,
    ticks: AtomicU64,
    pub config: Config,
    pub keys: Keys,
}

impl Default for World {
    fn default() -> Self {
        Self {
            store: MemStore::default(),
            clock: FakeClock::default(),
            draws: SeqDraws::default(),
            replay: MemReplay::default(),
            ticks: AtomicU64::new(0),
            config: Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap(),
            keys: Keys::new(&[7; 32], "test/v1").unwrap(),
        }
    }
}

impl World {
    pub fn ctx(&self) -> Ctx<'_> {
        self.ctx_in(Tenant::ROOT)
    }

    pub fn ctx_in(&self, tenant: Tenant) -> Ctx<'_> {
        let millis = u16::try_from(self.ticks.fetch_add(1, Ordering::Relaxed) % 1000).unwrap();
        Ctx {
            now: self.clock.now(),
            millis,
            tenant,
            config: &self.config,
            keys: &self.keys,
            ip: Some("203.0.113.7"),
            device: None,
        }
    }

    pub fn draws(&self) -> SeqDraws {
        self.draws.clone()
    }

    pub fn passkey(seed: u8) -> SoftAuthenticator {
        SoftAuthenticator::new(seed, RP_ID, ORIGIN).unwrap()
    }
}

/// Runs a future that never waits for anything outside.
pub fn block_on<T>(future: impl Future<Output = T>) -> T {
    let mut future = std::pin::pin!(future);
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    loop {
        if let std::task::Poll::Ready(v) = future.as_mut().poll(&mut cx) {
            return v;
        }
        std::thread::yield_now();
    }
}

#[cfg(test)]
mod tests {
    crate::conformance!(async { super::MemStore::default() });
}
