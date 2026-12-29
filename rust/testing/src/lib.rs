//! Test support. Nothing here is for production.
#![allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::unused_async, clippy::unused_async_trait_impl)]

pub mod conformance;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use auth_chad_core::row::Table;
use auth_chad_core::rows::CORE;
use auth_chad_core::store::{Between, Query, RawRow};
use auth_chad_core::{
    Clock, CommitError, Config, Ctx, Draws, Keys, Reader, Store, StoreError, Tenant, UnixTime, Value, Write, Writes,
};

pub use auth_chad_webauthn::testing::SoftAuthenticator;

pub const NOW: UnixTime = UnixTime(1_800_000_000);
pub const ISSUER: &str = "https://api.example.com";
pub const ORIGIN: &str = "https://login.example.com";
pub const RP_ID: &str = "login.example.com";

type Rows = BTreeMap<Vec<Value>, RawRow>;

/// Every table, with every feature.
#[derive(Clone, Debug)]
pub struct MemStore {
    tables: Arc<Mutex<HashMap<&'static str, Rows>>>,
    races: Arc<Mutex<Vec<Write>>>,
}

impl Default for MemStore {
    fn default() -> Self {
        let store = Self::without_features();
        let mut tables = store.tables.lock().unwrap();
        for f in auth_chad_core::schema::Feature::ALL {
            let row = auth_chad_core::rows::FeatureRow { name: f.name().into(), level: f.level() };
            apply(&mut tables, Write::insert(row)).unwrap();
        }
        drop(tables);
        store
    }
}

impl MemStore {
    /// A database that has no optional feature.
    pub fn without_features() -> Self {
        Self { tables: Arc::default(), races: Arc::default() }
    }

    /// Another request makes this write just before the next commit that changes the same table. Each commit meets one
    /// race, in the order of the calls.
    pub fn race(&self, write: Write) {
        self.races.lock().unwrap().push(write);
    }

    pub fn count(&self, table: &str) -> usize {
        self.tables.lock().unwrap().get(table).map_or(0, BTreeMap::len)
    }
}

fn apply(tables: &mut HashMap<&'static str, Rows>, write: Write) -> Result<(), CommitError> {
    let table = write.table();
    let (duplicate, stale) = (CommitError::Duplicate(table.name), CommitError::Stale(table.name));
    let rows = tables.entry(table.name).or_default();
    let clash = |rows: &Rows, values: &[Value], own: Option<&[Value]>| {
        table.indexes.iter().filter(|i| i.unique).filter_map(|i| table.position(i.columns.first()?)).any(|at| {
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

    async fn between_raw(&self, b: &Between) -> Result<Vec<RawRow>, StoreError> {
        let tables = self.tables.lock().unwrap();
        let Some(rows) = tables.get(b.table.name) else { return Ok(Vec::new()) };
        let at = b.table.position(b.column).ok_or(StoreError)?;
        let time = |v: &[Value]| if let Value::Int(n) = v[at] { u64::try_from(n).unwrap() } else { 0 };
        let within = |v: &[Value]| (b.after.0 + 1..=b.until.0).contains(&time(v));
        let mut found: Vec<RawRow> =
            rows.values().filter(|(v, _)| within(v)).map(|r| padded(b.table, r.clone())).collect();
        found.sort_by_key(|(v, _)| time(v));
        Ok(found)
    }
}

impl Store for MemStore {
    async fn commit(&self, writes: Writes) -> Result<(), CommitError> {
        let mut tables = self.tables.lock().unwrap();
        let mut races = self.races.lock().unwrap();
        if let Some(at) = races.iter().position(|r| writes.iter().any(|w| w.table().name == r.table().name)) {
            apply(&mut tables, races.remove(at)).unwrap();
        }
        drop(races);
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
        let mut ended = Vec::new();
        for table in CORE {
            let Some(at) = table.position("expires") else { continue };
            let over = |v: &[Value]| matches!(v[at], Value::Int(e) if e <= i64::try_from(now.0).unwrap());
            // `sessions` comes before `tokens`, so the ones that are left live.
            let renews = table.position("session").map(|at| (at, tables.get("sessions").cloned().unwrap_or_default()));
            let kept = |v: &[Value]| renews.as_ref().is_some_and(|(at, s)| s.contains_key(&v[*at..=*at]));
            let Some(rows) = tables.get_mut(table.name) else { continue };
            if table.name == "sessions" {
                ended.extend(rows.iter().filter(|(_, (v, _))| over(v)).map(|(k, _)| k[0].clone()));
            }
            let with_ended = |v: &[Value]| renews.as_ref().is_some_and(|(at, _)| ended.contains(&v[*at]));
            let before = rows.len();
            rows.retain(|_, (v, _)| !with_ended(v) && (!over(v) || kept(v)));
            removed += (before - rows.len()) as u64;
        }
        Ok(removed)
    }
}

/// The seconds stand still until [`FakeClock::advance`]. The milliseconds count the readings in the second, so what a test
/// does later also sorts later.
#[derive(Clone, Debug)]
pub struct FakeClock {
    secs: Arc<AtomicU64>,
    readings: Arc<AtomicU64>,
}

impl Default for FakeClock {
    fn default() -> Self {
        Self { secs: Arc::new(AtomicU64::new(NOW.0)), readings: Arc::default() }
    }
}

impl FakeClock {
    pub fn advance(&self, secs: u64) {
        self.secs.fetch_add(secs, Ordering::Relaxed);
        if secs > 0 {
            self.readings.store(0, Ordering::Relaxed);
        }
    }
}

impl Clock for FakeClock {
    fn now(&self) -> UnixTime {
        UnixTime(self.secs.load(Ordering::Relaxed))
    }

    fn now_millis(&self) -> (UnixTime, u16) {
        let reading = self.readings.fetch_add(1, Ordering::Relaxed).min(999);
        (self.now(), u16::try_from(reading).unwrap())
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

/// The default policy without the recovery key at signup, so that a test makes one only when it tests it.
fn lax() -> auth_chad_core::policy::Policy {
    auth_chad_core::policy::Policy { recovery_key_required: false, ..auth_chad_core::policy::Policy::default() }
}

/// One realm in memory.
#[derive(Debug)]
pub struct World {
    pub store: MemStore,
    pub clock: FakeClock,
    pub draws: SeqDraws,
    pub config: Config,
    pub keys: Keys,
}

impl Default for World {
    fn default() -> Self {
        Self {
            store: MemStore::default(),
            clock: FakeClock::default(),
            draws: SeqDraws::default(),
            config: Config::new("test/v1", ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap().with_policy(lax()),
            keys: Keys::new(&[7; 32], "test/v1").unwrap(),
        }
    }
}

impl World {
    pub fn ctx(&self) -> Ctx<'_> {
        self.ctx_in(Tenant::ROOT)
    }

    pub fn ctx_in(&self, tenant: Tenant) -> Ctx<'_> {
        let (now, millis) = self.clock.now_millis();
        Ctx { now, millis, tenant, config: &self.config, keys: &self.keys, ip: Some("203.0.113.7"), device: None }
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
