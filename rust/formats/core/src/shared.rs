//! State that every server process shares through the store: single-use marks, call limits and leases.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::net::IpAddr;

use crate::crypto::sha256;
use crate::row::{Field as _, Row as _};
use crate::rows::{Lease, Limit, Used};
use crate::store::Query;
use crate::{Code, CommitError, Draws, Error, Reader, Store, Stored, UnixTime, Write};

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

fn window_hash(key: &str) -> [u8; 32] {
    sha256(format!("day.{key}").as_bytes())
}

/// One counted event for `key`, for `seconds`. [`counted`] sees it until then. Commit it with the change that it counts.
pub fn mark(key: &str, now: UnixTime, seconds: u64, draws: &mut impl Draws) -> Write {
    Write::insert(Limit { hash: window_hash(key), id: draws.bytes("mark"), expires: now.plus(seconds) })
}

/// Room for one more event of `key` in a rolling window of `seconds`, or `None` when `max` events are in it. Commit the write
/// with the change that it counts. The key has `max` places, and each event takes one until it expires: of two events at
/// the same moment that take the same place, one commit fails. So the limit also holds for calls at the same time.
pub async fn place(
    reader: &impl Reader,
    key: &str,
    now: UnixTime,
    seconds: u64,
    max: usize,
) -> Result<Option<Write>, Error> {
    let rows = window(reader, key, max).await?;
    if rows.iter().filter(|r| r.row.expires > now).count() >= max {
        return Ok(None);
    }
    for n in 0..max {
        let mut id = [0; 16];
        id.iter_mut().zip(n.to_be_bytes()).for_each(|(to, from)| *to = from);
        let row = Limit { hash: window_hash(key), id, expires: now.plus(seconds) };
        match rows.iter().find(|r| r.row.id == id) {
            None => return Ok(Some(Write::insert(row))),
            Some(old) if old.row.expires <= now => return Ok(Some(old.replace(row))),
            Some(_) => {}
        }
    }
    Ok(None)
}

async fn window(reader: &impl Reader, key: &str, max: usize) -> Result<Vec<Stored<Limit>>, Error> {
    let query = Query {
        table: Limit::TABLE,
        column: "hash",
        value: window_hash(key).store(),
        descending: false,
        after: None,
        limit: u32::try_from(max.saturating_add(1000)).unwrap_or(u32::MAX),
    };
    Ok(reader.find::<Limit>(query).await?)
}

/// The events of `key` that [`mark`] and [`place`] counted and that have not expired. A rolling window: each event counts for its own
/// time. Expired rows that the worker has not pruned yet are read too, so the read takes up to `max` + 1000 rows.
pub async fn counted(reader: &impl Reader, key: &str, now: UnixTime, max: usize) -> Result<usize, Error> {
    Ok(window(reader, key, max).await?.iter().filter(|r| r.row.expires > now).count())
}

/// The limit key of a client address: an IPv4 address as it is, the /64 prefix of an IPv6 address (one host often has a
/// whole /64), and `-` without an address.
pub fn ip_bucket(ip: Option<&str>) -> String {
    match ip.and_then(|i| i.parse::<IpAddr>().ok()).map(|i| i.to_canonical()) {
        Some(IpAddr::V4(v4)) => v4.to_string(),
        Some(IpAddr::V6(v6)) => {
            let [a, b, c, d, ..] = v6.segments();
            format!("{a:x}:{b:x}:{c:x}:{d:x}::/64")
        }
        None => "-".into(),
    }
}

/// The limit key of an address's lookup key: the local part without a `+tag`, so `jane+1@example.com` counts as
/// `jane@example.com`. For limits only: the account keeps the address as written.
pub fn address_bucket(key: &str) -> String {
    match key.rsplit_once('@') {
        Some((local, domain)) => {
            let base = local.split_once('+').map_or(local, |(b, _)| b);
            let base = if base.is_empty() { local } else { base };
            format!("{base}@{domain}")
        }
        None => key.into(),
    }
}

/// The write that gives the lease `name` back.
pub fn release(name: &str) -> Write {
    Write::delete_where::<Lease>("name", String::from(name).store())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ipv6_counts_by_its_64_prefix_and_ipv4_by_address() {
        assert_eq!(ip_bucket(Some("192.0.2.7")), "192.0.2.7");
        assert_eq!(ip_bucket(Some("::ffff:192.0.2.7")), "192.0.2.7");
        assert_eq!(ip_bucket(Some("2001:db8:1:2:aaaa::1")), "2001:db8:1:2::/64");
        assert_eq!(ip_bucket(Some("2001:db8:1:2:bbbb::9")), ip_bucket(Some("2001:db8:1:2::1")));
        assert_ne!(ip_bucket(Some("2001:db8:1:3::1")), ip_bucket(Some("2001:db8:1:2::1")));
        assert_eq!(ip_bucket(None), "-");
        assert_eq!(ip_bucket(Some("nonsense")), "-");
    }

    #[test]
    fn a_plus_tag_counts_as_the_address() {
        assert_eq!(address_bucket("jane+7@example.com"), "jane@example.com");
        assert_eq!(address_bucket("jane+a+b@example.com"), "jane@example.com");
        assert_eq!(address_bucket("jane@example.com"), "jane@example.com");
        assert_eq!(address_bucket("+tag@example.com"), "+tag@example.com");
        assert_eq!(address_bucket("no-at"), "no-at");
    }
}
