//! When to fetch the keys of a provider. The decision is here; the application fetches.

use auth_chad_core::UnixTime;
use auth_chad_jose::Unverified;

use crate::KeySet;

/// Keys that are older are fetched again before they are used.
pub const FRESH_SECS: u64 = 60 * 60;
/// The shortest time between two fetches, also after one that failed and for a key ID that nobody knows. So strange
/// tokens cannot make the server fetch without limit.
pub const RETRY_SECS: u64 = 60;
/// How long old keys still work while every fetch fails. After that, a provider that cannot be reached signs nobody in.
pub const STALE_SECS: u64 = 24 * 60 * 60;

/// The keys of one provider.
#[derive(Clone, Debug, Default)]
pub struct KeyCache {
    keys: Option<(KeySet, UnixTime)>,
    tried: Option<UnixTime>,
}

impl KeyCache {
    /// The keys, while they are not too old.
    pub fn usable(&self, now: UnixTime) -> Option<&KeySet> {
        self.keys.as_ref().filter(|(_, at)| at.age(now) < STALE_SECS).map(|(keys, _)| keys)
    }

    /// Are the keys fresh, with the one that signed `token`? A request that needs no fetch does not wait for one. A token that cannot be read needs none.
    pub fn knows(&self, now: UnixTime, token: &str) -> bool {
        let Ok(jws) = Unverified::parse(token) else { return true };
        let header = jws.header();
        self.keys.as_ref().is_some_and(|(keys, at)| {
            at.age(now) < FRESH_SECS && keys.find(header.kid.as_deref(), &header.alg).is_some()
        })
    }

    /// Must the application fetch before it checks `token`? Yes for old keys and for a key ID that is not there, but at
    /// most once in [`RETRY_SECS`].
    pub fn must_fetch(&self, now: UnixTime, token: &str) -> bool {
        !self.knows(now, token) && self.tried.is_none_or(|at| at.age(now) >= RETRY_SECS)
    }

    /// Records a fetch that starts. Nobody else fetches for [`RETRY_SECS`].
    pub const fn started(&mut self, now: UnixTime) {
        self.tried = Some(now);
    }

    /// Records the answer. A fetch that failed, or an empty set, keeps the old keys.
    pub fn fetched(&mut self, now: UnixTime, keys: Option<KeySet>) {
        if let Some(keys) = keys.filter(|k| !k.keys.is_empty()) {
            self.keys = Some((keys, now));
        }
    }
}

#[cfg(test)]
mod tests {
    use alloc::string::String;

    use auth_chad_jose::{Header, sign};
    use auth_chad_keys::SigningKey;

    use super::*;

    fn set(seed: u8, kid: &str) -> (KeySet, String) {
        let key = SigningKey::es256(&[seed; 32]).unwrap();
        let token = sign(&key, &Header::new(&key, "JWT").with_kid(kid), &1).unwrap();
        (KeySet { keys: [key.public().jwk().named(kid)].into() }, token)
    }

    #[test]
    fn an_unknown_key_fetches_once_in_a_minute() {
        let ((one, token), (two, next)) = (set(1, "1"), set(2, "2"));
        let mut cache = KeyCache::default();
        let now = UnixTime(1_000_000);
        assert!(cache.must_fetch(now, &token) && !cache.must_fetch(now, "x.y.z"), "a token that cannot be read");
        cache.started(now);
        assert!(!cache.must_fetch(now, &token), "one fetch at a time");
        cache.fetched(now, Some(one));
        assert!(!cache.must_fetch(now.plus(RETRY_SECS), &token));
        assert!(!cache.must_fetch(now.plus(RETRY_SECS - 1), &next) && cache.must_fetch(now.plus(RETRY_SECS), &next));
        let later = now.plus(RETRY_SECS);
        cache.started(later);
        cache.fetched(later, None);
        assert!(!cache.must_fetch(later.plus(RETRY_SECS - 1), &next), "also after a fetch that failed");
        assert!(cache.usable(later).is_some(), "the old keys stay");
        cache.fetched(later, Some(two));
        assert!(!cache.must_fetch(later.plus(RETRY_SECS), &next) && cache.must_fetch(later.plus(RETRY_SECS), &token));
    }

    #[test]
    fn old_keys_are_fetched_again_and_end_after_a_day() {
        let (one, token) = set(1, "1");
        let mut cache = KeyCache::default();
        let now = UnixTime(1_000_000);
        cache.started(now);
        cache.fetched(now, Some(one));
        assert!(!cache.must_fetch(now.plus(FRESH_SECS - 1), &token) && cache.must_fetch(now.plus(FRESH_SECS), &token));
        cache.fetched(now.plus(FRESH_SECS), Some(KeySet::default()));
        assert!(cache.usable(now.plus(STALE_SECS - 1)).is_some() && cache.usable(now.plus(STALE_SECS)).is_none());
    }
}
