use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};

use auth_chad_core::{KeyId, UnixTime};

/// The most calls in a minute for each API key of a kind, for [`Auth::with_key_rates`](crate::Auth::with_key_rates). `None` is
/// no limit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct KeyRates {
    /// Keys of a person.
    pub person: Option<u32>,
    pub tenant: Option<u32>,
    pub owner: Option<u32>,
}

impl KeyRates {
    /// The same number for every kind.
    pub const fn all(per_minute: Option<u32>) -> Self {
        Self { person: per_minute, tenant: per_minute, owner: per_minute }
    }
}

impl Default for KeyRates {
    fn default() -> Self {
        Self::all(Some(120))
    }
}

/// The calls of each API key in the current minute, in memory: a row for each call would make the database write for every
/// read. Only keys that work are counted, and each minute starts empty, so the memory is bounded by the keys in use.
#[derive(Default, Debug)]
pub(crate) struct Calls(Mutex<(u64, HashMap<KeyId, u32>)>);

impl Calls {
    /// Counts a call. `false` when the key had `per_minute` calls in this minute.
    pub(crate) fn allow(&self, key: KeyId, now: UnixTime, per_minute: u32) -> bool {
        let mut calls = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        let minute = now.0 / 60;
        // A request that began in the minute before counts in this one. A clock that goes back more starts again.
        if calls.0 != minute && calls.0 != minute + 1 {
            *calls = (minute, HashMap::new());
        }
        let count = calls.1.entry(key).or_default();
        let allowed = *count < per_minute;
        if allowed {
            *count += 1;
        }
        allowed
    }
}

/// The seconds until the next minute, for `Retry-After`.
pub(crate) const fn wait(now: UnixTime) -> u64 {
    60 - now.0 % 60
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_late_request_of_the_minute_before_clears_nothing() {
        let (calls, one, two) = (Calls::default(), KeyId([1; 16]), KeyId([2; 16]));
        let at = |secs: u64| UnixTime(600 + secs);
        assert!(calls.allow(one, at(59), 1) && !calls.allow(one, at(59), 1) && calls.allow(two, at(59), 1));
        assert!(calls.allow(one, at(60), 1), "the next minute");
        assert!(!calls.allow(one, at(59), 1) && !calls.allow(one, at(60), 1), "a late one");
        assert!(calls.allow(one, UnixTime(0), 1), "a clock that went back");
        assert!(!calls.allow(two, at(0), 0));
        assert_eq!((wait(at(0)), wait(at(59))), (60, 1));
    }
}
