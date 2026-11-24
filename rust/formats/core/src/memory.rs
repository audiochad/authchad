use std::boxed::Box;
use std::collections::HashMap;
use std::sync::Mutex;

use crate::{Replay, UnixTime};

const PRUNE_AT: usize = 4096;

/// For one server. Several servers need a shared one.
#[derive(Default, Debug)]
pub struct MemoryReplay {
    seen: Mutex<HashMap<Box<str>, UnixTime>>,
}

impl Replay for MemoryReplay {
    fn first_use(&self, id: &str, now: UnixTime, until: UnixTime) -> bool {
        let Ok(mut seen) = self.seen.lock() else { return false };
        if seen.len() >= PRUNE_AT {
            seen.retain(|_, u| *u > now);
        }
        let fresh = seen.get(id).is_none_or(|u| *u <= now);
        if fresh {
            seen.insert(id.into(), until);
        }
        fresh
    }
}

/// Calls per minute and key, in memory.
#[derive(Debug)]
pub struct Limiter {
    per_minute: u32,
    windows: Mutex<HashMap<Box<str>, (u64, u32)>>,
}

impl Limiter {
    pub fn new(per_minute: u32) -> Self {
        Self { per_minute, windows: Mutex::default() }
    }

    pub fn allow(&self, key: &str, now: UnixTime) -> bool {
        let Ok(mut windows) = self.windows.lock() else { return false };
        let minute = now.0 / 60;
        if windows.len() >= PRUNE_AT {
            windows.retain(|_, (m, _)| *m == minute);
        }
        let entry = windows.entry(key.into()).or_insert((minute, 0));
        if entry.0 != minute {
            *entry = (minute, 0);
        }
        entry.1 = entry.1.saturating_add(1);
        entry.1 <= self.per_minute
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::string::ToString;

    #[test]
    fn replay() {
        let r = MemoryReplay::default();
        assert!(r.first_use("a", UnixTime(1), UnixTime(5)) && !r.first_use("a", UnixTime(4), UnixTime(9)));
        assert!(r.first_use("a", UnixTime(5), UnixTime(9)));
        for i in 0..PRUNE_AT {
            assert!(r.first_use(&i.to_string(), UnixTime(0), UnixTime(1)));
        }
        assert!(r.first_use("x", UnixTime(50), UnixTime(60)));
        assert_eq!(r.seen.lock().map_or(0, |s| s.len()), 1);
    }

    #[test]
    fn limits() {
        let l = Limiter::new(2);
        let at = |key: &str, t| l.allow(key, UnixTime(t));
        assert!(at("a", 0) && at("a", 1) && !at("a", 59) && at("b", 59));
        assert!(at("a", 60));
    }
}
