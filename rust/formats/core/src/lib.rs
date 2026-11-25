#![no_std]

extern crate alloc;

#[cfg(any(test, feature = "std"))]
extern crate std;

pub mod ceremony;
pub mod config;
pub mod crypto;
pub mod encoding;
mod error;
pub mod id;
#[doc(hidden)]
pub mod __private {
    pub use alloc::vec::Vec;
}
pub mod member;
#[cfg(feature = "std")]
mod memory;
pub mod policy;
pub mod proof;
pub mod row;
pub mod rows;
pub mod schema;
pub mod sql;
pub mod store;
pub mod time;

pub use config::{Config, Limits, SignupMode};
pub use crypto::{Keys, token_hash};
pub use error::{Code, Error};
pub use id::{DeviceId, GrantId, KeyId, SessionId, Tenant, UserId};
#[cfg(feature = "std")]
pub use memory::{Limiter, MemoryReplay};
pub use proof::{Authenticated, Binding, Fresh, Level, Proved, Subject, View};
pub use row::{Row, Value};
pub use schema::Prefix;
pub use store::{CommitError, Decision, Reader, Store, StoreError, Stored, Write, Writes};
pub use time::UnixTime;

pub trait Clock {
    fn now(&self) -> UnixTime;
}

impl<C: Clock + ?Sized> Clock for &C {
    fn now(&self) -> UnixTime {
        (**self).now()
    }
}

impl<C: Clock + ?Sized> Clock for alloc::sync::Arc<C> {
    fn now(&self) -> UnixTime {
        (**self).now()
    }
}

pub trait Draws {
    fn fill(&mut self, name: &'static str, out: &mut [u8]);

    fn bytes<const N: usize>(&mut self, name: &'static str) -> [u8; N] {
        let mut out = [0; N];
        self.fill(name, &mut out);
        out
    }

    fn token(&mut self, name: &'static str) -> alloc::string::String {
        encoding::b64(&self.bytes::<32>(name))
    }
}

impl<D: Draws + ?Sized> Draws for &mut D {
    fn fill(&mut self, name: &'static str, out: &mut [u8]) {
        (**self).fill(name, out);
    }
}

pub trait Replay {
    fn first_use(&self, id: &str, now: UnixTime, until: UnixTime) -> bool;
}

#[derive(Clone, Copy, Debug)]
pub struct Ctx<'a> {
    pub now: UnixTime,
    /// Milliseconds of the current second. Only for the order of events.
    pub millis: u16,
    pub tenant: Tenant,
    pub config: &'a Config,
    pub keys: &'a Keys,
    pub ip: Option<&'a str>,
    /// The device that the caller uses, for events.
    pub device: Option<DeviceId>,
}

impl Ctx<'_> {
    pub fn event(&self, draws: &mut impl Draws, user: Option<UserId>, action: &'static str) -> rows::Event {
        rows::Event {
            id: id::sortable(self.now, self.millis, draws.bytes("event")),
            tenant: self.tenant,
            time: self.now,
            user,
            device: self.device,
            action: action.into(),
            target: None,
            ip: self.ip.map(Into::into),
        }
    }
}
