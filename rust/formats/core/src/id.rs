use crate::UnixTime;
use crate::encoding::{b64, unb64_array};

macro_rules! ids {
    ($($(#[$m:meta])* $name:ident),* $(,)?) => {$(
        $(#[$m])*
        #[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize)]
        #[serde(transparent)]
        pub struct $name(#[serde(with = "crate::encoding::serde_b64::array")] pub [u8; 16]);

        impl $name {
            pub fn parse(text: &str) -> Option<Self> {
                unb64_array(text).ok().map(Self)
            }
        }

        impl core::fmt::Display for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                f.write_str(&b64(&self.0))
            }
        }

        impl core::fmt::Debug for $name {
            fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
                write!(f, concat!(stringify!($name), "({})"), b64(&self.0))
            }
        }

        impl From<[u8; 16]> for $name {
            fn from(bytes: [u8; 16]) -> Self {
                Self(bytes)
            }
        }
    )*};
}

ids! {
    /// 16 bytes. An application with its own user IDs maps them to 16 bytes.
    UserId,
    DeviceId,
    SessionId,
    GrantId,
    KeyId,
    /// One consent of a person to a connected app. The grant that it gives has another ID.
    ConsentId,
    /// 16 bytes. An application without tenants uses [`Tenant::ROOT`].
    Tenant,
}

impl Tenant {
    pub const ROOT: Self = Self([0; 16]);
}

impl From<u64> for UserId {
    fn from(n: u64) -> Self {
        Self(u128::from(n).to_be_bytes())
    }
}

/// An ID that sorts by time, in milliseconds.
pub fn sortable(time: UnixTime, millis: u16, random: [u8; 8]) -> [u8; 16] {
    let mut out = [0; 16];
    let (head, tail) = out.split_at_mut(8);
    head.copy_from_slice(&time.0.saturating_mul(1000).saturating_add(u64::from(millis.min(999))).to_be_bytes());
    tail.copy_from_slice(&random);
    out
}
