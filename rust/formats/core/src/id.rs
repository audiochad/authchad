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

/// The owner of an API key that belongs to the application's own accounts (spec 13): the application's ID as it is, 1 to 64
/// visible ASCII characters. The library compares it and gives it no meaning.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OwnerId {
    text: [u8; Self::MAX],
    len: u8,
}

impl OwnerId {
    pub const MAX: usize = 64;

    /// `None` for an empty or longer text, a space, or a character that is not visible ASCII.
    pub fn parse(text: &str) -> Option<Self> {
        let len = u8::try_from(text.len()).ok().filter(|n| (1..=Self::MAX).contains(&usize::from(*n)))?;
        let mut own = Self { text: [0; Self::MAX], len };
        own.text.get_mut(..text.len())?.copy_from_slice(text.as_bytes());
        text.bytes().all(|b| b.is_ascii_graphic()).then_some(own)
    }

    pub fn as_str(&self) -> &str {
        self.text.get(..usize::from(self.len)).and_then(|t| core::str::from_utf8(t).ok()).unwrap_or_default()
    }
}

impl core::fmt::Display for OwnerId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.as_str())
    }
}

impl core::fmt::Debug for OwnerId {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "OwnerId({self})")
    }
}

impl serde::Serialize for OwnerId {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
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
