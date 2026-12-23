use alloc::vec::Vec;

use crate::encoding::labelled;
use crate::{UnixTime, crypto, text_enum};

text_enum! {
    /// How a person opened a session, in the `method` column of its row. A row with a text that this version does not know
    /// cannot be read, so its session is refused.
    #[derive(serde::Serialize)]
    #[serde(rename_all = "snake_case")]
    Method {
        Passkey => "passkey",
        // A mail to the address of the account: its link or its code.
        EmailLink => "email_link",
        // A login at another provider.
        External => "external",
        // A session of the login that the application had before.
        CarriedOver => "carried_over",
        // An identifier and a password (spec 22).
        Password => "password",
        // An identifier, a password and a TOTP code (spec 23).
        PasswordTotp => "password_totp",
    }
}

/// The start of every [`external_credential`] of one issuer.
pub(crate) const ISSUER_BYTES: usize = 16;

pub(crate) fn issuer_hash(issuer: &str) -> [u8; 32] {
    crypto::sha256(&labelled(&["external issuer"], &[issuer.as_bytes()]))
}

/// What `sessions.credential` holds for [`Method::External`]: 16 bytes that name the issuer, then 32 bytes that name the
/// identity. A client chooses the ID of its passkey, so a lookup by `credential` must also compare the method.
pub fn external_credential(issuer: &str, subject: &str) -> Vec<u8> {
    let identity = crypto::sha256(&labelled(&["external identity"], &[issuer.as_bytes(), subject.as_bytes()]));
    issuer_hash(issuer).into_iter().take(ISSUER_BYTES).chain(identity).collect()
}

/// A [`Method`] other than a passkey. Code that signs a person in without a passkey names one of these.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WithoutPasskey<'a> {
    EmailLink,
    /// The identity at another provider that signed the person in.
    External {
        issuer: &'a str,
        subject: &'a str,
    },
    /// A session of the application's old login, which would have ended then.
    CarriedOver {
        ends: UnixTime,
    },
    Password,
    PasswordTotp,
}

/// The end of a session with [`Method::CarriedOver`], from its `credential`. No other end is stored for it.
pub fn carried_end(credential: &[u8]) -> Option<UnixTime> {
    Some(UnixTime(u64::from_be_bytes(credential.try_into().ok()?)))
}

impl WithoutPasskey<'_> {
    pub(crate) fn credential(self) -> Vec<u8> {
        match self {
            Self::EmailLink | Self::Password | Self::PasswordTotp => Vec::new(),
            Self::External { issuer, subject } => external_credential(issuer, subject),
            Self::CarriedOver { ends } => ends.0.to_be_bytes().to_vec(),
        }
    }
}

impl From<WithoutPasskey<'_>> for Method {
    fn from(method: WithoutPasskey<'_>) -> Self {
        match method {
            WithoutPasskey::EmailLink => Self::EmailLink,
            WithoutPasskey::External { .. } => Self::External,
            WithoutPasskey::CarriedOver { .. } => Self::CarriedOver,
            WithoutPasskey::Password => Self::Password,
            WithoutPasskey::PasswordTotp => Self::PasswordTotp,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::StoreError;
    use crate::row::{Field as _, Value};

    #[test]
    fn an_unknown_or_empty_method_is_no_method() {
        for known in [
            Method::Passkey,
            Method::EmailLink,
            Method::External,
            Method::CarriedOver,
            Method::Password,
            Method::PasswordTotp,
        ] {
            assert_eq!(Method::load(known.store()), Ok(known));
        }
        for unknown in ["", "later", "Passkey"] {
            assert_eq!(Method::load(Value::Text(unknown.into())), Err(StoreError), "{unknown:?}");
        }
    }

    #[test]
    fn a_credential_names_one_identity_of_one_issuer() {
        let one = external_credential("https://a.example", "1");
        assert_eq!(one.len(), 48);
        assert_eq!(one.get(..16), external_credential("https://a.example", "2").get(..16));
        for other in [("https://a.example", "2"), ("https://a.example1", ""), ("https://b.example", "1")] {
            assert_ne!(one, external_credential(other.0, other.1), "{other:?}");
        }
    }
}
