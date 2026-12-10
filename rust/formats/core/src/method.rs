use crate::text_enum;

text_enum! {
    /// How a person opened a session, in the `method` column of its row. A row with a text that this version does not know
    /// cannot be read, so its session is refused.
    #[derive(serde::Serialize)]
    #[serde(rename_all = "snake_case")]
    Method {
        Passkey => "passkey",
        // A mail to the address of the account: its link or its code.
        EmailLink => "email_link",
    }
}

/// A [`Method`] other than a passkey. Code that signs a person in without a passkey names one of these.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WithoutPasskey {
    EmailLink,
}

impl From<WithoutPasskey> for Method {
    fn from(method: WithoutPasskey) -> Self {
        match method {
            WithoutPasskey::EmailLink => Self::EmailLink,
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
        for known in [Method::Passkey, Method::EmailLink] {
            assert_eq!(Method::load(known.store()), Ok(known));
        }
        for unknown in ["", "later", "Passkey"] {
            assert_eq!(Method::load(Value::Text(unknown.into())), Err(StoreError), "{unknown:?}");
        }
    }
}
