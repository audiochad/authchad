/// How a person opened a session. The credential column of the session records it: the ID of the passkey, or the mark of
/// another method. A new method gets a new mark.
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Method {
    Passkey,
    /// A mail to the address of the account: its link or its code.
    EmailLink,
}

/// No passkey has an ID that starts with this: a registration refuses it.
const PREFIX: &[u8] = b"method:";

impl Method {
    /// What the credential column of a session holds. Empty for [`Method::Passkey`], whose sessions hold the passkey's ID.
    pub const fn mark(self) -> &'static [u8] {
        match self {
            Self::Passkey => b"",
            Self::EmailLink => b"method:email_link",
        }
    }

    /// The method of a session with this credential. `None` for a mark that this version does not know: refuse it.
    pub fn of(credential: &[u8]) -> Option<Self> {
        match credential {
            c if c == Self::EmailLink.mark() => Some(Self::EmailLink),
            c if Self::reserved(c) => None,
            _ => Some(Self::Passkey),
        }
    }

    /// Is this ID in the range of the marks? A passkey with such an ID is refused.
    pub fn reserved(credential: &[u8]) -> bool {
        credential.starts_with(PREFIX)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mark_names_its_method_and_an_unknown_mark_none() {
        assert_eq!(Method::of(Method::EmailLink.mark()), Some(Method::EmailLink));
        assert_eq!(Method::of(&[1, 2, 3]), Some(Method::Passkey));
        assert_eq!(Method::of(b"method:later"), None);
        assert!(Method::reserved(Method::EmailLink.mark()) && !Method::reserved(b"method"));
    }
}
