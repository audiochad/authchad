//! The check of a password hash from the application's own old login, once, as the permission to create a passkey or a
//! password of the library.
//!
//! Only Argon2 PHC strings work (`argon2id`, `argon2i`, `argon2d`, without a pepper). Other schemes are not supported: their
//! people reset with an emailed proof, or with recovery.
//!
//! [`Legacy::verify`] runs exactly one Argon2 for every request: for an unknown person, a person without a hash, and a
//! text that does not parse, it verifies against a dummy with the shape of the application's sample hash. So the time
//! does not show which identifiers have an account. A stored hash with other parameters than the sample takes another time:
//! keep one set of parameters, or check each set with its own [`Legacy`].

use auth_chad_core::config::PASSWORD_MAX;
use auth_chad_core::{Code, Ctx, Decision, Error, Reader};

use crate::hash::{Phc, Shape};

/// The dummy of one shape of old hashes. Build it once, at start.
#[derive(Clone, Debug)]
pub struct Legacy {
    dummy: Phc,
}

impl Legacy {
    /// A dummy with the variant, the version, the parameters and the lengths of `sample`, a hash of the application's old
    /// login. It keeps no salt and no output of the sample. A sample that is no Argon2 PHC string within the bounds of the
    /// server is `invalid_request`.
    pub fn new(sample: &str) -> Result<Self, Error> {
        let phc = Phc::parse(sample).ok_or(Code::InvalidRequest)?;
        Ok(Self { dummy: phc.dummy()? })
    }

    /// Is `password` right for `old`, the stored hash of the person, or `None` for an unknown person or one without a
    /// hash? Exactly one Argon2 run in every case. More than 256 code points is `invalid_request`, before the hash.
    /// Takes tens of milliseconds: call it on a blocking thread, after [`tries`].
    pub fn verify(&self, old: Option<&str>, password: &str) -> Result<bool, Error> {
        check_length(password)?;
        let real = old.and_then(Phc::parse);
        let right = real.as_ref().unwrap_or(&self.dummy).verify(password.as_bytes(), None);
        Ok(right && real.is_some())
    }

    pub(crate) const fn shape(&self) -> &Shape {
        self.dummy.shape()
    }

    pub(crate) const fn dummy(&self) -> &Phc {
        &self.dummy
    }
}

/// The limits of a sign-in with a password, for the check of an old one: 30 tries of one client address in an hour, and 10
/// for one identifier. A full count is `rate_limited` for every identifier alike. Without a client address the answer is
/// `backend`, before any read. Commit the writes before the hash.
pub async fn tries(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    client: Option<&str>,
    identifier: &str,
) -> Result<Decision<()>, Error> {
    let client = crate::client(client)?;
    let key = crate::lookup_key(ctx, identifier)?;
    let place = crate::identifier_place("legacy", &key);
    let writes = crate::tries(ctx, reader, "legacy", client, &place, crate::PER_IDENTIFIER_PER_HOUR).await?;
    Ok(Decision { out: (), writes: writes.into() })
}

/// More than 256 code points is `invalid_request`, before any read or hash. The same rule as [`Legacy::verify`], for the
/// check before the account is found.
pub fn check_length(password: &str) -> Result<(), Error> {
    if password.len() > PASSWORD_MAX * 4 || password.chars().count() > PASSWORD_MAX {
        Err(Code::InvalidRequest.into())
    } else {
        Ok(())
    }
}
