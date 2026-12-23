//! Sign-in with an identifier and a password, in two steps around the hash.
//!
//! [`start`] needs the client address and reads the same rows for every identifier: the account, its password and its
//! passkeys, with a user ID that no account has when the identifier is unknown. Then it counts the try: for the
//! identifier, or with a valid device token of this account for the pair of token and identifier ([`crate::device`]).
//! It answers what to verify. The adapter commits its writes, runs [`Hasher::verify`](crate::Hasher::verify) on a
//! blocking thread, and gives the result to [`finish`], which reads nothing. Every refusal after the count is
//! `wrong_credentials`: a wrong password, an unknown identifier, an account without a password, a disabled account, and
//! an account with a passkey while "with passkey" is off.

use alloc::vec::Vec;

use auth_chad_core::row::Field;
use auth_chad_core::rows::{Passkey, Password as Row, User};
use auth_chad_core::{Code, Ctx, Decision, Draws, Error, Proved, Reader, Stored, UserId, WithoutPasskey, Write};

use crate::device::{self, DeviceToken};
use crate::{Check, Pending, Salt, Verified, client, lookup_key, settings, tries};

/// The account that a right password opens, at the versions that the commit requires.
#[derive(Debug)]
pub struct Found {
    user: Stored<User>,
    password: Stored<Row>,
    key: alloc::string::String,
}

/// A person who signed in. `proved` opens a session in the same commit.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedIn {
    pub user: User,
    pub proved: Proved,
    /// The hash was of an older pepper, older costs or an import, and the commit replaces it.
    pub rehashed: bool,
    /// For the client, which sends it with its next sign-ins of this identifier.
    pub device: DeviceToken,
}

/// No account has this ID: user IDs are random.
const NOBODY: UserId = UserId([0; 16]);

/// Counts the try and decides what to verify. The reads, the writes and the answer are the same for every identifier.
/// `device` is the device token that the client sent, if any. Without a client address the answer is `backend`. Commit the
/// writes before the hash: a conflict is another try at the same moment, so decide again.
pub async fn start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    address: Option<&str>,
    identifier: &str,
    device: Option<&str>,
) -> Result<Decision<Pending<Option<Found>>>, Error> {
    let settings = settings(ctx)?;
    let address = client(address)?;
    let key = lookup_key(ctx, identifier)?;
    let token = device::opened(ctx, device);
    let user = reader.find_by::<User>("identifier", key.clone().store()).await?.into_iter().next();
    let id = user.as_ref().map_or(NOBODY, |u| u.row.id);
    let password = reader.get::<Row>(&[id.store()]).await?;
    let passkeys = reader.find_by::<Passkey>("user", id.store()).await?;
    let looked = device::Looked {
        user: id,
        disabled: user.as_ref().is_some_and(|u| u.row.disabled),
        changed: password.as_ref().map(|p| p.row.changed),
    };
    let (place, max) = device::place("password", &key, token.as_ref(), &looked);
    let writes = tries(ctx, reader, "password", address, &place, max).await?;
    let may = |u: &Stored<User>| !u.row.disabled && (settings.with_passkey || passkeys.is_empty());
    let found = user.filter(may).zip(password).map(|(user, password)| Found { user, password, key });
    let check = found.as_ref().map_or(Check::DUMMY, |f| Check::of(&f.password.row));
    let salt = Salt(draws.bytes("password_salt"));
    Ok(Decision { out: Pending { check, salt, then: found }, writes: writes.into() })
}

impl Pending<Option<Found>> {
    /// The account that the password opens, if it is right: then the adapter can ask whether a TOTP code must follow
    /// (spec 23). A wrong password reads nothing more, so its work stays the same for every identifier.
    pub fn opens(&self, verified: &Verified) -> Option<UserId> {
        self.then.as_ref().filter(|_| verified.right).map(|f| f.user.row.id)
    }

    /// The time of the last change of the password that it verifies, for the state of a second step.
    pub fn changed(&self) -> Option<auth_chad_core::UnixTime> {
        self.then.as_ref().map(|f| f.password.row.changed)
    }
}

/// Decides with the result of the hash. Every refusal is `wrong_credentials`. A right password touches the account, so a
/// first passkey or a deletion at the same moment conflicts, and requires the password row at its version, or replaces it
/// with the rehash. The answer has a new device token of the identifier. Add a session to the commit.
pub fn finish(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    pending: Pending<Option<Found>>,
    verified: Verified,
) -> Result<Decision<SignedIn>, Error> {
    decide(ctx, draws, pending, verified, "login")
}

/// As [`finish`], for an account with TOTP (spec 23): its event is `password_right`, and the adapter opens no session but
/// the state of the second step. The device token works as after a sign-in.
pub fn finish_before_totp(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    pending: Pending<Option<Found>>,
    verified: Verified,
) -> Result<Decision<SignedIn>, Error> {
    decide(ctx, draws, pending, verified, "password_right")
}

fn decide(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    pending: Pending<Option<Found>>,
    verified: Verified,
    action: &'static str,
) -> Result<Decision<SignedIn>, Error> {
    let Some(Found { user, password, key }) = pending.then.filter(|_| verified.right) else {
        return Err(Code::WrongCredentials.into());
    };
    let rehashed = verified.rehash.is_some();
    let (id, changed) = (user.row.id, password.row.changed);
    // Not `require`: a first passkey at the same moment ends the sessions that it sees.
    let mut writes = Vec::from([user.touch()]);
    writes.push(match verified.rehash {
        Some(new) => password.replace(new.row(user.row.id, password.row.created, password.row.changed)),
        None => password.require(),
    });
    let mut event = ctx.event(draws, Some(user.row.id), action);
    event.target = Some("password".into());
    writes.push(Write::insert(event));
    let proved = Proved::without_passkey(user.row.id, WithoutPasskey::Password);
    let device = device::issue(ctx, draws, &key, id, changed)?;
    Ok(Decision { out: SignedIn { user: user.row, proved, rehashed, device }, writes })
}
