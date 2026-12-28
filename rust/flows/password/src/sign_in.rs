//! Sign-in with an identifier and a password, in two steps around the hash.
//!
//! [`start`] needs the client address and reads the same rows for every identifier: the account, its password and its
//! passkeys, with a user ID that no account has when the identifier is unknown. Then it counts the try: for the
//! identifier, or with a valid device token of this account for the pair of token and identifier ([`crate::device`]).
//! It answers what to verify. The adapter commits its writes, runs [`Hasher::verify`](crate::Hasher::verify) on a
//! blocking thread, and gives the result to [`finish`], which reads nothing. Every refusal after the count is
//! `wrong_credentials`: a wrong password, an unknown identifier, an account without a password, a disabled account, and
//! an account with a passkey while "with passkey" is off.
//!
//! While TOTP is on (spec 23), [`start`] also reads the TOTP row, of the user ID of nobody too, and a right password of an
//! account with a confirmed TOTP answers [`Outcome::CodeNeeded`]: no session, only what the second step of the crate
//! `auth-chad-totp` needs.

use alloc::vec::Vec;

use auth_chad_core::owner;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Passkey, Password as Row, User};
use auth_chad_core::{
    Code, Ctx, Decision, Draws, Error, Proved, Reader, Stored, UnixTime, UserId, WithoutPasskey, Write,
};

use crate::device::{self, DeviceToken};
use crate::{Check, Pending, Salt, Verified, client, lookup_key, settings, tries};

/// The account that a right password opens, at the versions that the commit requires.
#[derive(Debug)]
pub struct Found {
    user: Stored<User>,
    password: Stored<Row>,
    key: alloc::string::String,
    /// The confirmation time of the account's TOTP, while TOTP is on.
    totp: Option<UnixTime>,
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

/// A right password of an account with a confirmed TOTP: no session. Only the second step of the crate `auth-chad-totp`
/// turns it into one, with a code.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct CodeNeeded {
    user: UserId,
    changed: UnixTime,
    totp: UnixTime,
    rehashed: bool,
    device: DeviceToken,
}

impl CodeNeeded {
    pub const fn user(&self) -> UserId {
        self.user
    }

    /// The time of the last change of the password that was right.
    pub const fn changed(&self) -> UnixTime {
        self.changed
    }

    /// The confirmation time of the TOTP that the code must be of.
    pub const fn totp(&self) -> UnixTime {
        self.totp
    }

    /// The hash was old, and the commit replaces it.
    pub const fn rehashed(&self) -> bool {
        self.rehashed
    }

    /// For the client, as after a sign-in.
    pub const fn device(&self) -> &DeviceToken {
        &self.device
    }
}

/// What a right password gives.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Outcome {
    /// Open the session in the same commit.
    SignedIn(SignedIn),
    /// Commit the writes, and start the second step (spec 23).
    CodeNeeded(CodeNeeded),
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
    let totp = owner::totp(ctx, reader, id).await?.and_then(|t| t.row.confirmed);
    let looked = device::Looked {
        user: id,
        disabled: user.as_ref().is_some_and(|u| u.row.disabled),
        changed: password.as_ref().map(|p| p.row.changed),
    };
    let (place, max) = device::place("password", &key, token.as_ref(), &looked);
    let writes = tries(ctx, reader, "password", address, &place, max).await?;
    let may = |u: &Stored<User>| !u.row.disabled && (settings.with_passkey || passkeys.is_empty());
    let found = user.filter(may).zip(password).map(|(user, password)| Found { user, password, key, totp });
    let check = found.as_ref().map_or(Check::DUMMY, |f| Check::of(&f.password.row));
    let salt = Salt(draws.bytes("password_salt"));
    Ok(Decision { out: Pending { check, salt, then: found }, writes: writes.into() })
}

/// Decides with the result of the hash. Every refusal is `wrong_credentials`. A right password touches the account, so a
/// first passkey, a deletion or a new TOTP at the same moment conflicts, and requires the password row at its version, or
/// replaces it with the rehash. The answer has a new device token of the identifier. For [`Outcome::SignedIn`], add a
/// session to the commit; for [`Outcome::CodeNeeded`] (an account with TOTP, event `password_right`), open none.
pub fn finish(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    pending: Pending<Option<Found>>,
    verified: Verified,
) -> Result<Decision<Outcome>, Error> {
    let totp = pending.then.as_ref().and_then(|f| f.totp);
    let action = if totp.is_some() { "password_right" } else { "login" };
    let made = decide(ctx, draws, pending, verified, action)?;
    let out = match totp {
        None => Outcome::SignedIn(made.out),
        Some(totp) => Outcome::CodeNeeded(CodeNeeded {
            user: made.out.user.id,
            changed: made.changed,
            totp,
            rehashed: made.out.rehashed,
            device: made.out.device,
        }),
    };
    Ok(Decision { out, writes: made.writes })
}

struct Decided {
    out: SignedIn,
    changed: UnixTime,
    writes: Vec<Write>,
}

fn decide(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    pending: Pending<Option<Found>>,
    verified: Verified,
    action: &'static str,
) -> Result<Decided, Error> {
    let Some(Found { user, password, key, .. }) = pending.then.filter(|_| verified.right) else {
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
    Ok(Decided { out: SignedIn { user: user.row, proved, rehashed, device }, changed, writes })
}
