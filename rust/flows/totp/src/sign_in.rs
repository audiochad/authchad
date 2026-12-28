//! The second step of a sign-in with a password, for an account with a confirmed TOTP (spec 23).
//!
//! A right password opens no session there: [`start`] seals a state of [`STATE_SECS`] for the account, bound to the key of
//! the client or to a page. [`finish`] takes the state and a code. The code counts before its check, for the account and
//! for the client address, and for the state, which takes [`CODES_PER_STATE`] codes. A right code opens a session with
//! the method `password_totp`, uses the state up and makes its step the last accepted one. A wrong password never gets
//! here, so the second step shows only what the right password already proves.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::ceremony;
use auth_chad_core::encoding::b64;
use auth_chad_core::outbox::queue;
use auth_chad_core::owner;
use auth_chad_core::row::Field;
use auth_chad_core::rows::User;
use auth_chad_core::shared::place;
use auth_chad_core::{
    Code, Ctx, Decision, Draws, Error, Keys, Proved, Reader, UnixTime, UserId, WithoutPasskey, Write,
};
use serde::{Deserialize, Serialize};

use auth_chad_core::crypto::sha256;
use auth_chad_password::sign_in::CodeNeeded;
use zeroize::Zeroizing;

use crate::{TOTP_FAILED, accepted, matching, open, settings, tries};

/// How long a state of the second step works, in seconds.
pub const STATE_SECS: u64 = 5 * 60;
/// Codes that one state takes. Then it is used up, and the person types the password again.
pub const CODES_PER_STATE: usize = 3;

const KIND: &str = "totp_sign_in";
const HOUR: u64 = 60 * 60;
/// Warnings of [`warn`] for one account in an hour.
const WARNINGS_PER_HOUR: usize = 1;

/// The result of a code.
#[derive(Clone, Debug)]
pub enum Checked {
    /// The code was right: open the session of this person in the same commit.
    Right(Proved),
    /// The code was wrong: commit the writes, which are the counts, and refuse with `wrong_totp`. `used_up` names the
    /// account when this was the last code of the state, or the code that filled the count of the account: then add the
    /// writes of [`warn`] to the commit.
    Wrong { used_up: Option<UserId> },
}

/// The client that typed the right password, which alone may send the code.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub enum Client {
    /// A client with a key proof: the thumbprint of its key.
    Key(#[serde(with = "auth_chad_core::encoding::serde_b64::array")] [u8; 32]),
    /// A page: the SHA-256 of the random nonce in its cookie ([`page`], [`page_of`]).
    Page(#[serde(with = "auth_chad_core::encoding::serde_b64::array")] [u8; 32]),
}

/// A new nonce for the cookie of a page, and the client that it makes. Set the text as an `HttpOnly`, `Secure`,
/// `SameSite=Strict` cookie for [`STATE_SECS`]; the state holds only its hash.
pub fn page(draws: &mut impl Draws) -> (Zeroizing<String>, Client) {
    let nonce = Zeroizing::new(draws.bytes::<32>("totp_page"));
    let text = Zeroizing::new(b64(nonce.as_slice()));
    let client = page_of(&text);
    (text, client)
}

/// The client of a page that sends the cookie of [`page`].
pub fn page_of(cookie: &str) -> Client {
    Client::Page(sha256(cookie.as_bytes()))
}

#[derive(Serialize, Deserialize)]
struct Waiting {
    user: UserId,
    /// The change time of the password that was right: a change since ends the state.
    changed: UnixTime,
    /// The confirmation time of the TOTP: a removal and a new enrolment since end the state.
    totp: UnixTime,
    client: Client,
}

/// The state of the second step, for the client.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Second {
    pub state: String,
    pub expires_in: u64,
}

/// Seals the state of the second step after a right password ([`CodeNeeded`]), for `client`: the state works only with
/// the same one.
pub fn start(ctx: &Ctx<'_>, draws: &mut impl Draws, needed: &CodeNeeded, client: Client) -> Result<Second, Error> {
    settings(ctx)?;
    let waiting = Waiting { user: needed.user(), changed: needed.changed(), totp: needed.totp(), client };
    let started = ceremony::start_until(ctx, draws, KIND, waiting, ctx.now.plus(STATE_SECS))?;
    Ok(Second { state: started.ceremony, expires_in: STATE_SECS })
}

/// Checks `code` for the state. A state that is not of this server, expired, used, of another client, or whose account
/// changed its password or its TOTP since is `ceremony_invalid`; so is a state after [`CODES_PER_STATE`] codes. A full count
/// of the account or of the client address is `rate_limited`, and no client address is `backend`. A right code answers
/// the person, whose session opens in the same commit; the commit requires the account and the password, and replaces
/// the TOTP row at its version, so of two uses of one code at once one conflicts. Decide again after a conflict: the
/// second use then sees the new last step, and its code is wrong.
#[allow(clippy::too_many_arguments)]
pub async fn finish(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    previous: &[Keys],
    address: Option<&str>,
    state: &str,
    client: Client,
    code: &str,
) -> Result<Decision<Checked>, Error> {
    settings(ctx)?;
    let address = auth_chad_password::client(address)?;
    let finished = ceremony::finish::<Waiting>(ctx, KIND, state)?;
    let waiting = finished.data;
    if waiting.client != client || ceremony::is_used(reader, &finished.challenge).await? {
        return Err(Code::Ceremony.into());
    }
    let this = format!("totp_state.{}", b64(&finished.challenge));
    let by_state = place(reader, &this, ctx.now, STATE_SECS, CODES_PER_STATE).await?.ok_or(Error(Code::Ceremony))?;
    let last = place(reader, &this, ctx.now, STATE_SECS, CODES_PER_STATE - 1).await?.is_none();
    let (counted, full) = tries(ctx, reader, waiting.user, address).await?;
    let mut writes = Vec::from([by_state]);
    writes.extend(counted);
    let user = reader.get::<User>(&[waiting.user.store()]).await?.filter(|u| !u.row.disabled);
    let password = owner::password(ctx, reader, waiting.user).await?.filter(|p| p.row.changed == waiting.changed);
    let totp = owner::totp(ctx, reader, waiting.user).await?.filter(|t| t.row.confirmed == Some(waiting.totp));
    let (Some(user), Some(password), Some(totp)) = (user, password, totp) else {
        return Err(Code::Ceremony.into());
    };
    let (secret, stale) = open(ctx, previous, &totp.row)?;
    let Some(step) = matching(&secret, code, ctx.now, totp.row.last_step)? else {
        return Ok(Decision { out: Checked::Wrong { used_up: (last || full).then_some(waiting.user) }, writes });
    };
    let new = accepted(ctx, draws, &totp.row, &secret, stale, step)?;
    writes.extend([finished.used, user.touch(), password.require(), totp.replace(new)]);
    let mut event = ctx.event(draws, Some(user.row.id), "login");
    event.target = Some("password_totp".into());
    writes.push(Write::insert(event));
    Ok(Decision { out: Checked::Right(Proved::without_passkey(user.row.id, WithoutPasskey::PasswordTotp)), writes })
}

/// The notice to `to` after the last wrong code of a state ([`Checked::Wrong`]): somebody knows the password. It takes a
/// place of one an hour for the account, so wrong codes cannot flood the mailbox; with the place taken, nothing.
pub async fn warn(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    to: &str,
) -> Result<Vec<Write>, Error> {
    let key = format!("totp_warn.{}", b64(&user.0));
    let Some(taken) = place(reader, &key, ctx.now, HOUR, WARNINGS_PER_HOUR).await? else {
        return Ok(Vec::new());
    };
    Ok(Vec::from([taken, queue(ctx, draws, TOTP_FAILED, to, String::new())]))
}
