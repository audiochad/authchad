//! Emailed codes for accounts whose identifier is an email address: a new address for an account, proved with a code.
//!
//! A code is six digits from a MAC over the account, the address and a random challenge: it is stored nowhere. The
//! client keeps a sealed state with the challenge and gives it back with the code. A state works once: a wrong code uses
//! it up. Limits count codes per account, per address (a `+tag` counts as the address) and per address and client, and
//! wrong codes per address and client. An address that another account has gets the same answer and a mail without a
//! code, so the answer tells nobody whether the address has an account.
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::crypto::{equal, sha256};
use auth_chad_core::email::{self, Address};
use auth_chad_core::encoding::{b64, b64_into, unb64, unb64_array};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Used, User};
use auth_chad_core::shared::{address_bucket, counted, ip_bucket, mark};
use auth_chad_core::{Code, Ctx, Decision, Draws, Error, Fresh, Keys, Reader, Stored, UnixTime, UserId, Write};
use serde::{Deserialize, Serialize};

/// How long a mailed code works.
pub const CODE_MINUTES: u64 = 10;
/// Codes that one account, or one address, gets in a minute.
pub const CODES_PER_MINUTE: usize = 2;
/// Codes that one account, or one address from one client, gets in a day.
pub const CODES_PER_DAY: usize = 10;
/// Codes that one address gets in a day from all clients together.
pub const ADDRESS_CODES_PER_DAY: usize = 30;
/// Wrong codes for one address from one client in a day, after which that client gets no code for it for a day.
pub const WRONG_CODES_PER_DAY: usize = 5;

const MINUTE: u64 = 60;
const DAY: u64 = 24 * 60 * 60;
const LABEL: &[u8] = b"email code";

/// Kinds of the outbox entries of [`Outbox`]. `EMAIL_CODE` has a secret: the entry is removed when it is sent.
pub const EMAIL_CODE: &str = auth_chad_recovery::EMAIL_CODE;
pub const EMAIL_KNOWN: &str = auth_chad_recovery::EMAIL_KNOWN;
pub const EMAIL_CHANGED: &str = auth_chad_recovery::EMAIL_CHANGED;

/// What a code proves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Purpose {
    /// A new address for an account.
    Identifier,
    /// The address of a new account.
    Signup,
}

impl Purpose {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Identifier => "identifier",
            Self::Signup => "signup",
        }
    }
}

/// What the mail to the address says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mailing<'a> {
    /// The code, which works for `minutes`.
    Code { code: &'a str, minutes: u64 },
    /// The address has an account: no code. For [`Purpose::Signup`], say how to log in; for [`Purpose::Identifier`],
    /// say that the address belongs to an account.
    Known,
    /// To the old address of an account: the account now has the address `new`, shortened (`j…@example.org`).
    /// Without a link: the person reacts on the account page or with the recovery key.
    Changed { new: &'a str },
}

/// Makes the outbox entry of a code mail, for the commit of the flow.
pub trait Mails {
    fn queue<D: Draws>(&self, ctx: &Ctx<'_>, draws: &mut D, purpose: Purpose, to: &Address, mail: Mailing<'_>)
    -> Write;
}

/// Entries of the library's kinds: they reach the application's sender as `Mail::Code` and `Mail::Known`.
#[derive(Clone, Copy, Default, Debug)]
pub struct Outbox;

impl Mails for Outbox {
    fn queue<D: Draws>(
        &self,
        ctx: &Ctx<'_>,
        draws: &mut D,
        purpose: Purpose,
        to: &Address,
        mail: Mailing<'_>,
    ) -> Write {
        let (kind, data) = match mail {
            Mailing::Code { code, minutes } => (EMAIL_CODE, format!("{} {code} {minutes}", purpose.name())),
            Mailing::Known => (EMAIL_KNOWN, purpose.name().into()),
            Mailing::Changed { new } => (EMAIL_CHANGED, new.into()),
        };
        auth_chad_recovery::queue(ctx, draws, kind, &to.display, data)
    }
}

/// The result of a code: right, or wrong. A wrong code has writes too: they use up the state and count it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Checked<T> {
    Right(T),
    Wrong,
}

#[derive(Serialize, Deserialize)]
struct State {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    user: Option<UserId>,
    address: String,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    challenge: [u8; 32],
    expires: u64,
}

fn seal(keys: &Keys, purpose: Purpose, state: &State) -> Result<String, Error> {
    let json = serde_json::to_vec(state).map_err(|_| Code::Backend)?;
    let tag = keys.ceremony_mac(&[LABEL, purpose.name().as_bytes(), &json])?;
    let mut token = b64(&json);
    token.push('.');
    b64_into(&tag, &mut token);
    Ok(token)
}

fn open(ctx: &Ctx<'_>, purpose: Purpose, token: &str) -> Result<State, Error> {
    let refused = Error(Code::Ceremony);
    let (body, tag) = token.split_once('.').ok_or(refused)?;
    let json = unb64(body).map_err(|_| refused)?;
    let tag: [u8; 32] = unb64_array(tag).map_err(|_| refused)?;
    let expected = ctx.keys.ceremony_mac(&[LABEL, purpose.name().as_bytes(), &json])?;
    if !equal(&expected, &tag) {
        return Err(refused);
    }
    let state: State = serde_json::from_slice(&json).map_err(|_| refused)?;
    if state.expires <= ctx.now.0 {
        return Err(refused);
    }
    Ok(state)
}

/// Six digits from a MAC over the purpose, the account, the address and the challenge.
fn code_of(keys: &Keys, purpose: Purpose, state: &State, key: &str) -> Result<String, Error> {
    let user = state.user.map_or([0; 16], |u| u.0);
    let mac =
        keys.ceremony_mac(&[LABEL, b"code", purpose.name().as_bytes(), &user, key.as_bytes(), &state.challenge])?;
    let [a, b, c, d, ..] = mac;
    Ok(format!("{:06}", u32::from_be_bytes([a, b, c, d]) % 1_000_000))
}

fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn used_mark(challenge: &[u8; 32], expires: u64) -> Used {
    let mut input = Vec::from(LABEL);
    input.extend_from_slice(challenge);
    Used { hash: sha256(&input), expires: UnixTime(expires) }
}

/// The account with this lookup key.
pub async fn by_key(reader: &impl Reader, key: &str) -> Result<Option<Stored<User>>, Error> {
    Ok(reader.find_by::<User>("identifier", String::from(key).store()).await?.into_iter().next())
}

/// A minute limit and a day limit of codes for one sender: an account, or an address.
async fn sender_allowed(reader: &impl Reader, minute_key: &str, day_key: &str, now: UnixTime) -> Result<(), Error> {
    if counted(reader, minute_key, now, CODES_PER_MINUTE).await? >= CODES_PER_MINUTE {
        return Err(Code::RateLimited.into());
    }
    if counted(reader, day_key, now, CODES_PER_DAY).await? >= CODES_PER_DAY {
        return Err(Code::TooManyCodes.into());
    }
    Ok(())
}

/// The limits of the codes that one address gets, for every purpose together. Wrong codes and the daily count are per
/// address and client, so one client cannot block an address for everyone; the address has a higher daily cap over all
/// clients. Returns the marks that a code to the address writes.
pub(crate) async fn address_allowed(
    reader: &impl Reader,
    draws: &mut impl Draws,
    address: &Address,
    client: Option<&str>,
    now: UnixTime,
) -> Result<[Write; 3], Error> {
    let a = address_bucket(&address.key);
    let bucket = ip_bucket(client);
    let (wrong, all) = (format!("wrong.{a}.{bucket}"), format!("codes_to.{a}"));
    if counted(reader, &wrong, now, WRONG_CODES_PER_DAY).await? >= WRONG_CODES_PER_DAY
        || counted(reader, &all, now, ADDRESS_CODES_PER_DAY).await? >= ADDRESS_CODES_PER_DAY
    {
        return Err(Code::TooManyCodes.into());
    }
    let (minute, day) = (format!("email_code_to.{a}"), format!("codes_to.{a}.{bucket}"));
    sender_allowed(reader, &minute, &day, now).await?;
    Ok([mark(&minute, now, MINUTE, draws), mark(&day, now, DAY, draws), mark(&all, now, DAY, draws)])
}

fn wrong_mark(address: &Address, client: Option<&str>, now: UnixTime, draws: &mut impl Draws) -> Write {
    let key = format!("wrong.{}.{}", address_bucket(&address.key), ip_bucket(client));
    mark(&key, now, DAY, draws)
}

/// The longest age of the passkey use that changing the identifier needs, in seconds: as for adding a passkey.
pub const CHANGE_FRESH: u64 = 900;

/// The address for a notice, shortened: the first character of the local part and the domain, `j…@example.org`.
pub fn shortened(address: &Address) -> String {
    let (local, domain) = address.display.rsplit_once('@').unwrap_or(("", ""));
    let first = local.chars().next().map_or_else(String::new, Into::into);
    format!("{first}\u{2026}@{domain}")
}

/// Mails a code to a new address of the caller, or a mail without a code if an account has the address. Both answer a
/// state of the same form, which [`change_finish`] takes back. It needs a recent passkey use: a stolen session alone
/// must not move the account to another mailbox. `client` is the client address for the limits, also when the
/// application stores no addresses.
pub async fn change_start<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    mails: &impl Mails,
    fresh: Fresh<S>,
    client: Option<&str>,
    address: &str,
) -> Result<Decision<String>, Error> {
    const { assert!(S <= CHANGE_FRESH) };
    let user = fresh.user();
    let address = email::parse(address).ok_or(Code::InvalidRequest)?;
    let mine = format!("codes.{}", b64(&user.0));
    let minute = format!("email_code.{}", b64(&user.0));
    sender_allowed(reader, &minute, &mine, ctx.now).await?;
    let marks = address_allowed(reader, draws, &address, client, ctx.now).await?;
    let state = State {
        user: Some(user),
        address: address.display.clone(),
        challenge: draws.bytes("email_code"),
        expires: ctx.now.plus(CODE_MINUTES * 60).0,
    };
    let token = seal(ctx.keys, Purpose::Identifier, &state)?;
    let code = code_of(ctx.keys, Purpose::Identifier, &state, &address.key)?;
    let mailing = if by_key(reader, &address.key).await?.is_some() {
        Mailing::Known
    } else {
        Mailing::Code { code: &code, minutes: CODE_MINUTES }
    };
    let mut writes = Vec::from([
        mails.queue(ctx, draws, Purpose::Identifier, &address, mailing),
        Write::insert(ctx.event(draws, Some(user), "email_code")),
        mark(&mine, ctx.now, DAY, draws),
        mark(&minute, ctx.now, MINUTE, draws),
    ]);
    writes.extend(marks);
    Ok(Decision { out: token, writes })
}

/// Takes the mailed code back, with a recent passkey use. Right: the account's identifier becomes the address's lookup
/// key, `out` is the address as written, and the old address, if the identifier was one, gets a notice without a
/// link. Wrong, or the address has another account by now: the state is used up and the wrong code counts. Commit the
/// writes in both cases.
#[allow(clippy::too_many_arguments)]
pub async fn change_finish<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    mails: &impl Mails,
    fresh: Fresh<S>,
    client: Option<&str>,
    state: &str,
    code: &str,
) -> Result<Decision<Checked<Address>>, Error> {
    const { assert!(S <= CHANGE_FRESH) };
    let user = fresh.user();
    let state = open(ctx, Purpose::Identifier, state)?;
    if state.user != Some(user) {
        return Err(Code::Forbidden.into());
    }
    let used = used_mark(&state.challenge, state.expires);
    if reader.get::<Used>(&[used.hash.store()]).await?.is_some() {
        return Err(Code::Ceremony.into());
    }
    let address = email::parse(&state.address).ok_or(Code::InvalidRequest)?;
    let stored = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let right = same(code.trim(), &code_of(ctx.keys, Purpose::Identifier, &state, &address.key)?);
    let taken = by_key(reader, &address.key).await?.is_some_and(|a| a.row.id != user);
    if !right || taken {
        let writes = Vec::from([Write::insert(used), wrong_mark(&address, client, ctx.now, draws)]);
        return Ok(Decision { out: Checked::Wrong, writes });
    }
    let old = stored.row.identifier.as_deref().and_then(email::parse).filter(|old| old.key != address.key);
    let row = User { identifier: Some(address.key.clone()), ..stored.row.clone() };
    let event = ctx.event(draws, Some(user), "email_change");
    let mut writes = Vec::from([Write::insert(used), stored.replace(row), Write::insert(event)]);
    if let Some(old) = old {
        let new = shortened(&address);
        writes.push(mails.queue(ctx, draws, Purpose::Identifier, &old, Mailing::Changed { new: &new }));
    }
    Ok(Decision { out: Checked::Right(address), writes })
}
