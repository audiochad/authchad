//! Emailed codes for accounts whose identifier is an email address: a new address for an account, proved with a code.
//!
//! A code is six digits from a MAC over the account, the address and a random challenge: it is stored nowhere. The
//! client keeps a sealed state with the challenge and gives it back with the code. A state works once: a wrong code uses
//! it up. Limits count codes per account, per address (a `+tag` counts as the address) and per address and client, and
//! wrong codes per address and client. An address that another account has gets the same answer and a mail without a
//! code, so the answer tells nobody whether the address has an account.
//!
//! Open signup works the same way: a proved address gets a short invite for itself, and the person signs up with it
//! and a passkey as with any invite.
//!
//! [`sign_in`] opens an account with a mail alone, if the configuration allows it, and [`confirm`] proves one action of
//! such an account with a second mail.
#![no_std]

extern crate alloc;

pub mod confirm;

pub use auth_chad_recovery::About;
pub mod sign_in;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::crypto::{equal, sha256};
use auth_chad_core::email::{self, Address};
use auth_chad_core::encoding::{b64, b64_into, unb64, unb64_array};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Invite, Used, User};
use auth_chad_core::shared::{address_bucket, counted, ip_bucket, mark, place};
use auth_chad_core::{
    Code, Ctx, Decision, Draws, Error, Fresh, Keys, Reader, SessionId, Stored, UnixTime, UserId, Write, token_hash,
};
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

/// Kinds of the outbox entries of [`Outbox`]. `EMAIL_CODE`, `EMAIL_SIGN_IN` and `EMAIL_CONFIRM` have a secret: the entry is removed when it is sent.
pub const EMAIL_CODE: &str = auth_chad_recovery::EMAIL_CODE;
pub const EMAIL_CONFIRM: &str = auth_chad_recovery::EMAIL_CONFIRM;
pub const EMAIL_SIGN_IN: &str = auth_chad_recovery::EMAIL_SIGN_IN;
pub const EMAIL_KNOWN: &str = auth_chad_recovery::EMAIL_KNOWN;
pub const EMAIL_CHANGED: &str = auth_chad_recovery::EMAIL_CHANGED;

/// What a code proves.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Purpose {
    /// A new address for an account.
    Identifier,
    /// The address of a new account.
    Signup,
    /// The address of an account, to open a session.
    SignIn,
    /// The address of an account, to confirm an action.
    Confirm,
}

impl Purpose {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Identifier => "identifier",
            Self::Signup => "signup",
            Self::SignIn => "sign_in",
            Self::Confirm => "confirm",
        }
    }
}

/// What the mail to the address says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mailing<'a> {
    /// The code, which works for `minutes`.
    Code { code: &'a str, minutes: u64 },
    /// A sign-in link and its code, which work for `minutes`.
    Link { token: &'a str, code: &'a str, minutes: u64 },
    /// A code that confirms `action`, which works for `minutes`, and the details that it approves.
    Confirm { action: &'a str, about: Option<About<'a>>, code: &'a str, minutes: u64 },
    /// The address has an account: no code. For [`Purpose::Signup`] and [`Purpose::SignIn`], say how to log in; for [`Purpose::Identifier`],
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
            Mailing::Link { token, code, minutes } => (EMAIL_SIGN_IN, format!("{token} {code} {minutes}")),
            Mailing::Confirm { action, about: None, code, minutes } => {
                (EMAIL_CONFIRM, format!("{action} {code} {minutes}"))
            }
            Mailing::Confirm { action, about: Some(about), code, minutes } => {
                (EMAIL_CONFIRM, format!("{action} {code} {minutes}\n{}", about.lines()))
            }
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
    /// For [`Purpose::Confirm`] only.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    session: Option<SessionId>,
    /// For [`Purpose::Confirm`] only.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    action: Option<String>,
    /// For [`Purpose::SignIn`] only: see [`sign_in::SignedIn::link`].
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        with = "auth_chad_core::encoding::serde_b64::option_array"
    )]
    link: Option<[u8; 32]>,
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

/// A minute limit and a day limit of codes for one sender: an account, a session, or an address. Returns the writes that
/// count one code. Codes at the same moment do not pass the limits: see [`place`].
async fn sender_allowed(
    reader: &impl Reader,
    minute_key: &str,
    day_key: &str,
    now: UnixTime,
) -> Result<[Write; 2], Error> {
    let minute = place(reader, minute_key, now, MINUTE, CODES_PER_MINUTE).await?.ok_or(Code::RateLimited)?;
    let day = place(reader, day_key, now, DAY, CODES_PER_DAY).await?.ok_or(Code::TooManyCodes)?;
    Ok([minute, day])
}

/// The limits of the codes that one address gets, for every purpose together. Wrong codes and the daily count are per
/// address and client, so one client cannot block an address for everyone; the address has a higher daily cap over all
/// clients. Returns the writes that count a code to the address.
pub(crate) async fn address_allowed(
    reader: &impl Reader,
    address: &Address,
    client: Option<&str>,
    now: UnixTime,
) -> Result<[Write; 3], Error> {
    let a = address_bucket(&address.key);
    let bucket = ip_bucket(client);
    let (wrong, all) = (format!("wrong.{a}.{bucket}"), format!("codes_to.{a}"));
    if counted(reader, &wrong, now, WRONG_CODES_PER_DAY).await? >= WRONG_CODES_PER_DAY {
        return Err(Code::TooManyCodes.into());
    }
    let all = place(reader, &all, now, DAY, ADDRESS_CODES_PER_DAY).await?.ok_or(Code::TooManyCodes)?;
    let (minute, day) = (format!("email_code_to.{a}"), format!("codes_to.{a}.{bucket}"));
    let [minute, day] = sender_allowed(reader, &minute, &day, now).await?;
    Ok([minute, day, all])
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
    let mine = sender_allowed(reader, &minute, &mine, ctx.now).await?;
    let marks = address_allowed(reader, &address, client, ctx.now).await?;
    let state = State {
        user: Some(user),
        session: None,
        action: None,
        link: None,
        address: address.display.clone(),
        challenge: draws.bytes("email_code"),
        expires: ctx.now.plus(CODE_MINUTES * 60).0,
    };
    let token = seal(ctx.keys, Purpose::Identifier, &state)?;
    let code = code_of(ctx.keys, Purpose::Identifier, &state, &address.key)?;
    let known = by_key(reader, &address.key).await?;
    let to = known.as_ref().and_then(stored_address).unwrap_or_else(|| address.clone());
    let mailing = if known.is_some() { Mailing::Known } else { Mailing::Code { code: &code, minutes: CODE_MINUTES } };
    let mut writes = Vec::from([
        mails.queue(ctx, draws, Purpose::Identifier, &to, mailing),
        Write::insert(ctx.event(draws, Some(user), "email_code")),
    ]);
    writes.extend(mine);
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

/// How long the invite of a proved address works: the time to choose a name and create a passkey.
pub const SIGNUP_INVITE_MINUTES: u64 = 30;
/// The highest limit per hour of [`OpenSignup`].
pub const MAX_PER_HOUR: u32 = 10_000;
/// The most domains in each list of [`OpenSignup`].
pub const MAX_DOMAINS: usize = 1_000;
const HOUR: u64 = 60 * 60;

/// Who may sign up with a mailed code, and how often.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct OpenSignup {
    /// Signup codes for one client in an hour.
    pub per_ip_per_hour: u32,
    /// Signup codes for the whole server in an hour.
    pub per_hour: u32,
    /// Signup codes for the addresses of one domain in an hour.
    pub per_domain_per_hour: u32,
    /// Lower-case domains whose addresses cannot sign up.
    pub blocked_domains: Vec<String>,
    /// If not empty, the only lower-case domains whose addresses can sign up.
    pub allowed_domains: Vec<String>,
}

impl Default for OpenSignup {
    fn default() -> Self {
        Self {
            per_ip_per_hour: 5,
            per_hour: 100,
            per_domain_per_hour: 100,
            blocked_domains: Vec::new(),
            allowed_domains: Vec::new(),
        }
    }
}

/// A domain of a list: lower-case ASCII, a dot, no empty or hyphen-edged label, at most 253 bytes.
pub fn valid_domain(domain: &str) -> bool {
    let labels_ok = domain.split('.').all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    });
    domain.len() <= 253 && domain.contains('.') && labels_ok
}

impl OpenSignup {
    /// May an address of this lower-case domain sign up? A blocked domain never; with an allow list, only its domains.
    pub fn allows(&self, domain: &str) -> bool {
        let listed = |list: &[String]| list.iter().any(|d| d == domain);
        !listed(&self.blocked_domains) && (self.allowed_domains.is_empty() || listed(&self.allowed_domains))
    }

    /// Limits within 1 and [`MAX_PER_HOUR`], at most [`MAX_DOMAINS`] valid domains in each list.
    pub fn valid(&self) -> bool {
        let limits = [self.per_ip_per_hour, self.per_hour, self.per_domain_per_hour];
        let lists = [&self.blocked_domains, &self.allowed_domains];
        limits.iter().all(|n| (1..=MAX_PER_HOUR).contains(n))
            && lists.iter().all(|l| l.len() <= MAX_DOMAINS && l.iter().all(|d| valid_domain(d)))
    }
}

fn wide(n: u32) -> usize {
    usize::try_from(n).unwrap_or(usize::MAX)
}

/// Room in the counts of an hour for the whole server and for the domain of `address`, or `None`. `name` keeps the counts of
/// open signup and of sign-in apart. Returns the marks that count the address.
async fn hourly(
    reader: &impl Reader,
    draws: &mut impl Draws,
    name: &str,
    (all, per_domain): (u32, u32),
    address: &Address,
    now: UnixTime,
) -> Result<Option<[Write; 2]>, Error> {
    let (all, per_domain) = (wide(all.min(MAX_PER_HOUR)), wide(per_domain.min(MAX_PER_HOUR)));
    let by_domain = format!("{name}_domain.{}", address.domain());
    if counted(reader, name, now, all).await? >= all
        || counted(reader, &by_domain, now, per_domain).await? >= per_domain
    {
        return Ok(None);
    }
    Ok(Some([mark(name, now, HOUR, draws), mark(&by_domain, now, HOUR, draws)]))
}

/// The address of an account, as it is stored. A mail goes there, and not to the spelling of whoever asks.
pub(crate) fn stored_address(user: &Stored<User>) -> Option<Address> {
    user.row.identifier.as_deref().and_then(email::parse)
}

/// Mails a signup code to `address`, or, if an account has it, a mail that says so. Both answer a state of the same
/// form, and both write the same marks, so the answer tells nobody whether the address has an account. `client` is the
/// client address for the limits.
pub async fn signup_start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    mails: &impl Mails,
    settings: &OpenSignup,
    client: Option<&str>,
    address: &str,
) -> Result<Decision<String>, Error> {
    let address = email::parse(address).ok_or(Code::InvalidRequest)?;
    let by_ip = format!("signup_ip.{}", ip_bucket(client));
    let per_ip = wide(settings.per_ip_per_hour);
    if counted(reader, &by_ip, ctx.now, per_ip).await? >= per_ip {
        return Err(Code::RateLimited.into());
    }
    let limits = (settings.per_hour, settings.per_domain_per_hour);
    let signup_marks = hourly(reader, draws, "signup", limits, &address, ctx.now).await?.ok_or(Code::RateLimited)?;
    if !settings.allows(address.domain()) {
        return Err(Code::DomainRefused.into());
    }
    let marks = address_allowed(reader, &address, client, ctx.now).await?;
    let state = State {
        user: None,
        session: None,
        action: None,
        link: None,
        address: address.display.clone(),
        challenge: draws.bytes("signup_code"),
        expires: ctx.now.plus(CODE_MINUTES * 60).0,
    };
    let token = seal(ctx.keys, Purpose::Signup, &state)?;
    let code = code_of(ctx.keys, Purpose::Signup, &state, &address.key)?;
    let known = by_key(reader, &address.key).await?;
    let to = known.as_ref().and_then(stored_address).unwrap_or_else(|| address.clone());
    let mailing = if known.is_some() { Mailing::Known } else { Mailing::Code { code: &code, minutes: CODE_MINUTES } };
    let mut writes = Vec::from([mails.queue(ctx, draws, Purpose::Signup, &to, mailing)]);
    writes.push(mark(&by_ip, ctx.now, HOUR, draws));
    writes.extend(signup_marks);
    writes.extend(marks);
    Ok(Decision { out: token, writes })
}

/// Takes the signup code back. Right: `out` is the token of an invite for the proved address, valid for
/// [`SIGNUP_INVITE_MINUTES`], whose identifier is the address's key and whose data is `data(address)`. Sign up with it
/// as with any invite. Wrong, or the address has an account: the state is used up and the wrong code counts. An address
/// that has an account has no right code. Commit the writes in both cases.
pub async fn signup_finish(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    client: Option<&str>,
    state: &str,
    code: &str,
    data: impl FnOnce(&Address) -> String,
) -> Result<Decision<Checked<String>>, Error> {
    let state = open(ctx, Purpose::Signup, state)?;
    let used = used_mark(&state.challenge, state.expires);
    if reader.get::<Used>(&[used.hash.store()]).await?.is_some() {
        return Err(Code::Ceremony.into());
    }
    let address = email::parse(&state.address).ok_or(Code::InvalidRequest)?;
    let right = same(code.trim(), &code_of(ctx.keys, Purpose::Signup, &state, &address.key)?);
    if !right || by_key(reader, &address.key).await?.is_some() {
        let writes = Vec::from([Write::insert(used), wrong_mark(&address, client, ctx.now, draws)]);
        return Ok(Decision { out: Checked::Wrong, writes });
    }
    let invite = draws.token("invite");
    let minutes = (SIGNUP_INVITE_MINUTES * 60).min(ctx.config.limits.invite);
    let row = Invite {
        hash: token_hash(&invite),
        tenant: ctx.tenant,
        creator: None,
        identifier: Some(address.key.clone()),
        data: data(&address),
        created: ctx.now,
        expires: ctx.now.plus(minutes),
    };
    Ok(Decision { out: Checked::Right(invite), writes: Vec::from([Write::insert(used), Write::insert(row)]) })
}

#[cfg(test)]
mod tests {
    use alloc::string::ToString;

    use super::*;

    fn settings(blocked: &[&str], allowed: &[&str]) -> OpenSignup {
        let list = |l: &[&str]| l.iter().map(ToString::to_string).collect();
        OpenSignup { blocked_domains: list(blocked), allowed_domains: list(allowed), ..OpenSignup::default() }
    }

    #[test]
    fn domains_are_strict() {
        for good in ["example.com", "mail.example.co", "xn--bcher-kva.example", "a-b.example"] {
            assert!(valid_domain(good), "{good}");
        }
        for bad in ["", "example", "Example.com", ".example.com", "example..com", "-a.example", "a-.example", "a b.com"]
        {
            assert!(!valid_domain(bad), "{bad}");
        }
        assert!(!valid_domain(&format!("{}.com", "a".repeat(64))));
        assert!(OpenSignup::default().valid());
        assert!(!settings(&["Example.com"], &[]).valid());
        assert!(!OpenSignup { per_hour: 0, ..OpenSignup::default() }.valid());
        assert!(!OpenSignup { per_hour: MAX_PER_HOUR + 1, ..OpenSignup::default() }.valid());
    }

    #[test]
    fn a_blocked_domain_never_and_an_allow_list_only_its_domains() {
        assert!(settings(&[], &[]).allows("example.com"));
        assert!(!settings(&["example.com"], &[]).allows("example.com"));
        assert!(settings(&["example.com"], &[]).allows("sub.example.com"), "exact domains only");
        let company = settings(&["old.example.com"], &["example.com", "old.example.com"]);
        assert!(company.allows("example.com"));
        assert!(!company.allows("example.org"));
        assert!(!company.allows("old.example.com"), "a blocked domain wins");
    }
}
