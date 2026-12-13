//! Sign-in by email link, for accounts whose identifier is a proved address ([`EmailLinks`], spec 19).
//!
//! [`start`] answers a sealed state and reads nothing about the address. [`mail`] does everything that depends on the
//! address: run it after the answer. The mail has a link with a random token, stored as a hash, and a code for the
//! client that asked. [`finish`] takes either, and the row of the token makes both single use.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::email::{self, Address};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{AuthCode, CodeKind, Passkey, Used, User};
use auth_chad_core::shared::{counted, ip_bucket, mark};
use auth_chad_core::{
    Code, Ctx, Decision, Draws, EmailLinks, Error, Keys, Proved, Reader, SignupMode, Stored, UnixTime, UserId,
    WithoutPasskey, Write, token_hash,
};

use crate::{
    Checked, HOUR, LABEL, Mailing, Mails, OpenSignup, Purpose, State, address_allowed, by_key, hourly, open, same,
    seal, stored_address, used_mark, wrong_mark,
};

/// Links that one client can ask for in an hour, for all addresses together.
pub const LINKS_PER_CLIENT_PER_HOUR: usize = 30;
/// 32 characters without I, L, O and U: 5 bits each.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// The settings, or `not_found` while sign-in by email link is off.
pub fn settings(ctx: &Ctx<'_>) -> Result<EmailLinks, Error> {
    ctx.config.email_links.ok_or_else(|| Code::NotFound.into())
}

/// How long a link and its code work, in minutes.
pub fn minutes(ctx: &Ctx<'_>) -> u64 {
    (ctx.config.limits.email_link / 60).max(1)
}

/// A link that was asked for and not mailed yet. It has the secrets of the mail.
pub struct Asked {
    address: Address,
    token: String,
    code: String,
    expires: u64,
}

impl Asked {
    pub const fn address(&self) -> &Address {
        &self.address
    }
}

/// Eight characters, 40 bits, from a MAC over the purpose and `parts`. Stored nowhere.
pub(crate) fn short_code(keys: &Keys, purpose: Purpose, parts: &[&[u8]]) -> Result<String, Error> {
    let mut all = Vec::from([LABEL, b"code", purpose.name().as_bytes()]);
    all.extend_from_slice(parts);
    let mac = keys.ceremony_mac(&all)?;
    let chars = mac.iter().take(8).filter_map(|b| ALPHABET.get(usize::from(b % 32)));
    Ok(chars.map(|c| char::from(*c)).collect())
}

fn code_of(keys: &Keys, state: &State, key: &str) -> Result<String, Error> {
    short_code(keys, Purpose::SignIn, &[key.as_bytes(), &state.challenge])
}

/// What a person typed, without spaces and dashes, and with the characters that look alike as the alphabet has them.
pub(crate) fn typed(code: &str) -> String {
    let kept = code.chars().filter(|c| !c.is_whitespace() && *c != '-').map(|c| c.to_ascii_uppercase());
    kept.map(|c| match c {
        'O' => '0',
        'I' | 'L' => '1',
        c => c,
    })
    .collect()
}

/// Asks for a link. The answer, the reads and the writes are the same for every address. Commit the writes, answer the
/// state, and then give [`Asked`] to [`mail`]. `link` names a login at another provider that waits in this client, if the
/// person wants to link it: it comes back in [`SignedIn::link`].
pub async fn start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    client: Option<&str>,
    address: &str,
    link: Option<[u8; 32]>,
) -> Result<Decision<(String, Asked)>, Error> {
    settings(ctx)?;
    let address = email::parse(address).ok_or(Code::InvalidRequest)?;
    let by_client = format!("sign_in_ip.{}", ip_bucket(client));
    if counted(reader, &by_client, ctx.now, LINKS_PER_CLIENT_PER_HOUR).await? >= LINKS_PER_CLIENT_PER_HOUR {
        return Err(Code::RateLimited.into());
    }
    let token = draws.token("sign_in");
    let state = State {
        user: None,
        session: None,
        action: None,
        link,
        address: address.display.clone(),
        challenge: token_hash(&token),
        expires: ctx.now.plus(ctx.config.limits.email_link).0,
    };
    let code = code_of(ctx.keys, &state, &address.key)?;
    let sealed = seal(ctx.keys, Purpose::SignIn, &state)?;
    let asked = Asked { address, token, code, expires: state.expires };
    Ok(Decision { out: (sealed, asked), writes: [mark(&by_client, ctx.now, HOUR, draws)].into() })
}

pub(crate) async fn has_passkey(reader: &impl Reader, user: UserId) -> Result<bool, Error> {
    Ok(!reader.find_by::<Passkey>("user", user.store()).await?.is_empty())
}

/// Queues the mail of a link that was asked for, after the answer. An account that logs in with its passkey gets
/// [`Mailing::Known`]. A disabled account, a limited address, and an unknown address without permission get no mail.
/// `may_join` is the application's decision about an address without an account; `lists` has the domains of open signup,
/// which apply to such an address.
///
/// Every address counts as one that got a code, because other routes show that limit, and
/// takes a place in the counts of [`EmailLinks`], which refuse only an address without an account. A commit that fails with a conflict
/// met another code to the address at the same moment: decide again.
#[allow(clippy::too_many_arguments)]
pub async fn mail(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    mails: &impl Mails,
    lists: &OpenSignup,
    client: Option<&str>,
    asked: &Asked,
    may_join: bool,
) -> Result<Decision<()>, Error> {
    let links = settings(ctx)?;
    let mut writes = Vec::from(address_allowed(reader, &asked.address, client, ctx.now).await?);
    // Every address takes a place, so that the last one does not show which of them have an account.
    let mut room = false;
    if joins(ctx, links) {
        let limits = (links.per_hour, links.per_domain_per_hour);
        let marks = hourly(reader, draws, "sign_in_all", limits, &asked.address, ctx.now).await?;
        room = marks.is_some();
        writes.extend(marks.into_iter().flatten());
    }
    let user = by_key(reader, &asked.address.key).await?;
    let stored = user.as_ref().and_then(stored_address);
    let to = stored.as_ref().unwrap_or(&asked.address);
    let mailed = match &user {
        Some(u) if u.row.disabled => false,
        Some(u) if !links.with_passkey && has_passkey(reader, u.row.id).await? => {
            writes.push(mails.queue(ctx, draws, Purpose::SignIn, to, Mailing::Known));
            false
        }
        Some(_) => true,
        None => may_join && room && lists.allows(to.domain()),
    };
    if mailed {
        let mailing = Mailing::Link { token: &asked.token, code: &asked.code, minutes: minutes(ctx) };
        writes.push(mails.queue(ctx, draws, Purpose::SignIn, to, mailing));
        writes.push(Write::insert(AuthCode {
            hash: token_hash(&asked.token),
            kind: CodeKind::SignIn,
            tenant: ctx.tenant,
            user: user.as_ref().map(|u| u.row.id),
            client: String::new(),
            data: to.display.clone(),
            grant: None,
            expires: UnixTime(asked.expires),
        }));
    }
    Ok(Decision { out: (), writes })
}

fn joins(ctx: &Ctx<'_>, links: EmailLinks) -> bool {
    links.new_accounts && ctx.config.policy.allows(SignupMode::App)
}

/// What a client gives back from the mail.
#[derive(Clone, Copy)]
pub enum Answer<'a> {
    /// The link, after the person pressed the button of its page. The session opens where the button is. `state` shows
    /// that this client asked for the link; another client needs the `address` that the person typed. So a link that
    /// someone else sent cannot sign a person in to a strange account. With [`EmailLinks::confirm_by_press`], another
    /// client sends neither, after its page showed the address of [`peek`].
    Link { token: &'a str, state: Option<&'a str>, address: Option<&'a str> },
    /// The code, in the client that asked for it.
    Code { state: &'a str, code: &'a str },
}

/// A person who proved an address. `proved` opens a session in the same commit.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct SignedIn {
    pub user: User,
    /// The address, which this sign-in proved.
    pub address: Address,
    /// The account is new, in the same commit.
    pub created: bool,
    pub proved: Proved,
    /// The login at another provider that the request for this mail named. `None` also if another client uses the link.
    pub link: Option<[u8; 32]>,
}

async fn link(ctx: &Ctx<'_>, reader: &impl Reader, hash: [u8; 32]) -> Result<Stored<AuthCode>, Error> {
    let found = reader.get::<AuthCode>(&[hash.store()]).await?;
    let ok = |c: &AuthCode| c.kind == CodeKind::SignIn && c.tenant == ctx.tenant && c.expires > ctx.now;
    found.filter(|c| ok(&c.row)).ok_or_else(|| Code::Ceremony.into())
}

/// The address that a link was mailed to, masked: its first character, `•••` and the domain. The page of the link in
/// another client shows it before the button ([`EmailLinks::confirm_by_press`], else `not_found`). It reads one row and
/// writes nothing, so the link still works. A token that is unknown, used, expired or of another purpose is
/// `ceremony_invalid`. The answer shows no account: every link has an address, also one without an account.
pub async fn peek(ctx: &Ctx<'_>, reader: &impl Reader, token: &str) -> Result<String, Error> {
    if !settings(ctx)?.confirm_by_press {
        return Err(Code::NotFound.into());
    }
    let found = link(ctx, reader, token_hash(token)).await?;
    let mailed = email::parse(&found.row.data).ok_or(Code::Ceremony)?;
    Ok(masked(&mailed))
}

/// `j•••@example.com` for `jane@example.com`.
pub fn masked(address: &Address) -> String {
    let first = address.display.chars().next().unwrap_or('•');
    format!("{first}•••@{}", address.domain())
}

/// Signs a person in with the link or the code. The row of the token goes, so each works once, and one ends the other. A
/// link that is refused with `unconfirmed` still works. A wrong code uses up the state of its client and counts, and the
/// link still works. Commit the writes in both cases.
pub async fn finish(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    client: Option<&str>,
    answer: Answer<'_>,
) -> Result<Decision<Checked<SignedIn>>, Error> {
    let links = settings(ctx)?;
    let (found, address, used, waits) = match answer {
        Answer::Link { token, state, address } => {
            let hash = token_hash(token);
            let found = link(ctx, reader, hash).await?;
            let mailed = email::parse(&found.row.data).ok_or(Code::Ceremony)?;
            let asked = state.and_then(|s| open(ctx, Purpose::SignIn, s).ok()).filter(|s| s.challenge == hash);
            // A state of another mail is no press on the page of `peek`, which the client shows without a state.
            let pressed = links.confirm_by_press && state.is_none() && address.is_none();
            let typed = || address.and_then(email::parse).is_some_and(|a| a.key == mailed.key);
            if asked.is_none() && !pressed && !typed() {
                return Err(Code::Unconfirmed.into());
            }
            (found, mailed, None, asked.and_then(|s| s.link))
        }
        Answer::Code { state, code } => {
            let state = open(ctx, Purpose::SignIn, state)?;
            let used = used_mark(&state.challenge, state.expires);
            if reader.get::<Used>(&[used.hash.store()]).await?.is_some() {
                return Err(Code::Ceremony.into());
            }
            let address = email::parse(&state.address).ok_or(Code::Ceremony)?;
            if !same(&typed(code), &code_of(ctx.keys, &state, &address.key)?) {
                let writes = [Write::insert(used), wrong_mark(&address, client, ctx.now, draws)].into();
                return Ok(Decision { out: Checked::Wrong, writes });
            }
            let found = link(ctx, reader, state.challenge).await?;
            let mailed = email::parse(&found.row.data).ok_or(Code::Ceremony)?;
            (found, mailed, Some(Write::insert(used)), state.link)
        }
    };
    let refused = Error(Code::Ceremony);
    let mut writes = Vec::from([found.delete()]);
    writes.extend(used);
    let known = by_key(reader, &address.key).await?;
    let created = known.is_none();
    let user = if let Some(u) = known {
        let same_user = found.row.user.is_none_or(|id| id == u.row.id);
        if u.row.disabled || !same_user || (!links.with_passkey && has_passkey(reader, u.row.id).await?) {
            return Err(refused);
        }
        // Not `require`: a first passkey at the same moment ends the sessions that it sees.
        writes.push(u.touch());
        u.row
    } else {
        if found.row.user.is_some() || !joins(ctx, links) {
            return Err(refused);
        }
        let user = User {
            id: UserId(draws.bytes("user")),
            identifier: Some(address.key.clone()),
            created: ctx.now,
            disabled: false,
            hold_until: None,
            recovered_at: None,
        };
        writes.push(Write::insert(user.clone()));
        user
    };
    let mut event = ctx.event(draws, Some(user.id), if created { "signup" } else { "login" });
    event.target = Some("email_link".into());
    writes.push(Write::insert(event));
    let proved = Proved::without_passkey(user.id, WithoutPasskey::EmailLink);
    Ok(Decision { out: Checked::Right(SignedIn { user, address, created, proved, link: waits }), writes })
}
