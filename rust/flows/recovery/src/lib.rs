#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use auth_chad_core::ceremony;
use auth_chad_core::crypto::hkdf;
use auth_chad_core::encoding::{b64, invisible, labelled};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{
    ApiKey, AuthCode, Device, Envelope, ExternalIdentity, Grant, Outbox, Passkey, Recovery, RecoveryKey,
    RecoveryMethod, Session, Token, User,
};
use auth_chad_core::{
    Authenticated, Clock, Code, CommitError, Ctx, Decision, Draws, Error, Fresh, Method, Proved, Reader, Store, Stored,
    UnixTime, UserId, Write, owner, shared, token_hash,
};
use auth_chad_keys::{MlDsa65Key, MlDsa65Signer, PublicKey, SigningKey};
use auth_chad_passkey::{CreationOptions, Names, NewCredential, check_new, creation_options};
use auth_chad_session::end_everything;
use serde::{Deserialize, Serialize};

/// Kinds of outbox entries. `data` of `RECOVERY_LINK` is a secret: remove the entry when the mail is sent.
pub const RECOVERY_LINK: &str = "recovery_link";
pub const RECOVERY_NOTICE: &str = "recovery_notice";
pub const RECOVERED: &str = "recovered";
/// An emailed code: `data` is `<purpose> <code> <minutes>`, and a secret.
pub const EMAIL_CODE: &str = "email_code";
/// A mail without a code to an address that has an account: `data` is `<purpose>`.
pub const EMAIL_KNOWN: &str = "email_known";
/// A notice to the old address of an account whose address changed: `data` is the new address, shortened.
pub const EMAIL_CHANGED: &str = "email_changed";
/// A sign-in link and its code: `data` is `<token> <code> <minutes>`, and a secret.
pub const EMAIL_SIGN_IN: &str = "email_sign_in";
/// A code that confirms an action: `data` is `<action> <code> <minutes>`, and a secret.
pub const EMAIL_CONFIRM: &str = "email_confirm";
/// A code that approves a machine (spec 07), and a secret. It reaches the application as [`Mail::App`] of this kind: read it
/// with [`Mail::machine_code`].
pub const MACHINE_CONFIRM: &str = "machine_confirm";
pub use auth_chad_core::outbox::{IDENTITY_CHANGED, PASSKEY_CHANGED, PASSWORD_CHANGED, TOTP_CHANGED, TOTP_FAILED};

async fn active(reader: &impl Reader, user: UserId) -> Result<Stored<User>, Error> {
    reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or_else(|| Code::Forbidden.into())
}

/// An outbox entry, for the commit of the change that sends it. [`deliver`] gives an entry of a kind that the library does
/// not know to the application as [`Mail::App`].
pub use auth_chad_core::outbox::queue;

/// How long a sender holds an entry, and how long a failed entry waits.
pub const MAIL_LEASE_SECS: u64 = 60;
const MAX_ATTEMPTS: u32 = 5;

/// A message that the application sends. It chooses the words.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mail<'a> {
    /// `token` is a secret, for a link to a page with a button. It works after the wait.
    Link { to: &'a str, token: &'a str },
    /// Someone asked for a recovery. The owner can cancel it until then.
    Notice { to: &'a str, ready_at: UnixTime },
    /// A code that proves `to`, for `purpose` (`identifier` or `signup`). `code` is a secret.
    Code { to: &'a str, purpose: &'a str, code: &'a str, minutes: u64 },
    /// Sign-in by email link. Both are secrets. `token` is for a link to a page with a button, after the `#` of its
    /// address. `code` is for the application that asked, for example on another device.
    SignIn { to: &'a str, token: &'a str, code: &'a str, minutes: u64 },
    /// A person without a passkey confirms `action`, a name such as `delete_account`. Say what the action does: a thief
    /// of the session can ask for this mail. `about` has the details of an API key or a consent: show them, so that the
    /// person sees that the code is for what they started. `code` is a secret.
    Confirm { to: &'a str, action: &'a str, about: Option<About<'a>>, code: &'a str, minutes: u64 },
    /// `to` has an account, so the mail for `purpose` has no code: for `signup` and `sign_in` it says how to log in, for
    /// `identifier` that the address belongs to an account. `sign_in` is an account that logs in with its passkey.
    Known { to: &'a str, purpose: &'a str },
    /// The account of `to` now has another address, shortened in `new` (for example `j…@example.org`). No link.
    Changed { to: &'a str, new: &'a str },
    /// A passkey was added to the account of `to` (`added`), or removed from it. No link.
    Passkey { to: &'a str, added: bool },
    /// The provider `issuer` can sign in to the account of `to` from now on (`added`), or not any more. No link.
    Identity { to: &'a str, issuer: &'a str, added: bool },
    /// The password of the account of `to` was `added`, `changed` or `removed` (spec 22). No link.
    Password { to: &'a str, change: &'a str },
    /// TOTP of the account of `to` was `added`, or removed (spec 23). No link.
    Totp { to: &'a str, added: bool },
    /// Somebody typed the right password of the account of `to`, then wrong TOTP codes until the sign-in ended (spec 23):
    /// say that the password is known, and ask for a new one. No link. At most one an hour for an account.
    TotpFailed { to: &'a str },
    /// An entry that the application queued with [`queue`], of its own kind. Or the code that approves a machine, of the kind
    /// [`MACHINE_CONFIRM`]: ask [`Mail::machine_code`] first.
    App { kind: &'a str, to: &'a str, data: &'a str },
}

impl<'a> Mail<'a> {
    /// The code that approves a machine, if this is one.
    pub fn machine_code(&self) -> Option<MachineCode<'a>> {
        match *self {
            Self::App { kind: MACHINE_CONFIRM, to, data } => MachineCode::read(to, data),
            _ => None,
        }
    }
}

/// A program that asks to be approved as a machine, for the mail to the person who approves it. `name`, `scope` and `data`
/// are untrusted text of the program. [`MachineCode::text`] shows how to quote them.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct Machine<'a> {
    /// What the program calls itself. Nobody checked it.
    pub name: &'a str,
    /// The scope of its request, as the application understands it.
    pub scope: &'a str,
    /// The code of its request, as the program shows it: `BCDF-GHJK`.
    pub user_code: &'a str,
    /// The fingerprint of its keys, as the program shows it.
    pub fingerprint: &'a str,
    /// The data of its request, as the program sent it: any text, also with control characters. If it gives the machine
    /// more than its scope says, the mail must say so in the application's own words. [`MachineCode::text`] does not show it.
    pub data: &'a str,
}

/// The most characters of the scope of a [`Machine`].
pub const MAX_MACHINE_SCOPE: usize = 200;

impl<'a> Machine<'a> {
    pub const fn new(name: &'a str, scope: &'a str, user_code: &'a str, fingerprint: &'a str) -> Self {
        Self { name, scope, user_code, fingerprint, data: "" }
    }

    /// With the data of the request.
    #[must_use]
    pub const fn with_data(self, data: &'a str) -> Self {
        Self { data, ..self }
    }

    /// Can a mail show these details in full? The scope has at most [`MAX_MACHINE_SCOPE`] characters, all of them of an
    /// `OAuth` scope (RFC 6749, section 3.3) or spaces.
    pub fn fits(&self) -> bool {
        let scope = |b: u8| matches!(b, 0x20 | 0x21 | 0x23..=0x5b | 0x5d..=0x7e);
        let one_word = |text: &str| !text.contains(char::is_whitespace);
        self.scope.len() <= MAX_MACHINE_SCOPE
            && self.scope.bytes().all(scope)
            && one_word(self.user_code)
            && one_word(self.fingerprint)
    }

    /// The data of an outbox entry of the kind [`MACHINE_CONFIRM`]: check [`fits`](Machine::fits) first. The program's own
    /// data comes last, so it can hold any text.
    pub fn entry(&self, code: &str, minutes: u64) -> String {
        let Self { name, scope, user_code, fingerprint, data } = self;
        format!("{user_code} {fingerprint} {code} {minutes}\n{scope}\n{}\n{data}", shown(name))
    }
}

/// The mail with the code that approves a machine ([`Mail::machine_code`]).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub struct MachineCode<'a> {
    pub to: &'a str,
    pub machine: Machine<'a>,
    /// A secret: the person types it on the approval page. It is not the code of the request.
    pub code: &'a str,
    pub minutes: u64,
}

impl<'a> MachineCode<'a> {
    fn read(to: &'a str, data: &'a str) -> Option<Self> {
        let mut lines = data.splitn(4, '\n');
        let (first, scope, name, data) = (lines.next()?, lines.next()?, lines.next()?, lines.next()?);
        let mut words = first.split(' ');
        let (user_code, fingerprint, code) = (words.next()?, words.next()?, words.next()?);
        let minutes = words.next()?.parse().ok()?;
        if words.next().is_some() {
            return None;
        }
        Some(Self { to, machine: Machine { name, scope, user_code, fingerprint, data }, code, minutes })
    }

    /// The mail as plain text in English, for an application without words of its own. It quotes the name and the scope. A
    /// quote in them, also a typographic one, is escaped, and the dots of an address and the `:` of `://` get brackets, so
    /// that a mail program makes no link of them. They can still be a misleading sentence, or a telephone number. It does not show
    /// [`Machine::data`].
    pub fn text(&self) -> String {
        let Self { machine: Machine { name, scope, user_code, fingerprint, .. }, code, minutes, .. } = self;
        let (name, scope) = (unlinked(name), unlinked(scope));
        let scope = if scope.is_empty() { scope } else { format!("It asks for: {scope:?}\n") };
        format!(
            "A program that calls itself {name:?} asks for access through your account. Nobody checked this name.\n\n\
             Request: {user_code}\nFingerprint: {fingerprint}\n{scope}\n\
             If you started this, and your program shows the same request and fingerprint, type this code on the page \
             where you approve it: {code}\nThe code works for {minutes} minutes.\n\n\
             If you did not start this, ignore this mail and give the code to nobody.\n"
        )
    }
}

/// Sends messages for [`deliver`].
pub trait Mailer: Sync {
    fn send(&self, mail: Mail<'_>) -> impl Future<Output = bool> + Send;
}

/// What the code of [`Mail::Confirm`] approves. `name`, `scopes` and `app` are untrusted text, chosen by the person or by
/// an app: escape them, and show them as quoted text, never as a link. They have no control or invisible characters.
/// `name` and `app` have at most [`MAX_SHOWN`] characters. `scopes` are never cut: a mail must show every scope that its
/// code approves, so a list that does not [`fit`](About::fits) gets no mail.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum About<'a> {
    /// A new API key: its name, its scopes with a space between them, and its lifetime in seconds.
    ApiKey { name: &'a str, scopes: &'a str, lifetime: u64 },
    /// A new API key of the tenant with the name `tenant` (spec 13), with the details of [`About::ApiKey`].
    TenantKey { tenant: &'a str, name: &'a str, scopes: &'a str, lifetime: u64 },
    /// A new API key of an owner that the application names (spec 13): its ID and the label, with the details of
    /// [`About::ApiKey`]. The ID is the application's own: show the account that it knows by it.
    OwnerKey { owner: &'a str, label: &'a str, name: &'a str, scopes: &'a str, lifetime: u64 },
    /// A new secret for an API key: its name, its scopes, and the seconds that the older secrets still work. `owner` is the
    /// name of the tenant, the ID of the owner, or empty for a key of the person.
    RotateKey { owner: &'a str, name: &'a str, scopes: &'a str, overlap: u64 },
    /// A new end of an API key, `lifetime` seconds from now. `owner` as in [`About::RotateKey`].
    RenewKey { owner: &'a str, name: &'a str, scopes: &'a str, lifetime: u64 },
    /// A consent to the app with the name `app`, which the app chose, for these scopes with a space between them.
    ConnectApp { app: &'a str, scopes: &'a str },
}

/// The most characters of a name in [`About`]. A longer one ends with `…`.
pub const MAX_SHOWN: usize = 100;
/// The most characters of the scopes in [`About`].
pub const MAX_SCOPES: usize = 1000;

impl<'a> About<'a> {
    /// The kind of the action, the start of its name: `api_key`, `tenant_key`, `owner_key`, `rotate_key`, `renew_key` or
    /// `connect_app`.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::ApiKey { .. } => "api_key",
            Self::TenantKey { .. } => "tenant_key",
            Self::OwnerKey { .. } => "owner_key",
            Self::RotateKey { .. } => "rotate_key",
            Self::RenewKey { .. } => "renew_key",
            Self::ConnectApp { .. } => "connect_app",
        }
    }

    /// Can a mail show these details? The scopes fit in [`MAX_SCOPES`] characters, without control or invisible ones.
    pub fn fits(&self) -> bool {
        let (Self::ApiKey { scopes, .. }
        | Self::TenantKey { scopes, .. }
        | Self::OwnerKey { scopes, .. }
        | Self::RotateKey { scopes, .. }
        | Self::RenewKey { scopes, .. }
        | Self::ConnectApp { scopes, .. }) = self;
        scopes_fit(scopes)
    }

    /// The lines of an outbox entry after its first one. The texts come last, one on each line: names cleaned and cut,
    /// scopes as they are (check [`fits`](About::fits) first).
    pub fn lines(&self) -> String {
        match self {
            Self::ApiKey { name, scopes, lifetime } => {
                format!("api_key\n{lifetime}\n{scopes}\n{}", shown(name))
            }
            Self::TenantKey { tenant, name, scopes, lifetime } => {
                format!("tenant_key\n{lifetime}\n{scopes}\n{}\n{}", shown(tenant), shown(name))
            }
            Self::OwnerKey { owner, label, name, scopes, lifetime } => {
                format!("owner_key\n{lifetime}\n{scopes}\n{owner}\n{label}\n{}", shown(name))
            }
            Self::RotateKey { owner, name, scopes, overlap } => {
                format!("rotate_key\n{overlap}\n{scopes}\n{}\n{}", shown(owner), shown(name))
            }
            Self::RenewKey { owner, name, scopes, lifetime } => {
                format!("renew_key\n{lifetime}\n{scopes}\n{}\n{}", shown(owner), shown(name))
            }
            Self::ConnectApp { app, scopes } => format!("connect_app\n{scopes}\n{}", shown(app)),
        }
    }

    fn read(lines: &'a str) -> Option<Self> {
        let mut parts = lines.split('\n');
        let about = match parts.next()? {
            "api_key" => {
                let lifetime = parts.next()?.parse().ok()?;
                Self::ApiKey { lifetime, scopes: parts.next()?, name: parts.next()? }
            }
            "tenant_key" => {
                let lifetime = parts.next()?.parse().ok()?;
                let (scopes, tenant) = (parts.next()?, parts.next()?);
                Self::TenantKey { lifetime, scopes, tenant, name: parts.next()? }
            }
            "owner_key" => {
                let lifetime = parts.next()?.parse().ok()?;
                let (scopes, owner, label) = (parts.next()?, parts.next()?, parts.next()?);
                Self::OwnerKey { lifetime, scopes, owner, label, name: parts.next()? }
            }
            "rotate_key" => {
                let overlap = parts.next()?.parse().ok()?;
                let (scopes, owner) = (parts.next()?, parts.next()?);
                Self::RotateKey { overlap, scopes, owner, name: parts.next()? }
            }
            "renew_key" => {
                let lifetime = parts.next()?.parse().ok()?;
                let (scopes, owner) = (parts.next()?, parts.next()?);
                Self::RenewKey { lifetime, scopes, owner, name: parts.next()? }
            }
            "connect_app" => Self::ConnectApp { scopes: parts.next()?, app: parts.next()? },
            _ => return None,
        };
        parts.next().is_none().then_some(about)
    }
}

/// `text` without what a mail program makes a link of, and with plain quotes in place of typographic ones.
fn unlinked(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        let next = chars.peek().copied();
        match c {
            '.' | '\u{2024}' | '\u{3002}' | '\u{ff0e}' | '\u{ff61}' if next.is_some_and(|n| !n.is_whitespace()) => {
                out.push_str("[.]");
            }
            ':' | '\u{ff1a}' if matches!(next, Some('/' | '\u{ff0f}')) => out.push_str("[:]"),
            '\u{201c}'..='\u{201f}'
            | '\u{2033}'
            | '\u{2036}'
            | '\u{275d}'
            | '\u{275e}'
            | '\u{301d}'..='\u{301f}'
            | '\u{ff02}'
            | '\u{ab}'
            | '\u{bb}' => out.push('"'),
            '\u{2018}'..='\u{201b}'
            | '\u{2032}'
            | '\u{2035}'
            | '\u{2039}'
            | '\u{203a}'
            | '\u{275b}'
            | '\u{275c}'
            | '\u{ff07}' => {
                out.push('\'');
            }
            _ => out.push(c),
        }
    }
    out
}

fn scopes_fit(scopes: &str) -> bool {
    scopes.chars().count() <= MAX_SCOPES && !scopes.chars().any(|c| c.is_control() || invisible(c))
}

/// A text for a mail: without control and invisible characters, and at most [`MAX_SHOWN`] characters.
fn shown(text: &str) -> String {
    let mut seen = text.trim().chars().filter(|c| !c.is_control() && !invisible(*c));
    let mut out: String = seen.by_ref().take(MAX_SHOWN).collect();
    if seen.next().is_some() {
        out.pop();
        out.push('…');
    }
    out
}

/// The data of a mail with a code: two words and the minutes.
fn three(data: &str) -> Option<(&str, &str, u64)> {
    let mut parts = data.splitn(3, ' ');
    Some((parts.next()?, parts.next()?, parts.next()?.parse().ok()?))
}

fn read(row: &Outbox) -> Option<Mail<'_>> {
    match row.kind.as_str() {
        RECOVERY_LINK => Some(Mail::Link { to: &row.to, token: &row.data }),
        RECOVERY_NOTICE => Some(Mail::Notice { to: &row.to, ready_at: UnixTime(row.data.parse().ok()?) }),
        EMAIL_CODE => {
            three(&row.data).map(|(purpose, code, minutes)| Mail::Code { to: &row.to, purpose, code, minutes })
        }
        EMAIL_SIGN_IN => {
            three(&row.data).map(|(token, code, minutes)| Mail::SignIn { to: &row.to, token, code, minutes })
        }
        EMAIL_CONFIRM => {
            let (first, rest) = row.data.split_once('\n').map_or((row.data.as_str(), None), |(f, r)| (f, Some(r)));
            let about = match rest {
                Some(lines) => Some(About::read(lines)?),
                None => None,
            };
            three(first).map(|(action, code, minutes)| Mail::Confirm { to: &row.to, action, about, code, minutes })
        }
        EMAIL_KNOWN => Some(Mail::Known { to: &row.to, purpose: &row.data }),
        EMAIL_CHANGED => Some(Mail::Changed { to: &row.to, new: &row.data }),
        IDENTITY_CHANGED => {
            let (change, issuer) = row.data.split_once(' ')?;
            Some(Mail::Identity { to: &row.to, issuer, added: change == "added" })
        }
        PASSKEY_CHANGED => Some(Mail::Passkey { to: &row.to, added: row.data == "added" }),
        PASSWORD_CHANGED => Some(Mail::Password { to: &row.to, change: &row.data }),
        TOTP_CHANGED => Some(Mail::Totp { to: &row.to, added: row.data == "added" }),
        TOTP_FAILED => Some(Mail::TotpFailed { to: &row.to }),
        kind => Some(Mail::App { kind, to: &row.to, data: &row.data }),
    }
}

/// Sends what is in the outbox. An entry that fails is sent again after a minute, five times at most, and then removed:
/// it can have a secret. Any number of senders can run at once: each entry has a lease of a minute from the time it is
/// claimed, so the clock is read for each entry. A send that takes longer can happen twice.
pub async fn deliver<S: Store>(store: &S, mailer: &impl Mailer, clock: &impl Clock) -> Result<u32, Error> {
    deliver_pass(store, mailer, clock, |_| true, Pass::default()).await
}

/// When a pass of [`deliver_pass`] stops. What is left waits for the next one. The default has no limit.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Pass {
    /// The most entries that it tries.
    pub limit: u32,
    /// It starts no entry after this time. One that runs then goes on.
    pub secs: u64,
    /// After a failure, skip the other entries with the same `to`, and go on with the rest.
    pub skip_failed: bool,
}

impl Default for Pass {
    fn default() -> Self {
        Self { limit: u32::MAX, secs: u64::MAX, skip_failed: false }
    }
}

/// [`deliver`] for the kinds that `wanted` accepts, so that slow work does not delay the mails.
pub async fn deliver_pass<S: Store>(
    store: &S,
    mailer: &impl Mailer,
    clock: &impl Clock,
    wanted: impl Fn(&str) -> bool + Send,
    pass: Pass,
) -> Result<u32, Error> {
    let (mut sent, mut tried, started) = (0, 0, clock.now());
    let mut failed = Vec::<String>::new();
    for attempts in (0..MAX_ATTEMPTS).rev() {
        let waiting = store.find_by::<Outbox>("attempts", attempts.store()).await?;
        for entry in waiting.into_iter().filter(|e| wanted(&e.row.kind)) {
            let now = clock.now();
            if tried >= pass.limit || started.age(now) >= pass.secs {
                return Ok(sent);
            }
            if failed.contains(&entry.row.to) {
                continue;
            }
            let Some(mail) = read(&entry.row) else { continue };
            let name = format!("outbox.{}", b64(&entry.row.id));
            let Some(lease) = shared::lease(store, &name, now, now.plus(MAIL_LEASE_SECS)).await? else { continue };
            let claimed = Outbox { attempts: attempts + 1, ..entry.row.clone() };
            match store.commit([lease, entry.replace(claimed.clone())].into()).await {
                Ok(()) => {}
                Err(CommitError::Stale(_) | CommitError::Duplicate(_)) => continue,
                Err(e) => return Err(e.into()),
            }
            tried += 1;
            let done = mailer.send(mail).await;
            if done || attempts + 1 == MAX_ATTEMPTS {
                let last = Stored { row: claimed, version: entry.version + 1 };
                match store.commit([last.delete(), shared::release(&name)].into()).await {
                    Ok(()) | Err(CommitError::Stale(_)) => {}
                    Err(e) => return Err(e.into()),
                }
            }
            sent += u32::from(done);
            if !done && pass.skip_failed {
                failed.push(entry.row.to);
            }
        }
    }
    Ok(sent)
}

/// What the owner of an account sees about its recovery.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Status {
    /// A recovery that someone started, and when its link works.
    pub ready_at: Option<UnixTime>,
    /// The account was recovered. Until then, an older passkey can undo it.
    pub hold_until: Option<UnixTime>,
    pub has_key: bool,
    /// The recovery key's verifier is the composite of ML-DSA-65 and Ed25519. When it is not, a client can ask the
    /// person to type the key once ([`upgrade_finish`]).
    pub key_composite: bool,
}

pub async fn status(ctx: &Ctx<'_>, reader: &impl Reader, who: &Authenticated) -> Result<Status, Error> {
    let user = who.in_person()?;
    let owner = active(reader, user).await?;
    let open = reader.find_by::<Recovery>("user", user.store()).await?;
    let key = reader.get::<RecoveryKey>(&[user.store()]).await?;
    Ok(Status {
        ready_at: open.iter().filter(|r| r.row.expires > ctx.now).map(|r| r.row.ready_at).min(),
        hold_until: owner.row.hold_until.filter(|until| ctx.now < *until),
        has_key: key.is_some(),
        key_composite: key.is_some_and(|k| k.row.mldsa.is_some()),
    })
}

/// An account and a verified address of it, which the application looked up.
#[derive(Clone, Copy, Debug)]
pub struct Account<'a> {
    pub user: UserId,
    pub address: &'a str,
}

/// Starts a recovery by email. The caller gives the same answer if there is no account: pass `None`.
pub async fn email_start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    account: Option<Account<'_>>,
) -> Result<Decision<()>, Error> {
    if !ctx.config.email_recovery {
        return Err(Code::Forbidden.into());
    }
    let token = draws.token("recovery");
    let Some(account) = account else { return Ok(Decision { out: (), writes: Vec::new() }) };
    let Ok(user) = active(reader, account.user).await else {
        return Ok(Decision { out: (), writes: Vec::new() });
    };
    let ready_at = ctx.now.plus(ctx.config.limits.recovery_wait);
    let open = reader.find_by::<Recovery>("user", account.user.store()).await?;
    if open.iter().any(|r| r.row.method == RecoveryMethod::Email && r.row.expires > ctx.now) {
        return Ok(Decision { out: (), writes: Vec::new() });
    }
    let row = Recovery {
        hash: token_hash(&token),
        user: account.user,
        method: RecoveryMethod::Email,
        created: ctx.now,
        ready_at,
        expires: ready_at.plus(ctx.config.limits.recovery_wait),
    };
    let writes = [
        user.touch(),
        Write::insert(row),
        queue(ctx, draws, RECOVERY_LINK, account.address, token),
        queue(ctx, draws, RECOVERY_NOTICE, account.address, ready_at.0.to_string()),
        Write::insert(ctx.event(draws, Some(account.user), "recovery_start")),
    ];
    Ok(Decision { out: (), writes: writes.into() })
}

/// Any logged-in session of the account can cancel.
pub fn cancel(ctx: &Ctx<'_>, draws: &mut impl Draws, who: &Authenticated) -> Result<Decision<()>, Error> {
    let user = who.in_person()?;
    let event = ctx.event(draws, Some(user), "recovery_cancel");
    let writes = [Write::delete_where::<Recovery>("user", user.store()), Write::insert(event)].into();
    Ok(Decision { out: (), writes })
}

/// A recovery that an owner of the tenant approves. The application decides who is one. It works at once, so the two
/// people must check each other over another channel.
pub async fn owner_start<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    owner: Fresh<S>,
    user: UserId,
) -> Result<Decision<String>, Error> {
    if owner.user() == user {
        return Err(Code::Forbidden.into());
    }
    let found = active(reader, user).await?;
    let token = draws.token("recovery");
    let row = Recovery {
        hash: token_hash(&token),
        user,
        method: RecoveryMethod::Owner,
        created: ctx.now,
        ready_at: ctx.now,
        expires: ctx.now.plus(ctx.config.limits.recovery_wait),
    };
    let mut event = ctx.event(draws, Some(user), "recovery_approve");
    event.target = Some(owner.user().to_string());
    Ok(Decision { out: token, writes: [found.require(), Write::insert(row), Write::insert(event)].into() })
}

#[derive(Serialize, Deserialize)]
struct Data {
    user: UserId,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    hash: [u8; 32],
}

async fn ready(ctx: &Ctx<'_>, reader: &impl Reader, hash: [u8; 32]) -> Result<Stored<Recovery>, Error> {
    let found = reader.get::<Recovery>(&[hash.store()]).await?.filter(|r| r.row.expires > ctx.now);
    let found = found.ok_or(Code::NotFound)?;
    if found.row.ready_at > ctx.now {
        return Err(Code::Pending.into());
    }
    Ok(found)
}

/// Starts the passkey registration of a recovery by link.
pub async fn link_start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    token: &str,
    names: Names<'_>,
) -> Result<CreationOptions, Error> {
    let found = ready(ctx, reader, token_hash(token)).await?;
    let user = found.row.user;
    active(reader, user).await?;
    let existing = auth_chad_passkey::list(reader, user).await?;
    let started = ceremony::start(ctx, draws, "recovery_link", Data { user, hash: found.row.hash })?;
    Ok(creation_options(ctx, started, user, names, &existing))
}

pub async fn link_finish(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    ceremony: &str,
    credential: &NewCredential,
) -> Result<Decision<Proved>, Error> {
    let state = ceremony::finish::<Data>(ctx, "recovery_link", ceremony)?;
    let found = ready(ctx, reader, state.data.hash).await?;
    if found.row.user != state.data.user {
        return Err(Code::Ceremony.into());
    }
    let done = complete(ctx, reader, draws, state.data.user, &state.challenge, credential).await?;
    Ok(done.and([state.used, found.delete(), Write::delete_where::<Recovery>("user", state.data.user.store())]))
}

/// Adds the passkey, ends every session, deletes the password and holds older credentials. The caller has checked the
/// permission: this is for recovery methods of the application, for example a proof with an end-to-end key.
///
/// With [`Config::with_machine_proofs`](auth_chad_core::Config::with_machine_proofs), it also revokes the machines of an
/// account that had no passkey: whoever had the mailbox could approve one. [`owner::revoked_devices`] of the writes names them.
pub async fn complete(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    challenge: &[u8; 32],
    credential: &NewCredential,
) -> Result<Decision<Proved>, Error> {
    let found = active(reader, user).await?;
    let passkey = check_new(ctx, challenge, credential, user)?;
    let proved = Proved::assert(user, passkey.id.clone(), ctx.now);
    let held = User {
        hold_until: Some(ctx.now.plus(ctx.config.limits.recovery_hold)),
        recovered_at: Some(ctx.now),
        ..found.row.clone()
    };
    let mut writes = Vec::from([found.replace(held)]);
    writes.extend(end_everything(user));
    writes.extend(auth_chad_core::carry::close(ctx, reader, auth_chad_core::Tenant::ROOT, user).await?);
    // Whoever made the person lose the account can know the password.
    writes.extend(owner::forget_password(reader, user).await?);
    if ctx.config.machine_proofs && auth_chad_passkey::list(reader, user).await?.is_empty() {
        writes.extend(owner::revoke_machines(ctx, reader, draws, user).await?);
    }
    writes.push(Write::insert(passkey));
    writes.push(Write::insert(ctx.event(draws, Some(user), RECOVERED)));
    Ok(Decision { out: proved, writes })
}

/// Undoes a recovery, with a passkey that is older than it. The answer lists the devices that it revoked. Everything that was added since then goes: passkeys and their
/// sessions, sessions that were opened without a passkey, devices, connected apps, API keys, external identities, a recovery key and the envelopes of the identity
/// key that were sealed since.
pub async fn undo(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
) -> Result<Decision<Vec<Device>>, Error> {
    let user = who.in_person()?;
    let session = who.session().ok_or(Code::Forbidden)?;
    let session = reader.get::<Session>(&[session.store()]).await?.ok_or(Code::Unauthenticated)?;
    let owner = active(reader, user).await?;
    let held = owner.row.hold_until.is_some_and(|until| ctx.now < until);
    let at = owner.row.recovered_at.filter(|_| held).ok_or(Code::NotFound)?;
    let all = auth_chad_passkey::list(reader, user).await?;
    let by_passkey = session.row.method == Method::Passkey;
    let mine = all.iter().find(|p| by_passkey && p.row.id == session.row.credential).ok_or(Code::Forbidden)?;
    if mine.row.created >= at {
        return Err(Code::Forbidden.into());
    }
    let mut writes =
        Vec::from([owner.replace(User { hold_until: None, recovered_at: None, ..owner.row.clone() }), mine.require()]);
    for passkey in all.iter().filter(|p: &&Stored<Passkey>| p.row.created >= at) {
        let opened = reader.find_by::<Session>("credential", passkey.row.id.clone().store()).await?;
        for s in opened.into_iter().filter(|s| s.row.method == Method::Passkey) {
            writes.push(Write::delete_where::<Token>("session", s.row.id.store()));
            writes.push(s.delete());
        }
        writes.push(passkey.delete());
    }
    for s in reader.find_by::<Session>("user", user.store()).await? {
        if s.row.method != Method::Passkey && s.row.created >= at {
            writes.push(Write::delete_where::<Token>("session", s.row.id.store()));
            writes.push(s.delete());
        }
    }
    let devices = reader.find_by::<Device>("user", user.store()).await?;
    let mut revoked = Vec::new();
    for device in devices.iter().filter(|d| d.row.created >= at && !d.row.revoked) {
        revoked.push(device.row.clone());
        let mut event = ctx.event(draws, Some(user), "device_revoke");
        event.target = Some(device.row.id.to_string());
        writes.push(device.replace(Device { revoked: true, ..device.row.clone() }));
        writes.push(Write::delete_where::<Token>("device", device.row.id.store()));
        writes.push(Write::insert(event));
    }
    for grant in reader.find_by::<Grant>("user", user.store()).await? {
        writes.push(Write::delete_where::<Token>("grant", grant.row.id.store()));
    }
    let identities = reader.find_by::<ExternalIdentity>("user", user.store()).await?;
    writes.extend(identities.iter().filter(|i| i.row.linked >= at).map(Stored::delete));
    match reader.get::<RecoveryKey>(&[user.store()]).await? {
        Some(key) if key.row.created >= at => writes.push(key.delete()),
        Some(key) if key.row.mldsa_added.is_some_and(|added| added >= at) => {
            writes.push(key.replace(RecoveryKey { mldsa: None, mldsa_added: None, ..key.row.clone() }));
        }
        Some(key) => writes.push(key.require()),
        None => writes.push(Write::delete_where::<RecoveryKey>("user", user.store())),
    }
    let envelopes = reader.find_by::<Envelope>("user", user.store()).await?;
    writes.extend(envelopes.iter().filter(|e| e.row.created >= at).map(Stored::delete));
    writes.push(Write::delete_where::<Grant>("user", user.store()));
    writes.push(Write::delete_where::<AuthCode>("user", user.store()));
    writes.push(Write::delete_where::<Recovery>("user", user.store()));
    writes.push(Write::delete_where::<ApiKey>("user", user.store()));
    writes.push(Write::insert(ctx.event(draws, Some(user), "recovery_undo")));
    Ok(Decision { out: revoked, writes })
}

/// The Ed25519 signing key of a recovery key: HKDF-SHA256, info `<namespace>/recovery-key`. The client derives it; the
/// server sees only its public part.
pub fn recovery_signer(namespace: &str, recovery_key: &[u8; 32]) -> Result<SigningKey, Error> {
    let seed = hkdf(recovery_key, None, &labelled(&[namespace, "/recovery-key"], &[]))?;
    Ok(SigningKey::ed25519(&seed))
}

/// The ML-DSA-65 signing key of a recovery key: the seed `xi` of FIPS 204 key generation is HKDF-SHA256 with the info
/// `<namespace>/recovery-key-mldsa`.
pub fn recovery_mldsa_signer(namespace: &str, recovery_key: &[u8; 32]) -> Result<MlDsa65Signer, Error> {
    let seed = hkdf(recovery_key, None, &labelled(&[namespace, "/recovery-key-mldsa"], &[]))?;
    Ok(MlDsa65Signer::from_seed(&seed))
}

/// The verifier of a recovery key, as a client sends it: the Ed25519 public key, and the ML-DSA-65 public key of the
/// composite. A client of an older version sends the Ed25519 key only.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Verifier {
    pub ed25519: [u8; 32],
    pub mldsa: Option<Vec<u8>>,
}

impl Verifier {
    /// The composite verifier of a recovery key, for a client.
    pub fn of(namespace: &str, recovery_key: &[u8; 32]) -> Result<Self, Error> {
        let ed25519 = recovery_signer(namespace, recovery_key)?.public().jwk().x.ok_or(Code::Backend)?;
        let ed25519 = auth_chad_core::encoding::unb64_array(&ed25519)?;
        let mldsa = recovery_mldsa_signer(namespace, recovery_key)?.public().to_bytes();
        Ok(Self { ed25519, mldsa: Some(mldsa) })
    }

    /// Checks both keys, and refuses a verifier of Ed25519 only after the end date of the configuration.
    fn check(&self, ctx: &Ctx<'_>) -> Result<(), Error> {
        PublicKey::ed25519(&self.ed25519).map_err(|_| Code::InvalidRequest)?;
        match &self.mldsa {
            Some(key) => MlDsa65Key::from_bytes(key).map(|_| ()).map_err(|_| Code::InvalidRequest.into()),
            None if ctx.config.accepts_ed25519_verifier(ctx.now) => Ok(()),
            None => Err(Code::InvalidRequest.into()),
        }
    }

    fn row(&self, ctx: &Ctx<'_>, user: UserId) -> RecoveryKey {
        RecoveryKey { user, verifier: self.ed25519, created: ctx.now, mldsa: self.mldsa.clone(), mldsa_added: None }
    }
}

/// The ML-DSA-65 part of a proof with the recovery key: the client's public key and its signature over the same
/// message as the Ed25519 signature.
#[derive(Clone, Copy, Debug)]
pub struct MlDsaProof<'a> {
    pub key: &'a [u8],
    pub signature: &'a [u8],
}

/// What the client signs to use a recovery key.
pub fn recovery_message(namespace: &str, challenge: &[u8; 32], user: UserId) -> Vec<u8> {
    labelled(&[namespace, "/recovery-proof"], &[challenge, &user.0])
}

/// What a signed-in client signs to add the ML-DSA-65 key to the verifier.
pub fn upgrade_message(namespace: &str, challenge: &[u8; 32], user: UserId) -> Vec<u8> {
    labelled(&[namespace, "/recovery-upgrade"], &[challenge, &user.0])
}

/// Sets or replaces the recovery key. A composite verifier is never replaced by one of Ed25519 only.
pub async fn set_key<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    verifier: &Verifier,
) -> Result<Decision<()>, Error> {
    let user = fresh.user();
    let owner = owner::adding(reader, user, fresh.session()).await?;
    verifier.check(ctx)?;
    let stored = reader.get::<RecoveryKey>(&[user.store()]).await?;
    let held = owner.row.hold_until.is_some_and(|until| ctx.now < until);
    if held && stored.is_some() {
        return Err(Code::OnHold.into());
    }
    if verifier.mldsa.is_none() && stored.as_ref().is_some_and(|s| s.row.mldsa.is_some()) {
        return Err(Code::InvalidRequest.into());
    }
    let row = verifier.row(ctx, user);
    let change = stored.map_or_else(|| Write::insert(row.clone()), |s| s.replace(row.clone()));
    let event = ctx.event(draws, Some(user), "recovery_key_set");
    Ok(Decision { out: (), writes: [owner.touch(), change, Write::insert(event)].into() })
}

/// For a signup: the row of a recovery key, for the same commit.
pub fn first_key(ctx: &Ctx<'_>, user: UserId, verifier: &Verifier) -> Result<Write, Error> {
    verifier.check(ctx)?;
    Ok(Write::insert(verifier.row(ctx, user)))
}

/// Starts a recovery with the recovery key. For an unknown user, pass `None` and the typed name: the answer has the same
/// shape, and the same user ID each time.
pub async fn key_start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: Option<UserId>,
    names: Names<'_>,
) -> Result<CreationOptions, Error> {
    let mac = ctx.keys.link_mac(&[b"nobody", &ctx.tenant.0, names.user_name.as_bytes()])?;
    let mut nobody = [0; 16];
    nobody.copy_from_slice(mac.get(..16).unwrap_or(&[0; 16]));
    let user = user.unwrap_or(UserId(nobody));
    reader.get::<RecoveryKey>(&[user.store()]).await?;
    let started = ceremony::start(ctx, draws, "recovery_key", Data { user, hash: [0; 32] })?;
    Ok(creation_options(ctx, started, user, names, &[]))
}

/// Checks a proof with the stored verifier. A composite verifier needs both signatures. A verifier of Ed25519 only
/// needs the Ed25519 signature, in a recovery until the end date (`recovery`); with `mldsa` the answer is the row with
/// the client's ML-DSA-65 key added. The upgrade has no end date: it is the way off Ed25519 only.
fn prove(
    ctx: &Ctx<'_>,
    stored: &RecoveryKey,
    message: &[u8],
    signature: &[u8],
    mldsa: Option<MlDsaProof<'_>>,
    recovery: bool,
) -> Result<Option<RecoveryKey>, Error> {
    let refused = Error(Code::Forbidden);
    PublicKey::ed25519(&stored.verifier).and_then(|key| key.verify(message, signature)).map_err(|_| refused)?;
    let check = |key: &[u8], signature: &[u8]| {
        MlDsa65Key::from_bytes(key).and_then(|key| key.verify(message, signature)).map_err(|_| refused)
    };
    match (&stored.mldsa, mldsa) {
        (Some(key), Some(proof)) => check(key, proof.signature).map(|()| None),
        (Some(_), None) => Err(refused),
        (None, _) if recovery && !ctx.config.accepts_ed25519_verifier(ctx.now) => Err(refused),
        (None, Some(proof)) => {
            check(proof.key, proof.signature)?;
            let added = Some(ctx.now);
            Ok(Some(RecoveryKey { mldsa: Some(proof.key.to_vec()), mldsa_added: added, ..stored.clone() }))
        }
        (None, None) => Ok(None),
    }
}

/// Finishes a recovery with the recovery key. `mldsa` is the composite's part: a verifier of Ed25519 only becomes the
/// composite in the same commit.
pub async fn key_finish(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    ceremony: &str,
    signature: &[u8],
    mldsa: Option<MlDsaProof<'_>>,
    credential: &NewCredential,
) -> Result<Decision<Proved>, Error> {
    let state = ceremony::finish::<Data>(ctx, "recovery_key", ceremony)?;
    let user = state.data.user;
    let stored = reader.get::<RecoveryKey>(&[user.store()]).await?.ok_or(Error(Code::Forbidden))?;
    let message = recovery_message(&ctx.config.namespace, &state.challenge, user);
    let upgraded = prove(ctx, &stored.row, &message, signature, mldsa, true)?;
    let done = complete(ctx, reader, draws, user, &state.challenge, credential).await?;
    let key = upgraded.map_or_else(|| stored.require(), |row| stored.replace(row));
    Ok(done.and([state.used, key, Write::delete_where::<Recovery>("user", user.store())]))
}

/// A challenge for the client to sign, with the user ID that the message names.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Challenge {
    pub ceremony: String,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub challenge: [u8; 32],
    pub user: UserId,
}

/// Starts adding the ML-DSA-65 key to a verifier of Ed25519 only. The person types the recovery key once.
pub fn upgrade_start<const S: u64>(ctx: &Ctx<'_>, draws: &mut impl Draws, fresh: Fresh<S>) -> Result<Challenge, Error> {
    let user = fresh.user();
    let started = ceremony::start(ctx, draws, "recovery_upgrade", Data { user, hash: [0; 32] })?;
    Ok(Challenge { ceremony: started.ceremony, challenge: started.challenge, user })
}

/// Adds the ML-DSA-65 key to the verifier. The fresh login protects the route, as it protects [`set_key`]. The
/// signature by the stored Ed25519 key shows that the person typed the same recovery key, so the upgrade keeps the key
/// that the person already stored. It works after the end date. A composite verifier stays as it is.
pub async fn upgrade_finish<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    ceremony: &str,
    signature: &[u8],
    mldsa: MlDsaProof<'_>,
) -> Result<Decision<()>, Error> {
    let state = ceremony::finish::<Data>(ctx, "recovery_upgrade", ceremony)?;
    let user = fresh.user();
    if state.data.user != user {
        return Err(Code::Ceremony.into());
    }
    let owner = owner::adding(reader, user, fresh.session()).await?;
    let stored = reader.get::<RecoveryKey>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let message = upgrade_message(&ctx.config.namespace, &state.challenge, user);
    let Some(row) = prove(ctx, &stored.row, &message, signature, Some(mldsa), false)? else {
        return Ok(Decision { out: (), writes: [state.used, stored.require()].into() });
    };
    let event = ctx.event(draws, Some(user), "recovery_key_upgrade");
    Ok(Decision { out: (), writes: [state.used, owner.touch(), stored.replace(row), Write::insert(event)].into() })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_details_of_a_mail_are_plain_text_on_their_own_lines() {
        let long = "n".repeat(MAX_SHOWN + 1);
        let about = About::ConnectApp { app: "Notes\n\u{202e}Bank\u{7}", scopes: "read write" };
        let row = |about: About<'_>| Outbox {
            kind: EMAIL_CONFIRM.into(),
            to: "jane@example.com".into(),
            data: format!("connect_app_x 123 10\n{}", about.lines()),
            id: [0; 16],
            created: UnixTime(0),
            attempts: 0,
        };
        let row_one = row(about);
        let Some(Mail::Confirm { about: Some(About::ConnectApp { app, scopes }), .. }) = read(&row_one) else {
            panic!("unread")
        };
        assert_eq!((app, scopes), ("NotesBank", "read write"));
        let row_two = row(About::ApiKey { name: &long, scopes: "read", lifetime: 60 });
        let Some(Mail::Confirm { about: Some(About::ApiKey { name, .. }), .. }) = read(&row_two) else {
            panic!("unread")
        };
        assert_eq!((name.chars().count(), name.ends_with('…')), (MAX_SHOWN, true));
    }
}
