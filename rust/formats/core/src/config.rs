use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::UnixTime;
use crate::method::{ISSUER_BYTES, issuer_hash};
use crate::policy::Policy;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SignupMode {
    Open,
    Invite,
    External,
    App,
}

/// Lifetimes in seconds. [`Limits::PROFILE`] is the upper limit of every field.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Limits {
    pub ceremony: u64,
    pub access_token: u64,
    pub browser_idle: u64,
    pub browser_absolute: u64,
    pub native_idle: u64,
    pub connected_access: u64,
    pub connected_refresh: u64,
    pub code: u64,
    pub invite: u64,
    pub api_key: u64,
    /// The longest life of an API key of a tenant.
    pub tenant_key: u64,
    /// The longest life of an API key of an owner that the application names.
    pub owner_key: u64,
    /// How long the older secrets of an API key work after a rotation, at most.
    pub key_overlap: u64,
    pub device_code: u64,
    pub fresh: u64,
    pub link: u64,
    /// How long an emailed sign-in link and its code work ([`EmailLinks`]).
    pub email_link: u64,
    /// How long a session that was opened without a passkey lives without use.
    pub without_passkey_idle: u64,
    /// The longest life of a session that was opened without a passkey.
    pub without_passkey_absolute: u64,
    /// How long a person can view as another user.
    pub view: u64,
    /// Waiting time before an email recovery works. A lower limit, not an upper one.
    pub recovery_wait: u64,
    pub recovery_hold: u64,
}

const MINUTE: u64 = 60;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;

impl Limits {
    pub const PROFILE: Self = Self {
        ceremony: 5 * MINUTE,
        access_token: 15 * MINUTE,
        browser_idle: DAY,
        browser_absolute: 7 * DAY,
        native_idle: 90 * DAY,
        connected_access: HOUR,
        connected_refresh: 90 * DAY,
        code: MINUTE,
        invite: 7 * DAY,
        api_key: 90 * DAY,
        tenant_key: 366 * DAY,
        owner_key: 366 * DAY,
        key_overlap: 30 * DAY,
        device_code: 15 * MINUTE,
        fresh: 15 * MINUTE,
        link: 10 * MINUTE,
        email_link: 10 * MINUTE,
        without_passkey_idle: 30 * DAY,
        without_passkey_absolute: 365 * DAY,
        view: HOUR,
        recovery_wait: DAY,
        recovery_hold: 3 * DAY,
    };

    /// The stricter value of each field.
    #[must_use]
    pub fn tighten(self, other: Self) -> Self {
        Self {
            ceremony: self.ceremony.min(other.ceremony),
            access_token: self.access_token.min(other.access_token),
            browser_idle: self.browser_idle.min(other.browser_idle),
            browser_absolute: self.browser_absolute.min(other.browser_absolute),
            native_idle: self.native_idle.min(other.native_idle),
            connected_access: self.connected_access.min(other.connected_access),
            connected_refresh: self.connected_refresh.min(other.connected_refresh),
            code: self.code.min(other.code),
            invite: self.invite.min(other.invite),
            api_key: self.api_key.min(other.api_key),
            tenant_key: self.tenant_key.min(other.tenant_key),
            owner_key: self.owner_key.min(other.owner_key),
            key_overlap: self.key_overlap.min(other.key_overlap),
            device_code: self.device_code.min(other.device_code),
            fresh: self.fresh.min(other.fresh),
            link: self.link.min(other.link),
            email_link: self.email_link.min(other.email_link),
            without_passkey_idle: self.without_passkey_idle.min(other.without_passkey_idle),
            without_passkey_absolute: self.without_passkey_absolute.min(other.without_passkey_absolute),
            view: self.view.min(other.view),
            recovery_wait: self.recovery_wait.max(other.recovery_wait),
            recovery_hold: self.recovery_hold.max(other.recovery_hold),
        }
    }
}

/// Sign-in by email link ([`Config::with_email_links`], spec 19). Every switch is off by default.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(clippy::struct_excessive_bools, reason = "independent switches, one for each row of the table of spec 19")]
pub struct EmailLinks {
    /// A proved address without an account gets one. The policy must allow [`SignupMode::App`].
    pub new_accounts: bool,
    /// An account that has a passkey can sign in by email link too. Then its mailbox alone opens it. Turned off
    /// later, the sessions by email link of such accounts end at their next renewal; their connected apps stay.
    pub with_passkey: bool,
    /// A person without a passkey can delete the account with an emailed proof. Needs account deletion to be on.
    pub delete_account: bool,
    /// A person without a passkey can make an API key, and give an app write scopes, with an emailed proof of that key or
    /// that consent. With [`Config::with_machine_proofs`] also approve a machine.
    pub approve_access: bool,
    /// The page of a link in another client shows the masked address of the mail, and its button signs the person in to
    /// that address without the typed address. A person who presses it can be signed in to an account of somebody who
    /// mailed them the link (login CSRF): the page must show the address and say to continue only after a request of
    /// one's own. A login at another provider that waits is never linked this way.
    pub confirm_by_press: bool,
    /// Requests for a link to the whole server in an hour, of people with and without an account. After them, an address
    /// without an account gets no mail until the hour is over. People with an account still get theirs. 500 by default, at
    /// most 10 000. Used with `new_accounts` only.
    pub per_hour: u32,
    /// The same for the addresses of one domain. 500 by default.
    pub per_domain_per_hour: u32,
}

impl Default for EmailLinks {
    fn default() -> Self {
        Self {
            new_accounts: false,
            with_passkey: false,
            delete_account: false,
            approve_access: false,
            confirm_by_press: false,
            per_hour: 500,
            per_domain_per_hour: 500,
        }
    }
}

/// Sign-in with one other provider ([`Config::with_provider_sign_in`], spec 20). Every switch is off by default.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
#[allow(clippy::struct_excessive_bools, reason = "independent switches, one for each row of the table of spec 20")]
pub struct ProviderSignIn {
    /// An identity that is not linked gets an account. The policy must allow [`SignupMode::External`].
    pub new_accounts: bool,
    /// An account that has a passkey can sign in with this provider too. It has an effect only if every provider that signs people in,
    /// and [`EmailLinks`] if they are on, have it on: a person can link this provider with a proof of each of them.
    pub with_passkey: bool,
    /// A person without a passkey can delete the account after a new login at this provider. Needs account deletion to be
    /// on.
    pub delete_account: bool,
    /// A person without a passkey can make an API key, and give an app write scopes, after a new login at this provider for
    /// that key or that consent. With [`Config::with_machine_proofs`] also approve a machine.
    pub approve_access: bool,
    /// A login at this provider that matches no account can wait in its client for a sign-in by email link, which links it
    /// to the account of the mailbox if the person agrees. Needs [`EmailLinks`].
    pub link_by_email: bool,
}

/// The shortest password when it is the only factor, in Unicode code points after NFKC (NIST SP 800-63B-4).
pub const PASSWORD_MIN: usize = 15;
/// The longest password, in Unicode code points. A longer one is refused before any hash.
pub const PASSWORD_MAX: usize = 256;
/// The memory of the Argon2id profile, in KiB (OWASP: 19 MiB, 2 passes, 1 lane).
pub const PASSWORD_MEMORY_KIB: u32 = 19_456;
/// The passes of the Argon2id profile.
pub const PASSWORD_PASSES: u32 = 2;
/// The highest memory that a setting can ask for, in KiB: 1 GiB.
pub const PASSWORD_MEMORY_MAX_KIB: u32 = 1 << 20;
/// The most passes that a setting can ask for.
pub const PASSWORD_PASSES_MAX: u32 = 16;

/// TOTP as a second factor after a password ([`Config::with_totp`], spec 23). Passkeys stay the recommendation: a person
/// who types a code into a false site gives it away.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub struct Totp {
    /// The application asks every account with a password to add TOTP. A sign-in without it still works, and its session
    /// has the method `password`: the application decides what it may do, for example with the axum extractor
    /// `SecondFactor`. The library forces no enrolment.
    pub required: bool,
}

/// Sign-in with an identifier and a password ([`Config::with_password_sign_in`], spec 22). Not recommended: a password can
/// be phished and guessed. Every switch is off by default, and the numbers only grow.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[allow(clippy::struct_excessive_bools, reason = "independent switches, one for each row of the table of spec 22")]
pub struct PasswordSignIn {
    /// A person can make an account with a password. The policy must allow the signup mode of the request (spec 05).
    pub new_accounts: bool,
    /// An account that has a passkey can sign in with its password too. It has an effect only if every method without a
    /// passkey has it on.
    pub with_passkey: bool,
    /// A person without a passkey can delete the account with a password proof. Needs account deletion to be on.
    pub delete_account: bool,
    /// A person without a passkey can make an API key, and give an app write scopes, with a password proof of that key or
    /// that consent. With [`Config::with_machine_proofs`] also approve a machine.
    pub approve_access: bool,
    /// The shortest new password, in code points after NFKC. At least [`PASSWORD_MIN`], at most [`PASSWORD_MAX`].
    pub min_length: usize,
    /// The memory of a new hash, in KiB. At least [`PASSWORD_MEMORY_KIB`], at most [`PASSWORD_MEMORY_MAX_KIB`].
    pub memory_kib: u32,
    /// The passes of a new hash. At least [`PASSWORD_PASSES`], at most [`PASSWORD_PASSES_MAX`].
    pub passes: u32,
}

impl Default for PasswordSignIn {
    fn default() -> Self {
        Self {
            new_accounts: false,
            with_passkey: false,
            delete_account: false,
            approve_access: false,
            min_length: PASSWORD_MIN,
            memory_kib: PASSWORD_MEMORY_KIB,
            passes: PASSWORD_PASSES,
        }
    }
}

impl PasswordSignIn {
    /// The numbers within their bounds: a lower value counts as the lower bound, a higher one as the upper bound.
    #[must_use]
    pub fn bounded(self) -> Self {
        Self {
            min_length: self.min_length.clamp(PASSWORD_MIN, PASSWORD_MAX),
            memory_kib: self.memory_kib.clamp(PASSWORD_MEMORY_KIB, PASSWORD_MEMORY_MAX_KIB),
            passes: self.passes.clamp(PASSWORD_PASSES, PASSWORD_PASSES_MAX),
            ..self
        }
    }
}

/// One realm. Build it with [`Config::new`], which applies the profile's limits.
#[derive(Clone, Debug)]
#[non_exhaustive]
#[allow(clippy::struct_excessive_bools)] // Independent settings.
pub struct Config {
    /// Prefix of every label, for example `example/v1`. Never change it for stored data.
    pub namespace: Box<str>,
    /// URL of the API, without a trailing slash.
    pub issuer: Box<str>,
    /// Domain that passkeys belong to. Never change it: existing passkeys stop working.
    pub rp_id: Box<str>,
    pub rp_name: Box<str>,
    /// Allowed page origins, exact.
    pub origins: Vec<Box<str>>,
    pub limits: Limits,
    pub policy: Policy,
    /// Recovery by email is off unless the application turns it on.
    pub email_recovery: bool,
    /// The identifier of an account is an email address. `Auth::with_email_identity` sets it. Then an identifier that is
    /// an address is always its lookup key: see [`Config::identifier`].
    pub email_identity: bool,
    /// Sign-in by email link is off unless the application turns it on. Off also ends the sessions that it opened.
    pub email_links: Option<EmailLinks>,
    /// Sessions of an old login can be carried over ([`Config::with_carry_over`]). Off also ends those that were.
    pub carry_over: bool,
    /// Issuers that can sign people in. Empty unless the application turns one on. Read it with
    /// [`Config::signs_in`], which also looks at the policy.
    pub provider_sign_in: Vec<(Box<str>, ProviderSignIn)>,
    /// Sign-in with a password is off unless the application turns it on. Read it with [`Config::passwords`], which also
    /// looks at the policy. Off also ends the sessions that it opened.
    pub password_sign_in: Option<PasswordSignIn>,
    /// TOTP after a password ([`Config::with_totp`]). Off by default.
    pub totp: Option<Totp>,
    /// Web sessions with a passkey have the limits of sessions without one. [`Config::with_long_passkey_sessions`] sets it.
    /// Read it with [`Config::passkey_sessions_are_long`], which also looks at the other settings.
    pub long_passkey_sessions: bool,
    /// A person without a passkey can approve a machine ([`Config::with_machine_proofs`]). Off by default.
    pub machine_proofs: bool,
    /// From then on, a recovery key verifier of Ed25519 only is refused: a new one, and a stored one in a recovery.
    /// `None`: no end date yet.
    pub ed25519_verifier_until: Option<UnixTime>,
}

#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("namespace must be like example/v1: lower-case letters, digits, '-', '/'")]
    Namespace,
    #[error("{0} is not an https origin without a path (http is allowed on this computer only)")]
    Origin(String),
    #[error("origin {0} is not in the domain of the rp_id")]
    RpId(String),
    #[error("at least one origin is needed")]
    NoOrigin,
    #[error(
        "long passkey sessions need email links, passwords or a provider that signs in, each with with_passkey, and a policy that accepts them without limits of its own"
    )]
    LongPasskeySessions,
}

fn host(origin: &str) -> Option<&str> {
    let local = |h: &str| h == "localhost" || h == "127.0.0.1" || h.ends_with(".localhost");
    let (rest, secure) = match (origin.strip_prefix("https://"), origin.strip_prefix("http://")) {
        (Some(r), _) => (r, true),
        (_, Some(r)) => (r, false),
        _ => return None,
    };
    let (host, port) = rest.split_once(':').map_or((rest, None), |(h, p)| (h, Some(p)));
    let port_ok = port.is_none_or(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()));
    let host_ok = !host.is_empty()
        && host.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.');
    (port_ok && host_ok && (secure || local(host))).then_some(host)
}

impl Config {
    pub fn new(
        namespace: &str,
        issuer: &str,
        rp_id: &str,
        rp_name: &str,
        origins: &[&str],
    ) -> Result<Self, ConfigError> {
        let named = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'/';
        if namespace.is_empty() || namespace.len() > 64 || !namespace.bytes().all(named) {
            return Err(ConfigError::Namespace);
        }
        host(issuer).ok_or_else(|| ConfigError::Origin(issuer.into()))?;
        if origins.is_empty() {
            return Err(ConfigError::NoOrigin);
        }
        for origin in origins {
            let host = host(origin).ok_or_else(|| ConfigError::Origin((*origin).into()))?;
            if host != rp_id && !host.strip_suffix(rp_id).is_some_and(|h| h.ends_with('.')) {
                return Err(ConfigError::RpId((*origin).into()));
            }
        }
        Ok(Self {
            namespace: namespace.into(),
            issuer: issuer.into(),
            rp_id: rp_id.into(),
            rp_name: rp_name.into(),
            origins: origins.iter().map(|o| (*o).into()).collect(),
            limits: Limits::PROFILE,
            policy: Policy::default(),
            email_recovery: false,
            email_identity: false,
            email_links: None,
            carry_over: false,
            provider_sign_in: Vec::new(),
            password_sign_in: None,
            totp: None,
            long_passkey_sessions: false,
            machine_proofs: false,
            ed25519_verifier_until: None,
        })
    }

    /// The form of an identifier that a row keeps and a lookup uses. With email identity, an address becomes its lookup key,
    /// so that `Jane@Example.com` and `jane@example.com` are one account. Other text stays as written.
    pub fn identifier(&self, text: &str) -> String {
        self.email_identity.then(|| crate::email::key(text)).flatten().unwrap_or_else(|| text.into())
    }

    /// Shorter lifetimes. Longer ones have no effect.
    #[must_use]
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = self.limits.tighten(limits);
        self
    }

    #[must_use]
    pub fn with_policy(mut self, policy: Policy) -> Self {
        self.policy = policy;
        self
    }

    #[must_use]
    pub const fn with_email_recovery(mut self) -> Self {
        self.email_recovery = true;
        self
    }

    /// For an application that had another login before: it can carry over the sessions of that login (spec 21). They are
    /// sessions without a passkey, and each ends when the old one would have. Never with end-to-end encryption. Remove this
    /// when the last of them is over: it ends them all.
    #[must_use]
    pub const fn with_carry_over(mut self) -> Self {
        self.carry_over = true;
        self
    }

    /// A person without a passkey can approve a program of the application as a machine (spec 07) with what a consent to a
    /// connected app accepts: a proof or a recent sign-in by a method with `approve_access`. Without this, only a passkey use
    /// approves a machine. A user device always needs the passkey use.
    ///
    /// The application must then send one more mail. It reaches `Hooks::send` (or `Mailer::send`) as `Mail::App` of the kind
    /// `machine_confirm`, and `Mail::machine_code` reads it. If the application does not handle it, nobody gets the code, and
    /// no error says so.
    ///
    /// The first passkey of an account that ends what its other methods opened, and a recovery of an account without a
    /// passkey, also revoke its machines: the programs stop. An application with rows of its own for machines ends them in
    /// `Hooks::commit_first_passkey` and `Hooks::commit_recovery`.
    #[must_use]
    pub const fn with_machine_proofs(mut self) -> Self {
        self.machine_proofs = true;
        self
    }

    /// Sign-in by email link, for a realm whose identifiers are proved email addresses. Never with end-to-end
    /// encryption: a mailbox cannot open the identity key.
    #[must_use]
    pub const fn with_email_links(mut self, links: EmailLinks) -> Self {
        self.email_links = Some(links);
        self
    }

    /// Sign-in with the provider `issuer`, exactly as its ID tokens write it. Call it once for each provider. Never with
    /// end-to-end encryption: a provider cannot open the identity key.
    #[must_use]
    pub fn with_provider_sign_in(mut self, issuer: &str, settings: ProviderSignIn) -> Self {
        self.provider_sign_in.retain(|(i, _)| i.as_ref() != issuer);
        self.provider_sign_in.push((issuer.into(), settings));
        self
    }

    /// Sign-in with an identifier and a password (spec 22). It needs the crate feature `password` for its routes and hashes.
    /// Never with end-to-end encryption: a password does not open the identity key. The numbers are [`PasswordSignIn::bounded`].
    #[must_use]
    pub fn with_password_sign_in(mut self, settings: PasswordSignIn) -> Self {
        self.password_sign_in = Some(settings.bounded());
        self
    }

    /// TOTP as a second factor after a password (spec 23). It needs the crate feature `totp` for its routes, and has an
    /// effect only while passwords are on ([`Config::totp`]).
    #[must_use]
    pub const fn with_totp(mut self, settings: Totp) -> Self {
        self.totp = Some(settings);
        self
    }

    /// The TOTP settings now: `None` while TOTP or passwords are off.
    pub fn totp(&self) -> Option<Totp> {
        self.passwords().and(self.totp)
    }

    /// The password settings now. `None` while they are off, and while the policy needs device-bound passkeys.
    /// `with_passkey` is on only if every method without a passkey has it.
    pub fn passwords(&self) -> Option<PasswordSignIn> {
        let found = self.password_sign_in.filter(|_| !self.policy.device_bound_passkeys)?;
        Some(PasswordSignIn { with_passkey: self.providers_with_passkey(), ..found.bounded() })
    }

    /// The settings of a provider that signs people in now. `None` while it is off, while the policy needs device-bound
    /// passkeys, and for an issuer in [`Policy::external`]: its login is needed in addition to the sign-in, so it cannot be
    /// the sign-in too.
    pub fn signs_in(&self, issuer: &str) -> Option<ProviderSignIn> {
        let (_, found) = self.provider_sign_in.iter().find(|(i, _)| i.as_ref() == issuer)?;
        let company = self.policy.external.iter().any(|i| i.as_ref() == issuer);
        let usable = !company && !self.policy.device_bound_passkeys;
        usable.then(|| ProviderSignIn { with_passkey: self.providers_with_passkey(), ..*found })
    }

    /// Can a login at some provider wait for a sign-in by email link ([`ProviderSignIn::link_by_email`])?
    pub fn links_by_email(&self) -> bool {
        let on = |issuer: &str| self.signs_in(issuer).is_some_and(|s| s.link_by_email);
        self.email_links.is_some() && self.provider_sign_in.iter().any(|(issuer, _)| on(issuer))
    }

    /// [`Config::signs_in`] for the `credential` of a session with [`crate::Method::External`].
    pub fn signed_in_by(&self, credential: &[u8]) -> Option<ProviderSignIn> {
        let of = |issuer: &str| credential.get(..ISSUER_BYTES) == issuer_hash(issuer).get(..ISSUER_BYTES);
        let (issuer, _) = self.provider_sign_in.iter().find(|(i, _)| of(i))?;
        self.signs_in(issuer)
    }

    fn providers_with_passkey(&self) -> bool {
        self.email_links.is_none_or(|l| l.with_passkey)
            && self.password_sign_in.is_none_or(|p| p.with_passkey)
            && self.provider_sign_in.iter().all(|(_, s)| s.with_passkey)
    }

    /// Does the first passkey of an account end what the methods without a passkey opened? Not if each of them can still
    /// sign in to the account.
    pub fn first_passkey_replaces(&self) -> bool {
        let none = self.email_links.is_none() && self.password_sign_in.is_none() && self.provider_sign_in.is_empty();
        none || !self.providers_with_passkey()
    }

    /// Web sessions that a passkey opened live as long as those without one: [`Limits::without_passkey_idle`] and
    /// [`Limits::without_passkey_absolute`], and not [`Limits::browser_idle`] and [`Limits::browser_absolute`]. For an
    /// application where the other methods open an account with a passkey too, for longer. A stolen cookie then also works
    /// for longer. Fresh logins and native sessions do not change.
    ///
    /// Call it after the methods and the policy. It is refused unless a method without a passkey is on, every such method
    /// has `with_passkey`, and the policy has no `device_bound_passkeys`, `external` or `max_proof_age`. If a later change
    /// breaks this, the shorter limits apply again.
    pub fn with_long_passkey_sessions(mut self) -> Result<Self, ConfigError> {
        self.long_passkey_sessions = true;
        if self.opens_without_passkey(true) { Ok(self) } else { Err(ConfigError::LongPasskeySessions) }
    }

    /// [`Config::with_long_passkey_sessions`] is on, and its conditions hold.
    pub fn passkey_sessions_are_long(&self) -> bool {
        self.long_passkey_sessions && self.opens_without_passkey(self.email_identity)
    }

    /// Can each method without a passkey open an account that has one, with a session that has the full limits? Email links
    /// need email identity, which is set after the configuration.
    fn opens_without_passkey(&self, email_identity: bool) -> bool {
        let p = &self.policy;
        let full = !p.device_bound_passkeys && p.external.is_empty() && p.max_proof_age == u64::MAX;
        let some = (email_identity && self.email_links.is_some())
            || self.password_sign_in.is_some()
            || !self.provider_sign_in.is_empty();
        full && some && self.providers_with_passkey()
    }

    /// The end date of recovery key verifiers of Ed25519 only ([`Config::ed25519_verifier_until`]).
    #[must_use]
    pub const fn with_ed25519_verifier_until(mut self, end: UnixTime) -> Self {
        self.ed25519_verifier_until = Some(end);
        self
    }

    /// Whether a verifier of Ed25519 only is still accepted at `now`.
    pub fn accepts_ed25519_verifier(&self, now: UnixTime) -> bool {
        self.ed25519_verifier_until.is_none_or(|end| now < end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(origin: &str) -> Result<Config, ConfigError> {
        Config::new("app/v1", "https://api.example.com", "example.com", "Example", &[origin])
    }

    #[test]
    fn origins_are_exact_and_belong_to_the_rp_id() {
        for ok in ["https://example.com", "https://app.example.com", "https://app.example.com:8443"] {
            assert!(config(ok).is_ok(), "{ok}");
        }
        for bad in [
            "http://example.com",
            "https://example.com/",
            "https://evil-example.com",
            "https://example.com.evil.org",
            "https://EXAMPLE.com",
            "https://",
            "https://example.com:",
            "https://user@example.com",
            "example.com",
        ] {
            assert!(config(bad).is_err(), "{bad}");
        }
        assert!(Config::new("app/v1", "http://localhost:8080", "localhost", "L", &["http://localhost:3000"]).is_ok());
        assert_eq!(Config::new("App", "https://a.b", "a.b", "A", &["https://a.b"]).err(), Some(ConfigError::Namespace));
        assert_eq!(Config::new("a", "https://a.b", "a.b", "A", &[]).err(), Some(ConfigError::NoOrigin));
    }

    #[test]
    fn a_provider_signs_in_only_if_it_is_on_and_the_policy_accepts_it() {
        let (a, b) = ("https://a.example", "https://b.example");
        let on = ProviderSignIn { with_passkey: true, ..ProviderSignIn::default() };
        let c = config("https://example.com").unwrap();
        assert_eq!((c.signs_in(a), c.first_passkey_replaces()), (None, true));
        let c = c.with_provider_sign_in(a, on);
        assert_eq!((c.signs_in(a), c.signs_in(b), c.first_passkey_replaces()), (Some(on), None, false));
        let credential = crate::external_credential(a, "1");
        assert_eq!(c.signed_in_by(&credential), Some(on));
        assert_eq!((c.signed_in_by(&crate::external_credential(b, "1")), c.signed_in_by(&[])), (None, None));
        let company = Policy { external: [a.into()].into(), ..Policy::default() };
        let bound = Policy { device_bound_passkeys: true, ..Policy::default() };
        for policy in [company, bound] {
            let c = c.clone().with_policy(policy);
            assert_eq!((c.signs_in(a), c.signed_in_by(&credential)), (None, None));
        }
        let weaker =
            [c.clone().with_provider_sign_in(b, ProviderSignIn::default()), c.with_email_links(EmailLinks::default())];
        for c in weaker {
            assert_eq!((c.signs_in(a), c.first_passkey_replaces()), (Some(ProviderSignIn::default()), true));
        }
    }

    #[test]
    fn long_passkey_sessions_need_methods_that_open_the_account_anyway() {
        let c = config("https://example.com").unwrap();
        let refused = |c: &Config| {
            assert_eq!(c.clone().with_long_passkey_sessions().err(), Some(ConfigError::LongPasskeySessions));
            assert!(!Config { long_passkey_sessions: true, ..c.clone() }.passkey_sessions_are_long());
        };
        let provider = ProviderSignIn { with_passkey: true, ..ProviderSignIn::default() };
        let on = c.clone().with_provider_sign_in("https://a.example", provider);
        assert!(!on.passkey_sessions_are_long(), "off by default");
        assert!(on.clone().with_long_passkey_sessions().unwrap().passkey_sessions_are_long());
        refused(&c);
        refused(&on.clone().with_email_links(EmailLinks::default()));
        for policy in [
            Policy { device_bound_passkeys: true, ..Policy::default() },
            Policy { external: ["https://b.example".into()].into(), ..Policy::default() },
            Policy { max_proof_age: DAY, ..Policy::default() },
        ] {
            refused(&on.clone().with_policy(policy));
        }
        let links = EmailLinks { with_passkey: true, ..EmailLinks::default() };
        let mut mail = c.with_email_links(links).with_long_passkey_sessions().unwrap();
        assert!(!mail.passkey_sessions_are_long(), "without email identity, no link signs in");
        mail.email_identity = true;
        assert!(mail.passkey_sessions_are_long());
    }

    #[test]
    fn password_settings_stay_within_the_profile() {
        let weak = PasswordSignIn { min_length: 8, memory_kib: 1024, passes: 1, ..PasswordSignIn::default() };
        let c = config("https://example.com").unwrap().with_password_sign_in(weak);
        let got = c.passwords().unwrap();
        assert_eq!((got.min_length, got.memory_kib, got.passes), (PASSWORD_MIN, PASSWORD_MEMORY_KIB, PASSWORD_PASSES));
        let huge = PasswordSignIn { min_length: 1000, memory_kib: u32::MAX, passes: 99, ..PasswordSignIn::default() };
        let got = c.clone().with_password_sign_in(huge).passwords().unwrap();
        assert_eq!((got.min_length, got.memory_kib, got.passes), (PASSWORD_MAX, PASSWORD_MEMORY_MAX_KIB, 16));
        assert!(c.first_passkey_replaces());
        let bound = Policy { device_bound_passkeys: true, ..Policy::default() };
        assert_eq!(c.clone().with_policy(bound).passwords(), None);
        let both = PasswordSignIn { with_passkey: true, ..PasswordSignIn::default() };
        let c = c.with_password_sign_in(both);
        assert!(c.passwords().unwrap().with_passkey && !c.first_passkey_replaces());
        let c = c.with_email_links(EmailLinks::default());
        assert!(
            !c.passwords().unwrap().with_passkey && c.first_passkey_replaces(),
            "one method without it turns it off"
        );
    }

    #[test]
    fn limits_only_tighten() {
        let long = Limits { browser_idle: u64::MAX, fresh: 60, recovery_wait: 0, ..Limits::PROFILE };
        let got = config("https://example.com").unwrap().with_limits(long).limits;
        assert_eq!((got.browser_idle, got.fresh, got.recovery_wait), (DAY, 60, DAY));
    }
}
