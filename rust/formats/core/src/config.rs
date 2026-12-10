use alloc::boxed::Box;
use alloc::string::String;
use alloc::vec::Vec;

use crate::UnixTime;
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
pub struct EmailLinks {
    /// A proved address without an account gets one. The policy must allow [`SignupMode::App`].
    pub new_accounts: bool,
    /// An account that has a passkey can sign in by email link too. Then its mailbox alone opens it. Turned off
    /// later, the sessions by email link of such accounts end at their next renewal; their connected apps stay.
    pub with_passkey: bool,
    /// A person without a passkey can delete the account with an emailed proof. Needs account deletion to be on.
    pub delete_account: bool,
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
            per_hour: 500,
            per_domain_per_hour: 500,
        }
    }
}

/// One realm. Build it with [`Config::new`], which applies the profile's limits.
#[derive(Clone, Debug)]
#[non_exhaustive]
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

    /// Sign-in by email link, for a realm whose identifiers are proved email addresses. Never with end-to-end
    /// encryption: a mailbox cannot open the identity key.
    #[must_use]
    pub const fn with_email_links(mut self, links: EmailLinks) -> Self {
        self.email_links = Some(links);
        self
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
    fn limits_only_tighten() {
        let long = Limits { browser_idle: u64::MAX, fresh: 60, recovery_wait: 0, ..Limits::PROFILE };
        let got = config("https://example.com").unwrap().with_limits(long).limits;
        assert_eq!((got.browser_idle, got.fresh, got.recovery_wait), (DAY, 60, DAY));
    }
}
