use alloc::string::String;
use alloc::vec::Vec;

use crate::config::Config;
use crate::crypto::sha256;
use crate::{
    Code, DeviceId, Error, GrantId, KeyId, Method, OwnerId, SessionId, Tenant, UnixTime, UserId, WithoutPasskey,
};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Subject {
    User(UserId),
    /// A machine. It acts as itself.
    Machine(DeviceId),
    /// A program with an API key of the tenant (spec 13). No person is behind it.
    Tenant(Tenant),
    /// A program with an API key of an account that only the application knows (spec 13). No person is behind it.
    Owner(OwnerId),
}

/// What the row of an API key of an owner says beside its scopes ([`Authenticated::key_note`]).
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct KeyNote {
    pub label: String,
    /// Who made it. The application decides what it means when this person left. `None`: the application itself.
    pub created_by: Option<UserId>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Binding {
    Key([u8; 32]),
    Cookie,
    Bearer,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Level {
    FirstParty,
    Connected {
        grant: GrantId,
        client: String,
        audience: String,
    },
    /// Whoever has the secret. Never first-party.
    ApiKey(KeyId),
}

/// A person who sees the application as another user, for example for support.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct View {
    pub by: UserId,
    /// The person's own session.
    pub parent: SessionId,
    pub read_only: bool,
}

/// Proof that a request was authenticated. Only [`Authenticated::assert`] makes one, and only session code calls it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Authenticated {
    subject: Subject,
    tenant: Tenant,
    level: Level,
    binding: Binding,
    session: Option<SessionId>,
    device: Option<DeviceId>,
    proved_at: Option<UnixTime>,
    method: Option<Method>,
    scopes: Vec<String>,
    view: Option<View>,
    totp_missing: bool,
    key_note: Option<KeyNote>,
    old_secret: bool,
}

#[derive(Clone, Debug)]
pub struct Claims {
    pub subject: Subject,
    pub tenant: Tenant,
    pub level: Level,
    pub binding: Binding,
    pub session: Option<SessionId>,
    pub device: Option<DeviceId>,
    pub proved_at: Option<UnixTime>,
    pub method: Option<Method>,
    pub scopes: Vec<String>,
    pub view: Option<View>,
}

impl Authenticated {
    /// For authentication code and tests. An application never calls this.
    #[doc(hidden)]
    pub fn assert(c: Claims) -> Self {
        Self {
            subject: c.subject,
            tenant: c.tenant,
            level: c.level,
            binding: c.binding,
            session: c.session,
            device: c.device,
            proved_at: c.proved_at,
            method: c.method,
            scopes: c.scopes,
            view: c.view,
            totp_missing: false,
            key_note: None,
            old_secret: false,
        }
    }

    /// For authentication code and tests: see [`Self::key_note`].
    #[doc(hidden)]
    #[must_use]
    pub fn with_key_note(mut self, note: KeyNote) -> Self {
        self.key_note = Some(note);
        self
    }

    /// The label and the maker of an API key of an owner ([`Subject::Owner`]). `None` for every other caller.
    pub const fn key_note(&self) -> Option<&KeyNote> {
        self.key_note.as_ref()
    }

    /// For authentication code and tests: see [`Self::old_secret`].
    #[doc(hidden)]
    #[must_use]
    pub const fn with_old_secret(mut self, old: bool) -> Self {
        self.old_secret = old;
        self
    }

    /// The API key came with a secret that a rotation replaced. It works until the overlap ends, and rotates no key.
    pub const fn old_secret(&self) -> bool {
        self.old_secret
    }

    /// For authentication code and tests: see [`Self::totp_missing`].
    #[doc(hidden)]
    #[must_use]
    pub const fn with_totp_missing(mut self, missing: bool) -> Self {
        self.totp_missing = missing;
        self
    }

    pub const fn subject(&self) -> Subject {
        self.subject
    }

    pub const fn tenant(&self) -> Tenant {
        self.tenant
    }

    pub const fn level(&self) -> &Level {
        &self.level
    }

    pub const fn binding(&self) -> Binding {
        self.binding
    }

    pub const fn session(&self) -> Option<SessionId> {
        self.session
    }

    pub const fn device(&self) -> Option<DeviceId> {
        self.device
    }

    /// The last passkey use in this session. `None` while it had none.
    pub const fn proved_at(&self) -> Option<UnixTime> {
        self.proved_at
    }

    /// How the person opened this session. `None` without a session, and for someone who views as the user.
    pub const fn method(&self) -> Option<Method> {
        self.method
    }

    /// A password alone opened this session, while the setting [`crate::Totp::required`] is on and the account has no
    /// confirmed TOTP (spec 23). The application decides what such a session may do, for example ask for an enrolment.
    pub const fn totp_missing(&self) -> bool {
        self.totp_missing
    }

    /// The session passed a second factor (spec 23): a passkey opened it, a password with a TOTP code opened it, or a
    /// passkey was used in it since (a step-up).
    pub const fn second_factor(&self) -> bool {
        matches!(self.method, Some(Method::Passkey | Method::PasswordTotp)) || self.proved_at.is_some()
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.scopes.iter().any(|s| s == scope)
    }

    pub fn scopes(&self) -> &[String] {
        &self.scopes
    }

    pub const fn is_first_party(&self) -> bool {
        matches!(self.level, Level::FirstParty)
    }

    /// Someone else who sees the application as this user. Record it with everything that this request does.
    pub const fn view(&self) -> Option<&View> {
        self.view.as_ref()
    }

    /// The user in person, and not someone who views as the user. Account changes need it.
    pub const fn in_person(&self) -> Result<UserId, Error> {
        match self.view {
            Some(_) => Err(Error(Code::Viewing)),
            None => self.user(),
        }
    }

    /// The user, on the first-party level only. It can be someone who views as the user: see [`Self::view`].
    pub const fn user(&self) -> Result<UserId, Error> {
        match (self.subject, &self.level) {
            (Subject::User(u), Level::FirstParty) => Ok(u),
            _ => Err(Error(Code::Forbidden)),
        }
    }

    /// Proof of a passkey assertion in the last `SECS` seconds. At most 900 compiles.
    pub fn fresh<const SECS: u64>(&self, now: UnixTime) -> Result<Fresh<SECS>, Error> {
        const { assert!(SECS <= crate::Limits::PROFILE.fresh, "the profile allows at most 900 seconds") };
        let user = self.in_person()?;
        match self.proved_at {
            Some(at) if at.age(now) <= SECS && at <= now => Ok(Fresh { user, session: self.session }),
            _ => Err(Error(Code::StepUp)),
        }
    }
}

/// A user who was proved a moment ago, by a passkey assertion or by another [`Method`]. Only authentication code makes
/// one, and it opens a session.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Proved {
    user: UserId,
    method: Method,
    credential: Vec<u8>,
    at: UnixTime,
    external: Option<String>,
    joined: Option<Tenant>,
}

impl Proved {
    /// For passkey code and tests. An application never calls this.
    #[doc(hidden)]
    pub const fn assert(user: UserId, credential: Vec<u8>, at: UnixTime) -> Self {
        Self { user, method: Method::Passkey, credential, at, external: None, joined: None }
    }

    /// For sign-in code without a passkey. The session that it opens has no passkey use, so it is never fresh.
    #[doc(hidden)]
    pub fn without_passkey(user: UserId, method: WithoutPasskey<'_>) -> Self {
        Self { method: method.into(), ..Self::assert(user, method.credential(), UnixTime(0)) }
    }

    /// For signup code: the issuer that gave the permission. Its row is in the same commit, so a reader cannot see it.
    #[doc(hidden)]
    #[must_use]
    pub fn with_external(mut self, issuer: &str) -> Self {
        self.external = Some(issuer.into());
        self
    }

    /// For signup code: the tenant whose membership is in the same commit, so a reader cannot see it.
    #[doc(hidden)]
    #[must_use]
    pub const fn with_membership(mut self, tenant: Tenant) -> Self {
        self.joined = Some(tenant);
        self
    }

    pub const fn joined(&self) -> Option<Tenant> {
        self.joined
    }

    pub fn external(&self) -> Option<&str> {
        self.external.as_deref()
    }

    pub const fn user(&self) -> UserId {
        self.user
    }

    pub const fn method(&self) -> Method {
        self.method
    }

    /// The ID of the passkey, or [`external_credential`](crate::external_credential). Empty for an email link.
    pub fn credential(&self) -> &[u8] {
        &self.credential
    }

    pub const fn at(&self) -> UnixTime {
        self.at
    }
}

/// A login that is at most `SECS` seconds old. Sensitive functions take one as an argument.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fresh<const SECS: u64> {
    user: UserId,
    session: Option<SessionId>,
}

impl<const SECS: u64> Fresh<SECS> {
    pub const fn user(&self) -> UserId {
        self.user
    }

    pub const fn session(&self) -> Option<SessionId> {
        self.session
    }
}

/// A person without a passkey confirmed one action of one session with a mailed code. It is no [`Fresh`]: a function that
/// accepts it takes it as an argument and checks [`EmailProof::action`]. Only email code makes one, and it works once.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct EmailProof {
    user: UserId,
    session: SessionId,
    action: String,
}

impl EmailProof {
    /// For authentication code and tests. An application never calls this.
    #[doc(hidden)]
    pub fn assert(user: UserId, session: SessionId, action: &str) -> Self {
        Self { user, session, action: action.into() }
    }

    pub const fn user(&self) -> UserId {
        self.user
    }

    pub const fn session(&self) -> SessionId {
        self.session
    }

    pub fn action(&self) -> &str {
        &self.action
    }
}

/// A person without a passkey confirmed one action of one session with a new login at another provider. It is no [`Fresh`],
/// as an [`EmailProof`]. Only the code for other providers makes one, and it works once.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct ProviderProof {
    user: UserId,
    session: SessionId,
    action: String,
    issuer: String,
    credential: Vec<u8>,
}

impl ProviderProof {
    /// For authentication code and tests. An application never calls this.
    #[doc(hidden)]
    pub fn assert(user: UserId, session: SessionId, action: &str, issuer: &str, subject: &str) -> Self {
        let credential = crate::external_credential(issuer, subject);
        Self { user, session, action: action.into(), issuer: issuer.into(), credential }
    }

    pub const fn user(&self) -> UserId {
        self.user
    }

    pub const fn session(&self) -> SessionId {
        self.session
    }

    pub fn action(&self) -> &str {
        &self.action
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    /// The identity that proved it, as in the `credential` of a session ([`external_credential`](crate::external_credential)).
    pub fn credential(&self) -> &[u8] {
        &self.credential
    }
}

/// A person without a passkey confirmed one action of one session with the password of the account (spec 22). It is no
/// [`Fresh`], as an [`EmailProof`]. Only the password code makes one, and it works once.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct PasswordProof {
    user: UserId,
    session: SessionId,
    action: String,
}

impl PasswordProof {
    /// For authentication code and tests. An application never calls this.
    #[doc(hidden)]
    pub fn assert(user: UserId, session: SessionId, action: &str) -> Self {
        Self { user, session, action: action.into() }
    }

    pub const fn user(&self) -> UserId {
        self.user
    }

    pub const fn session(&self) -> SessionId {
        self.session
    }

    pub fn action(&self) -> &str {
        &self.action
    }
}

/// A proof of one action by a person without a passkey. A function that accepts each takes `impl Into<ActionProof>`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ActionProof<'a> {
    Email(&'a EmailProof),
    Provider(&'a ProviderProof),
    Password(&'a PasswordProof),
}

impl ActionProof<'_> {
    pub const fn user(&self) -> UserId {
        match self {
            Self::Email(p) => p.user(),
            Self::Provider(p) => p.user(),
            Self::Password(p) => p.user(),
        }
    }

    pub const fn session(&self) -> SessionId {
        match self {
            Self::Email(p) => p.session(),
            Self::Provider(p) => p.session(),
            Self::Password(p) => p.session(),
        }
    }

    pub fn action(&self) -> &str {
        match self {
            Self::Email(p) => p.action(),
            Self::Provider(p) => p.action(),
            Self::Password(p) => p.action(),
        }
    }
}

impl ActionProof<'_> {
    /// Does the application let this method approve an API key, or an app with write scopes?
    pub fn approves_access(&self, config: &Config) -> bool {
        match self {
            Self::Email(_) => config.email_links.is_some_and(|l| l.approve_access),
            Self::Provider(p) => config.signs_in(p.issuer()).is_some_and(|s| s.approve_access),
            Self::Password(_) => config.passwords().is_some_and(|s| s.approve_access),
        }
    }
}

/// The scopes of an action with details (spec 04): sorted by their UTF-8 bytes, without repeats, with one space between them.
pub fn scope_list(scopes: &[&str]) -> String {
    let mut sorted = scopes.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    sorted.join(" ")
}

/// The action of a new API key (spec 04): its name without ASCII whitespace at both ends, its [`scope_list`] and its
/// lifetime in seconds.
pub fn api_key_action(name: &str, scopes: &[&str], lifetime: u64) -> String {
    action_for("api_key", &[name.trim_ascii(), &scope_list(scopes), &alloc::format!("{lifetime}")])
}

/// The action of a new API key of a tenant (spec 04): as [`api_key_action`], after the ID of the tenant. So no proof for a
/// key of a person, or of another tenant, makes it.
pub fn tenant_key_action(tenant: Tenant, name: &str, scopes: &[&str], lifetime: u64) -> String {
    let (tenant, lifetime) = (alloc::format!("{tenant}"), alloc::format!("{lifetime}"));
    action_for("tenant_key", &[&tenant, name.trim_ascii(), &scope_list(scopes), &lifetime])
}

/// The action of a new API key of an owner that the application names (spec 04): as [`api_key_action`], after the owner and
/// the label.
pub fn owner_key_action(owner: OwnerId, label: &str, name: &str, scopes: &[&str], lifetime: u64) -> String {
    let lifetime = alloc::format!("{lifetime}");
    action_for("owner_key", &[owner.as_str(), label, name.trim_ascii(), &scope_list(scopes), &lifetime])
}

/// The action of the rotation of an API key of any kind (spec 04): its ID, and the overlap in seconds.
pub fn rotate_key_action(id: KeyId, overlap: u64) -> String {
    action_for("rotate_key", &[&alloc::format!("{id}"), &alloc::format!("{overlap}")])
}

/// The action of the renewal of an API key of any kind (spec 04): its ID, and its new lifetime in seconds from now.
pub fn renew_key_action(id: KeyId, lifetime: u64) -> String {
    action_for("renew_key", &[&alloc::format!("{id}"), &alloc::format!("{lifetime}")])
}

/// The action of a consent on the consent page (spec 04): its request ID and the [`scope_list`] of the granted scopes.
pub fn consent_action(request: &str, scopes: &[&str]) -> String {
    action_for("connect_app", &[request, &scope_list(scopes)])
}

/// The action of a consent to a device code (spec 04): [`consent_action`] of the code in its canonical form
/// ([`normalize`](crate::device_code::normalize)), so that every spelling of one code gives one action. `None` for a text
/// that is no user code.
pub fn device_consent_action(user_code: &str, scopes: &[&str]) -> Option<String> {
    crate::device_code::normalize(user_code).map(|code| consent_action(&code, scopes))
}

/// The action of the approval of a machine (spec 04): the user code of its request in the canonical form, and the
/// fingerprint of its keys as the approval page shows it. So a proof for another request, another key or a consent never
/// makes it. `None` for a text that is no user code.
pub fn machine_action(user_code: &str, fingerprint: &str) -> Option<String> {
    crate::device_code::normalize(user_code).map(|code| action_for("approve_machine", &[&code, fingerprint]))
}

/// The name of an action with its details: `kind`, `_`, and the first 32 hexadecimal digits of SHA-256 of `kind` and the
/// `parts`, each after a line feed. A proof of it confirms these details only. A part has no line feed.
pub fn action_for(kind: &str, parts: &[&str]) -> String {
    let mut text = String::from(kind);
    for part in parts {
        text.push('\n');
        text.push_str(part);
    }
    let mut out = String::from(kind);
    out.push('_');
    for b in sha256(text.as_bytes()).iter().take(16) {
        for n in [b >> 4, b & 15] {
            out.push(char::from_digit(u32::from(n), 16).unwrap_or('0'));
        }
    }
    out
}

/// How a person approved an API key or an app with write scopes: a recent passkey use, or, without a passkey, a proof of
/// that action or a recent sign-in to the session ([`owner::signed_in`](crate::owner::signed_in)).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Approval<'a, const SECS: u64> {
    Passkey(Fresh<SECS>),
    Proof(ActionProof<'a>),
    /// The flow checks that the session is a recent sign-in. Otherwise `step_up_required`.
    SignIn(&'a Authenticated),
}

impl<const SECS: u64> From<Fresh<SECS>> for Approval<'_, SECS> {
    fn from(fresh: Fresh<SECS>) -> Self {
        Self::Passkey(fresh)
    }
}

impl<'a, const SECS: u64> From<ActionProof<'a>> for Approval<'a, SECS> {
    fn from(proof: ActionProof<'a>) -> Self {
        Self::Proof(proof)
    }
}

impl<'a, const SECS: u64> From<&'a Authenticated> for Approval<'a, SECS> {
    fn from(who: &'a Authenticated) -> Self {
        Self::SignIn(who)
    }
}

impl<'a> From<&'a EmailProof> for ActionProof<'a> {
    fn from(proof: &'a EmailProof) -> Self {
        Self::Email(proof)
    }
}

impl<'a> From<&'a ProviderProof> for ActionProof<'a> {
    fn from(proof: &'a ProviderProof) -> Self {
        Self::Provider(proof)
    }
}

impl<'a> From<&'a PasswordProof> for ActionProof<'a> {
    fn from(proof: &'a PasswordProof) -> Self {
        Self::Password(proof)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_of_a_tenant_has_its_own_action() {
        let (a, b) = (Tenant([1; 16]), Tenant([2; 16]));
        let own = tenant_key_action(a, " deploy ", &["write", "read", "read"], 3600);
        assert_eq!(own, tenant_key_action(a, "deploy", &["read", "write"], 3600));
        assert!(own.starts_with("tenant_key_") && own.len() <= 64);
        assert_ne!(own, tenant_key_action(b, "deploy", &["read", "write"], 3600));
        assert_ne!(own, tenant_key_action(a, "deploy", &["read", "write"], 3601));
        assert_ne!(
            own.strip_prefix("tenant_key_"),
            api_key_action("deploy", &["read", "write"], 3600).strip_prefix("api_key_")
        );
    }

    #[test]
    fn a_machine_has_an_action_of_its_code_and_its_key() {
        let own = machine_action("BCDFGHJK", "0011-2233-4455-6677-8899").unwrap();
        assert!(own.starts_with("approve_machine_") && own.len() <= 64);
        assert_eq!(Some(&own), machine_action("bcdf-ghjk", "0011-2233-4455-6677-8899").as_ref());
        assert_ne!(Some(&own), machine_action("BCDFGHJL", "0011-2233-4455-6677-8899").as_ref());
        assert_ne!(Some(&own), machine_action("BCDFGHJK", "0011-2233-4455-6677-889A").as_ref());
        assert_eq!(machine_action("BCDF", "0011-2233-4455-6677-8899"), None);
    }

    #[test]
    fn actions_with_details_match_the_clients() {
        assert_eq!(
            action_for("api_key", &["deploy", "read write", "3600"]),
            "api_key_4e48399cd31ba82bd59be530669f9d23"
        );
        assert_eq!(
            action_for("connect_app", &["BCDFGHJK", "read write"]),
            "connect_app_c8820d189e4d2a8961166481f5b75ce6"
        );
    }

    fn who(level: Level, proved_at: Option<u64>) -> Authenticated {
        Authenticated::assert(Claims {
            subject: Subject::User(UserId([1; 16])),
            tenant: Tenant::ROOT,
            level,
            binding: Binding::Cookie,
            session: None,
            device: None,
            proved_at: proved_at.map(UnixTime),
            method: None,
            scopes: Vec::new(),
            view: None,
        })
    }

    #[test]
    fn freshness_is_exact_and_first_party_only() {
        let now = UnixTime(1000);
        assert!(who(Level::FirstParty, Some(700)).fresh::<300>(now).is_ok());
        assert_eq!(who(Level::FirstParty, Some(699)).fresh::<300>(now), Err(Error(Code::StepUp)));
        assert_eq!(who(Level::FirstParty, Some(1001)).fresh::<300>(now), Err(Error(Code::StepUp)));
        assert_eq!(who(Level::FirstParty, None).fresh::<300>(now), Err(Error(Code::StepUp)));
        let app = Level::Connected { grant: GrantId([0; 16]), client: "c".into(), audience: "a".into() };
        for level in [app, Level::ApiKey(KeyId([0; 16]))] {
            let who = who(level, Some(1000));
            assert_eq!(who.fresh::<300>(now), Err(Error(Code::Forbidden)));
            assert_eq!((who.user(), who.is_first_party()), (Err(Error(Code::Forbidden)), false));
        }
    }
}
