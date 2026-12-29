use alloc::string::String;
use alloc::vec::Vec;

use crate::row::{Row, Table};
use crate::{DeviceId, GrantId, KeyId, Method, OwnerId, SessionId, Tenant, UnixTime, UserId, table, text_enum};

table! {
    /// Names and profile data belong to the application.
    User = "users", unique(identifier), index() {
        key { id: UserId }
        /// A handle or an address, if the application uses one. Unique in the realm.
        identifier: Option<String>,
        created: UnixTime,
        disabled: bool,
        /// Until then, older credentials cannot be removed.
        hold_until: Option<UnixTime>,
        recovered_at: Option<UnixTime>,
    }
}

table! {
    Passkey = "passkeys", unique(), index(user) {
        key { id: Vec<u8> }
        user: UserId,
        /// COSE key.
        public_key: Vec<u8>,
        sign_count: u32,
        backup_eligible: bool,
        aaguid: [u8; 16],
        created: UnixTime,
        last_used: Option<UnixTime>,
    }
}

text_enum! { SessionKind { Browser => "browser", Cookie => "cookie", Native => "native" } }

table! {
    Session = "sessions", unique(), index(user, credential, parent, expires) {
        key { id: SessionId }
        user: UserId,
        tenant: Tenant,
        kind: SessionKind,
        /// Thumbprint of the session's key.
        jkt: Option<[u8; 32]>,
        /// How the person opened it.
        method: Method,
        /// The ID of the passkey, for [`Method::Passkey`]. Empty for an email link. [`crate::external_credential`] and
        /// [`crate::carried_end`] say what it holds for the other methods.
        credential: Vec<u8>,
        created: UnixTime,
        renewed: UnixTime,
        /// The last passkey use. 0: none yet.
        proved_at: UnixTime,
        /// The session of the person who views as this user. This session ends with it.
        parent: Option<SessionId>,
        /// The person who views as this user.
        actor: Option<UserId>,
        read_only: bool,
        /// After it, the session cannot be used in any case.
        expires: UnixTime,
    }
}

text_enum! { TokenKind { Access => "access", Cookie => "cookie", Connected => "connected", Refresh => "refresh" } }

table! {
    /// A token is stored as its hash. The index of `session` and `expires` finds the expired tokens without a session at
    /// once, however many tokens of living sessions there are.
    Token = "tokens", unique(), index(user, device, (session, expires), grant) {
        key { hash: [u8; 32] }
        kind: TokenKind,
        tenant: Tenant,
        user: Option<UserId>,
        device: Option<DeviceId>,
        session: Option<SessionId>,
        grant: Option<GrantId>,
        jkt: Option<[u8; 32]>,
        /// A used refresh token stays until it expires, so that reuse is noticed.
        used: bool,
        expires: UnixTime,
    }
}

table! {
    Invite = "invites", unique(), index(tenant, expires) {
        key { hash: [u8; 32] }
        tenant: Tenant,
        creator: Option<UserId>,
        /// The only identifier that may use it.
        identifier: Option<String>,
        /// The application's own data.
        data: String,
        created: UnixTime,
        expires: UnixTime,
    }
}

table! {
    /// A secret that a user made for a program that cannot hold a key. Stored as its hash. A rotated key has a row for each
    /// secret that still works, all with its ID.
    ApiKey = "api_keys", unique(), index(id, user, expires) {
        key { hash: [u8; 32] }
        id: KeyId,
        tenant: Tenant,
        user: UserId,
        name: String,
        scope: String,
        created: UnixTime,
        expires: UnixTime,
        /// Up to five minutes old.
        last_used: Option<UnixTime>,
        last_ip: Option<String>,
        /// When a rotation replaced this secret. `None`: the current secret of the key.
        replaced: Option<UnixTime>,
    }
}

table! {
    /// Single-use marks.
    Used = "used", unique(), index(expires) {
        key { hash: [u8; 32] }
        expires: UnixTime,
    }
}

text_enum! { DeviceKind { User => "user", Machine => "machine" } }

table! {
    Device = "devices", unique(), index(user, jkt) {
        key { id: DeviceId }
        tenant: Tenant,
        kind: DeviceKind,
        /// The user that approved it.
        user: UserId,
        name: String,
        /// Canonical JWK.
        public_key: String,
        jkt: [u8; 32],
        scope: String,
        /// The application's own data.
        data: String,
        created: UnixTime,
        revoked: bool,
    }
}

text_enum! { RequestState { Pending => "pending", Approved => "approved", Denied => "denied" } }

text_enum! {
    /// The HPKE suite of a user device's encryption key and of the envelope sealed to it.
    DeviceSuite { X25519 => "x25519", XWing => "xwing" }
}

impl DeviceSuite {
    pub const ALL: [Self; 2] = [Self::X25519, Self::XWing];

    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|s| s.as_str() == text)
    }

    /// The length of the device's public key.
    pub const fn key_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::XWing => 1216,
        }
    }

    /// The length of the encapsulated key (`enc`) of an envelope.
    pub const fn enc_len(self) -> usize {
        match self {
            Self::X25519 => 32,
            Self::XWing => 1120,
        }
    }

    /// A row from before version 8, or one written by an older server, names no suite: it is `x25519`.
    pub fn or_old(suite: Option<Self>) -> Self {
        suite.unwrap_or(Self::X25519)
    }
}

impl serde::Serialize for DeviceSuite {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(self.as_str())
    }
}

impl<'de> serde::Deserialize<'de> for DeviceSuite {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text: alloc::borrow::Cow<'de, str> = serde::Deserialize::deserialize(d)?;
        Self::parse(&text).ok_or_else(|| serde::de::Error::custom("unknown suite"))
    }
}

table! {
    DeviceRequest = "device_requests", unique(user_code), index(expires) {
        key { hash: [u8; 32] }
        user_code: [u8; 32],
        tenant: Tenant,
        device: DeviceId,
        name: String,
        public_key: String,
        jkt: [u8; 32],
        scope: String,
        data: String,
        ip: Option<String>,
        created: UnixTime,
        expires: UnixTime,
        state: RequestState,
        last_poll: Option<UnixTime>,
        /// With end-to-end encryption: the device's public encryption key, for the envelope of the identity key. Its
        /// length fits `enc_suite`.
        enc_key: Option<Vec<u8>>,
        /// The suite of `enc_key`. Version 8 marked older rows `x25519`; `None` is `x25519` too.
        enc_suite: Option<DeviceSuite>,
    }
}

table! {
    ExternalIdentity = "identities", unique(), index(user) {
        key { issuer: String, subject: String }
        user: UserId,
        email: Option<String>,
        linked: UnixTime,
        checked: UnixTime,
        // The provider said that the person took the permission back, or that the account there is gone.
        revoked: Option<UnixTime>,
    }
}

table! {
    RecoveryKey = "recovery_keys", unique(), index() {
        key { user: UserId }
        /// Ed25519 public key that comes from the recovery key.
        verifier: [u8; 32],
        created: UnixTime,
        /// ML-DSA-65 public key of the composite verifier (1,952 bytes). `None`: the verifier is Ed25519 only.
        mldsa: Option<Vec<u8>>,
        /// When `mldsa` was added to a verifier that was Ed25519 only.
        mldsa_added: Option<UnixTime>,
    }
}

text_enum! { RecoveryMethod { Email => "email", Owner => "owner" } }

table! {
    Recovery = "recoveries", unique(), index(user, expires) {
        key { hash: [u8; 32] }
        user: UserId,
        method: RecoveryMethod,
        created: UnixTime,
        ready_at: UnixTime,
        expires: UnixTime,
    }
}

text_enum! { ClientKind { Configured => "configured", Document => "document", Registered => "registered" } }

table! {
    /// A connected app.
    Client = "clients", unique(), index(expires) {
        key { id: String }
        kind: ClientKind,
        name: String,
        /// JSON array, matched exactly.
        redirect_uris: String,
        /// JSON Web Key Set, if the client authenticates with `private_key_jwt`.
        jwks: Option<String>,
        created: UnixTime,
        expires: UnixTime,
    }
}

table! {
    Grant = "grants", unique(), index(user, client) {
        key { id: GrantId }
        tenant: Tenant,
        user: UserId,
        client: String,
        scope: String,
        audience: String,
        /// Once a grant used a key, it stays with that key.
        jkt: Option<[u8; 32]>,
        created: UnixTime,
        last_used: UnixTime,
    }
}

text_enum! {
    CodeKind {
        Request => "request",
        Code => "code",
        Enter => "enter",
        SignIn => "sign_in",
        DeviceCode => "device_code",
        UserCode => "user_code",
    }
}

table! {
    /// Pushed authorization requests, authorization codes, codes that enter a tenant on its own host, emailed sign-in
    /// links, and the device flow of connected apps.
    AuthCode = "codes", unique(), index(user, expires) {
        key { hash: [u8; 32] }
        kind: CodeKind,
        tenant: Tenant,
        user: Option<UserId>,
        client: String,
        /// The request, as JSON. For a sign-in link, the address. For a device code, its user code and the last poll.
        data: String,
        /// Set when the code was used, so that reuse revokes the grant.
        grant: Option<GrantId>,
        expires: UnixTime,
    }
}

table! {
    Event = "events", unique(), index(user, time) {
        key { id: [u8; 16] }
        tenant: Tenant,
        time: UnixTime,
        user: Option<UserId>,
        device: Option<DeviceId>,
        action: String,
        target: Option<String>,
        ip: Option<String>,
    }
}

table! {
    /// Work for after the commit. At least once.
    Outbox = "outbox", unique(), index() {
        key { id: [u8; 16] }
        kind: String,
        to: String,
        data: String,
        created: UnixTime,
        attempts: u32,
    }
}

table! {
    /// End-to-end encryption: the identity key, sealed once for each way to unlock it.
    Envelope = "envelopes", unique(), index(user) {
        key { user: UserId, kid: String }
        method: String,
        envelope: Vec<u8>,
        created: UnixTime,
        /// The suite of a device envelope. Version 8 marked older ones `x25519`; `None` is `x25519` too.
        suite: Option<DeviceSuite>,
    }
}

impl Envelope {
    /// The key ID of the envelope that an approval sealed to a user device.
    pub fn device_kid(device: DeviceId) -> String {
        alloc::format!("device:{device}")
    }
}

text_enum! { MemberState { Active => "active", Suspended => "suspended" } }

table! {
    /// An organization, a team or a customer: a boundary for sessions.
    TenantRow = "tenants", unique(name), index() {
        key { id: Tenant }
        /// The tag in a host name or a path. Unique.
        name: String,
        created: UnixTime,
    }
}

table! {
    /// Who may enter a tenant. The application can add its own columns after these, with a default value.
    Membership = "memberships", unique(), index(user) {
        key { tenant: Tenant, user: UserId }
        state: MemberState,
    }
}

text_enum! { PlaceState { Creating => "creating", Active => "active", Moving => "moving", Removing => "removing" } }

table! {
    /// Where the data of a tenant or a user is. The library does not read the content.
    Place = "places", unique(), index(state) {
        key { owner: [u8; 16] }
        /// JSON of the application's type.
        place: String,
        state: PlaceState,
        /// Grows with each new place.
        generation: u64,
        created: UnixTime,
    }
}

table! {
    /// One row for each counted call. `hash` is of the key and the minute.
    Limit = "limits", unique(), index(hash, expires) {
        key { hash: [u8; 32], id: [u8; 16] }
        expires: UnixTime,
    }
}

table! {
    /// One holder at a time does a piece of work, until the lease expires.
    Lease = "leases", unique(), index(expires) {
        key { name: String }
        expires: UnixTime,
    }
}

table! {
    /// An optional group of tables that the database has, and its level.
    FeatureRow = "features", unique(), index() {
        key { name: String }
        level: u32,
    }
}

table! {
    /// The password of an account (spec 22), with the optional table feature `passwords`. One row for each account at most.
    Password = "passwords", unique(), index(scheme) {
        key { user: UserId }
        /// `argon2id`: the profile, with the pepper `pepper`. `imported-argon2`: an Argon2 hash of another system, without
        /// a pepper, until the next sign-in rehashes it.
        scheme: String,
        /// The PHC string.
        hash: String,
        /// The name of the pepper ([`crate::Keys::password_pepper_id`]). `None` for an imported hash.
        pepper: Option<String>,
        created: UnixTime,
        changed: UnixTime,
    }
}

table! {
    /// The TOTP secret of an account (spec 23), with the optional table feature `totp`: a second factor after its password.
    /// One row for each account at most.
    Totp = "totp", unique(), index() {
        key { user: UserId }
        /// The secret, encrypted with XChaCha20-Poly1305 under [`crate::Keys::totp_secret`], with the user ID as associated
        /// data: 20 bytes and the tag of 16.
        secret: Vec<u8>,
        /// The random nonce of `secret`, 24 bytes.
        nonce: Vec<u8>,
        /// The name of the key ([`crate::Keys::totp_secret_id`]).
        key: String,
        /// The last time step whose code was accepted. A code of this step or of an earlier one is refused.
        last_step: Option<u64>,
        /// When a right code confirmed it. Until then it is pending and does not sign in.
        confirmed: Option<UnixTime>,
        created: UnixTime,
    }
}

table! {
    /// A secret of a tenant for a program (spec 13), with the optional table feature `tenant_keys`. It acts as the tenant,
    /// so it lives on when the person who made it leaves.
    TenantKey = "tenant_api_keys", unique(), index(id, tenant, expires) {
        key { hash: [u8; 32] }
        id: KeyId,
        tenant: Tenant,
        /// Who made it, for the log only: it gives no right, and the user can be gone.
        created_by: UserId,
        name: String,
        /// Scopes with a space between them.
        scope: String,
        created: UnixTime,
        expires: UnixTime,
        last_used: Option<UnixTime>,
        last_ip: Option<String>,
        /// As in [`ApiKey`].
        replaced: Option<UnixTime>,
    }
}

table! {
    /// A secret of an account that only the application knows (spec 13), with the optional table feature `owner_keys`.
    OwnerKey = "owner_api_keys", unique(), index(id, owner, expires) {
        key { hash: [u8; 32] }
        id: KeyId,
        /// The application's own ID of the account.
        owner: OwnerId,
        /// Which prefix the secret has, for example `live` or `test`. It never changes.
        label: String,
        /// Who made it. The library gives it to the application and reads it for nothing. `None`: the application itself.
        created_by: Option<UserId>,
        name: String,
        /// Scopes with a space between them.
        scope: String,
        created: UnixTime,
        expires: UnixTime,
        last_used: Option<UnixTime>,
        last_ip: Option<String>,
        /// As in [`ApiKey`].
        replaced: Option<UnixTime>,
    }
}

/// The tables that every database has.
pub const CORE: &[&Table] = &[
    User::TABLE,
    Passkey::TABLE,
    Session::TABLE,
    Token::TABLE,
    Invite::TABLE,
    ApiKey::TABLE,
    Used::TABLE,
    Device::TABLE,
    DeviceRequest::TABLE,
    ExternalIdentity::TABLE,
    RecoveryKey::TABLE,
    Recovery::TABLE,
    Client::TABLE,
    Grant::TABLE,
    AuthCode::TABLE,
    Event::TABLE,
    Outbox::TABLE,
    Envelope::TABLE,
    Limit::TABLE,
    Lease::TABLE,
    FeatureRow::TABLE,
];

/// Every table: the core and the tables of each feature.
pub const TABLES: &[&Table] = &[
    User::TABLE,
    Passkey::TABLE,
    Session::TABLE,
    Token::TABLE,
    Invite::TABLE,
    ApiKey::TABLE,
    Used::TABLE,
    Device::TABLE,
    DeviceRequest::TABLE,
    ExternalIdentity::TABLE,
    RecoveryKey::TABLE,
    Recovery::TABLE,
    Client::TABLE,
    Grant::TABLE,
    AuthCode::TABLE,
    Event::TABLE,
    Outbox::TABLE,
    Envelope::TABLE,
    Limit::TABLE,
    Lease::TABLE,
    FeatureRow::TABLE,
    TenantRow::TABLE,
    Membership::TABLE,
    Place::TABLE,
    Password::TABLE,
    Totp::TABLE,
    TenantKey::TABLE,
    OwnerKey::TABLE,
];
