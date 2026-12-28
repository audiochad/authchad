#![no_std]

extern crate alloc;

mod carry;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use auth_chad_core::crypto::{equal, sha256};
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::member;
use auth_chad_core::proof::Claims;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{
    ApiKey, AuthCode, CodeKind, Device, DeviceKind, Envelope, ExternalIdentity, Grant, Passkey, Session, SessionKind,
    Token, TokenKind, User,
};
use auth_chad_core::{
    Authenticated, Binding, Code, Ctx, Decision, Draws, Error, Fresh, Level, Method, Proved, Reader, SessionId, Stored,
    Subject, Tenant, UnixTime, UserId, View, Write, carried_end, token_hash,
};
use auth_chad_dpop::Proof;
use serde::{Deserialize, Serialize};

pub use carry::{CheckedOldSession, carry_over};

/// How long a code to enter a tenant on its own host works.
const ENTER_CODE_SECS: u64 = 60;
/// A cookie session is renewed at most this often, so that reads stay reads.
const TOUCH_SECS: u64 = 300;
/// Most tokens of one session that stay beside the one that renews it and the new one.
const OTHER_TOKENS: usize = 50;
/// How old a company login may be, if a policy requires one.
pub const EXTERNAL_MAX_AGE_SECS: u64 = 24 * 60 * 60;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bind {
    /// For `JavaScript` clients and native apps: the key of their `DPoP` proofs.
    Key { jkt: [u8; 32], native: bool },
    /// For page loads.
    Cookie,
}

impl Bind {
    /// The binding to the key of a proof. A device-only key (ML-DSA-44) is refused: only device keys use it.
    pub fn key(proof: &Proof, native: bool) -> Result<Self, Error> {
        if proof.device_only() { Err(Code::DpopProof.into()) } else { Ok(Self::Key { jkt: proof.jkt, native }) }
    }
}

/// A new session. `token` is an access token, or the value of the cookie.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Opened {
    pub session: SessionId,
    pub token: String,
    pub expires_in: u64,
}

/// The longest time without use, and the longest life. A session without a passkey has its own limits, and a web session
/// with one can have the same ([`auth_chad_core::Config::with_long_passkey_sessions`]). While the policy
/// needs a login at another provider, a session without a passkey also has those of a browser session: they decide how
/// often that login is asked.
fn limits(ctx: &Ctx<'_>, s: &Session) -> (u64, u64) {
    let l = &ctx.config.limits;
    let browser = (l.browser_idle, l.browser_absolute);
    let (idle, absolute) = match (s.method, s.kind) {
        (Method::Passkey, SessionKind::Browser | SessionKind::Cookie) if !ctx.config.passkey_sessions_are_long() => {
            return browser;
        }
        (Method::Passkey, SessionKind::Native) => return (l.native_idle, u64::MAX),
        (_, SessionKind::Native) => (l.native_idle.min(l.without_passkey_idle), l.without_passkey_absolute),
        (_, _) => (l.without_passkey_idle, l.without_passkey_absolute),
    };
    let absolute = if s.method == Method::CarriedOver {
        let end = carried_end(&s.credential).map_or(0, |end| end.0);
        absolute.min(end.saturating_sub(s.created.0))
    } else {
        absolute
    };
    if ctx.config.policy.external.is_empty() {
        (idle, absolute)
    } else {
        (idle.min(browser.0), absolute.min(browser.1))
    }
}

/// Does the configuration still accept how this session was opened?
fn accepted(ctx: &Ctx<'_>, s: &Session) -> bool {
    match s.method {
        Method::Passkey => true,
        Method::EmailLink => ctx.config.email_links.is_some() && !ctx.config.policy.device_bound_passkeys,
        // The session of a viewer has the viewer's method, and the viewer's own session is checked too.
        Method::External => ctx.config.signed_in_by(&s.credential).is_some(),
        Method::CarriedOver => ctx.config.carry_over && !ctx.config.policy.device_bound_passkeys,
        Method::Password | Method::PasswordTotp => ctx.config.passwords().is_some(),
    }
}

/// Unless `with_passkey` of its method is on, a session without a passkey ends when its account has one. Checked when a
/// session is renewed or opens another one, so that a request does not need one more read.
async fn still_without_passkey(ctx: &Ctx<'_>, reader: &impl Reader, s: &Session) -> Result<(), Error> {
    let both = match s.method {
        Method::Passkey => true,
        Method::EmailLink => ctx.config.email_links.is_some_and(|l| l.with_passkey),
        Method::External => ctx.config.signed_in_by(&s.credential).is_some_and(|p| p.with_passkey),
        Method::CarriedOver => !ctx.config.first_passkey_replaces(),
        Method::Password | Method::PasswordTotp => ctx.config.passwords().is_some_and(|p| p.with_passkey),
    };
    // The method of a view is the viewer's, whose own session is checked.
    if s.actor.is_some() || both {
        return Ok(());
    }
    let passkeys = reader.find_by::<Passkey>("user", s.user.store()).await?;
    if passkeys.is_empty() { Ok(()) } else { Err(Code::Unauthenticated.into()) }
}

/// The last moment of a session that is not renewed again.
fn end(ctx: &Ctx<'_>, s: &Session) -> UnixTime {
    let (idle, absolute) = limits(ctx, s);
    let end = s.renewed.plus(idle).0.min(s.created.0.saturating_add(absolute));
    UnixTime(if s.actor.is_some() { end.min(s.created.plus(ctx.config.limits.view).0) } else { end })
}

fn renewed(ctx: &Ctx<'_>, s: &Session) -> Session {
    let mut next = Session { renewed: ctx.now, ..s.clone() };
    next.expires = end(ctx, &next);
    next
}

fn alive(ctx: &Ctx<'_>, s: &Session) -> bool {
    let (idle, absolute) = limits(ctx, s);
    let proof_ok = s.proved_at.age(ctx.now) <= ctx.config.policy.max_proof_age;
    let key_ok = s.kind != SessionKind::Cookie || !ctx.config.policy.key_bound;
    let view_ok = s.actor.is_none() || s.created.age(ctx.now) < ctx.config.limits.view;
    s.renewed.age(ctx.now) < idle
        && s.created.age(ctx.now) < absolute
        && proof_ok
        && key_ok
        && view_ok
        && accepted(ctx, s)
}

fn token_row(ctx: &Ctx<'_>, token: &str, s: &Session) -> Token {
    let (kind, lifetime) = match s.kind {
        SessionKind::Cookie => (TokenKind::Cookie, limits(ctx, s).1),
        _ => (TokenKind::Access, ctx.config.limits.access_token),
    };
    Token {
        hash: token_hash(token),
        kind,
        tenant: s.tenant,
        user: Some(s.user),
        device: None,
        session: Some(s.id),
        grant: None,
        jkt: s.jkt,
        used: false,
        expires: ctx.now.plus(lifetime),
    }
}

fn opened(ctx: &Ctx<'_>, session: &Session, token: String) -> Opened {
    let expires_in = match session.kind {
        SessionKind::Cookie => limits(ctx, session).1,
        _ => ctx.config.limits.access_token,
    };
    Opened { session: session.id, token, expires_in }
}

/// The logins at other providers that the policy needs are recent. `proved` is an issuer whose login is in this commit.
pub async fn recent_external(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    user: UserId,
    proved: Option<&str>,
) -> Result<(), Error> {
    for issuer in ctx.config.policy.external.iter().filter(|i| proved != Some(i.as_ref())) {
        let found = reader.find_by::<ExternalIdentity>("user", user.store()).await?;
        let recent = |i: &Stored<ExternalIdentity>| {
            i.row.issuer.as_str() == issuer.as_ref() && i.row.checked.age(ctx.now) <= EXTERNAL_MAX_AGE_SECS
        };
        if !found.iter().any(recent) {
            return Err(Code::External.into());
        }
    }
    Ok(())
}

/// Opens a session for a proved user. Refused when the policy does not accept how the user was proved.
pub async fn open(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    proved: &Proved,
    bind: Bind,
) -> Result<Decision<Opened>, Error> {
    recent_external(ctx, reader, proved.user(), proved.external()).await?;
    let member = match proved.joined() {
        Some(t) if t == ctx.tenant => None,
        _ => member::active(ctx, reader, proved.user()).await?,
    };
    let (kind, jkt) = kind_of(ctx, bind)?;
    let mut session = Session {
        id: SessionId(draws.bytes("session")),
        user: proved.user(),
        tenant: ctx.tenant,
        kind,
        jkt,
        method: proved.method(),
        credential: proved.credential().to_vec(),
        created: ctx.now,
        renewed: ctx.now,
        proved_at: proved.at(),
        parent: None,
        actor: None,
        read_only: false,
        expires: ctx.now,
    };
    if !alive(ctx, &session) {
        return Err(Code::Forbidden.into());
    }
    session.expires = end(ctx, &session);
    let token = draws.token("token");
    let mut writes = Vec::from([Write::insert(token_row(ctx, &token, &session)), Write::insert(session.clone())]);
    writes.extend(member.map(|m| m.require()));
    Ok(Decision { out: opened(ctx, &session, token), writes })
}

fn kind_of(ctx: &Ctx<'_>, bind: Bind) -> Result<(SessionKind, Option<[u8; 32]>), Error> {
    match bind {
        Bind::Key { jkt, native: false } => Ok((SessionKind::Browser, Some(jkt))),
        Bind::Key { jkt, native: true } => Ok((SessionKind::Native, Some(jkt))),
        Bind::Cookie if ctx.config.policy.key_bound => Err(Code::Forbidden.into()),
        Bind::Cookie => Ok((SessionKind::Cookie, None)),
    }
}

/// Opens a session in the tenant of `ctx` for the person of a root session. It needs an active membership, and it
/// ends with the root session.
pub async fn enter(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    root: &Authenticated,
    bind: Bind,
) -> Result<Decision<Opened>, Error> {
    let (user, id) = root_of(ctx, root)?;
    enter_from(ctx, reader, draws, user, id, bind).await
}

fn root_of(ctx: &Ctx<'_>, root: &Authenticated) -> Result<(UserId, SessionId), Error> {
    let user = root.in_person()?;
    let id = root.session().filter(|_| root.tenant() == Tenant::ROOT && ctx.tenant != Tenant::ROOT);
    Ok((user, id.ok_or(Code::Forbidden)?))
}

async fn root_session(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    user: UserId,
    id: SessionId,
) -> Result<Stored<Session>, Error> {
    let parent = load_session(ctx, reader, id).await?;
    let root = parent.row.tenant == Tenant::ROOT && parent.row.parent.is_none() && parent.row.actor.is_none();
    if root && parent.row.user == user { Ok(parent) } else { Err(Code::Forbidden.into()) }
}

async fn enter_from(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    id: SessionId,
    bind: Bind,
) -> Result<Decision<Opened>, Error> {
    let parent = root_session(ctx, reader, user, id).await?;
    still_without_passkey(ctx, reader, &parent.row).await?;
    let member = member::active(ctx, reader, user).await?.ok_or(Code::NotFound)?;
    let (kind, jkt) = kind_of(ctx, bind)?;
    let mut session = Session {
        id: SessionId(draws.bytes("session")),
        tenant: ctx.tenant,
        kind,
        jkt,
        created: ctx.now,
        renewed: ctx.now,
        parent: Some(parent.row.id),
        expires: ctx.now,
        ..parent.row.clone()
    };
    session.expires = end(ctx, &session).min(parent.row.expires);
    let token = draws.token("token");
    let writes = [
        member.require(),
        Write::insert(token_row(ctx, &token, &session)),
        Write::insert(session.clone()),
        Write::insert(ctx.event(draws, Some(user), "tenant_enter")),
    ];
    Ok(Decision { out: opened(ctx, &session, token), writes: writes.into() })
}

#[derive(Serialize, Deserialize)]
struct EnterData {
    session: SessionId,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    challenge: [u8; 32],
}

/// The first step to enter a tenant on its own host: a one-use code for 60 seconds, made at the login origin. The
/// tenant's host keeps a verifier in its own cookie, and sends `challenge` = SHA-256 of it.
pub async fn enter_code(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    root: &Authenticated,
    challenge: [u8; 32],
) -> Result<Decision<String>, Error> {
    let (user, id) = root_of(ctx, root)?;
    root_session(ctx, reader, user, id).await?;
    let member = member::active(ctx, reader, user).await?.ok_or(Code::NotFound)?;
    let code = draws.token("enter");
    let data = serde_json::to_string(&EnterData { session: id, challenge }).map_err(|_| Code::Backend)?;
    let row = AuthCode {
        hash: token_hash(&code),
        kind: CodeKind::Enter,
        tenant: ctx.tenant,
        user: Some(user),
        client: String::new(),
        data,
        grant: None,
        expires: ctx.now.plus(ENTER_CODE_SECS),
    };
    Ok(Decision { out: code, writes: [member.require(), Write::insert(row)].into() })
}

/// The second step, at the tenant's host: the code and the verifier from the host's cookie open the session.
pub async fn enter_with_code(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    code: &str,
    verifier: &str,
    bind: Bind,
) -> Result<Decision<Opened>, Error> {
    let refused = Error(Code::InvalidGrant);
    let found = reader.get::<AuthCode>(&[token_hash(code).store()]).await?;
    let found = found
        .filter(|c| c.row.kind == CodeKind::Enter && c.row.tenant == ctx.tenant && c.row.expires > ctx.now)
        .ok_or(refused)?;
    let data: EnterData = serde_json::from_str(&found.row.data).map_err(|_| refused)?;
    if !equal(&sha256(verifier.as_bytes()), &data.challenge) {
        return Err(refused);
    }
    let user = found.row.user.ok_or(refused)?;
    Ok(enter_from(ctx, reader, draws, user, data.session, bind).await?.and([found.delete()]))
}

/// Ends the access of a user to one tenant: sessions, tokens, devices of the user and their envelopes of the identity
/// key, connected-app grants and API keys. Machines that the user approved stay: they act as themselves. Commit
/// [`auth_chad_core::carry::close`] for the tenant with it: otherwise an old login can still be carried over there.
pub async fn end_in_tenant(reader: &impl Reader, tenant: Tenant, user: UserId) -> Result<Vec<Write>, Error> {
    let mut writes = Vec::new();
    for s in reader.find_by::<Session>("user", user.store()).await?.into_iter().filter(|s| s.row.tenant == tenant) {
        writes.push(Write::delete_where::<Token>("session", s.row.id.store()));
        writes.push(s.delete());
    }
    let devices = reader.find_by::<Device>("user", user.store()).await?;
    for d in devices.into_iter().filter(|d| d.row.tenant == tenant && d.row.kind == DeviceKind::User && !d.row.revoked)
    {
        writes.push(Write::delete_where::<Token>("device", d.row.id.store()));
        let sealed = [user.store(), Envelope::device_kid(d.row.id).store()];
        writes.extend(reader.get::<Envelope>(&sealed).await?.map(|e| e.delete()));
        writes.push(d.replace(Device { revoked: true, ..d.row.clone() }));
    }
    for g in reader.find_by::<Grant>("user", user.store()).await?.into_iter().filter(|g| g.row.tenant == tenant) {
        writes.push(g.delete());
        writes.push(Write::delete_where::<Token>("grant", g.row.id.store()));
    }
    for c in reader.find_by::<AuthCode>("user", user.store()).await?.into_iter().filter(|c| c.row.tenant == tenant) {
        writes.push(c.delete());
    }
    for k in reader.find_by::<ApiKey>("user", user.store()).await?.into_iter().filter(|k| k.row.tenant == tenant) {
        writes.push(k.delete());
    }
    Ok(writes)
}

async fn load_token(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    token: &str,
    kinds: &[TokenKind],
) -> Result<Stored<Token>, Error> {
    let found = reader.get::<Token>(&[token_hash(token).store()]).await?.ok_or(Code::Unauthenticated)?;
    let ok = kinds.contains(&found.row.kind) && found.row.tenant == ctx.tenant && !found.row.used;
    if ok { Ok(found) } else { Err(Code::Unauthenticated.into()) }
}

async fn load_session(ctx: &Ctx<'_>, reader: &impl Reader, id: SessionId) -> Result<Stored<Session>, Error> {
    let found = reader.get::<Session>(&[id.store()]).await?;
    let mut found = found.filter(|s| alive(ctx, &s.row)).ok_or(Code::Unauthenticated)?;
    if let Some(parent) = found.row.parent {
        let own =
            reader.get::<Session>(&[parent.store()]).await?.filter(|p| alive(ctx, &p.row) && p.row.actor.is_none());
        if let Some(actor) = found.row.actor {
            own.filter(|p| p.row.user == actor).ok_or(Code::ViewEnded)?;
        } else {
            let own =
                own.filter(|p| p.row.user == found.row.user && p.row.tenant == Tenant::ROOT && p.row.parent.is_none());
            let root = own.ok_or(Code::Unauthenticated)?;
            found.row.proved_at = found.row.proved_at.max(root.row.proved_at);
        }
    }
    Ok(found)
}

/// In a tenant, a user must still be a member, also if a session or token was left behind.
async fn still_member(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId) -> Result<(), Error> {
    member::active(ctx, reader, user).await.map(|_| ()).map_err(|_| Code::Unauthenticated.into())
}

fn first_party(s: &Session, binding: Binding) -> Authenticated {
    Authenticated::assert(Claims {
        subject: Subject::User(s.user),
        tenant: s.tenant,
        level: Level::FirstParty,
        binding,
        session: Some(s.id),
        device: None,
        // A viewer did not prove to be this user. Time 0 is no passkey use yet.
        proved_at: (s.actor.is_none() && s.proved_at.0 > 0).then_some(s.proved_at),
        method: s.actor.is_none().then_some(s.method),
        scopes: Vec::new(),
        view: s.actor.zip(s.parent).map(|(by, parent)| View { by, parent, read_only: s.read_only }),
    })
}

/// [`first_party`], with [`Authenticated::totp_missing`]: one read of the TOTP row, only for a password session while
/// TOTP is required.
async fn person(ctx: &Ctx<'_>, reader: &impl Reader, s: &Session, binding: Binding) -> Result<Authenticated, Error> {
    let who = first_party(s, binding);
    let asked = ctx.config.totp().is_some_and(|t| t.required);
    if !asked || who.method() != Some(Method::Password) {
        return Ok(who);
    }
    let missing = auth_chad_core::owner::totp(ctx, reader, s.user).await?.is_none();
    Ok(who.with_totp_missing(missing))
}

async fn connected(ctx: &Ctx<'_>, reader: &impl Reader, t: &Token, binding: Binding) -> Result<Authenticated, Error> {
    let id = t.grant.ok_or(Code::Unauthenticated)?;
    let grant = reader.get::<Grant>(&[id.store()]).await?.ok_or(Code::Unauthenticated)?.row;
    still_member(ctx, reader, grant.user).await?;
    Ok(Authenticated::assert(Claims {
        subject: Subject::User(grant.user),
        tenant: ctx.tenant,
        level: Level::Connected { grant: id, client: grant.client, audience: grant.audience },
        binding,
        session: None,
        device: None,
        proved_at: None,
        method: None,
        view: None,
        scopes: grant.scope.split(' ').filter(|s| !s.is_empty()).map(Into::into).collect(),
    }))
}

/// `Authorization: DPoP <token>`, with a proof that was checked for this token.
pub async fn authenticate_key(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    token: &str,
    proof: &Proof,
) -> Result<Authenticated, Error> {
    let t = load_token(ctx, reader, token, &[TokenKind::Access, TokenKind::Connected]).await?.row;
    let device_token = t.kind == TokenKind::Access && t.session.is_none() && t.device.is_some();
    if t.expires <= ctx.now || t.jkt != Some(proof.jkt) || (proof.device_only() && !device_token) {
        return Err(Code::Unauthenticated.into());
    }
    let binding = Binding::Key(proof.jkt);
    match (t.kind, t.session, t.device) {
        (TokenKind::Connected, ..) => connected(ctx, reader, &t, binding).await,
        (_, Some(id), _) => {
            let session = load_session(ctx, reader, id).await?.row;
            still_member(ctx, reader, session.user).await?;
            person(ctx, reader, &session, binding).await
        }
        (_, None, Some(device)) => {
            if let Some(user) = t.user {
                still_member(ctx, reader, user).await?;
            }
            Ok(Authenticated::assert(Claims {
                subject: t.user.map_or(Subject::Machine(device), Subject::User),
                tenant: t.tenant,
                level: Level::FirstParty,
                binding,
                session: None,
                device: Some(device),
                proved_at: None,
                method: None,
                scopes: Vec::new(),
                view: None,
            }))
        }
        (_, None, None) => Err(Code::Unauthenticated.into()),
    }
}

/// `Authorization: Bearer <token>`: connected apps only, for one audience.
pub async fn authenticate_bearer(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    token: &str,
    audience: &str,
) -> Result<Authenticated, Error> {
    let t = load_token(ctx, reader, token, &[TokenKind::Connected]).await?.row;
    if t.expires <= ctx.now || t.jkt.is_some() {
        return Err(Code::Unauthenticated.into());
    }
    let who = connected(ctx, reader, &t, Binding::Bearer).await?;
    match who.level() {
        Level::Connected { audience: a, .. } if a == audience => Ok(who),
        _ => Err(Code::Unauthenticated.into()),
    }
}

/// A cookie. The decision can renew the session.
pub async fn authenticate_cookie(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    cookie: &str,
) -> Result<Decision<Authenticated>, Error> {
    let t = load_token(ctx, reader, cookie, &[TokenKind::Cookie]).await?.row;
    let id = t.session.filter(|_| t.expires > ctx.now).ok_or(Code::Unauthenticated)?;
    let session = load_session(ctx, reader, id).await?;
    still_member(ctx, reader, session.row.user).await?;
    let mut writes = Vec::new();
    if session.row.renewed.age(ctx.now) >= TOUCH_SECS {
        still_without_passkey(ctx, reader, &session.row).await?;
        writes.push(session.replace(renewed(ctx, &session.row)));
        writes.extend(renew_root(ctx, reader, &session.row).await?);
    }
    Ok(Decision { out: person(ctx, reader, &session.row, Binding::Cookie).await?, writes })
}

/// A new access token for a key-bound session. The old token may be expired: the store keeps it while the session lives
/// ([`auth_chad_core::Store::prune`]). It stays, so that a client that did not get the answer can ask again.
pub async fn renew(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    token: &str,
    proof: &Proof,
) -> Result<Decision<Opened>, Error> {
    let t = load_token(ctx, reader, token, &[TokenKind::Access]).await?.row;
    let id = t.session.filter(|_| t.jkt == Some(proof.jkt)).ok_or(Code::Unauthenticated)?;
    let session = load_session(ctx, reader, id).await?;
    still_member(ctx, reader, session.row.user).await?;
    still_without_passkey(ctx, reader, &session.row).await?;
    let next = draws.token("token");
    let mut writes = superseded(ctx, reader, id, &t).await?;
    writes.push(session.replace(renewed(ctx, &session.row)));
    writes.push(Write::insert(token_row(ctx, &next, &session.row)));
    writes.extend(renew_root(ctx, reader, &session.row).await?);
    Ok(Decision { out: opened(ctx, &session.row, next), writes })
}

/// Deletes the expired tokens of a session, except the one that renews it now, and the oldest ones above a limit. Others
/// that still work stay: parts of one application can renew at the same time.
async fn superseded(ctx: &Ctx<'_>, reader: &impl Reader, id: SessionId, by: &Token) -> Result<Vec<Write>, Error> {
    let mut others = reader.find_by::<Token>("session", Some(id).store()).await?;
    others.retain(|t| t.row.hash != by.hash);
    others.sort_by_key(|t| core::cmp::Reverse(t.row.expires));
    let old = others.iter().enumerate().filter(|(i, t)| *i >= OTHER_TOKENS || t.row.expires <= ctx.now);
    Ok(old.map(|(_, t)| t.delete()).collect())
}

/// Work in a tenant keeps the root session alive too: a person can stay on a tenant's host for days.
async fn renew_root(ctx: &Ctx<'_>, reader: &impl Reader, s: &Session) -> Result<Option<Write>, Error> {
    let Some(parent) = s.parent.filter(|_| s.actor.is_none()) else { return Ok(None) };
    let root = reader.get::<Session>(&[parent.store()]).await?.ok_or(Code::Unauthenticated)?;
    Ok((root.row.renewed.age(ctx.now) >= TOUCH_SECS).then(|| root.replace(renewed(ctx, &root.row))))
}

/// Records a new assertion in the session. A cookie gets a new value. A session that was opened without a passkey keeps its
/// method and its limits.
pub async fn step_up(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
    proved: &Proved,
) -> Result<Decision<Option<Opened>>, Error> {
    let id = who.session().filter(|_| who.in_person() == Ok(proved.user())).ok_or(Code::Forbidden)?;
    let session = load_session(ctx, reader, id).await?;
    let mut next = session.row.clone();
    next.proved_at = proved.at();
    if next.method == Method::Passkey {
        next.credential = proved.credential().to_vec();
    }
    let mut writes = Vec::from([session.replace(next)]);
    let out = (session.row.kind == SessionKind::Cookie).then(|| {
        let token = draws.token("token");
        writes.push(Write::delete_where::<Token>("session", id.store()));
        writes.push(Write::insert(token_row(ctx, &token, &session.row)));
        opened(ctx, &session.row, token)
    });
    Ok(Decision { out, writes })
}

pub async fn list(reader: &impl Reader, user: UserId) -> Result<Vec<Stored<Session>>, Error> {
    Ok(reader.find_by::<Session>("user", user.store()).await?)
}

/// Ends one session of the caller: the current one, or another. Ending a root session ends its sessions in tenants.
pub async fn logout(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
    session: SessionId,
) -> Result<Decision<()>, Error> {
    let user = who.in_person()?;
    let found = reader.get::<Session>(&[session.store()]).await?.filter(|s| s.row.user == user);
    let found = found.ok_or(Code::NotFound)?;
    let event = ctx.event(draws, Some(user), "logout");
    let mut writes = Vec::from([Write::delete_where::<Token>("session", session.store()), found.delete()]);
    for child in reader.find_by::<Session>("parent", session.store()).await? {
        writes.push(Write::delete_where::<Token>("session", child.row.id.store()));
        writes.push(child.delete());
    }
    writes.push(Write::insert(event));
    Ok(Decision { out: (), writes })
}

/// Ends every session, token, connected-app grant and API key of a user. Device keys stay. Commit a change or
/// [`Stored::touch`] of the user with it: otherwise a consent at the same moment survives. Commit
/// [`auth_chad_core::carry::close`] with it too: otherwise an old login can still be carried over.
pub fn end_everything(user: UserId) -> [Write; 5] {
    [
        Write::delete_where::<Token>("user", user.store()),
        Write::delete_where::<Session>("user", user.store()),
        Write::delete_where::<Grant>("user", user.store()),
        Write::delete_where::<AuthCode>("user", user.store()),
        Write::delete_where::<ApiKey>("user", user.store()),
    ]
}

/// Ends every session, token, connected-app grant and API key of the caller. A consent or a new API key at the same moment
/// depends on the user's version, so it does not survive. Decide again after a conflict.
pub async fn logout_everywhere(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
) -> Result<Decision<()>, Error> {
    let user = who.in_person()?;
    let owner = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let mut writes = Vec::from([owner.touch()]);
    writes.extend(end_everything(user));
    writes.extend(auth_chad_core::carry::close(ctx, reader, Tenant::ROOT, user).await?);
    writes.push(Write::insert(ctx.event(draws, Some(user), "logout_everywhere")));
    Ok(Decision { out: (), writes })
}

/// Opens a session in which the caller sees the application as `user`. The application decides who may, and tells the user
/// if it wants to. It ends after an hour, with the caller's own session, or when the user ends it.
///
/// Such a session changes no account, opens no other session and is never fresh.
pub async fn view_as<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    by: Fresh<S>,
    user: UserId,
    read_only: bool,
) -> Result<Decision<Opened>, Error> {
    let own = load_session(ctx, reader, by.session().ok_or(Code::Forbidden)?).await?;
    let found = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::NotFound)?;
    if own.row.actor.is_some() || own.row.user != by.user() || by.user() == user {
        return Err(Code::Forbidden.into());
    }
    let mut session = Session {
        id: SessionId(draws.bytes("session")),
        user,
        created: ctx.now,
        renewed: ctx.now,
        parent: Some(own.row.id),
        actor: Some(by.user()),
        read_only,
        ..own.row.clone()
    };
    session.expires = end(ctx, &session);
    let token = draws.token("token");
    let mut seen = ctx.event(draws, Some(user), "viewed");
    seen.target = Some(by.user().to_string());
    let mut did = ctx.event(draws, Some(by.user()), "view_as");
    did.target = Some(user.to_string());
    let writes = [
        own.require(),
        found.require(),
        Write::insert(token_row(ctx, &token, &session)),
        Write::insert(session.clone()),
        Write::insert(seen),
        Write::insert(did),
    ];
    Ok(Decision { out: opened(ctx, &session, token), writes: writes.into() })
}

/// Ends a view, by the person who views.
pub async fn end_view(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
) -> Result<Decision<()>, Error> {
    let view = who.view().ok_or(Code::Forbidden)?;
    let id = who.session().ok_or(Code::Forbidden)?;
    let found = reader.get::<Session>(&[id.store()]).await?.ok_or(Code::NotFound)?;
    let mut event = ctx.event(draws, Some(view.by), "view_end");
    event.target = Some(found.row.user.to_string());
    let writes = [Write::delete_where::<Token>("session", id.store()), found.delete(), Write::insert(event)].into();
    Ok(Decision { out: (), writes })
}

/// Disables or enables a user. The application decides who may call this.
pub async fn set_disabled(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    disabled: bool,
) -> Result<Decision<()>, Error> {
    let found = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let mut writes = Vec::from([found.replace(User { disabled, ..found.row.clone() })]);
    if disabled {
        writes.extend(end_everything(user));
        writes.extend(auth_chad_core::carry::close(ctx, reader, Tenant::ROOT, user).await?);
    }
    writes.push(Write::insert(ctx.event(draws, Some(user), if disabled { "disable" } else { "enable" })));
    Ok(Decision { out: (), writes })
}

fn link_mac(ctx: &Ctx<'_>, method: &str, path: &str, expires: u64, user: UserId) -> Result<[u8; 32], Error> {
    let parts: [&[u8]; 5] = [&ctx.tenant.0, method.as_bytes(), path.as_bytes(), &expires.to_be_bytes(), &user.0];
    ctx.keys.link_mac(&parts)
}

/// A link for a player or a download manager that cannot send a proof: one method, one path, one user, a short time.
/// It returns the query to add to the path.
pub fn sign_link(ctx: &Ctx<'_>, who: &Authenticated, method: &str, path: &str) -> Result<String, Error> {
    let user = who.in_person()?;
    let expires = ctx.now.plus(ctx.config.limits.link).0;
    let mac = link_mac(ctx, method, path, expires, user)?;
    Ok(format!("u={user}&e={expires}&s={}", b64(&mac)))
}

/// The user of a signed link. It is not a login.
pub fn check_link(ctx: &Ctx<'_>, method: &str, path: &str, query: &str) -> Result<UserId, Error> {
    let get = |name: &str| query.split('&').filter_map(|p| p.split_once('=')).find(|(k, _)| *k == name).map(|(_, v)| v);
    let refused = Error(Code::Unauthenticated);
    let user = get("u").and_then(UserId::parse).ok_or(refused)?;
    let expires: u64 = get("e").and_then(|e| e.parse().ok()).ok_or(refused)?;
    let given = unb64_array(get("s").ok_or(refused)?).map_err(|_| refused)?;
    let ok = equal(&link_mac(ctx, method, path, expires, user)?, &given);
    if ok && UnixTime(expires) > ctx.now { Ok(user) } else { Err(refused) }
}
