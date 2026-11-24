#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::crypto::equal;
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::proof::Claims;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{ExternalIdentity, Grant, Session, SessionKind, Token, TokenKind, User};
use auth_chad_core::{
    Authenticated, Binding, Code, Ctx, Decision, Draws, Error, Level, Proved, Reader, SessionId, Stored, Subject,
    UnixTime, UserId, Write, token_hash,
};
use auth_chad_dpop::Proof;
use serde::{Deserialize, Serialize};

/// A cookie session is renewed at most this often, so that reads stay reads.
const TOUCH_SECS: u64 = 300;
/// How old a company login may be, if a policy requires one.
pub const EXTERNAL_MAX_AGE_SECS: u64 = 24 * 60 * 60;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bind {
    /// For `JavaScript` clients and native apps: the key of their `DPoP` proofs.
    Key { jkt: [u8; 32], native: bool },
    /// For page loads.
    Cookie,
}

/// A new session. `token` is an access token, or the value of the cookie.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Opened {
    pub session: SessionId,
    pub token: String,
    pub expires_in: u64,
}

fn limits(ctx: &Ctx<'_>, kind: SessionKind) -> (u64, u64) {
    let l = &ctx.config.limits;
    match kind {
        SessionKind::Browser | SessionKind::Cookie => (l.browser_idle, l.browser_absolute),
        SessionKind::Native => (l.native_idle, u64::MAX),
    }
}

fn alive(ctx: &Ctx<'_>, s: &Session) -> bool {
    let (idle, absolute) = limits(ctx, s.kind);
    let proof_ok = s.proved_at.age(ctx.now) <= ctx.config.policy.max_proof_age;
    let key_ok = s.kind != SessionKind::Cookie || !ctx.config.policy.key_bound;
    s.renewed.age(ctx.now) < idle && s.created.age(ctx.now) < absolute && proof_ok && key_ok
}

fn token_row(ctx: &Ctx<'_>, token: &str, s: &Session) -> Token {
    let (kind, lifetime) = match s.kind {
        SessionKind::Cookie => (TokenKind::Cookie, ctx.config.limits.browser_absolute),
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
        SessionKind::Cookie => ctx.config.limits.browser_absolute,
        _ => ctx.config.limits.access_token,
    };
    Opened { session: session.id, token, expires_in }
}

/// Opens a session for a proved user.
pub async fn open(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    proved: &Proved,
    bind: Bind,
) -> Result<Decision<Opened>, Error> {
    for issuer in ctx.config.policy.external.iter().filter(|i| proved.external() != Some(i.as_ref())) {
        let found = reader.find_by::<ExternalIdentity>("user", proved.user().store()).await?;
        let recent = |i: &Stored<ExternalIdentity>| {
            i.row.issuer.as_str() == issuer.as_ref() && i.row.checked.age(ctx.now) <= EXTERNAL_MAX_AGE_SECS
        };
        if !found.iter().any(recent) {
            return Err(Code::External.into());
        }
    }
    let (kind, jkt) = match bind {
        Bind::Key { jkt, native: false } => (SessionKind::Browser, Some(jkt)),
        Bind::Key { jkt, native: true } => (SessionKind::Native, Some(jkt)),
        Bind::Cookie if ctx.config.policy.key_bound => return Err(Code::Forbidden.into()),
        Bind::Cookie => (SessionKind::Cookie, None),
    };
    let session = Session {
        id: SessionId(draws.bytes("session")),
        user: proved.user(),
        tenant: ctx.tenant,
        kind,
        jkt,
        credential: proved.credential().to_vec(),
        created: ctx.now,
        renewed: ctx.now,
        proved_at: proved.at(),
    };
    let token = draws.token("token");
    let writes = [Write::insert(token_row(ctx, &token, &session)), Write::insert(session.clone())].into();
    Ok(Decision { out: opened(ctx, &session, token), writes })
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
    found.filter(|s| alive(ctx, &s.row)).ok_or_else(|| Code::Unauthenticated.into())
}

fn first_party(s: &Session, binding: Binding) -> Authenticated {
    Authenticated::assert(Claims {
        subject: Subject::User(s.user),
        tenant: s.tenant,
        level: Level::FirstParty,
        binding,
        session: Some(s.id),
        device: None,
        proved_at: Some(s.proved_at),
        scopes: Vec::new(),
    })
}

async fn connected(ctx: &Ctx<'_>, reader: &impl Reader, t: &Token, binding: Binding) -> Result<Authenticated, Error> {
    let id = t.grant.ok_or(Code::Unauthenticated)?;
    let grant = reader.get::<Grant>(&[id.store()]).await?.ok_or(Code::Unauthenticated)?.row;
    Ok(Authenticated::assert(Claims {
        subject: Subject::User(grant.user),
        tenant: ctx.tenant,
        level: Level::Connected { grant: id, client: grant.client, audience: grant.audience },
        binding,
        session: None,
        device: None,
        proved_at: None,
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
    if t.expires <= ctx.now || t.jkt != Some(proof.jkt) {
        return Err(Code::Unauthenticated.into());
    }
    let binding = Binding::Key(proof.jkt);
    match (t.kind, t.session, t.device) {
        (TokenKind::Connected, ..) => connected(ctx, reader, &t, binding).await,
        (_, Some(id), _) => Ok(first_party(&load_session(ctx, reader, id).await?.row, binding)),
        (_, None, Some(device)) => Ok(Authenticated::assert(Claims {
            subject: t.user.map_or(Subject::Machine(device), Subject::User),
            tenant: t.tenant,
            level: Level::FirstParty,
            binding,
            session: None,
            device: Some(device),
            proved_at: None,
            scopes: Vec::new(),
        })),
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
    let stale = session.row.renewed.age(ctx.now) >= TOUCH_SECS;
    let writes = stale.then(|| session.replace(Session { renewed: ctx.now, ..session.row.clone() }));
    Ok(Decision { out: first_party(&session.row, Binding::Cookie), writes: writes.into_iter().collect() })
}

/// A new access token for a key-bound session. The old token may be expired.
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
    let next = draws.token("token");
    let writes = [
        session.replace(Session { renewed: ctx.now, ..session.row.clone() }),
        Write::insert(token_row(ctx, &next, &session.row)),
    ];
    Ok(Decision { out: opened(ctx, &session.row, next), writes: writes.into() })
}

/// Records a new assertion in the session. A cookie gets a new value.
pub async fn step_up(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
    proved: &Proved,
) -> Result<Decision<Option<Opened>>, Error> {
    let id = who.session().filter(|_| who.user() == Ok(proved.user())).ok_or(Code::Forbidden)?;
    let session = load_session(ctx, reader, id).await?;
    let mut next = session.row.clone();
    next.proved_at = proved.at();
    next.credential = proved.credential().to_vec();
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

/// Ends one session of the caller: the current one, or another.
pub async fn logout(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    who: &Authenticated,
    session: SessionId,
) -> Result<Decision<()>, Error> {
    let user = who.user()?;
    let found = reader.get::<Session>(&[session.store()]).await?.filter(|s| s.row.user == user);
    let found = found.ok_or(Code::NotFound)?;
    let event = ctx.event(draws, Some(user), "logout");
    let writes =
        [Write::delete_where::<Token>("session", session.store()), found.delete(), Write::insert(event)].into();
    Ok(Decision { out: (), writes })
}

/// Ends every session, token and connected-app grant of a user. Device keys stay.
pub fn end_everything(user: UserId) -> [Write; 3] {
    [
        Write::delete_where::<Token>("user", user.store()),
        Write::delete_where::<Session>("user", user.store()),
        Write::delete_where::<Grant>("user", user.store()),
    ]
}

/// Ends every session, token and connected-app grant of the caller.
pub fn logout_everywhere(ctx: &Ctx<'_>, draws: &mut impl Draws, who: &Authenticated) -> Result<Decision<()>, Error> {
    let user = who.user()?;
    let mut writes = Vec::from(end_everything(user));
    writes.push(Write::insert(ctx.event(draws, Some(user), "logout_everywhere")));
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
    let user = who.user()?;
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
