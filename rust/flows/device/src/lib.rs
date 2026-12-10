#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt::Write as _;

use auth_chad_core::crypto::sha256;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{
    Device, DeviceKind, DeviceRequest, DeviceSuite, Envelope, RequestState, Token, TokenKind, User,
};
use auth_chad_core::{
    Code, Ctx, Decision, DeviceId, Draws, Error, Fresh, Reader, Store, Stored, UserId, Write, token_hash,
};
use auth_chad_dpop::{Proof, assertion_subject, verify_assertion};
use auth_chad_keys::{PublicKey, canonical, from_canonical};
use serde::{Deserialize, Serialize};

pub const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const JWT_BEARER_GRANT: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
pub const POLL_INTERVAL_SECS: u64 = 5;
const MAX_NAME: usize = 64;
const MAX_TEXT: usize = 2048;
const ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
const CODE_LEN: usize = 8;

/// What a device asks for. `scope` and `data` mean what the application wants.
#[derive(Clone, Copy, Debug)]
pub struct Request<'a> {
    pub name: &'a str,
    pub scope: &'a str,
    pub data: &'a str,
    /// With end-to-end encryption: the device's public encryption key. An approval as a user device seals the identity
    /// key to it.
    pub enc_key: Option<EncKey<'a>>,
}

/// A device's public encryption key and its suite. New devices send `xwing`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EncKey<'a> {
    pub suite: DeviceSuite,
    pub key: &'a [u8],
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Requested {
    pub device_code: String,
    pub user_code: String,
    pub expires_in: u64,
    pub interval: u64,
    pub device: DeviceId,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Issued {
    pub access_token: String,
    pub expires_in: u64,
    pub device: DeviceId,
    pub scope: String,
    /// The user that the device acts as. A machine acts as itself.
    pub user: Option<UserId>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Poll {
    Pending,
    SlowDown,
    Denied,
    Issued(Issued),
}

/// The text that a person compares: 80 bits of the key's hash.
pub fn fingerprint(key: &PublicKey) -> String {
    fingerprint_of(key, None)
}

/// The text that a person compares for a device with both keys: 80 bits of the hash of the canonical key, followed by
/// the encryption key if the device has one (32 bytes for `x25519`, 1,216 for `xwing`). The person compares both keys
/// at once.
pub fn fingerprint_of(key: &PublicKey, enc_key: Option<&[u8]>) -> String {
    let canonical = canonical(key);
    let hash = sha256(&[canonical.as_bytes(), enc_key.unwrap_or_default()].concat());
    let mut out = String::with_capacity(24);
    for (i, b) in hash.iter().take(10).enumerate() {
        if i > 0 && i % 2 == 0 {
            out.push('-');
        }
        write!(out, "{b:02X}").ok();
    }
    out
}

/// The canonical form of a typed code: without dashes and spaces, upper case.
pub fn normalize(code: &str) -> Option<String> {
    let text: String = code
        .chars()
        .filter(|c| *c != '-' && !c.is_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .take(CODE_LEN + 1)
        .collect();
    let ok = text.len() == CODE_LEN && text.bytes().all(|b| ALPHABET.contains(&b));
    ok.then_some(text)
}

fn user_code(draws: &mut impl Draws) -> String {
    let mut out = String::with_capacity(CODE_LEN);
    while out.len() < CODE_LEN {
        for b in draws.bytes::<16>("user_code") {
            if b < 240 && out.len() < CODE_LEN {
                out.extend(ALPHABET.get(usize::from(b % 20)).map(|c| char::from(*c)));
            }
        }
    }
    out
}

fn code_hash(ctx: &Ctx<'_>, code: &str) -> [u8; 32] {
    ctx.keys.link_mac(&[b"user-code", &ctx.tenant.0, code.as_bytes()]).unwrap_or_default()
}

fn plain(text: &str, max: usize) -> bool {
    text.chars().count() <= max && !text.chars().any(|c| c.is_control() || invisible(c))
}

/// A device name is shown to a person who compares it, so it refuses the characters that change how text around them
/// shows without showing themselves: the format characters (Unicode category Cf: bidirectional controls, zero-width
/// characters, tags) and the line and paragraph separators (Zl, Zp). The table is Cf of Unicode 16.0.
const fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{AD}'
            | '\u{600}'..='\u{605}'
            | '\u{61C}'
            | '\u{6DD}'
            | '\u{70F}'
            | '\u{890}'..='\u{891}'
            | '\u{8E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

/// The encryption key fits its suite, and an `x25519` key comes before the policy's end date.
fn check_enc_key(ctx: &Ctx<'_>, enc_key: Option<EncKey<'_>>) -> Result<(), Error> {
    let Some(k) = enc_key else { return Ok(()) };
    let ended = k.suite == DeviceSuite::X25519 && !ctx.config.policy.allows_x25519_request(ctx.now);
    if k.key.len() != k.suite.key_len() || ended {
        return Err(Code::InvalidRequest.into());
    }
    Ok(())
}

/// RFC 8628, step 1. The proof shows that the device has its key.
pub fn request(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    proof: &Proof,
    request: Request<'_>,
) -> Result<Decision<Requested>, Error> {
    let name = checked_name(request.name)?;
    let device = DeviceId(draws.bytes("device"));
    new_request(ctx, draws, proof, Request { name, ..request }, device)
}

/// A name without the spaces around it: not blank, at most 64 characters, no control, format or separator characters.
fn checked_name(name: &str) -> Result<&str, Error> {
    let name = name.trim();
    if name.is_empty() || !plain(name, MAX_NAME) {
        return Err(Code::InvalidRequest.into());
    }
    Ok(name)
}

/// RFC 8628, step 1, for an approved user device that asks to be approved again with a new encryption key, for example
/// to move from `x25519` to `xwing`. The proof shows that it holds the device's key. It moves the key only: a scope
/// other than the device's is refused (`invalid_scope`), and the request keeps the device's stored name and data, not
/// the ones sent. The approval replaces the device's envelope in its commit; the device keeps its ID and its tokens.
pub async fn request_again(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    proof: &Proof,
    request: Request<'_>,
    device: DeviceId,
) -> Result<Decision<Requested>, Error> {
    let found = reader.get::<Device>(&[device.store()]).await?;
    let same = |d: &Device| !d.revoked && d.tenant == ctx.tenant && d.kind == DeviceKind::User && d.jkt == proof.jkt;
    let found = found.filter(|d| same(&d.row)).ok_or(Code::InvalidRequest)?;
    if request.enc_key.is_none() {
        return Err(Code::InvalidRequest.into());
    }
    let d = &found.row;
    if request.scope != d.scope {
        return Err(Code::InvalidScope.into());
    }
    let kept = Request { name: &d.name, scope: &d.scope, data: &d.data, enc_key: request.enc_key };
    let asked = new_request(ctx, draws, proof, kept, device)?;
    Ok(asked.and([found.require()]))
}

fn new_request(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    proof: &Proof,
    request: Request<'_>,
    device: DeviceId,
) -> Result<Decision<Requested>, Error> {
    if request.scope.len() > MAX_TEXT || request.data.len() > MAX_TEXT {
        return Err(Code::InvalidRequest.into());
    }
    check_enc_key(ctx, request.enc_key)?;
    let device_code = draws.token("device_code");
    let code = user_code(draws);
    let row = DeviceRequest {
        hash: token_hash(&device_code),
        user_code: code_hash(ctx, &code),
        tenant: ctx.tenant,
        device,
        name: request.name.into(),
        public_key: canonical(&proof.key),
        jkt: proof.jkt,
        scope: request.scope.into(),
        data: request.data.into(),
        ip: ctx.ip.map(Into::into),
        created: ctx.now,
        expires: ctx.now.plus(ctx.config.limits.device_code),
        state: RequestState::Pending,
        last_poll: None,
        enc_key: request.enc_key.map(|k| k.key.into()),
        enc_suite: request.enc_key.map(|k| k.suite),
    };
    let (head, tail) = code.split_at(CODE_LEN / 2);
    let out = Requested {
        device_code,
        user_code: format!("{head}-{tail}"),
        expires_in: ctx.config.limits.device_code,
        interval: POLL_INTERVAL_SECS,
        device: row.device,
    };
    Ok(Decision { out, writes: [Write::insert(row)].into() })
}

/// A request that waits for a decision. The page shows its fingerprint, and the person compares it.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Waiting {
    stored: Stored<DeviceRequest>,
    key: PublicKey,
    /// The device that the request approves again, if it is one.
    again: Option<Stored<Device>>,
}

impl Waiting {
    pub const fn request(&self) -> &DeviceRequest {
        &self.stored.row
    }

    pub fn fingerprint(&self) -> String {
        fingerprint_of(&self.key, self.stored.row.enc_key.as_deref())
    }

    /// The suite of the device's encryption key, if it sent one.
    pub fn enc_suite(&self) -> Option<DeviceSuite> {
        self.stored.row.enc_key.as_ref().map(|_| DeviceSuite::or_old(self.stored.row.enc_suite))
    }

    /// The request approves an existing device again: its envelope is replaced.
    pub const fn again(&self) -> bool {
        self.again.is_some()
    }

    /// After a decision met a conflict: the same request, if only polls of the device changed it since. Decide again
    /// with it. `None` when something else caused the conflict, for example another decision.
    pub async fn after_poll(&self, ctx: &Ctx<'_>, reader: &impl Reader) -> Result<Option<Self>, Error> {
        let found = reader.get::<DeviceRequest>(&[self.stored.row.hash.store()]).await?;
        let polled = |r: &Stored<DeviceRequest>| {
            let before = DeviceRequest { last_poll: self.stored.row.last_poll, ..r.row.clone() };
            r.version != self.stored.version && before == self.stored.row && r.row.expires > ctx.now
        };
        Ok(found.filter(polled).map(|stored| Self { stored, ..self.clone() }))
    }
}

fn parse_key(text: &str) -> Result<PublicKey, Error> {
    from_canonical(text).map_err(|_| Code::Backend.into())
}

/// Finds a waiting request by the code that the person typed.
pub async fn find(ctx: &Ctx<'_>, reader: &impl Reader, code: &str) -> Result<Waiting, Error> {
    let code = normalize(code).ok_or(Code::NotFound)?;
    let found = reader.find_by::<DeviceRequest>("user_code", code_hash(ctx, &code).store()).await?;
    let open = |r: &DeviceRequest| r.state == RequestState::Pending && r.expires > ctx.now && r.tenant == ctx.tenant;
    let stored = found.into_iter().find(|r| open(&r.row)).ok_or(Code::NotFound)?;
    let key = parse_key(&stored.row.public_key)?;
    let again = reader.get::<Device>(&[stored.row.device.store()]).await?;
    Ok(Waiting { stored, key, again })
}

/// Approves. The application checks the scope first, and can add its own writes.
pub async fn approve<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    waiting: &Waiting,
    kind: DeviceKind,
) -> Result<Decision<Device>, Error> {
    let user = fresh.user();
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    let r = waiting.request();
    if let Some(old) = &waiting.again {
        let o = &old.row;
        let same = o.user == user && o.jkt == r.jkt && o.tenant == ctx.tenant && o.kind == DeviceKind::User;
        if !same || o.revoked || kind != DeviceKind::User {
            return Err(Code::Forbidden.into());
        }
    }
    let device = Device {
        id: r.device,
        tenant: ctx.tenant,
        kind,
        user,
        name: r.name.clone(),
        public_key: r.public_key.clone(),
        jkt: r.jkt,
        scope: r.scope.clone(),
        data: r.data.clone(),
        created: ctx.now,
        revoked: false,
    };
    let (action, device, stored) = match &waiting.again {
        Some(old) => {
            let o = &old.row;
            let (name, scope, data) = (o.name.clone(), o.scope.clone(), o.data.clone());
            let device = Device { created: o.created, name, scope, data, ..device };
            ("device_approve_again", device.clone(), old.replace(device))
        }
        None => ("device_approve", device.clone(), Write::insert(device)),
    };
    let mut event = ctx.event(draws, Some(user), action);
    event.target = Some(device.id.to_string());
    let next = DeviceRequest { state: RequestState::Approved, ..r.clone() };
    let mut writes = Vec::from([owner.require(), waiting.stored.replace(next), stored, Write::insert(event)]);
    writes.extend(auth_chad_core::member::active(ctx, reader, user).await?.map(|m| m.require()));
    Ok(Decision { out: device, writes })
}

pub fn deny(ctx: &Ctx<'_>, draws: &mut impl Draws, user: UserId, waiting: &Waiting) -> Decision<()> {
    let r = waiting.request();
    let mut event = ctx.event(draws, Some(user), "device_deny");
    event.target = Some(r.device.to_string());
    let next = DeviceRequest { state: RequestState::Denied, ..r.clone() };
    Decision { out: (), writes: [waiting.stored.replace(next), Write::insert(event)].into() }
}

fn issue(ctx: &Ctx<'_>, draws: &mut impl Draws, device: &Stored<Device>) -> Decision<Issued> {
    let token = draws.token("token");
    let row = &device.row;
    let user = (row.kind == DeviceKind::User).then_some(row.user);
    let lifetime = ctx.config.limits.access_token;
    let token_row = Token {
        hash: token_hash(&token),
        kind: TokenKind::Access,
        tenant: ctx.tenant,
        user,
        device: Some(row.id),
        session: None,
        grant: None,
        jkt: Some(row.jkt),
        used: false,
        expires: ctx.now.plus(lifetime),
    };
    let out = Issued { access_token: token, expires_in: lifetime, device: row.id, scope: row.scope.clone(), user };
    Decision { out, writes: [device.require(), Write::insert(token_row)].into() }
}

async fn usable(ctx: &Ctx<'_>, reader: &impl Reader, id: DeviceId) -> Result<Stored<Device>, Error> {
    let refused = Error(Code::InvalidGrant);
    let device = reader.get::<Device>(&[id.store()]).await?;
    let device = device.filter(|d| !d.row.revoked && d.row.tenant == ctx.tenant).ok_or(refused)?;
    if device.row.kind == DeviceKind::User {
        let owner = reader.get::<User>(&[device.row.user.store()]).await?;
        owner.filter(|u| !u.row.disabled).ok_or(refused)?;
    }
    Ok(device)
}

/// RFC 8628, step 3. Commit the decision in every case. A conflict for [`Poll::Pending`] or [`Poll::SlowDown`] means
/// that the person decided at the same moment, or that the device polled twice: give that answer, and the next poll
/// sees the change.
pub async fn poll(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    device_code: &str,
    proof: &Proof,
) -> Result<Decision<Poll>, Error> {
    let found = reader.get::<DeviceRequest>(&[token_hash(device_code).store()]).await?;
    let found = found.filter(|r| r.row.tenant == ctx.tenant).ok_or(Code::InvalidGrant)?;
    let r = &found.row;
    if proof.jkt != r.jkt {
        return Err(Code::DpopProof.into());
    }
    if r.expires <= ctx.now {
        return Err(Code::Expired.into());
    }
    match r.state {
        RequestState::Pending => {
            let early = r.last_poll.is_some_and(|at| at.age(ctx.now) < POLL_INTERVAL_SECS);
            let next = DeviceRequest { last_poll: Some(ctx.now), ..r.clone() };
            let out = if early { Poll::SlowDown } else { Poll::Pending };
            Ok(Decision { out, writes: [found.replace(next)].into() })
        }
        RequestState::Denied => Ok(Decision { out: Poll::Denied, writes: [found.delete()].into() }),
        RequestState::Approved => {
            let device = usable(ctx, reader, r.device).await?;
            let mut event = ctx.event(draws, Some(device.row.user), "device_login");
            event.device = Some(device.row.id);
            let done = issue(ctx, draws, &device).and([found.delete(), Write::insert(event)]);
            Ok(done.map(Poll::Issued))
        }
    }
}

/// RFC 7523: a device gets a token with its key.
/// Records the assertion as used.
pub async fn assertion_grant(
    ctx: &Ctx<'_>,
    store: &impl Store,
    draws: &mut impl Draws,
    assertion: &str,
    proof: &Proof,
    token_endpoint: &str,
) -> Result<Decision<Issued>, Error> {
    let refused = Error(Code::InvalidGrant);
    let subject = assertion_subject(assertion)?;
    let id = DeviceId::parse(&subject).ok_or(refused)?;
    let device = usable(ctx, store, id).await?;
    let key = parse_key(&device.row.public_key)?;
    if proof.jkt != device.row.jkt {
        return Err(Code::DpopProof.into());
    }
    verify_assertion(ctx, assertion, &key, &subject, token_endpoint)?.first_use(store).await?;
    Ok(issue(ctx, draws, &device))
}

pub async fn list(reader: &impl Reader, user: UserId) -> Result<Vec<Device>, Error> {
    Ok(reader.find_by::<Device>("user", user.store()).await?.into_iter().map(|d| d.row).collect())
}

/// Revokes a device, ends its tokens, and deletes the envelope of the identity key that was sealed to it. The
/// application checks that the caller may do this.
pub async fn revoke(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    by: UserId,
    id: DeviceId,
) -> Result<Decision<Device>, Error> {
    let device = reader.get::<Device>(&[id.store()]).await?;
    let device = device.filter(|d| !d.row.revoked && d.row.tenant == ctx.tenant).ok_or(Code::NotFound)?;
    let mut event = ctx.event(draws, Some(by), "device_revoke");
    event.target = Some(id.to_string());
    let next = Device { revoked: true, ..device.row.clone() };
    let mut writes = Vec::from([
        device.replace(next.clone()),
        Write::delete_where::<Token>("device", id.store()),
        Write::insert(event),
    ]);
    writes.extend(sealed(reader, &device.row).await?.map(|e| e.delete()));
    Ok(Decision { out: next, writes })
}

/// Gives a device a new name, with the rules of a request: without the spaces around it, not blank, at most 64
/// characters, no control, format or separator characters. Its key, tokens, scope, data and envelope stay. The application checks that the caller may do this.
pub async fn rename(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    by: UserId,
    id: DeviceId,
    name: &str,
) -> Result<Decision<Device>, Error> {
    let name = checked_name(name)?;
    let device = reader.get::<Device>(&[id.store()]).await?;
    let device = device.filter(|d| !d.row.revoked && d.row.tenant == ctx.tenant).ok_or(Code::NotFound)?;
    let mut event = ctx.event(draws, Some(by), "device_rename");
    event.target = Some(id.to_string());
    let next = Device { name: name.into(), ..device.row.clone() };
    Ok(Decision { out: next.clone(), writes: [device.replace(next), Write::insert(event)].into() })
}

/// The envelope of the identity key that was sealed to a user device, if it has one.
pub async fn sealed(reader: &impl Reader, device: &Device) -> Result<Option<Stored<Envelope>>, Error> {
    if device.kind != DeviceKind::User {
        return Ok(None);
    }
    let key = [device.user.store(), Envelope::device_kid(device.id).store()];
    Ok(reader.get::<Envelope>(&key).await?)
}
