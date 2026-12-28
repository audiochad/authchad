//! RFC 8628 for connected apps: an app without a browser and without a key gets the grant of the authorization code flow.
//!
//! The device flow of the application's own devices (`auth-chad-device`) has its own table and its own pages. A code of one
//! flow is unknown to the other.
//!
//! A request is two rows of `codes`. The app's polls change the one of the device code, and the person's choice changes the
//! one of the user code, so a poll and a choice at the same moment never conflict.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::device_code::{POLL_INTERVAL_SECS, normalize, shown, user_code};
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{AuthCode, Client, ClientKind, CodeKind};
use auth_chad_core::shared::{ip_bucket, place};
use auth_chad_core::{
    Authenticated, Code, ConsentId, Ctx, Decision, Draws, Error, Reader, Stored, UnixTime, UserId, Write, token_hash,
};
use auth_chad_dpop::Proof;
use serde::{Deserialize, Serialize};

pub use auth_chad_core::proof::device_consent_action;

use crate::authorize::{MAX_FIELD, asked, check_target, chosen, consenting, needs_fresh};
use crate::client::client;
use crate::token::{Answer, Consented, new_grant, used, used_twice};
use crate::{Choice, Granted, Provider, Scope};

const HOUR: u64 = 60 * 60;
const STARTS_PER_ADDRESS_PER_HOUR: usize = 30;
const WRONG_CODES_PER_USER_PER_HOUR: usize = 20;

/// What an app asks for.
#[derive(Clone, Copy, Debug)]
pub struct DeviceAsk<'a> {
    pub client_id: &'a str,
    pub scope: &'a str,
    /// RFC 8707. Without it, the token is for the only audience of the provider; with several, the request is refused.
    pub resource: Option<&'a str>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceStart {
    pub device_code: String,
    pub user_code: String,
    pub expires_in: u64,
    pub interval: u64,
}

/// The data of [`CodeKind::UserCode`].
#[derive(Serialize, Deserialize)]
struct Asked {
    scope: String,
    audience: String,
    ip: Option<String>,
    created: UnixTime,
    /// The person's choice.
    allowed: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    consent: Option<ConsentId>,
}

/// The data of [`CodeKind::DeviceCode`].
#[derive(Serialize, Deserialize)]
struct Polled {
    /// The hash of the user code's row.
    request: String,
    /// The end of the code. The row stays a little longer, so that a late poll gets `expired_token`.
    expires: UnixTime,
    last_poll: Option<UnixTime>,
}

fn to_json(data: &impl Serialize) -> Result<String, Error> {
    serde_json::to_string(data).map_err(|_| Code::Backend.into())
}

fn from_json<'a, T: Deserialize<'a>>(data: &'a str) -> Result<T, Error> {
    serde_json::from_str(data).map_err(|_| Code::Backend.into())
}

/// The flow has no redirect URI and no client key, so nothing proves who uses a `client_id`. Only a client without an
/// identity of its own can use it: with a metadata document, anybody could show the host name of its owner.
fn may_start(c: &Client) -> bool {
    c.kind == ClientKind::Registered && c.jwks.is_none()
}

/// Step 1: an app asks for a code. `address` is the client address for the limit, also when the application stores none.
/// Each start takes a place in the limit, so after a conflict, decide again.
pub async fn device_start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    provider: &Provider,
    address: Option<&str>,
    ask: DeviceAsk<'_>,
) -> Result<Decision<DeviceStart>, Error> {
    if !provider.device_flow {
        return Err(Code::UnsupportedGrant.into());
    }
    let starts = format!("app_device_ip.{}", ip_bucket(address));
    let room = place(reader, &starts, ctx.now, HOUR, STARTS_PER_ADDRESS_PER_HOUR).await?.ok_or(Code::RateLimited)?;
    let c = client(ctx, reader, ask.client_id).await?.row;
    if !may_start(&c) {
        return Err(Code::InvalidClient.into());
    }
    let audience = match (ask.resource.filter(|r| !r.is_empty()), provider.audiences.as_slice()) {
        (Some(resource), _) => resource,
        (None, [only]) => only,
        (None, _) => return Err(Code::InvalidTarget.into()),
    };
    if ask.scope.len() > MAX_FIELD {
        return Err(Code::InvalidRequest.into());
    }
    check_target(provider, &c, ask.scope, audience)?;
    let (device_code, code) = (draws.token("device_code"), user_code(draws));
    let request = code_hash(ctx, &code)?;
    let expires = ctx.now.plus(ctx.config.limits.device_code);
    let row = |hash, kind, data, expires| AuthCode {
        hash,
        kind,
        tenant: ctx.tenant,
        user: None,
        client: c.id.clone(),
        data,
        grant: None,
        expires,
    };
    let asked = Asked {
        scope: ask.scope.into(),
        audience: audience.into(),
        ip: ctx.ip.map(Into::into),
        created: ctx.now,
        allowed: None,
        consent: None,
    };
    let late = expires.plus(ctx.config.limits.ceremony);
    let polled = Polled { request: b64(&request), expires, last_poll: None };
    let writes = [
        Write::insert(row(token_hash(&device_code), CodeKind::DeviceCode, to_json(&polled)?, late)),
        Write::insert(row(request, CodeKind::UserCode, to_json(&asked)?, expires)),
        room,
    ];
    let out = DeviceStart {
        device_code,
        user_code: shown(&code),
        expires_in: ctx.config.limits.device_code,
        interval: POLL_INTERVAL_SECS,
    };
    Ok(Decision { out, writes: writes.into() })
}

/// The label differs from the one of the application's own devices.
fn code_hash(ctx: &Ctx<'_>, code: &str) -> Result<[u8; 32], Error> {
    ctx.keys.link_mac(&[b"app-user-code", &ctx.tenant.0, code.as_bytes()])
}

struct Waiting {
    /// The place in the limit of wrong codes.
    room: Write,
    stored: Stored<AuthCode>,
    asked: Asked,
    client: Client,
    code: String,
}

/// The request of a typed code, or the write that counts a wrong code of this person.
///
/// A right code takes the same place as a wrong one, but for no time. So of lookups at the same moment one commit succeeds, and
/// the others learn nothing: without this, many guesses at once would pass the limit.
async fn find(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    provider: &Provider,
    user: UserId,
    typed: &str,
) -> Result<Result<Waiting, Write>, Error> {
    let code = normalize(typed).filter(|_| provider.device_flow).ok_or(Code::NotFound)?;
    let wrong = format!("app_user_code.{user}");
    let room = async |seconds| {
        let room = place(reader, &wrong, ctx.now, seconds, WRONG_CODES_PER_USER_PER_HOUR).await?;
        room.ok_or(Error(Code::RateLimited))
    };
    let counted = room(HOUR).await?;
    let found = reader.get::<AuthCode>(&[code_hash(ctx, &code)?.store()]).await?;
    let open = |c: &AuthCode| c.kind == CodeKind::UserCode && c.tenant == ctx.tenant && c.expires > ctx.now;
    if let Some(stored) = found.filter(|f| open(&f.row)) {
        let asked: Asked = from_json(&stored.row.data)?;
        if asked.allowed.is_none() {
            let client = client(ctx, reader, &stored.row.client).await.map_err(|e| match e.code() {
                Code::InvalidClient => Code::NotFound.into(),
                _ => e,
            })?;
            return Ok(Ok(Waiting { room: room(0).await?, stored, asked, client: client.row, code }));
        }
    }
    Ok(Err(counted))
}

/// What the approval page shows. The person compares `user_code` with the one on the device. Nothing here proves who made
/// the app: it chose its name itself, and the flow has no redirect URI.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct DeviceConsent {
    pub client: Client,
    pub user_code: String,
    pub audience: String,
    pub scopes: Vec<Scope>,
    /// Consent needs a fresh login.
    pub needs_fresh: bool,
    /// The address that the request came from, if the application keeps addresses.
    pub ip: Option<String>,
    pub created: UnixTime,
}

/// Step 2: the request of a code that `user` typed. Commit the decision in both cases, and show its result only
/// then: it counts wrong codes. After a conflict, decide again.
pub async fn device_consent(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    provider: &Provider,
    user: UserId,
    code: &str,
) -> Result<Decision<Result<DeviceConsent, Code>>, Error> {
    let w = match find(ctx, reader, provider, user, code).await? {
        Ok(w) => w,
        Err(wrong) => return Ok(Decision { out: Err(Code::NotFound), writes: [wrong].into() }),
    };
    let out = DeviceConsent {
        client: w.client,
        user_code: shown(&w.code),
        scopes: asked(provider, &w.asked.scope),
        needs_fresh: needs_fresh(provider, &w.asked.scope),
        audience: w.asked.audience,
        ip: w.asked.ip,
        created: w.asked.created,
    };
    Ok(Decision { out: Ok(out), writes: [w.room].into() })
}

/// Step 3: the person's choice, with the proof that [`decide`](crate::decide) needs. Commit the decision in both cases. After a
/// conflict, decide again.
pub async fn device_decide(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    provider: &Provider,
    who: &Authenticated,
    code: &str,
    choice: Choice<'_>,
) -> Result<Decision<Result<Option<Granted>, Code>>, Error> {
    let user = who.in_person()?;
    let w = match find(ctx, reader, provider, user, code).await? {
        Ok(w) => w,
        Err(wrong) => return Ok(Decision { out: Err(Code::NotFound), writes: [wrong].into() }),
    };
    let mut writes = Vec::from([w.room]);
    let mut asked = w.asked;
    let granted = if let Choice::Allow { scopes, proof } = choice {
        // A refusal here shows that the code is right, so it takes the place too.
        let scope = match chosen(&asked.scope, scopes) {
            Ok(scope) => scope,
            Err(code) => return Ok(Decision { out: Err(code), writes }),
        };
        match consenting(ctx, reader, provider, who, (&w.code, &scope), proof).await {
            Ok(depends) => writes.extend(depends),
            Err(e) => return Ok(Decision { out: Err(e.code()), writes }),
        }
        asked.scope = scope;
        let consent = ConsentId(draws.bytes("consent"));
        asked.consent = Some(consent);
        let (audience, scope) = (asked.audience.clone(), asked.scope.clone());
        Some(Granted { consent, client: w.client.id.clone(), audience, scope })
    } else {
        None
    };
    let action = if granted.is_some() { "device_consent" } else { "device_consent_deny" };
    let mut event = ctx.event(draws, Some(user), action);
    event.target = Some(w.client.id);
    let data = to_json(&Asked { allowed: Some(granted.is_some()), ..asked })?;
    let next = AuthCode { user: Some(user), data, ..w.stored.row.clone() };
    writes.extend([w.stored.replace(next), Write::insert(event)]);
    Ok(Decision { out: Ok(granted), writes })
}

/// Is this the device code of a connected app? An app that polls with a `DPoP` key looks like a device of the
/// application.
pub async fn is_device_code(reader: &impl Reader, device_code: &str) -> Result<bool, Error> {
    let found = reader.get::<AuthCode>(&[token_hash(device_code).store()]).await?;
    Ok(found.is_some_and(|f| f.row.kind == CodeKind::DeviceCode))
}

/// Step 4: the app polls. The first poll after the consent gives the grant. Another one ends it, as for an authorization
/// code: an app that lost the answer starts again, and never has two grants.
pub(crate) async fn from_device(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    provider: &Provider,
    c: &Client,
    device_code: &str,
    proof: Option<&Proof>,
) -> Result<Answer, Error> {
    if !provider.device_flow {
        return Err(Code::UnsupportedGrant.into());
    }
    let refused = Error(Code::InvalidGrant);
    let mine = |f: &AuthCode| f.kind == CodeKind::DeviceCode && f.tenant == ctx.tenant && f.client == c.id;
    let found = reader.get::<AuthCode>(&[token_hash(device_code).store()]).await?;
    let found = found.filter(|f| mine(&f.row) && may_start(c)).ok_or(refused)?;
    if let Some(grant) = found.row.grant {
        return Ok(used_twice(grant));
    }
    let polled: Polled = from_json(&found.row.data)?;
    if polled.expires <= ctx.now {
        return Err(Code::Expired.into());
    }
    let request = reader.get::<AuthCode>(&[unb64_array::<32>(&polled.request)?.store()]).await?;
    let request = request.filter(|r| r.row.kind == CodeKind::UserCode).ok_or(refused)?;
    let asked: Asked = from_json(&request.row.data)?;
    match asked.allowed {
        None => {
            let early = polled.last_poll.is_some_and(|at| at.age(ctx.now) < POLL_INTERVAL_SECS);
            let data = to_json(&Polled { last_poll: Some(ctx.now), ..polled })?;
            let next = found.replace(AuthCode { data, ..found.row.clone() });
            Ok(Decision { out: Err(if early { Code::SlowDown } else { Code::Pending }), writes: [next].into() })
        }
        Some(false) => Ok(Decision { out: Err(Code::AccessDenied), writes: Vec::new() }),
        Some(true) => {
            let user = request.row.user.ok_or(refused)?;
            let consent =
                Consented { id: asked.consent, user, scope: &asked.scope, audience: &asked.audience, nonce: None };
            let done = new_grant(ctx, reader, draws, provider, c, consent, proof).await?;
            let id = done.out.new.as_ref().map(|n| n.grant.id);
            Ok(done.and([found.replace(used(ctx, &found.row, user, id)), request.delete()]).map(Ok))
        }
    }
}
