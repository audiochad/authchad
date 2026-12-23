//! TOTP as a second factor after a password (spec 23), with the feature `totp`: the second step of a sign-in, and the
//! routes below `me/totp`. They are there only while TOTP and passwords are on when the router is built. Every count needs
//! the client address, as for passwords.

use std::sync::Arc;

use auth_chad_core::{Code, Ctx, Decision, Store as _, Tenant};
use auth_chad_password::sign_in::CodeNeeded;
use auth_chad_session::{self as session, Bind};
use auth_chad_totp::enrol::{self, Confirm, Status};
use auth_chad_totp::sign_in::{self, Checked, Client, Second};
use auth_chad_totp::{REMOVE_ACTION, SET_ACTION};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::extract::{Action, Confirmed, InPerson, MaybeProof, Public, Seen, cookie};
use crate::password::approval;
use crate::routes::{SENSITIVE, notice_address, opened, page};
use crate::{DECISIONS, Parts, Refused, Service, committed};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

/// Adds TOTP.
pub struct SetTotp;

impl Action for SetTotp {
    const NAME: &'static str = SET_ACTION;
}

/// Removes TOTP.
pub struct RemoveTotp;

impl Action for RemoveTotp {
    const NAME: &'static str = REMOVE_ACTION;
}

/// Are TOTP and passwords on? The router mounts the routes only then.
pub(crate) fn mounted<A: Service>(p: &Parts<'_, A>) -> bool {
    p.config.totp().is_some()
}

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/sign-in/totp", post(sign_in::<A>))
        .route("/me/totp", get(status::<A>).post(start::<A>).put(confirm::<A>).delete(remove::<A>))
}

/// The cookie that binds the state of a page to its browser. Browsers refuse `__Secure-` cookies without TLS.
const STATE_COOKIE: &str = "__Secure-totp-state";
const LOCAL_STATE_COOKIE: &str = "totp-state";

const fn state_cookie_name(secure: bool) -> &'static str {
    if secure { STATE_COOKIE } else { LOCAL_STATE_COOKIE }
}

/// `HttpOnly`, `Secure` with TLS, `SameSite=Strict`, for the auth path only. An empty value with `Max-Age=0` clears it.
fn state_cookie<A: Service>(p: &Parts<'_, A>, value: &str, secs: u64) -> Option<HeaderValue> {
    let path = if p.paths.mount.is_empty() { "/" } else { &p.paths.mount };
    let flag = if p.secure { "; Secure" } else { "" };
    let name = state_cookie_name(p.secure);
    let text = format!("{name}={value}; Path={path}; HttpOnly; SameSite=Strict; Max-Age={secs}{flag}");
    HeaderValue::from_str(&text).ok()
}

/// The answer of a right password for an account with TOTP ([`CodeNeeded`]): no session, the state of the second step,
/// and the device token. A page gets the token and a nonce in cookies: the state works only with that nonce.
pub(crate) fn second_step<A: Service>(
    p: &Parts<'_, A>,
    ctx: &Ctx<'_>,
    draws: &mut A::Draws,
    needed: &CodeNeeded,
    bind: Bind,
) -> Result<Response> {
    let (client, nonce) = match bind {
        Bind::Key { jkt, .. } => (Client::Key(jkt), None),
        Bind::Cookie => {
            let (nonce, client) = sign_in::page(draws);
            (client, Some(nonce))
        }
    };
    let second = sign_in::start(ctx, draws, needed, client)?;
    let mut res = required(p, &second, bind, needed.device().as_str());
    if let Some(value) = nonce.and_then(|n| state_cookie(p, &n, sign_in::STATE_SECS)) {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(res)
}

#[derive(Serialize)]
struct SecondStep<'a> {
    totp_required: bool,
    state: &'a str,
    expires_in: u64,
    /// For a client with a key: the device token of the password step.
    #[serde(skip_serializing_if = "Option::is_none")]
    device_token: Option<&'a str>,
}

/// The answer of a right password for an account with TOTP: no session, the state of the second step, and the device
/// token, in a cookie for a page.
fn required<A: Service>(p: &Parts<'_, A>, second: &Second, bind: Bind, device: &str) -> Response {
    let by_cookie = matches!(bind, Bind::Cookie);
    let body = SecondStep {
        totp_required: true,
        state: &second.state,
        expires_in: second.expires_in,
        device_token: (!by_cookie).then_some(device),
    };
    let mut res = Json(body).into_response();
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    if let Some(value) = crate::password::device_cookie(p, device).filter(|_| by_cookie) {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    res
}

#[derive(Deserialize)]
struct SignInBody {
    state: String,
    code: String,
}

/// Decides again after a conflict, from fresh reads: a second use of one code then sees the new last step, and is wrong.
async fn sign_in<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<SignInBody>,
) -> Result<Response> {
    let p = auth.auth();
    let bind = page(&p, &headers, &proof)?;
    let client = match bind {
        Bind::Key { jkt, .. } => Client::Key(jkt),
        Bind::Cookie => sign_in::page_of(cookie(&headers, state_cookie_name(p.secure)).ok_or(Code::Ceremony)?),
    };
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let mut draws = p.draws();
    for _ in 0..DECISIONS {
        let made =
            sign_in::finish(&ctx, p.store, &mut draws, p.previous_keys, ip.as_deref(), &b.state, client, &b.code)
                .await?;
        let Decision { out, mut writes } = made;
        let proved = match out {
            Checked::Right(proved) => proved,
            Checked::Wrong { used_up } => {
                if let Some(user) = used_up
                    && let Some(to) = notice_address(&p, user).await?
                {
                    writes.extend(sign_in::warn(&ctx, p.store, &mut draws, user, &to).await?);
                }
                if committed(p.store, Decision { out: (), writes }).await?.is_some() {
                    return Err(Refused(Code::WrongTotp));
                }
                continue;
            }
        };
        let next = session::open(&ctx, p.store, &mut draws, &proved, bind).await?.and(writes);
        if let Some(out) = committed(p.store, next).await? {
            let mut res = opened(&p, proved.user(), out, bind, None);
            if let Some(clear) = state_cookie(&p, "", 0).filter(|_| matches!(bind, Bind::Cookie)) {
                res.headers_mut().append(header::SET_COOKIE, clear);
            }
            return Ok(res);
        }
    }
    Err(Refused(Code::Conflict))
}

async fn status<A: Service>(who: InPerson, State(auth): St<A>) -> Result<Json<Status>> {
    let p = auth.auth();
    let ctx = p.ctx(who.0.tenant(), None);
    let found = enrol::status(&ctx, p.store, who.user()?).await?;
    Ok(Json(found.ok_or(Code::NotFound)?))
}

#[derive(Serialize)]
struct Enrolled<'a> {
    /// The `otpauth://` URI, for a QR code. Shown once.
    uri: &'a str,
    /// The secret in base32, for a person who types it.
    secret: &'a str,
}

async fn start<A: Service>(
    seen: Seen,
    confirmed: Confirmed<SetTotp, SENSITIVE>,
    State(auth): St<A>,
) -> Result<Response> {
    let p = auth.auth();
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let made = enrol::start(&ctx, p.store, &mut p.draws(), approval(&confirmed.0)).await?;
    p.store.commit(made.writes).await?;
    let body = Enrolled { uri: &made.out.uri, secret: &made.out.secret };
    let mut res = (StatusCode::CREATED, Json(body)).into_response();
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

#[derive(Deserialize)]
struct CodeBody {
    code: String,
}

/// `204`, or for a caller whose password session is replaced, the new session (`password_totp`) as after a sign-in.
async fn confirm<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Json(b): Json<CodeBody>,
) -> Result<Response> {
    let p = auth.auth();
    let to = notice_address(&p, who.user()?).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let made =
        enrol::confirm(&ctx, p.store, &mut p.draws(), p.previous_keys, seen.ip(), &who.0, &b.code, to.as_deref())
            .await?;
    p.store.commit(made.writes).await?;
    match made.out {
        Confirm::Wrong => Err(Refused(Code::WrongTotp)),
        Confirm::Done => Ok(StatusCode::NO_CONTENT.into_response()),
        Confirm::Session { opened: next, bind } => Ok(opened(&p, who.user()?, next, bind, None)),
    }
}

async fn remove<A: Service>(
    seen: Seen,
    confirmed: Confirmed<RemoveTotp, SENSITIVE>,
    State(auth): St<A>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let to = notice_address(&p, confirmed.0.user()).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let made = enrol::remove(&ctx, p.store, &mut p.draws(), approval(&confirmed.0), to.as_deref()).await?;
    p.store.commit(made.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}
