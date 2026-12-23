//! TOTP as a second factor after a password (spec 23), with the feature `totp`: the second step of a sign-in, and the
//! routes below `me/totp`. They are there only while TOTP and passwords are on when the router is built. Every count needs
//! the client address, as for passwords.

use std::sync::Arc;

use auth_chad_core::{Code, Decision, Store as _, Tenant, UnixTime, UserId};
use auth_chad_session::{self as session, Bind};
use auth_chad_totp::enrol::{self, Status};
use auth_chad_totp::sign_in::{self, Checked, Second};
use auth_chad_totp::{REMOVE_ACTION, SET_ACTION};
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::extract::{Action, Confirmed, InPerson, MaybeProof, Public, Seen};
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

const fn key_of(bind: Bind) -> Option<[u8; 32]> {
    match bind {
        Bind::Key { jkt, .. } => Some(jkt),
        Bind::Cookie => None,
    }
}

/// Does a right password of `user` need a code next?
pub(crate) async fn needed<A: Service>(p: &Parts<'_, A>, user: UserId) -> Result<bool> {
    if !mounted(p) {
        return Ok(false);
    }
    Ok(sign_in::needed(&p.ctx(Tenant::ROOT, None), p.store, user).await?)
}

/// The state of the second step, for a client whose password was right, with the binding that its session will have.
pub(crate) fn start_second<A: Service>(
    p: &Parts<'_, A>,
    draws: &mut A::Draws,
    ip: Option<&str>,
    user: UserId,
    changed: UnixTime,
    bind: Bind,
) -> Result<Second> {
    Ok(sign_in::start(&p.ctx(Tenant::ROOT, ip), draws, user, changed, key_of(bind))?)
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
pub(crate) fn required<A: Service>(p: &Parts<'_, A>, second: &Second, bind: Bind, device: &str) -> Response {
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
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let mut draws = p.draws();
    for _ in 0..DECISIONS {
        let made =
            sign_in::finish(&ctx, p.store, &mut draws, p.previous_keys, ip.as_deref(), &b.state, key_of(bind), &b.code)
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
            return Ok(opened(&p, proved.user(), out, bind, None));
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

async fn confirm<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Json(b): Json<CodeBody>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let to = notice_address(&p, who.user()?).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let made =
        enrol::confirm(&ctx, p.store, &mut p.draws(), p.previous_keys, seen.ip(), &who.0, &b.code, to.as_deref())
            .await?;
    p.store.commit(made.writes).await?;
    if made.out { Ok(StatusCode::NO_CONTENT) } else { Err(Refused(Code::WrongTotp)) }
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
