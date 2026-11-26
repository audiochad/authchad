use std::sync::Arc;

use auth_chad_core::{Code, Store, Tenant, UnixTime};
use auth_chad_oidc::{self as oidc, Callback, ExternalProvider, Identity};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::extract::{FreshLogin, InPerson, Public, Seen, cookie, same_origin};
use crate::routes::SENSITIVE;
use crate::{Hooks, Parts, Refused, Service};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

const COOKIE: &str = "__Host-external";
const LOCAL_COOKIE: &str = "external";

/// Another provider (`OpenID` Connect). Its redirect URI is `<issuer><mount>/external/<id>/callback`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct External {
    /// A word for the URL.
    pub id: String,
    pub issuer: String,
    pub client_id: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    /// The provider sends `iss` in its answer (RFC 9207).
    pub sends_iss: bool,
    /// Domains whose addresses this provider is trusted to verify.
    pub authoritative_for: Vec<String>,
}

/// What a login at another provider is for.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Purpose {
    /// Permission to sign up.
    Signup,
    /// Link it to the account.
    Link,
    /// A policy needs a login there. It is not a login here.
    Refresh,
}

impl Purpose {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Signup => "signup",
            Self::Link => "link",
            Self::Refresh => "refresh",
        }
    }
}

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/external", get(list::<A>))
        .route("/external/link", post(link::<A>))
        .route("/external/unlink", post(unlink::<A>))
        .route("/external/{id}/start", post(start::<A>))
        .route("/external/{id}/callback", get(callback::<A>))
}

fn with<A: Service, T>(
    p: &Parts<'_, A>,
    id: &str,
    f: impl FnOnce(&External, ExternalProvider<'_>) -> Result<T>,
) -> Result<T> {
    let found = p.external.iter().find(|e| e.id == id).ok_or(Code::NotFound)?;
    let redirect_uri = format!("{}{}/external/{id}/callback", p.config.issuer, p.paths.mount);
    let domains: Vec<&str> = found.authoritative_for.iter().map(String::as_str).collect();
    let provider = ExternalProvider {
        issuer: &found.issuer,
        client_id: &found.client_id,
        redirect_uri: &redirect_uri,
        authorization_endpoint: &found.authorization_endpoint,
        token_endpoint: &found.token_endpoint,
        sends_iss: found.sends_iss,
        authoritative_for: &domains,
    };
    f(found, provider)
}

const fn cookie_name(secure: bool) -> &'static str {
    if secure { COOKIE } else { LOCAL_COOKIE }
}

/// `Lax`: the provider's redirect comes from another site.
fn set_cookie<A: Service>(p: &Parts<'_, A>, value: &str, max_age: u64) -> Result<HeaderValue> {
    let flag = if p.secure { "; Secure" } else { "" };
    let name = cookie_name(p.secure);
    let text = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{flag}");
    HeaderValue::from_str(&text).map_err(|_| Refused(Code::Backend))
}

pub(crate) fn checked<A: Service>(
    p: &Parts<'_, A>,
    headers: &HeaderMap,
    purpose: &str,
) -> Result<(Identity, Vec<auth_chad_core::Write>)> {
    let text = cookie(headers, cookie_name(p.secure)).ok_or(Code::Ceremony)?;
    let done = oidc::carried(&p.ctx(Tenant::ROOT, None), text, purpose)?;
    Ok((done.out, done.writes))
}

#[derive(Deserialize)]
struct Start {
    purpose: Purpose,
}

#[derive(Serialize)]
struct Redirect {
    redirect: String,
}

async fn start<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Path(id): Path<String>,
    headers: HeaderMap,
    Json(b): Json<Start>,
) -> Result<Response> {
    let p = auth.auth();
    same_origin(&Method::POST, &headers, &p.config.origins)?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let sent = with(&p, &id, |_, provider| Ok(oidc::start(&ctx, &mut p.draws(), provider, b.purpose.as_str())?))?;
    let cookie = set_cookie(&p, &sent.ceremony, p.config.limits.ceremony)?;
    Ok(([(header::SET_COOKIE, cookie)], Json(Redirect { redirect: sent.url })).into_response())
}

#[derive(Deserialize)]
struct Answer {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
}

async fn check<A: Service>(
    p: &Parts<'_, A>,
    ip: Option<&str>,
    id: &str,
    headers: &HeaderMap,
    q: &Answer,
) -> Result<Identity> {
    let text = cookie(headers, cookie_name(p.secure)).ok_or(Code::Ceremony)?;
    if q.error.is_some() {
        return Err(Refused(Code::AccessDenied));
    }
    let ctx = p.ctx(Tenant::ROOT, ip);
    let answer = Callback { code: q.code.as_deref(), state: q.state.as_deref(), iss: q.iss.as_deref() };
    let (found, exchange) =
        with(p, id, |found, provider| Ok((found.clone(), oidc::callback(&ctx, provider, text, answer)?)))?;
    let keys = p.hooks.provider_keys(&found).await.ok_or(Code::External)?;
    let id_token = p.hooks.exchange(&found, &exchange.form).await.ok_or(Code::External)?;
    let done = with(p, id, |_, provider| Ok(oidc::verify(&ctx, provider, &keys, exchange.into_pending(), &id_token)?))?;
    let mut writes = done.writes;
    if done.out.purpose() == Purpose::Refresh.as_str() {
        let user = oidc::linked_user(p.store, &done.out).await?.ok_or(Code::External)?;
        writes.extend(oidc::refresh(&ctx, p.store, user, &done.out).await?.writes);
    }
    p.store.commit(writes).await?;
    Ok(done.out)
}

async fn callback<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<Answer>,
) -> Result<Response> {
    let p = auth.auth();
    let join = if p.paths.external.contains('?') { '&' } else { '?' };
    let (end, cookie) = match check(&p, ip.as_deref(), &id, &headers, &q).await {
        Ok(who) => {
            let text = oidc::carry(&p.ctx(Tenant::ROOT, None), &mut p.draws(), &who)?;
            (format!("purpose={}", who.purpose()), set_cookie(&p, &text, p.config.limits.ceremony)?)
        }
        Err(Refused(code)) => (format!("error={}", code.as_str()), set_cookie(&p, "", 0)?),
    };
    let to = HeaderValue::from_str(&format!("{}{join}{end}", p.paths.external)).map_err(|_| Code::Backend)?;
    Ok((StatusCode::SEE_OTHER, [(header::LOCATION, to), (header::SET_COOKIE, cookie)]).into_response())
}

async fn link<A: Service>(
    seen: Seen,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    headers: HeaderMap,
) -> Result<Response> {
    let p = auth.auth();
    let (who, mut writes) = checked(&p, &headers, Purpose::Link.as_str())?;
    let done = oidc::link(&seen.ctx(&p, Tenant::ROOT), p.store, &mut p.draws(), fresh.0, &who).await?;
    writes.extend(done.writes);
    p.store.commit(writes).await?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, set_cookie(&p, "", 0)?)]).into_response())
}

#[derive(Serialize)]
struct Row {
    provider: Option<String>,
    issuer: String,
    subject: String,
    email: Option<String>,
    linked: UnixTime,
}

async fn list<A: Service>(who: InPerson, State(auth): St<A>) -> Result<Json<Vec<Row>>> {
    let p = auth.auth();
    let rows = oidc::linked(p.store, who.user()?).await?;
    let row = |i: auth_chad_core::rows::ExternalIdentity| Row {
        provider: p.external.iter().find(|e| e.issuer == i.issuer).map(|e| e.id.clone()),
        issuer: i.issuer,
        subject: i.subject,
        email: i.email,
        linked: i.linked,
    };
    Ok(Json(rows.into_iter().map(|i| row(i.row)).collect()))
}

#[derive(Deserialize)]
struct Unlink {
    issuer: String,
    subject: String,
}

async fn unlink<A: Service>(
    seen: Seen,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<Unlink>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let done = oidc::unlink(&ctx, p.store, &mut p.draws(), fresh.0, &b.issuer, &b.subject).await?;
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}
