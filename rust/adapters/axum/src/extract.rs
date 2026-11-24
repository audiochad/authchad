use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use auth_chad_core::{Authenticated, Code, Fresh, Store, Tenant, UserId};
use auth_chad_dpop::{Proof, Target};
use auth_chad_session as session;
use axum::extract::{ConnectInfo, FromRequestParts};
use axum::http::request::Parts;
use axum::http::{HeaderMap, Method, header};

use crate::{Refused, Service};

pub const COOKIE: &str = "__Host-session";
/// Browsers refuse `__Host-` cookies without TLS, so local development has another name.
pub const LOCAL_COOKIE: &str = "session";

/// The state of a router whose handlers use the extractors.
pub trait HasAuth {
    type Auth: Service;

    fn shared(&self) -> Arc<Self::Auth>;
}

impl<T: Service> HasAuth for Arc<T> {
    type Auth = T;

    fn shared(&self) -> Arc<T> {
        Self::clone(self)
    }
}

pub(crate) fn cookie_name(secure: bool) -> &'static str {
    if secure { COOKIE } else { LOCAL_COOKIE }
}

fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut found = headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .filter(|(k, _)| *k == name)
        .map(|(_, v)| v);
    let first = found.next()?;
    found.next().is_none().then_some(first)
}

pub(crate) fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a str>, Refused> {
    let mut all = headers.get_all(name).iter();
    match (all.next(), all.next()) {
        (None, _) => Ok(None),
        (Some(v), None) => v.to_str().map(Some).map_err(|_| Refused(Code::InvalidRequest)),
        _ => Err(Refused(Code::InvalidRequest)),
    }
}

pub(crate) fn client_ip(parts: &Parts) -> Option<String> {
    let known = parts.extensions.get::<IpAddr>().copied();
    known.or_else(|| parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip())).map(|ip| ip.to_string())
}

/// A request that changes something and has only a cookie must come from an allowed page.
pub(crate) fn same_origin(method: &Method, headers: &HeaderMap, origins: &[Box<str>]) -> Result<(), Refused> {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }
    let site = single(headers, "sec-fetch-site")?;
    let origin = single(headers, "origin")?;
    let site_ok = site.is_none_or(|s| s == "same-origin" || s == "same-site");
    let origin_ok = origin.is_some_and(|o| origins.iter().any(|a| a.as_ref() == o));
    if site_ok && origin_ok { Ok(()) } else { Err(Refused(Code::Forbidden)) }
}

/// The `DPoP` proof of a request, checked.
pub(crate) fn proof<A: Service>(auth: &A, parts: &Parts, token: Option<&str>) -> Result<Proof, Refused> {
    let p = auth.auth();
    let text = single(&parts.headers, "dpop")?.ok_or(Code::DpopProof)?;
    let path = parts.extensions.get::<axum::extract::OriginalUri>().map_or(parts.uri.path(), |u| u.0.path());
    let target = Target { method: parts.method.as_str(), path, token };
    Ok(auth_chad_dpop::verify(&p.ctx(Tenant::ROOT, None), p.replay, text, target)?)
}

/// The checked caller, kept in the request: two extractors must not use one proof twice.
#[derive(Clone)]
struct Checked(Authenticated);

pub(crate) async fn first_party<A: Service>(
    auth: &A,
    parts: &mut Parts,
    tenant: Tenant,
) -> Result<Authenticated, Refused> {
    if let Some(Checked(who)) = parts.extensions.get::<Checked>().filter(|c| c.0.tenant() == tenant) {
        return Ok(who.clone());
    }
    let p = auth.auth();
    let ip = client_ip(parts);
    let ctx = p.ctx(tenant, ip.as_deref());
    let authorization = single(&parts.headers, "authorization")?;
    let who = if let Some(token) = authorization.and_then(|a| a.strip_prefix("DPoP ")) {
        let proof = proof(auth, parts, Some(token))?;
        session::authenticate_key(&ctx, p.store, token, &proof).await?
    } else {
        let value = cookie(&parts.headers, cookie_name(p.secure)).ok_or(Code::Unauthenticated)?;
        same_origin(&parts.method, &parts.headers, &p.config.origins)?;
        let decided = session::authenticate_cookie(&ctx, p.store, value).await?;
        if !decided.writes.is_empty() {
            // Another request can renew the session at the same time. Both are authenticated.
            p.store.commit(decided.writes).await.ok();
        }
        decided.out
    };
    if !who.is_first_party() {
        return Err(Refused(Code::Forbidden));
    }
    parts.extensions.insert(Checked(who.clone()));
    Ok(who)
}

/// A user or device of the application itself, by cookie or by `DPoP`.
#[derive(Clone, Debug)]
pub struct FirstParty(pub Authenticated);

impl FirstParty {
    pub const fn user(&self) -> Result<UserId, auth_chad_core::Error> {
        self.0.user()
    }
}

impl<T> FromRequestParts<T> for FirstParty
where
    T: HasAuth + Send + Sync,
{
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &T) -> Result<Self, Refused> {
        let auth = state.shared();
        first_party(auth.as_ref(), parts, Tenant::ROOT).await.map(FirstParty)
    }
}

/// A user whose passkey was used in the last `SECS` seconds. Otherwise the answer is `step_up_required`.
#[derive(Clone, Debug)]
pub struct FreshLogin<const SECS: u64>(pub Fresh<SECS>);

impl<T, const SECS: u64> FromRequestParts<T> for FreshLogin<SECS>
where
    T: HasAuth + Send + Sync,
{
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &T) -> Result<Self, Refused> {
        let auth = state.shared();
        let who = first_party(auth.as_ref(), parts, Tenant::ROOT).await?;
        Ok(Self(who.fresh::<SECS>(auth.auth().now)?))
    }
}

/// A connected app, for the audience of this API. Check its scopes.
#[derive(Clone, Debug)]
pub struct ConnectedApp(pub Authenticated);

impl<T> FromRequestParts<T> for ConnectedApp
where
    T: HasAuth + Send + Sync,
{
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, state: &T) -> Result<Self, Refused> {
        let auth = state.shared();
        let p = auth.auth();
        let ip = client_ip(parts);
        let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
        let authorization = single(&parts.headers, "authorization")?.ok_or(Code::Unauthenticated)?;
        let who = if let Some(token) = authorization.strip_prefix("DPoP ") {
            let proof = proof(auth.as_ref(), parts, Some(token))?;
            session::authenticate_key(&ctx, p.store, token, &proof).await?
        } else {
            let token = authorization.strip_prefix("Bearer ").ok_or(Code::Unauthenticated)?;
            session::authenticate_bearer(&ctx, p.store, token, &p.paths.audience).await?
        };
        let audience = match who.level() {
            auth_chad_core::Level::Connected { audience, .. } => audience == p.paths.audience.as_ref(),
            auth_chad_core::Level::FirstParty => false,
        };
        if audience { Ok(Self(who)) } else { Err(Refused(Code::Forbidden)) }
    }
}

/// An unauthenticated call: from an allowed page, and within the limit.
pub(crate) struct Public(pub Option<String>);

impl<A: Service> FromRequestParts<Arc<A>> for Public {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, state: &Arc<A>) -> impl Future<Output = Result<Self, Refused>> + Send {
        let p = state.auth();
        let ip = client_ip(parts);
        let allowed = p.limiter.is_none_or(|l| l.allow(ip.as_deref().unwrap_or("-"), p.now));
        std::future::ready(if allowed { Ok(Self(ip)) } else { Err(Refused(Code::RateLimited)) })
    }
}

/// A `DPoP` proof, if the request has one.
pub(crate) struct MaybeProof(pub Option<Proof>);

impl<A: Service> FromRequestParts<Arc<A>> for MaybeProof {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, state: &Arc<A>) -> impl Future<Output = Result<Self, Refused>> + Send {
        std::future::ready(match single(&parts.headers, "dpop") {
            Ok(None) => Ok(Self(None)),
            Ok(Some(_)) => proof(state.as_ref(), parts, None).map(|p| Self(Some(p))),
            Err(e) => Err(e),
        })
    }
}
