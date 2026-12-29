use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;

use auth_chad_api_key as api_key;
use auth_chad_core::store::CommitError;
use auth_chad_core::{
    ActionProof, Authenticated, Code, Ctx, Decision, EmailProof, Error, Fresh, KeyId, KeyNote, Level, Once, OwnerId,
    PasswordProof, ProviderProof, Store, Subject, Tenant, UnixTime, UserId, Write, shared,
};
use auth_chad_dpop::{Proof, Target};
use auth_chad_email::Checked;
use auth_chad_oidc::Revocation;
use auth_chad_oidc::sign_in::Confirmed as Login;
use auth_chad_session as session;
use axum::extract::{ConnectInfo, FromRequestParts, OptionalFromRequestParts, Request, State};
use axum::http::request::Parts;
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, header};
use axum::middleware::Next;
use axum::response::Response;

use crate::tenant::{Here, cookie_for, tenant_origin};
use crate::{Hooks, Refused, RefusedApp, Service};

pub const COOKIE: &str = "__Host-session";
/// Browsers refuse `__Host-` cookies without TLS, so local development has another name.
pub const LOCAL_COOKIE: &str = "session";

/// `<state>:<code>` of an emailed proof.
const EMAIL_PROOF: &str = "email-proof";
/// The sealed proof of `confirm/password`.
#[cfg(feature = "password")]
const PASSWORD_PROOF: &str = "password-proof";

/// A view as another user has its own cookie, beside the person's own.
const VIEW_COOKIE: &str = "__Host-view";
const LOCAL_VIEW_COOKIE: &str = "view";

pub(crate) const fn view_cookie_name(secure: bool) -> &'static str {
    if secure { VIEW_COOKIE } else { LOCAL_VIEW_COOKIE }
}

pub(crate) fn cookie_name(secure: bool) -> &'static str {
    if secure { COOKIE } else { LOCAL_COOKIE }
}

pub(crate) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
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

/// The client address: from the application, from the configured header, from `X-Forwarded-For` behind `proxies`
/// proxies, or of the connection. Behind proxies or with a header, a request without the entry has no address.
pub(crate) fn client_ip(parts: &Parts, proxies: u8, header: Option<&HeaderName>) -> Option<String> {
    let socket = || parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip());
    let found = match (parts.extensions.get::<IpAddr>(), header) {
        (Some(known), _) => Some(*known),
        (None, Some(name)) => header_ip(&parts.headers, name),
        (None, None) => match forwarded(&parts.headers, proxies) {
            Forwarded::Entry(entry) => entry,
            Forwarded::Absent if proxies > 0 => None,
            Forwarded::Absent => socket(),
        },
    };
    found.map(|ip| ip.to_canonical().to_string())
}

/// The client address in a header that a proxy sets: exactly one value, one address. A list is never trusted.
pub fn header_ip(headers: &HeaderMap, name: &HeaderName) -> Option<IpAddr> {
    let mut values = headers.get_all(name).iter();
    match (values.next(), values.next()) {
        (Some(v), None) => v.to_str().ok().and_then(|v| v.trim().parse().ok()),
        _ => None,
    }
}

enum Forwarded {
    /// No entry of the outer proxy, for example a direct connection.
    Absent,
    /// An entry that is no address gives no address, never the proxy's.
    Entry(Option<IpAddr>),
}

/// The entry that the outer proxy added: each proxy adds one entry at the end.
fn forwarded(headers: &HeaderMap, proxies: u8) -> Forwarded {
    let entries: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .collect();
    let at = entries.len().checked_sub(usize::from(proxies)).filter(|_| proxies > 0);
    match at.and_then(|at| entries.get(at)) {
        None => Forwarded::Absent,
        Some(entry) => {
            Forwarded::Entry(entry.parse().ok().or_else(|| entry.parse::<SocketAddr>().ok().map(|a| a.ip())))
        }
    }
}

/// A request that changes something and has only a cookie must come from an allowed page.
pub(crate) fn same_origin(method: &Method, headers: &HeaderMap, origins: &[Box<str>]) -> Result<(), Refused> {
    same_origin_or(method, headers, origins, None)
}

/// [`same_origin`], where the page can also be on a tenant's own host.
fn same_origin_or(
    method: &Method,
    headers: &HeaderMap,
    origins: &[Box<str>],
    also: Option<&str>,
) -> Result<(), Refused> {
    if matches!(*method, Method::GET | Method::HEAD | Method::OPTIONS) {
        return Ok(());
    }
    let site = single(headers, "sec-fetch-site")?;
    let origin = single(headers, "origin")?;
    let site_ok = site.is_none_or(|s| s == "same-origin" || s == "same-site");
    let origin_ok = origin.is_some_and(|o| origins.iter().any(|a| a.as_ref() == o) || also == Some(o));
    if site_ok && origin_ok { Ok(()) } else { Err(Refused(Code::Forbidden)) }
}

/// The `DPoP` proof of a request, checked. On a tenant's own host, the proof names that host. The caller records its
/// first use.
pub(crate) fn proof<A: Service>(auth: &A, parts: &Parts, token: Option<&str>) -> Result<Once<Proof>, Refused> {
    let p = auth.auth();
    let text = single(&parts.headers, "dpop")?.ok_or(Code::DpopProof)?;
    let path = parts.extensions.get::<axum::extract::OriginalUri>().map_or(parts.uri.path(), |u| u.0.path());
    let target = Target { method: parts.method.as_str(), path, token };
    let host = parts
        .extensions
        .get::<Here>()
        .and_then(|h| h.name.as_deref())
        .and_then(|n| tenant_origin(p.tenancy, p.secure, n));
    let ctx = p.ctx(Tenant::ROOT, None);
    Ok(auth_chad_dpop::verify_at(&ctx, host.as_deref().unwrap_or(&p.config.issuer), text, target)?)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Via {
    Nothing,
    Cookie,
    Key,
    Bearer,
}

/// Who sends this request. [`authenticate`] puts it into the request once, for extractors and middleware.
#[derive(Clone, Debug)]
pub struct Caller {
    who: Result<Authenticated, Refused>,
    /// A view, also if this request is refused because it is read-only.
    view: Option<Authenticated>,
    via: Via,
    now: UnixTime,
    audience: Arc<str>,
    proof: Option<Proof>,
    proofs: Arc<Proofs>,
    ip: Option<String>,
}

/// A proof of a request that the middleware checked. Its writes, the single-use mark among them, wait for a route that
/// takes the proof: a request to a path without a route uses up nothing.
#[derive(Clone)]
pub(crate) struct Waiting<T> {
    pub(crate) out: Result<T, Refused>,
    pub(crate) writes: Vec<Write>,
    /// The refusal when the commit fails, for example because the proof was used.
    pub(crate) used: fn(CommitError) -> Refused,
}

impl<T> Waiting<T> {
    pub(crate) fn refused(e: Refused) -> Self {
        Self { out: Err(e), writes: Vec::new(), used: Refused::from }
    }
}

/// The proofs of a request after the commit of their writes.
#[derive(Clone, Debug, Default)]
struct Used {
    emailed: Option<Result<EmailProof, Refused>>,
    passworded: Option<Result<PasswordProof, Refused>>,
    login: Option<Result<Login, Refused>>,
}

/// The commit of the store, for an extractor that does not know the type of the application's state.
type Commit = Arc<dyn Fn(Vec<Write>) -> Pin<Box<dyn Future<Output = Result<(), CommitError>> + Send>> + Send + Sync>;

/// The proofs of a request: checked by the middleware, used up once by the first extractor or call that takes them.
#[derive(Default)]
struct Proofs {
    emailed: Option<Waiting<EmailProof>>,
    passworded: Option<Waiting<PasswordProof>>,
    login: Option<Waiting<Login>>,
    commit: Option<Commit>,
    used: tokio::sync::OnceCell<Used>,
}

impl core::fmt::Debug for Proofs {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (e, p, l) = (self.emailed.is_some(), self.passworded.is_some(), self.login.is_some());
        write!(f, "Proofs(emailed: {e}, password: {p}, login: {l}, used: {})", self.used.initialized())
    }
}

impl Proofs {
    /// Commits the writes of each proof, in the order of the checks, once for the request.
    async fn used(&self) -> &Used {
        self.used
            .get_or_init(|| async {
                Used {
                    emailed: self.finish(self.emailed.as_ref()).await,
                    passworded: self.finish(self.passworded.as_ref()).await,
                    login: self.finish(self.login.as_ref()).await,
                }
            })
            .await
    }

    async fn finish<T: Clone>(&self, waiting: Option<&Waiting<T>>) -> Option<Result<T, Refused>> {
        let waiting = waiting?;
        if !waiting.writes.is_empty() {
            let Some(commit) = &self.commit else { return Some(Err(Refused(Code::Backend))) };
            if let Err(e) = commit(waiting.writes.clone()).await {
                return Some(Err((waiting.used)(e)));
            }
        }
        Some(waiting.out.clone())
    }
}

impl Caller {
    /// The caller of any level, or why there is none. An extractor for one level is safer.
    pub const fn who(&self) -> Result<&Authenticated, Refused> {
        match &self.who {
            Ok(who) => Ok(who),
            Err(e) => Err(*e),
        }
    }

    pub fn first_party(&self) -> Result<&Authenticated, Refused> {
        if self.via == Via::Bearer {
            return Err(Refused(Code::Unauthenticated));
        }
        let who = self.who()?;
        if who.is_first_party() { Ok(who) } else { Err(Refused(Code::Forbidden)) }
    }

    /// The user in person, and not someone who views as the user.
    pub fn in_person(&self) -> Result<&Authenticated, Refused> {
        let who = self.first_party()?;
        match who.view() {
            Some(_) => Err(Refused(Code::Viewing)),
            None => Ok(who),
        }
    }

    pub(crate) const fn view(&self) -> Option<&Authenticated> {
        self.view.as_ref()
    }

    pub fn fresh<const SECS: u64>(&self) -> Result<Fresh<SECS>, Refused> {
        Ok(self.first_party()?.fresh::<SECS>(self.now)?)
    }

    /// A passkey use in the last `SECS` seconds, or a proof of `action` by email, by password or by another provider.
    /// [`Confirmed`] is the extractor. The first call of this or of [`Caller::action_proof`] uses up the proofs of the
    /// request: it commits their single-use marks, so call it before the action runs.
    pub async fn confirmed<const SECS: u64>(&self, action: &str) -> Result<Confirmation<SECS>, Refused> {
        let used = self.proofs.used().await;
        // Also with a passkey: the action would leave the token that the client wants to revoke.
        if let Some(Err(e)) = &used.login {
            return Err(*e);
        }
        let by_login = used.login.as_ref().and_then(|l| l.as_ref().ok()?.proof.as_ref());
        match (self.fresh::<SECS>(), &used.emailed, &used.passworded) {
            (Ok(fresh), _, _) => Ok(Confirmation::Passkey(fresh)),
            (Err(Refused(Code::StepUp)), Some(Ok(proof)), _) if proof.action() == action => {
                Ok(Confirmation::Email(proof.clone()))
            }
            (Err(Refused(Code::StepUp)), Some(Err(e)), _) | (Err(Refused(Code::StepUp)), _, Some(Err(e))) => Err(*e),
            (Err(Refused(Code::StepUp)), _, Some(Ok(proof))) if proof.action() == action => {
                Ok(Confirmation::Password(proof.clone()))
            }
            (Err(Refused(Code::StepUp)), _, _) => match by_login.filter(|proof| proof.action() == action) {
                Some(proof) => Ok(Confirmation::Provider(proof.clone())),
                None => Err(Refused(Code::StepUp)),
            },
            (Err(e), _, _) => Err(e),
        }
    }

    /// A proof without a passkey in the request, of any action: the flow that takes it checks the action. A proof that
    /// did not check is an error. It uses up the proofs of the request, as [`Caller::confirmed`] does.
    pub async fn action_proof(&self) -> Result<Option<ActionProof<'_>>, Refused> {
        let used = self.proofs.used().await;
        if let Some(Err(e)) = &used.login {
            return Err(*e);
        }
        match (&used.emailed, &used.passworded) {
            (Some(Err(e)), _) | (_, Some(Err(e))) => Err(*e),
            (Some(Ok(proof)), _) => Ok(Some(proof.into())),
            (None, Some(Ok(proof))) => Ok(Some(proof.into())),
            (None, None) => Ok(used.login.as_ref().and_then(|l| l.as_ref().ok()?.proof.as_ref()).map(Into::into)),
        }
    }

    /// The token of another provider that the request wants to revoke with its action. Add
    /// [`Revocation::queue`] to the commit of the action, after [`Caller::confirmed`].
    pub fn revocation(&self) -> Option<&Revocation> {
        self.proofs.login.as_ref()?.out.as_ref().ok()?.revocation.as_ref()
    }

    pub fn connected(&self) -> Result<&Authenticated, Refused> {
        if !matches!(self.via, Via::Key | Via::Bearer) {
            return Err(Refused(Code::Unauthenticated));
        }
        let who = self.who()?;
        match who.level() {
            Level::Connected { audience, .. } if audience.as_str() == self.audience.as_ref() => Ok(who),
            _ => Err(Refused(Code::Forbidden)),
        }
    }

    /// Whoever has an API key. Not a user in person, and not the application's own program.
    pub fn api_key(&self) -> Result<&Authenticated, Refused> {
        if self.via != Via::Bearer {
            return Err(Refused(Code::Unauthenticated));
        }
        let who = self.who()?;
        match (who.level(), who.subject()) {
            (Level::ApiKey(_), Subject::User(_)) => Ok(who),
            _ => Err(Refused(Code::Forbidden)),
        }
    }

    /// Whoever has an API key of a tenant. No person, and not the application's own program.
    pub fn tenant_key(&self) -> Result<&Authenticated, Refused> {
        if self.via != Via::Bearer {
            return Err(Refused(Code::Unauthenticated));
        }
        let who = self.who()?;
        match (who.level(), who.subject()) {
            (Level::ApiKey(_), Subject::Tenant(_)) => Ok(who),
            _ => Err(Refused(Code::Forbidden)),
        }
    }

    /// Whoever has an API key of an owner that the application names. No person, and not the application's own program.
    pub fn owner_key(&self) -> Result<&Authenticated, Refused> {
        if self.via != Via::Bearer {
            return Err(Refused(Code::Unauthenticated));
        }
        let who = self.who()?;
        match (who.level(), who.subject()) {
            (Level::ApiKey(_), Subject::Owner(_)) => Ok(who),
            _ => Err(Refused(Code::Forbidden)),
        }
    }

    /// An API key of any kind.
    pub(crate) fn any_key(&self) -> Result<&Authenticated, Refused> {
        if self.via != Via::Bearer {
            return Err(Refused(Code::Unauthenticated));
        }
        let who = self.who()?;
        if matches!(who.level(), Level::ApiKey(_)) { Ok(who) } else { Err(Refused(Code::Forbidden)) }
    }

    /// The time of the request, for checks of the application.
    pub const fn now(&self) -> UnixTime {
        self.now
    }

    pub(crate) const fn proof(&self) -> Option<&Proof> {
        self.proof.as_ref()
    }

    /// The client address, as the limits count it: also when rows keep none (`Auth::without_addresses`).
    pub fn ip(&self) -> Option<&str> {
        self.ip.as_deref()
    }

    /// Without the middleware there is no caller. That is a mistake of the application, and nobody enters.
    pub fn of(parts: &Parts) -> Result<&Self, Refused> {
        parts.extensions.get::<Self>().ok_or(Refused(Code::Backend))
    }
}

async fn caller<A: Service>(auth: &Arc<A>, parts: &Parts, here: Result<&Here, Refused>) -> Caller {
    let p = auth.auth();
    let tenant = here.map_or(Tenant::ROOT, |h| h.tenant);
    let ip = client_ip(parts, p.proxies, p.ip_header);
    let ctx = p.ctx(tenant, ip.as_deref());
    let mut found = Caller {
        who: Err(Refused(Code::Unauthenticated)),
        view: None,
        via: Via::Nothing,
        now: p.now,
        audience: Arc::clone(&p.paths.audience),
        proof: None,
        proofs: Arc::default(),
        ip: ip.clone(),
    };
    let here = match here {
        Ok(here) => here,
        Err(e) => {
            found.who = Err(e);
            return found;
        }
    };
    let session_cookie = cookie_for(p.tenancy, cookie_name(p.secure), here);
    let page = here.name.as_deref().and_then(|n| tenant_origin(p.tenancy, p.secure, n));
    // An `Authorization` header wins: another site's page can send a cookie, but not this header.
    match single(&parts.headers, "authorization") {
        Err(e) => found.who = Err(e),
        Ok(Some(text)) => {
            if let Some(token) = text.strip_prefix("DPoP ") {
                found.via = Via::Key;
                match proof(auth.as_ref(), parts, Some(token)) {
                    Err(e) => found.who = Err(e),
                    Ok(once) => match once.first_use(p.store).await {
                        Err(e) => found.who = Err(e.into()),
                        Ok(proof) => {
                            let who = session::authenticate_key(&ctx, p.store, token, &proof).await;
                            found.who = who.map_err(Refused::from);
                            found.proof = Some(proof);
                        }
                    },
                }
            } else if let Some(token) = text.strip_prefix("Bearer ") {
                found.via = Via::Bearer;
                found.who = if let Some(keys) = p.api_keys.filter(|keys| keys.is_key(token)) {
                    let decided = api_key::authenticate(&ctx, p.store, &mut p.draws(), keys, token).await;
                    by_api_key(&p, decided, p.key_rates.person).await
                } else if let Some(keys) = p.tenant_keys.filter(|keys| keys.is_key(token)) {
                    let decided = api_key::tenant::authenticate(&ctx, p.store, &mut p.draws(), keys, token).await;
                    by_api_key(&p, decided, p.key_rates.tenant).await
                } else if let Some(keys) = p.owner_keys.filter(|keys| keys.is_key(token)) {
                    let decided = api_key::owner::authenticate(&ctx, p.store, &mut p.draws(), keys, token).await;
                    by_api_key(&p, decided, p.key_rates.owner).await
                } else {
                    let who = session::authenticate_bearer(&ctx, p.store, token, &p.paths.audience).await;
                    who.map_err(Refused::from)
                };
            }
        }
        Ok(None) => {
            if let Some(value) = cookie(&parts.headers, &session_cookie) {
                found.via = Via::Cookie;
                found.who = match same_origin_or(&parts.method, &parts.headers, &p.config.origins, page.as_deref()) {
                    Err(e) => Err(e),
                    Ok(()) => by_cookie(p.store, &ctx, value).await,
                };
                if let Some(value) = cookie(&parts.headers, view_cookie_name(p.secure)) {
                    found.who = match found.who {
                        Err(e) => Err(e),
                        Ok(own) => viewed(p.store, &ctx, &own, value).await,
                    };
                }
            }
        }
    }
    if let Ok(who) = &found.who {
        let jkt = found.proof.as_ref().map(|p| p.jkt);
        let store = Arc::clone(auth);
        let commit: Commit = Arc::new(move |writes| {
            let store = Arc::clone(&store);
            Box::pin(async move { store.auth().store.commit(writes).await })
        });
        found.proofs = Arc::new(Proofs {
            emailed: emailed(&p, &ctx, parts, who).await,
            passworded: passworded(&p, &ctx, parts, who).await,
            login: crate::external::login_of(&p, &ctx, parts, who, jkt).await,
            commit: Some(commit),
            used: tokio::sync::OnceCell::new(),
        });
    }
    if let Ok(who) = &found.who
        && let Some(view) = who.view()
    {
        found.view = Some(who.clone());
        if view.read_only && !parts.method.is_safe() {
            found.who = Err(Refused(Code::Viewing));
        }
    }
    found
}

/// The emailed proof of a request, if it has one. It is checked here; its writes wait for a route that takes it.
async fn emailed<A: Service>(
    p: &crate::Parts<'_, A>,
    ctx: &Ctx<'_>,
    parts: &Parts,
    who: &Authenticated,
) -> Option<Waiting<EmailProof>> {
    crate::email::links(p).ok()?;
    let text = match single(&parts.headers, EMAIL_PROOF) {
        Ok(text) => text?,
        Err(e) => return Some(Waiting::refused(e)),
    };
    Some(match text.rsplit_once(':') {
        Some((state, code)) => check_emailed(p.store, ctx, who, state, code).await,
        None => Waiting::refused(Refused(Code::InvalidRequest)),
    })
}

/// The password proof of a request, if it has one, with the feature `password`. It waits as an emailed proof does.
#[cfg(feature = "password")]
async fn passworded<A: Service>(
    p: &crate::Parts<'_, A>,
    ctx: &Ctx<'_>,
    parts: &Parts,
    who: &Authenticated,
) -> Option<Waiting<PasswordProof>> {
    p.passwords?;
    let text = match single(&parts.headers, PASSWORD_PROOF) {
        Ok(text) => text?,
        Err(e) => return Some(Waiting::refused(e)),
    };
    Some(match auth_chad_password::proof::check(ctx, p.store, who, text).await {
        Ok(made) => Waiting { out: Ok(made.out), writes: made.writes, used: |_| Refused(Code::Ceremony) },
        Err(e) => Waiting::refused(e.into()),
    })
}

#[cfg(not(feature = "password"))]
#[allow(clippy::unused_async)]
async fn passworded<A: Service>(
    _: &crate::Parts<'_, A>,
    _: &Ctx<'_>,
    _: &Parts,
    _: &Authenticated,
) -> Option<Waiting<PasswordProof>> {
    None
}

/// A wrong code is `wrong_code`, and its count is among the writes.
async fn check_emailed(
    store: &impl Store,
    ctx: &Ctx<'_>,
    who: &Authenticated,
    state: &str,
    code: &str,
) -> Waiting<EmailProof> {
    match auth_chad_email::confirm::check(ctx, store, who, state, code).await {
        Err(e) => Waiting::refused(e.into()),
        Ok(checked) => {
            let out = match checked.out {
                Checked::Right(proof) => Ok(proof),
                Checked::Wrong => Err(Refused(Code::WrongCode)),
            };
            Waiting { out, writes: checked.writes, used: Refused::from }
        }
    }
}

async fn by_cookie(store: &impl Store, ctx: &Ctx<'_>, value: &str) -> Result<Authenticated, Refused> {
    let decided = session::authenticate_cookie(ctx, store, value).await?;
    if !decided.writes.is_empty() {
        // Another request can renew the session at the same time. Both are authenticated.
        store.commit(decided.writes).await.ok();
    }
    if decided.out.view().is_some() { Err(Refused(Code::Unauthenticated)) } else { Ok(decided.out) }
}

/// `usual` is the limit of the kind of the key. A call over the limit writes nothing.
async fn by_api_key<A: Service>(
    p: &crate::Parts<'_, A>,
    decided: Result<Decision<Authenticated>, Error>,
    usual: Option<u32>,
) -> Result<Authenticated, Refused> {
    let decided = decided?;
    if let Level::ApiKey(id) = decided.out.level()
        && let Some(per_minute) = p.hooks.key_rate(p.store, &decided.out, usual).await
        && !p.key_calls.allow(*id, p.now, per_minute)
    {
        return Err(Refused(Code::RateLimited));
    }
    if !decided.writes.is_empty() {
        // Another request can record the use at the same time.
        p.store.commit(decided.writes).await.ok();
    }
    Ok(decided.out)
}

/// A view that ended never becomes the person's own session without a word: the next request could change something.
async fn viewed(store: &impl Store, ctx: &Ctx<'_>, own: &Authenticated, value: &str) -> Result<Authenticated, Refused> {
    match session::authenticate_cookie(ctx, store, value).await {
        Ok(d) if d.out.view().is_some_and(|v| Some(v.parent) == own.session()) => Ok(d.out),
        Ok(_) | Err(Error(Code::Unauthenticated | Code::ViewEnded)) => Err(Refused(Code::ViewEnded)),
        Err(e) => Err(e.into()),
    }
}

/// Middleware: finds the [`Caller`], once per request. It refuses nothing: the extractors do.
/// It checks the proofs of the request, but writes nothing for them: [`Confirmed`] and [`Caller::action_proof`] use them
/// up.
///
/// Use [`Auth::layer`](crate::Auth::layer), or `axum::middleware::from_fn_with_state(auth, authenticate)`.
pub async fn authenticate<A: Service>(State(auth): State<Arc<A>>, req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let dpop = parts.headers.contains_key("dpop");
    let mut wait = None;
    if parts.extensions.get::<Caller>().is_none() {
        let p = auth.auth();
        let here = crate::tenant::resolve(&p, &parts).await;
        if let Ok(here) = &here {
            parts.extensions.insert(here.clone());
        }
        let found = caller(&auth, &parts, here.as_ref().map_err(|e| *e)).await;
        if found.who == Err(Refused(Code::RateLimited)) {
            wait = Some(crate::rate::wait(p.now));
        }
        let who = found.who.as_ref().ok();
        if let Some(member) = match who {
            Some(who) => crate::tenant::membership(&p, who).await,
            None => None,
        } {
            parts.extensions.insert(member);
        }
        let tenant = here.as_ref().map_or(Tenant::ROOT, |h| h.tenant);
        if let Some(placed) = crate::place::placed(&p, tenant, who).await {
            parts.extensions.insert(placed);
        }
        parts.extensions.insert(found);
    }
    let mut res = next.run(Request::from_parts(parts, body)).await;
    if dpop {
        add_nonce(auth.as_ref(), &mut res);
    }
    if let Some(seconds) = wait.filter(|_| res.status() == StatusCode::TOO_MANY_REQUESTS) {
        res.headers_mut().entry(header::RETRY_AFTER).or_insert(HeaderValue::from(seconds));
    }
    res
}

pub(crate) fn add_nonce<A: Service>(auth: &A, res: &mut Response) {
    let p = auth.auth();
    if let Ok(nonce) = auth_chad_dpop::nonce(p.keys, p.now)
        && let Ok(value) = HeaderValue::from_str(&nonce)
    {
        res.headers_mut().insert("dpop-nonce", value);
    }
}

/// A user or device of the application itself, by cookie or by `DPoP`. It can be someone who views as the user: see
/// `Authenticated::view`. For what only the user may do, take [`InPerson`]. `Option<FirstParty>` also admits visitors.
#[derive(Clone, Debug)]
pub struct FirstParty(pub Authenticated);

impl FirstParty {
    pub const fn user(&self) -> Result<UserId, auth_chad_core::Error> {
        self.0.user()
    }
}

impl<S: Sync> FromRequestParts<S> for FirstParty {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, Refused>> + Send {
        std::future::ready(Caller::of(parts).and_then(|c| c.first_party().cloned().map(Self)))
    }
}

/// A user of the application whose session passed a second factor (spec 23,
/// [`Authenticated::second_factor`](auth_chad_core::Authenticated::second_factor)): a passkey opened it, a password with
/// a TOTP code opened it, or a passkey was used in it since. A session of a password alone, of an email link or of another
/// provider, without a passkey use, is `second_factor_required` (`403`). An application takes it for its admin routes,
/// for example while [`auth_chad_core::Totp::required`] is on.
#[derive(Clone, Debug)]
pub struct SecondFactor(pub Authenticated);

impl<S: Sync> FromRequestParts<S> for SecondFactor {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, Refused>> + Send {
        let found = Caller::of(parts)
            .and_then(|c| c.first_party().cloned())
            .and_then(|who| if who.second_factor() { Ok(Self(who)) } else { Err(Refused(Code::SecondFactor)) });
        std::future::ready(found)
    }
}

impl<S: Sync> OptionalFromRequestParts<S> for FirstParty {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Option<Self>, Refused>> + Send {
        std::future::ready(match Caller::of(parts).and_then(|c| c.first_party().cloned()) {
            Ok(who) => Ok(Some(Self(who))),
            Err(Refused(Code::Unauthenticated)) => Ok(None),
            Err(e) => Err(e),
        })
    }
}

impl<S: Sync> FromRequestParts<S> for Caller {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, Refused>> + Send {
        std::future::ready(Self::of(parts).cloned())
    }
}

/// The user in person: not a machine, and not someone who views as the user.
#[derive(Clone, Debug)]
pub struct InPerson(pub Authenticated);

impl InPerson {
    pub const fn user(&self) -> Result<UserId, auth_chad_core::Error> {
        self.0.user()
    }
}

impl<S: Sync> FromRequestParts<S> for InPerson {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, Refused>> + Send {
        std::future::ready(Caller::of(parts).and_then(|c| c.in_person().cloned().map(Self)))
    }
}

/// A user whose passkey was used in the last `SECS` seconds. Otherwise the answer is `step_up_required`.
#[derive(Clone, Debug)]
pub struct FreshLogin<const SECS: u64>(pub Fresh<SECS>);

impl<S: Sync, const SECS: u64> FromRequestParts<S> for FreshLogin<SECS> {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, Refused>> + Send {
        std::future::ready(Caller::of(parts).and_then(Caller::fresh::<SECS>).map(Self))
    }
}

/// An action that a proof without a passkey can confirm, for [`Confirmed`]. `NAME` has 1 to 64 lower-case letters, digits and `_`.
pub trait Action: Send + Sync + 'static {
    const NAME: &'static str;
}

/// How a person confirmed an action.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Confirmation<const SECS: u64> {
    Passkey(Fresh<SECS>),
    /// A person without a passkey typed the code of a mail for this action. Single use.
    Email(EmailProof),
    /// A person without a passkey and without an address logged in again at a linked provider for this action. Single use.
    Provider(ProviderProof),
    /// A person without a passkey typed the password of the account for this action (`confirm/password`). Single use.
    Password(PasswordProof),
}

impl<const SECS: u64> Confirmation<SECS> {
    pub const fn user(&self) -> UserId {
        match self {
            Self::Passkey(fresh) => fresh.user(),
            Self::Email(proof) => proof.user(),
            Self::Provider(proof) => proof.user(),
            Self::Password(proof) => proof.user(),
        }
    }
}

/// A passkey use in the last `SECS` seconds, or, for a person without a passkey, an emailed proof of the action `A` in the
/// header `email-proof`, a password proof in the header `password-proof` (feature `password`), or a new login at a provider
/// that signs in, in the header `external-proof`. Otherwise the answer is `step_up_required`. It is weaker than
/// [`FreshLogin`]: name it only for an action that the mailbox, the password and the provider may confirm.
///
/// The middleware checks the proof, and this extractor uses it up: it commits the single-use mark before the handler runs.
/// So a request to a path without a route uses up no proof. The account can get its first passkey between the check and
/// the handler's commit. If they must not decide the action then, read the passkeys again and require the user's version
/// in that commit, as `auth_chad_account::delete_confirmed` does.
#[derive(Clone, Debug)]
pub struct Confirmed<A, const SECS: u64 = 900>(pub Confirmation<SECS>, PhantomData<fn() -> A>);

impl<S: Sync, A: Action, const SECS: u64> FromRequestParts<S> for Confirmed<A, SECS> {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, Refused>> + Send {
        let caller = Caller::of(parts).cloned();
        async move { Ok(Self(caller?.confirmed::<SECS>(A::NAME).await?, PhantomData)) }
    }
}

/// A connected app, for the audience of this API. Check its scopes.
#[derive(Clone, Debug)]
pub struct ConnectedApp(pub Authenticated);

impl<S: Sync> FromRequestParts<S> for ConnectedApp {
    type Rejection = RefusedApp;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, RefusedApp>> + Send {
        std::future::ready(match Caller::of(parts) {
            Err(refused) => Err(RefusedApp { refused, audience: "".into() }),
            Ok(c) => match c.connected() {
                Ok(who) => Ok(Self(who.clone())),
                Err(refused) => Err(RefusedApp { refused, audience: Arc::clone(&c.audience) }),
            },
        })
    }
}

/// A request with an API key. Check its scopes. It is for whoever has the key, so let it do as little as possible.
#[derive(Clone, Debug)]
pub struct ApiKey(pub Authenticated);

impl ApiKey {
    /// The user that made the key.
    pub const fn user(&self) -> Result<UserId, Error> {
        match self.0.subject() {
            Subject::User(user) => Ok(user),
            Subject::Machine(_) | Subject::Tenant(_) | Subject::Owner(_) => Err(Error(Code::Forbidden)),
        }
    }
}

impl<S: Sync> FromRequestParts<S> for ApiKey {
    type Rejection = RefusedApp;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, RefusedApp>> + Send {
        let found = Caller::of(parts).and_then(|c| c.api_key().cloned().map(Self));
        std::future::ready(found.map_err(|refused| RefusedApp { refused, audience: "".into() }))
    }
}

/// A request with an API key of a tenant (spec 13). Check its scopes. No person is behind it, so nothing that needs a user works
/// with it, and [`ApiKey`] refuses it. On a path or a host of another tenant it is `unauthenticated`.
#[derive(Clone, Debug)]
pub struct TenantKey(pub Authenticated);

impl TenantKey {
    /// The tenant that owns the key: the key names it, also when the request does not.
    pub const fn tenant(&self) -> Tenant {
        self.0.tenant()
    }
}

impl<S: Sync> FromRequestParts<S> for TenantKey {
    type Rejection = RefusedApp;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, RefusedApp>> + Send {
        let found = Caller::of(parts).and_then(|c| c.tenant_key().cloned().map(Self));
        std::future::ready(found.map_err(|refused| RefusedApp { refused, audience: "".into() }))
    }
}

/// A request with an API key of an owner that the application names (spec 13), such as one of its accounts. Check its scopes,
/// and your own rules for the owner and for [`OwnerKey::created_by`]: the library knows neither. No person is behind it, so
/// nothing that needs a user works with it. On a path or a host of a tenant it is `unauthenticated`.
#[derive(Clone, Debug)]
pub struct OwnerKey(Authenticated, OwnerId, KeyId, KeyNote);

impl OwnerKey {
    fn of(who: &Authenticated) -> Result<Self, Refused> {
        match (who.subject(), who.level(), who.key_note()) {
            (Subject::Owner(owner), Level::ApiKey(id), Some(note)) => Ok(Self(who.clone(), owner, *id, note.clone())),
            _ => Err(Refused(Code::Forbidden)),
        }
    }

    pub const fn who(&self) -> &Authenticated {
        &self.0
    }

    /// Your own ID of the account.
    pub const fn owner(&self) -> OwnerId {
        self.1
    }

    /// The ID of the key. A rotation keeps it.
    pub const fn id(&self) -> KeyId {
        self.2
    }

    /// The label of its prefix, for example `live` or `test`.
    pub fn label(&self) -> &str {
        &self.3.label
    }

    /// Who made the key. `None`: the application itself.
    pub const fn created_by(&self) -> Option<UserId> {
        self.3.created_by
    }

    pub fn has_scope(&self, scope: &str) -> bool {
        self.0.has_scope(scope)
    }
}

impl<S: Sync> FromRequestParts<S> for OwnerKey {
    type Rejection = RefusedApp;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, RefusedApp>> + Send {
        let found = Caller::of(parts).and_then(|c| c.owner_key().and_then(Self::of));
        std::future::ready(found.map_err(|refused| RefusedApp { refused, audience: "".into() }))
    }
}

/// An unauthenticated call: from an allowed page, and within the limit.
pub(crate) struct Public(pub Option<String>);

impl<A: Service> FromRequestParts<Arc<A>> for Public {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, state: &Arc<A>) -> impl Future<Output = Result<Self, Refused>> + Send {
        let p = state.auth();
        let ip = client_ip(parts, p.proxies, p.ip_header);
        let missing = ip.is_none() && (p.proxies > 0 || p.ip_header.is_some());
        let auth = Arc::clone(state);
        async move {
            let p = auth.auth();
            let allowed = match p.limit {
                None => true,
                Some(_) if missing => return Err(Refused(Code::ClientIpMissing)),
                Some(n) => {
                    let key = format!("ip.{}", shared::ip_bucket(ip.as_deref()));
                    shared::allow(p.store, &mut p.draws(), &key, p.now, n).await?
                }
            };
            if allowed { Ok(Self(ip)) } else { Err(Refused(Code::RateLimited)) }
        }
    }
}

/// Where a request with a login comes from: its address and its device, for the events it causes.
pub(crate) struct Seen {
    ip: Option<String>,
    device: Option<auth_chad_core::DeviceId>,
}

impl Seen {
    /// The client address, also when rows keep none: for limits.
    pub(crate) fn ip(&self) -> Option<&str> {
        self.ip.as_deref()
    }

    pub(crate) fn ctx<'a, A: Service + ?Sized>(&'a self, p: &'a crate::Parts<'_, A>, tenant: Tenant) -> Ctx<'a> {
        Ctx { device: self.device, ..p.ctx(tenant, self.ip.as_deref()) }
    }
}

impl<S: Sync> FromRequestParts<S> for Seen {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, _: &S) -> impl Future<Output = Result<Self, Refused>> + Send {
        std::future::ready(
            Caller::of(parts)
                .map(|c| Self { ip: c.ip.clone(), device: c.who.as_ref().ok().and_then(Authenticated::device) }),
        )
    }
}

/// A `DPoP` proof, if the request has one.
pub(crate) struct MaybeProof(pub Option<Proof>);

impl<A: Service> FromRequestParts<Arc<A>> for MaybeProof {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut Parts, state: &Arc<A>) -> impl Future<Output = Result<Self, Refused>> + Send {
        let checked = match single(&parts.headers, "dpop") {
            Ok(None) => Ok(None),
            Ok(Some(_)) => proof(state.as_ref(), parts, None).map(Some),
            Err(e) => Err(e),
        };
        let auth = Arc::clone(state);
        async move {
            match checked? {
                None => Ok(Self(None)),
                Some(once) => Ok(Self(Some(once.first_use(auth.auth().store).await?))),
            }
        }
    }
}
