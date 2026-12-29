use std::sync::Arc;

use auth_chad_core::encoding::{b64, unb64, unb64_array};
use auth_chad_core::{Authenticated, Code, Reader as _, SessionId, Store, Tenant, UnixTime, UserId, owner, token_hash};
use auth_chad_passkey::{self as passkey, Assertion, CreationOptions, Names, NewCredential, RequestOptions};
use auth_chad_session::{self as session, Bind, Opened};
use auth_chad_signup::{self as signup, NewInvite, Permission};
use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::e2ee::Envelope;
use crate::e2ee::{self, SignupKeys};
use crate::extract::{
    Action, Caller, Confirmation, Confirmed, FirstParty, FreshLogin, InPerson, MaybeProof, Public, Seen, add_nonce,
    authenticate, cookie_name, same_origin, view_cookie_name,
};
use crate::place::{PlaceBy, new_place};
use crate::tenant::{Here, cookie_for, signup_tenant};
use crate::{CaptchaFor, DECISIONS, Hooks, Parts, Refusal, Refused, Service, ViewMode, committed};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

const SCRIPT: &str = include_str!("../js/auth-chad.js");
/// ML-DSA-65 for the recovery key in `SCRIPT`, from `@noble/post-quantum` (see its header).
const MLDSA65: &str = include_str!("../js/mldsa65.js");
/// The longest age of a login for sensitive endpoints, in seconds.
pub(crate) const SENSITIVE: u64 = 900;

pub(crate) fn router<A: Service, T>(auth: Arc<A>) -> Router<T> {
    let routes = Router::new()
        .route("/auth-chad.js", get(script))
        .route("/mldsa65.js", get(mldsa65))
        .route("/signup/start", post(signup_start::<A>))
        .route("/signup/finish", post(signup_finish::<A>))
        .route("/login/start", post(login_start::<A>))
        .route("/login/finish", post(login_finish::<A>))
        .route("/session", get(me::<A>).post(renew::<A>).delete(logout::<A>))
        .route("/step-up/start", post(step_up_start::<A>))
        .route("/step-up/finish", post(step_up_finish::<A>))
        .route("/sessions", get(sessions::<A>).delete(logout_everywhere::<A>))
        .route("/sessions/{id}", delete(end_session::<A>))
        .route("/passkeys", get(passkeys::<A>).post(add_finish::<A>))
        .route("/passkeys/start", post(add_start::<A>))
        .route("/passkeys/{id}", delete(remove::<A>))
        .route("/invites", get(invites::<A>).post(invite::<A>))
        .route("/invites/{id}", get(check_invite::<A>).delete(cancel_invite::<A>))
        .route("/view", post(view::<A>).delete(end_view::<A>))
        .route("/events", get(events::<A>));
    let mount = auth.auth().paths.mount.clone();
    #[cfg(feature = "password")]
    let routes = {
        let p = auth.auth();
        if crate::password::mounted(&p) { crate::password::routes(&p, routes) } else { routes }
    };
    Router::new()
        .nest(&mount, account_routes(routes))
        // Only for a route: a request to an unknown path, such as the routes of a feature that is off, uses up no proof.
        .route_layer(axum::middleware::from_fn_with_state(Arc::clone(&auth), authenticate::<A>))
        .layer(axum::middleware::from_fn_with_state(Arc::clone(&auth), nonce::<A>))
        .layer(axum::middleware::from_fn_with_state(Arc::clone(&auth), web_cors::<A>))
        .with_state(auth)
}

/// CORS for the pages of [`Auth::with_web_origins`](crate::Auth::with_web_origins). Other origins get no CORS headers.
async fn web_cors<A: Service>(
    State(auth): St<A>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let p = auth.auth();
    let origin = req.headers().get(header::ORIGIN).cloned();
    let allowed = origin.filter(|o| p.web_origins.iter().any(|w| o.as_bytes() == w.as_bytes()));
    let Some(origin) = allowed else { return next.run(req).await };
    let mut res = if req.method() == axum::http::Method::OPTIONS {
        axum::http::StatusCode::NO_CONTENT.into_response()
    } else {
        next.run(req).await
    };
    let headers = res.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    headers.append(header::VARY, HeaderValue::from_static("origin"));
    headers.insert(header::ACCESS_CONTROL_ALLOW_METHODS, HeaderValue::from_static("GET, POST, PUT, PATCH, DELETE"));
    let names = [
        ("authorization, content-type, dpop, if-match", true),
        ("email-proof", crate::email::links(&p).is_ok()),
        ("password-proof", p.config.passwords().is_some()),
        ("external-proof", !p.external.is_empty()),
    ];
    for (name, _) in names.into_iter().filter(|(_, on)| *on) {
        headers.append(header::ACCESS_CONTROL_ALLOW_HEADERS, HeaderValue::from_static(name));
    }
    headers.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("dpop-nonce, www-authenticate, retry-after"),
    );
    headers.insert(header::ACCESS_CONTROL_MAX_AGE, HeaderValue::from_static("600"));
    res
}

fn account_routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    let router = crate::recover::routes(crate::oauth::account_routes(router));
    crate::account::routes(crate::email::routes(crate::tenant::routes(crate::external::routes(
        crate::api_key::routes(crate::tenant_key::routes(crate::owner_key::routes(crate::key_change::routes(router)))),
    ))))
}

pub(crate) async fn nonce<A: Service>(
    State(auth): St<A>,
    req: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut res = next.run(req).await;
    add_nonce(auth.as_ref(), &mut res);
    res.headers_mut().entry(header::CACHE_CONTROL).or_insert(HeaderValue::from_static("no-store"));
    res
}

async fn script() -> impl IntoResponse {
    let headers = [(header::CONTENT_TYPE, "text/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")];
    (headers, SCRIPT)
}

async fn mldsa65() -> impl IntoResponse {
    let headers = [(header::CONTENT_TYPE, "text/javascript; charset=utf-8"), (header::CACHE_CONTROL, "no-cache")];
    (headers, MLDSA65)
}

/// A page's request. A request without a proof gets a cookie, so it must come from an allowed page.
pub(crate) fn page<A: Service>(p: &Parts<'_, A>, headers: &HeaderMap, proof: &MaybeProof) -> Result<Bind> {
    match &proof.0 {
        Some(proof) => Ok(Bind::key(proof, !headers.contains_key(header::ORIGIN))?),
        None if p.config.policy.key_bound => Err(Refused(Code::DpopProof)),
        None => same_origin(&Method::POST, headers, &p.config.origins).map(|()| Bind::Cookie),
    }
}

#[derive(Serialize)]
pub(crate) struct SessionBody {
    pub(crate) user: UserId,
    pub(crate) session: SessionId,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) access_token: Option<String>,
    pub(crate) expires_in: u64,
    /// With end-to-end encryption: the identity key, sealed for the passkey that was used.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) envelope: Option<Envelope>,
    /// After a sign-in by email link that should link a login at another provider: `linked`, or the code of the refusal.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) link: Option<&'static str>,
    /// After a sign-in with a password, for a client with a key: the device token that it sends with its next sign-ins.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) device_token: Option<String>,
}

fn set_cookie(secure: bool, value: &str, max_age: u64) -> Option<HeaderValue> {
    named_cookie(cookie_name(secure), secure, value, max_age, "Strict")
}

pub(crate) fn named_cookie(
    name: &str,
    secure: bool,
    value: &str,
    max_age: u64,
    same_site: &str,
) -> Option<HeaderValue> {
    let flag = if secure { "; Secure" } else { "" };
    let text = format!("{name}={value}; Path=/; HttpOnly; SameSite={same_site}; Max-Age={max_age}{flag}");
    HeaderValue::from_str(&text).ok()
}

pub(crate) fn opened<A: Service>(
    p: &Parts<'_, A>,
    user: UserId,
    opened: Opened,
    bind: Bind,
    envelope: Option<Envelope>,
) -> Response {
    opened_with(p, user, opened, bind, envelope, None)
}

pub(crate) fn opened_with<A: Service>(
    p: &Parts<'_, A>,
    user: UserId,
    opened: Opened,
    bind: Bind,
    envelope: Option<Envelope>,
    link: Option<&'static str>,
) -> Response {
    respond(p, user, opened, bind, envelope, link, None)
}

/// [`opened`] after a sign-in with a password: with the device token in a cookie of the auth path for a page, else in the
/// body.
#[cfg(feature = "password")]
pub(crate) fn opened_device<A: Service>(
    p: &Parts<'_, A>,
    user: UserId,
    opened: Opened,
    bind: Bind,
    device: &str,
) -> Response {
    respond(p, user, opened, bind, None, None, Some(device))
}

fn respond<A: Service>(
    p: &Parts<'_, A>,
    user: UserId,
    opened: Opened,
    bind: Bind,
    envelope: Option<Envelope>,
    link: Option<&'static str>,
    device: Option<&str>,
) -> Response {
    let cookie = match bind {
        Bind::Cookie => set_cookie(p.secure, &opened.token, opened.expires_in),
        Bind::Key { .. } => None,
    };
    let by_cookie = cookie.is_some();
    let body = SessionBody {
        user,
        session: opened.session,
        access_token: cookie.is_none().then_some(opened.token),
        expires_in: opened.expires_in,
        envelope,
        link,
        device_token: device.filter(|_| !by_cookie).map(Into::into),
    };
    let mut res = Json(body).into_response();
    #[cfg(feature = "password")]
    if let Some(value) = device.filter(|_| by_cookie).and_then(|d| crate::password::device_cookie(p, d)) {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    if let Some(value) = cookie {
        res.headers_mut().append(header::SET_COOKIE, value);
        // A new login is nobody's view.
        if let Some(value) = named_cookie(view_cookie_name(p.secure), p.secure, "", 0, "Strict") {
            res.headers_mut().append(header::SET_COOKIE, value);
        }
        // Nor does it link a provider login of somebody else. With a passkey, the person who proved the mailbox can still
        // link it with `external/link` after a step-up.
        let waits = link == Some(Code::StepUp.as_str());
        if let Some(value) = crate::external::clear_waiting(p).filter(|_| !waits) {
            res.headers_mut().append(header::SET_COOKIE, value);
        }
    }
    res
}

#[derive(Deserialize)]
struct SignupStart {
    #[serde(default)]
    invite: Option<String>,
    #[serde(default)]
    identifier: Option<String>,
    display_name: String,
    /// A login at another provider gives the permission.
    #[serde(default)]
    external: bool,
    /// The name of the tenant whose invite this is. The new user becomes its member.
    #[serde(default)]
    tenant: Option<String>,
    /// For [`Hooks::captcha`].
    #[serde(default)]
    captcha: Option<String>,
}

async fn signup_start<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    headers: HeaderMap,
    Json(body): Json<SignupStart>,
) -> Result<Json<SignupOptions>> {
    let p = auth.auth();
    p.captcha(CaptchaFor::Signup, body.captcha.as_deref(), ip.as_deref(), &headers).await?;
    // Creating the user uses the identity up: it can belong to one user only.
    let who = if body.external { Some(crate::external::checked(&p, &headers, &["signup"])?.0) } else { None };
    let permission = match (&who, body.invite.as_deref()) {
        (Some(_), Some(_)) => return Err(Refused(Code::InvalidRequest)),
        (Some(w), None) => Permission::External { issuer: w.issuer(), subject: w.subject(), email: w.verified_email() },
        (None, Some(token)) => Permission::Invite(token),
        (None, None) => Permission::Open,
    };
    let user_name = body.identifier.as_deref().unwrap_or(&body.display_name);
    let names = Names { user_name, display_name: &body.display_name };
    let ctx = p.ctx(signup_tenant(&p, body.tenant.as_deref()).await?, ip.as_deref());
    if p.email.is_some()
        && body.identifier.is_some()
        && signup::identifier(&ctx, p.store, permission, None).await?.is_none()
    {
        return Err(Refused(Code::InvalidRequest));
    }
    let named = signup::identifier(&ctx, p.store, permission, body.identifier.as_deref()).await?;
    if !p.hooks.valid_names(named.as_deref(), &body.display_name) {
        return Err(Refused(Code::InvalidRequest));
    }
    let identifier = body.identifier.as_deref();
    let options = signup::start(&ctx, p.store, &mut p.draws(), permission, identifier, names).await?;
    let recovery_key = p.config.policy.recovery_key_required;
    Ok(Json(SignupOptions { options, recovery_key, namespace: p.config.namespace.as_ref().into() }))
}

/// The options of a new passkey, and whether the signup must carry a recovery key.
#[derive(Serialize)]
struct SignupOptions {
    #[serde(flatten)]
    options: CreationOptions,
    /// The policy needs a recovery key: send its verifier with the signup, and show the key once.
    recovery_key: bool,
    /// The namespace that the recovery key's signer is derived with.
    namespace: String,
}

#[derive(Deserialize)]
pub(crate) struct Finish<T> {
    pub(crate) ceremony: String,
    pub(crate) credential: T,
}

#[derive(Deserialize)]
struct SignupFinish {
    ceremony: String,
    credential: NewCredential,
    #[serde(default)]
    tenant: Option<String>,
    /// With end-to-end encryption.
    #[serde(default)]
    e2ee: Option<SignupKeys>,
    /// The public key of the recovery key's signer, without end-to-end encryption.
    #[serde(default, with = "auth_chad_core::encoding::serde_b64::option_array")]
    recovery_verifier: Option<[u8; 32]>,
    /// The ML-DSA-65 public key of the composite verifier, with `recovery_verifier`.
    #[serde(default)]
    recovery_verifier_mldsa: Option<String>,
    /// The application's own data, for [`Hooks::commit_signup`].
    #[serde(default)]
    app: serde_json::Value,
}

async fn signup_finish<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(body): Json<SignupFinish>,
) -> core::result::Result<Response, Refusal> {
    let p = auth.auth();
    e2ee::expect(p.e2ee, body.e2ee.as_ref())?;
    let bind = page(&p, &headers, &proof)?;
    let tenant = signup_tenant(&p, body.tenant.as_deref()).await?;
    let ctx = p.ctx(tenant, ip.as_deref());
    let root = p.ctx(Tenant::ROOT, ip.as_deref());
    let mut draws = p.draws();
    let verifier = match (&body.e2ee, body.recovery_verifier) {
        (Some(keys), None) if body.recovery_verifier_mldsa.is_none() => keys.recovery_verifier(),
        (None, Some(ed25519)) => Some((ed25519, body.recovery_verifier_mldsa.as_deref())),
        (None, None) if body.recovery_verifier_mldsa.is_none() => None,
        _ => return Err(Code::InvalidRequest.into()),
    };
    let verifier = verifier.map(|(ed25519, mldsa)| crate::recover::verifier(ed25519, mldsa)).transpose()?;
    let made = signup::finish(&ctx, p.store, &mut draws, &body.ceremony, &body.credential, verifier.as_ref()).await?;
    let session = session::open(&root, p.store, &mut draws, &made.out.proved, bind).await?;
    let mut writes = made.writes;
    writes.extend(session.writes);
    writes.extend(new_place(&p, &root, PlaceBy::User, made.out.user.id.0).await?);
    if let Some(keys) = &body.e2ee {
        writes.extend(e2ee::signup(&root, made.out.user.id, &body.credential.id, keys)?);
    }
    p.hooks.commit_signup(p.store, &made.out, &body.app, writes).await?;
    Ok(opened(&p, made.out.user.id, session.out, bind, None))
}

async fn login_start<A: Service>(State(auth): St<A>, Public(ip): Public) -> Result<Json<RequestOptions>> {
    let p = auth.auth();
    Ok(Json(passkey::login_start(&p.ctx(Tenant::ROOT, ip.as_deref()), &mut p.draws())?))
}

async fn login_finish<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(body): Json<Finish<Assertion>>,
) -> Result<Response> {
    let p = auth.auth();
    let bind = page(&p, &headers, &proof)?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let mut draws = p.draws();
    let proved = passkey::login_finish(&ctx, p.store, &mut draws, &body.ceremony, &body.credential).await?;
    let session = session::open(&ctx, p.store, &mut draws, &proved.out, bind).await?.and(proved.writes);
    let user = proved.out.user();
    let envelope = if p.e2ee { e2ee::of_passkey(p.store, user, &body.credential.id).await? } else { None };
    p.store.commit(session.writes).await?;
    Ok(opened(&p, user, session.out, bind, envelope))
}

#[derive(Serialize)]
struct Me {
    user: UserId,
    tenant: Tenant,
    session: Option<SessionId>,
    proved_at: Option<UnixTime>,
    /// How the person opened this session. `null` for a device and a view.
    method: Option<auth_chad_core::Method>,
    /// Someone views as this user. Show it on every page.
    #[serde(skip_serializing_if = "Option::is_none")]
    view: Option<ViewBody>,
    /// A password session of an account without TOTP, while TOTP is required (spec 23).
    #[serde(skip_serializing_if = "core::ops::Not::not")]
    totp_missing: bool,
}

#[derive(Serialize)]
struct ViewBody {
    by: UserId,
    read_only: bool,
}

async fn me<A: Service>(who: FirstParty, State(_): St<A>) -> Result<Json<Me>> {
    let w = &who.0;
    let view = w.view().map(|v| ViewBody { by: v.by, read_only: v.read_only });
    Ok(Json(Me {
        user: w.user()?,
        tenant: w.tenant(),
        session: w.session(),
        proved_at: w.proved_at(),
        method: w.method(),
        view,
        totp_missing: w.totp_missing(),
    }))
}

/// A key-bound token renews in its own tenant, at any path: the proof of its key is the condition.
async fn renew<A: Service>(State(auth): St<A>, req: axum::extract::Request) -> Result<Json<SessionBody>> {
    let (parts, _) = req.into_parts();
    let authorization = crate::extract::single(&parts.headers, "authorization")?;
    let token = authorization.and_then(|a| a.strip_prefix("DPoP ")).ok_or(Code::Unauthenticated)?;
    let caller = Caller::of(&parts)?;
    let Some(proof) = caller.proof() else {
        return Err(caller.who().err().unwrap_or(Refused(Code::DpopProof)));
    };
    let p = auth.auth();
    let found =
        p.store.get::<auth_chad_core::rows::Token>(&[auth_chad_core::row::Field::store(token_hash(token))]).await?;
    let ctx = p.ctx(found.map_or(Tenant::ROOT, |t| t.row.tenant), None);
    let next = session::renew(&ctx, p.store, &mut p.draws(), token, proof).await?;
    p.store.commit(next.writes).await?;
    let opened = next.out;
    let user = session::authenticate_key(&ctx, p.store, &opened.token, proof).await?.user()?;
    Ok(Json(SessionBody {
        user,
        session: opened.session,
        access_token: Some(opened.token),
        expires_in: opened.expires_in,
        envelope: None,
        link: None,
        device_token: None,
    }))
}

pub(crate) fn forget<A: Service>(p: &Parts<'_, A>, here: &Here) -> Response {
    let mut res = forget_view(p);
    let name = cookie_for(p.tenancy, cookie_name(p.secure), here);
    if let Some(value) = named_cookie(&name, p.secure, "", 0, "Strict") {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    crate::external::forget(p, &mut res);
    res
}

fn forget_view<A: Service>(p: &Parts<'_, A>) -> Response {
    let mut res = axum::http::StatusCode::NO_CONTENT.into_response();
    if let Some(value) = named_cookie(view_cookie_name(p.secure), p.secure, "", 0, "Strict") {
        res.headers_mut().insert(header::SET_COOKIE, value);
    }
    res
}

#[derive(Deserialize)]
struct ViewStart {
    user: UserId,
}

async fn view<A: Service>(
    seen: Seen,
    who: InPerson,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<ViewStart>,
) -> Result<Response> {
    let p = auth.auth();
    let mode = p.hooks.may_view(&who.0, b.user).await.ok_or(Code::Forbidden)?;
    let ctx = seen.ctx(&p, who.0.tenant());
    let read_only = mode == ViewMode::ReadOnly;
    let done = session::view_as(&ctx, p.store, &mut p.draws(), fresh.0, b.user, read_only).await?;
    p.store.commit(done.writes).await?;
    let by_cookie = who.0.binding() == auth_chad_core::Binding::Cookie;
    let cookie = by_cookie
        .then(|| named_cookie(view_cookie_name(p.secure), p.secure, &done.out.token, done.out.expires_in, "Strict"))
        .flatten();
    let body = SessionBody {
        user: b.user,
        session: done.out.session,
        access_token: cookie.is_none().then_some(done.out.token),
        expires_in: done.out.expires_in,
        envelope: None,
        link: None,
        device_token: None,
    };
    let mut res = Json(body).into_response();
    if let Some(value) = cookie {
        res.headers_mut().insert(header::SET_COOKIE, value);
    }
    Ok(res)
}

/// Also works if the view is read-only or over.
async fn end_view<A: Service>(State(auth): St<A>, req: axum::extract::Request) -> Result<Response> {
    let (parts, _) = req.into_parts();
    let p = auth.auth();
    let caller = Caller::of(&parts)?;
    if let Some(who) = caller.view() {
        let ctx = auth_chad_core::Ctx { device: who.device(), ..p.ctx(who.tenant(), caller.ip()) };
        let done = session::end_view(&ctx, p.store, &mut p.draws(), who).await?;
        p.store.commit(done.writes).await?;
    } else {
        same_origin(&Method::DELETE, &parts.headers, &p.config.origins)?;
    }
    Ok(forget_view(&p))
}

async fn end<A: Service>(auth: &A, seen: &Seen, who: &Authenticated, id: SessionId) -> Result<()> {
    let p = auth.auth();
    let done = session::logout(&seen.ctx(&p, Tenant::ROOT), p.store, &mut p.draws(), who, id).await?;
    Ok(p.store.commit(done.writes).await?)
}

async fn logout<A: Service>(seen: Seen, who: InPerson, here: Here, State(auth): St<A>) -> Result<Response> {
    let id = who.0.session().ok_or(Code::Forbidden)?;
    end(auth.as_ref(), &seen, &who.0, id).await?;
    Ok(forget(&auth.auth(), &here))
}

async fn end_session<A: Service>(
    seen: Seen,
    who: InPerson,
    here: Here,
    State(auth): St<A>,
    Path(id): Path<String>,
) -> Result<Response> {
    let id = SessionId::parse(&id).ok_or(Code::NotFound)?;
    end(auth.as_ref(), &seen, &who.0, id).await?;
    if who.0.session() == Some(id) {
        return Ok(forget(&auth.auth(), &here));
    }
    Ok(axum::http::StatusCode::NO_CONTENT.into_response())
}

async fn logout_everywhere<A: Service>(seen: Seen, who: InPerson, here: Here, State(auth): St<A>) -> Result<Response> {
    let p = auth.auth();
    let ctx = seen.ctx(&p, Tenant::ROOT);
    for _ in 0..DECISIONS {
        let made = session::logout_everywhere(&ctx, p.store, &mut p.draws(), &who.0).await?;
        if committed(p.store, made).await?.is_some() {
            return Ok(forget(&p, &here));
        }
    }
    Err(Refused(Code::Conflict))
}

#[derive(Serialize)]
struct SessionRow {
    id: SessionId,
    tenant: Tenant,
    kind: &'static str,
    created: UnixTime,
    renewed: UnixTime,
    current: bool,
    /// Someone else views as this user.
    view: bool,
    /// How the person opened it. `null` for a view.
    method: Option<auth_chad_core::Method>,
    /// The passkey that opened it, as in the list of passkeys.
    #[serde(skip_serializing_if = "Option::is_none")]
    passkey: Option<String>,
    /// The provider that signed the person in, as in the list of identities.
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
}

fn provider_of<A: Service>(p: &Parts<'_, A>, credential: &[u8]) -> Option<String> {
    let of = |issuer: &str| auth_chad_core::external_credential(issuer, "").get(..16) == credential.get(..16);
    p.external.iter().find(|e| of(&e.issuer)).map(|e| e.id.clone())
}

async fn sessions<A: Service>(who: InPerson, State(auth): St<A>) -> Result<Json<Vec<SessionRow>>> {
    let p = auth.auth();
    let rows = session::list(p.store, who.user()?).await?;
    let row = |s: auth_chad_core::rows::Session| {
        let own = |method| s.actor.is_none() && s.method == method;
        SessionRow {
            id: s.id,
            tenant: s.tenant,
            kind: s.kind.as_str(),
            created: s.created,
            renewed: s.renewed,
            current: Some(s.id) == who.0.session(),
            view: s.actor.is_some(),
            method: s.actor.is_none().then_some(s.method),
            passkey: own(auth_chad_core::Method::Passkey).then(|| b64(&s.credential)),
            provider: own(auth_chad_core::Method::External).then(|| provider_of(&p, &s.credential)).flatten(),
        }
    };
    Ok(Json(rows.into_iter().map(|s| row(s.row)).collect()))
}

#[derive(Deserialize)]
struct ActionBody {
    action: String,
}

async fn step_up_start<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Json(body): Json<ActionBody>,
) -> Result<Json<RequestOptions>> {
    let p = auth.auth();
    Ok(Json(passkey::step_up_start(&seen.ctx(&p, Tenant::ROOT), &mut p.draws(), &who.0, &body.action)?))
}

#[derive(Deserialize)]
struct StepUpFinish {
    action: String,
    ceremony: String,
    credential: Assertion,
}

async fn step_up_finish<A: Service>(
    seen: Seen,
    who: InPerson,
    here: Here,
    State(auth): St<A>,
    Json(b): Json<StepUpFinish>,
) -> Result<Response> {
    let p = auth.auth();
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let mut draws = p.draws();
    let proved =
        passkey::step_up_finish(&ctx, p.store, &mut draws, &who.0, &b.action, &b.ceremony, &b.credential).await?;
    let up = session::step_up(&ctx, p.store, &mut draws, &who.0, &proved.out).await?.and(proved.writes);
    p.store.commit(up.writes).await?;
    let mut res = axum::http::StatusCode::NO_CONTENT.into_response();
    let name = cookie_for(p.tenancy, cookie_name(p.secure), &here);
    if let Some(next) = up.out
        && let Some(value) = named_cookie(&name, p.secure, &next.token, next.expires_in, "Strict")
    {
        res.headers_mut().insert(header::SET_COOKIE, value);
    }
    Ok(res)
}

#[derive(Serialize)]
struct PasskeyRow {
    id: String,
    created: UnixTime,
    last_used: Option<UnixTime>,
    syncs: bool,
}

async fn passkeys<A: Service>(who: InPerson, State(auth): St<A>) -> Result<Json<Vec<PasskeyRow>>> {
    let p = auth.auth();
    let rows = passkey::list(p.store, who.user()?).await?;
    let row = |r: auth_chad_core::rows::Passkey| PasskeyRow {
        id: b64(&r.id),
        created: r.created,
        last_used: r.last_used,
        syncs: r.backup_eligible,
    };
    Ok(Json(rows.into_iter().map(|r| row(r.row)).collect()))
}

#[derive(Deserialize)]
struct NamesBody {
    user_name: String,
    display_name: String,
}

struct FirstPasskey;

impl Action for FirstPasskey {
    const NAME: &'static str = signup::FIRST_PASSKEY;
}

/// With a recent passkey use. The first passkey of an account takes an emailed proof, and its answer says if it must come
/// with a recovery key, as at a signup.
async fn add_start<A: Service>(
    seen: Seen,
    confirmed: Confirmed<FirstPasskey, SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<NamesBody>,
) -> Result<Response> {
    let p = auth.auth();
    if !p.hooks.valid_names(Some(&b.user_name), &b.display_name) {
        return Err(Refused(Code::InvalidRequest));
    }
    let names = Names { user_name: &b.user_name, display_name: &b.display_name };
    let (ctx, mut draws) = (seen.ctx(&p, Tenant::ROOT), p.draws());
    let user = confirmed.0.user();
    let options = match confirmed.0 {
        Confirmation::Passkey(fresh) => {
            let options = passkey::add_start(&ctx, p.store, &mut draws, fresh, names).await?;
            return Ok(Json(options).into_response());
        }
        Confirmation::Email(proof) => signup::first_passkey_start(&ctx, p.store, &mut draws, &proof, names).await?,
        Confirmation::Provider(proof) => signup::first_passkey_start(&ctx, p.store, &mut draws, &proof, names).await?,
        Confirmation::Password(proof) => signup::first_passkey_start(&ctx, p.store, &mut draws, &proof, names).await?,
    };
    let recovery_key = signup::needs_recovery_key(&ctx, p.store, user).await?;
    let namespace = p.config.namespace.as_ref().into();
    Ok(Json(SignupOptions { options, recovery_key, namespace }).into_response())
}

#[derive(Deserialize)]
struct AddFinish {
    ceremony: String,
    credential: NewCredential,
    /// With end-to-end encryption: the identity key, sealed for the new passkey.
    #[serde(default)]
    envelope: Option<Envelope>,
    /// For the first passkey: the verifier of a recovery key, as at a signup.
    #[serde(default, with = "auth_chad_core::encoding::serde_b64::option_array")]
    recovery_verifier: Option<[u8; 32]>,
    #[serde(default)]
    recovery_verifier_mldsa: Option<String>,
}

/// Can an account be without a passkey?
fn without_passkey<A: Service>(p: &Parts<'_, A>) -> Result<()> {
    let others = !p.config.provider_sign_in.is_empty() || p.config.passwords().is_some();
    if others || crate::email::links(p).is_ok() { Ok(()) } else { Err(Refused(Code::NotFound)) }
}

/// The first passkey of an account: the ceremony carries the permission of the proof. The answer is a new session, as after
/// a signup.
async fn add_first<A: Service>(
    p: &Parts<'_, A>,
    seen: &Seen,
    who: &Authenticated,
    b: &AddFinish,
) -> core::result::Result<Response, Refusal> {
    without_passkey(p)?;
    let mldsa = b.recovery_verifier_mldsa.as_deref();
    let verifier = b.recovery_verifier.map(|ed25519| crate::recover::verifier(ed25519, mldsa)).transpose()?;
    let user = who.in_person()?;
    let notify = notice_address(p, user).await?;
    let (ctx, mut draws) = (seen.ctx(p, Tenant::ROOT), p.draws());
    let (verifier, notify) = (verifier.as_ref(), notify.as_deref());
    let done =
        signup::first_passkey_finish(&ctx, p.store, &mut draws, who, &b.ceremony, &b.credential, verifier, notify)
            .await?;
    let revoked = owner::revoked_devices(&done.writes)?;
    p.hooks.commit_first_passkey(p.store, user, &revoked, done.writes).await?;
    Ok(opened(p, user, done.out.session, done.out.bind, None))
}

async fn add_finish<A: Service>(
    seen: Seen,
    who: InPerson,
    fresh: core::result::Result<FreshLogin<SENSITIVE>, Refused>,
    State(auth): St<A>,
    Json(b): Json<AddFinish>,
) -> core::result::Result<Response, Refusal> {
    let p = auth.auth();
    e2ee::expect(p.e2ee, b.envelope.as_ref())?;
    let fresh = match fresh {
        Ok(fresh) => fresh,
        // Only an account without a passkey comes here with a ceremony that works.
        Err(Refused(Code::StepUp)) if who.0.proved_at().is_none() && without_passkey(&p).is_ok() => {
            return add_first(&p, &seen, &who.0, &b).await;
        }
        Err(e) => return Err(e.into()),
    };
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let user = fresh.0.user();
    let notify = notice_address(&p, user).await?;
    let mut draws = p.draws();
    let mut done =
        passkey::add_finish(&ctx, p.store, &mut draws, fresh.0, &b.ceremony, &b.credential, notify.as_deref()).await?;
    if let Some(envelope) = &b.envelope {
        done.writes.push(e2ee::passkey(&ctx, user, &b.credential.id, envelope)?);
    }
    p.store.commit(done.writes).await?;
    Ok(axum::http::StatusCode::CREATED.into_response())
}

async fn remove<A: Service>(
    seen: Seen,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Path(id): Path<String>,
) -> Result<axum::http::StatusCode> {
    let p = auth.auth();
    let id = unb64(&id).map_err(|_| Code::NotFound)?;
    let user = fresh.0.user();
    let notify = notice_address(&p, user).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let mut done = passkey::remove(&ctx, p.store, &mut p.draws(), fresh.0, &id, notify.as_deref()).await?;
    done.writes.extend(e2ee::detach(p.store, user, &id).await?);
    p.store.commit(done.writes).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

/// The address that gets the notices of a user, from [`Hooks::notice_address`]. With email identity, the identifier is
/// a proved address, and the hook gets it.
pub(crate) async fn notice_address<A: Service>(p: &Parts<'_, A>, user: UserId) -> Result<Option<String>> {
    let verified = match p.email {
        Some(_) => p.store.get::<auth_chad_core::rows::User>(&[auth_chad_core::row::Field::store(user)]).await?,
        None => None,
    };
    let verified = verified.and_then(|u| u.row.identifier);
    Ok(p.hooks.notice_address(p.store, user, verified.as_deref()).await)
}

async fn inviter<A: Service>(auth: &A, who: &Authenticated) -> Result<UserId> {
    let p = auth.auth();
    if p.hooks.may_invite(p.store, who, Tenant::ROOT).await { Ok(who.user()?) } else { Err(Refused(Code::Forbidden)) }
}

#[derive(Deserialize, Default)]
struct InviteBody {
    #[serde(default)]
    identifier: Option<String>,
    #[serde(default)]
    data: String,
}

async fn invite<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Json(b): Json<InviteBody>,
) -> Result<Json<NewInvite>> {
    let user = inviter(auth.as_ref(), &who.0).await?;
    let p = auth.auth();
    let data = p.hooks.invite_data(p.store, &who.0, Tenant::ROOT, &b.data).await.ok_or(Code::Forbidden)?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let made = signup::create_invite(&ctx, &mut p.draws(), Some(user), b.identifier.as_deref(), &data);
    p.store.commit(made.writes).await?;
    Ok(Json(made.out))
}

#[derive(Serialize)]
struct InviteRow {
    id: String,
    identifier: Option<String>,
    data: String,
    expires: UnixTime,
}

async fn invites<A: Service>(seen: Seen, who: InPerson, State(auth): St<A>) -> Result<Json<Vec<InviteRow>>> {
    inviter(auth.as_ref(), &who.0).await?;
    let p = auth.auth();
    let rows = signup::invites(&seen.ctx(&p, Tenant::ROOT), p.store).await?;
    let row = |i: auth_chad_core::rows::Invite| InviteRow {
        id: b64(&i.hash),
        identifier: i.identifier,
        data: i.data,
        expires: i.expires,
    };
    Ok(Json(rows.into_iter().map(row).collect()))
}

async fn check_invite<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Path(token): Path<String>,
) -> Result<axum::http::StatusCode> {
    let p = auth.auth();
    signup::invite(&p.ctx(Tenant::ROOT, ip.as_deref()), p.store, token_hash(&token)).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

async fn cancel_invite<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(id): Path<String>,
) -> Result<axum::http::StatusCode> {
    let user = inviter(auth.as_ref(), &who.0).await?;
    let p = auth.auth();
    let hash = unb64_array(&id).map_err(|_| Code::NotFound)?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let done = signup::cancel_invite(&ctx, p.store, &mut p.draws(), user, hash).await?;
    p.store.commit(done.writes).await?;
    Ok(axum::http::StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Cursor {
    #[serde(default)]
    before: Option<String>,
}

#[derive(Serialize)]
struct EventRow {
    id: String,
    time: UnixTime,
    action: String,
    target: Option<String>,
    ip: Option<String>,
    device: Option<auth_chad_core::DeviceId>,
}

async fn events<A: Service>(who: InPerson, State(auth): St<A>, Query(q): Query<Cursor>) -> Result<Json<Vec<EventRow>>> {
    use auth_chad_core::row::{Field, Row};
    use auth_chad_core::rows::Event;
    use auth_chad_core::store;
    let after = q.before.map(|b| unb64_array::<16>(&b)).transpose()?.map(Field::store);
    let query = store::Query {
        table: Event::TABLE,
        column: "user",
        value: who.user()?.store(),
        descending: true,
        after,
        limit: 100,
    };
    let rows = auth.auth().store.find::<Event>(query).await?;
    let row = |e: Event| EventRow {
        id: b64(&e.id),
        time: e.time,
        action: e.action,
        target: e.target,
        ip: e.ip,
        device: e.device,
    };
    Ok(Json(rows.into_iter().map(|e| row(e.row)).collect()))
}
