use std::borrow::Cow;
use std::fmt::Write as _;
use std::sync::Arc;

use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::member::Member as Joined;
use auth_chad_core::row::Field as _;
use auth_chad_core::rows::{MemberState, Membership, TenantRow};
use auth_chad_core::{
    Authenticated, Binding, Code, Draws as _, Reader as _, Store as _, Tenant, UnixTime, UserId, Write,
};
use auth_chad_session::{self as session, Bind};
use auth_chad_signup::{self as signup, NewInvite};
use auth_chad_tenant as tenant;
use axum::extract::{FromRequestParts, Path, Query, State};
use axum::http::request::Parts as HttpParts;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::extract::{InPerson, Public, Seen, cookie, same_origin};
use crate::place::{PlaceBy, new_place};
use crate::routes::{SessionBody, named_cookie};
use crate::{Hooks, Parts, Refused, Service};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

/// How a request names its tenant.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum Tenancy {
    /// Only the root tenant.
    #[default]
    None,
    /// `<name>.<parent>`, for example `acme.example.com` with the parent `example.com`. Each tenant has its own web
    /// origin. The hosts of the configured origins are the root tenant. A browser enters with a one-use code.
    Host { parent: Box<str> },
    /// `<prefix><name>/…` on the login origin, for example `/t/acme/`. All tenants share one web origin, and each
    /// has its own cookie.
    Path { prefix: Box<str> },
}

/// The tenant of a request: [`Tenant::ROOT`] and no name outside a tenant.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Here {
    pub tenant: Tenant,
    pub name: Option<Box<str>>,
}

impl Here {
    pub(crate) const ROOT: Self = Self { tenant: Tenant::ROOT, name: None };
}

impl<S: Sync> FromRequestParts<S> for Here {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut HttpParts, _: &S) -> impl Future<Output = Result<Self>> + Send {
        std::future::ready(parts.extensions.get::<Self>().cloned().ok_or(Refused(Code::NotFound)))
    }
}

fn host(parts: &HttpParts) -> Option<String> {
    let text = parts
        .headers
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .or_else(|| parts.uri.authority().map(axum::http::uri::Authority::as_str));
    text.map(str::to_ascii_lowercase)
}

pub(crate) fn origin_of(secure: bool, host: &str) -> String {
    format!("{}://{host}", if secure { "https" } else { "http" })
}

/// The tenant that a request names. An unknown name is `not_found`.
pub(crate) async fn resolve<A: Service>(p: &Parts<'_, A>, parts: &HttpParts) -> Result<Here> {
    let path = parts.extensions.get::<axum::extract::OriginalUri>().map_or(parts.uri.path(), |u| u.0.path());
    let found = match p.tenancy {
        Tenancy::None => None,
        Tenancy::Host { parent } => host(parts).and_then(|h| {
            let configured = p.config.origins.iter().any(|o| o.as_ref() == origin_of(p.secure, &h));
            let label = h.strip_suffix(parent.as_ref())?.strip_suffix('.')?;
            (!configured && !label.contains('.')).then(|| label.to_owned())
        }),
        Tenancy::Path { prefix } => {
            path.strip_prefix(prefix.as_ref()).and_then(|rest| rest.split('/').next()).map(str::to_owned)
        }
    };
    let Some(name) = found else { return Ok(Here::ROOT) };
    let row = tenant::by_name(p.store, &name).await?.ok_or(Refused(Code::NotFound))?;
    Ok(Here { tenant: row.id, name: Some(name.into()) })
}

/// The name of the session cookie of a request's tenant.
pub(crate) fn cookie_for(tenancy: &Tenancy, base: &'static str, here: &Here) -> Cow<'static, str> {
    match (tenancy, &here.name) {
        (Tenancy::Path { .. }, Some(name)) => Cow::Owned(format!("{base}-{name}")),
        _ => Cow::Borrowed(base),
    }
}

/// The web origin of a tenant with its own host.
pub(crate) fn tenant_origin(tenancy: &Tenancy, secure: bool, name: &str) -> Option<String> {
    match tenancy {
        Tenancy::Host { parent } => Some(origin_of(secure, &format!("{name}.{parent}"))),
        _ => None,
    }
}

/// The membership of the caller in the request's tenant, with your own columns. `C` is the type of
/// `Auth::with_members`, and `()` without it: another type is never found. Outside a tenant, or for a machine, it is
/// `not_found`.
#[derive(Clone, Debug)]
pub struct Member<C>(pub Joined<C>);

impl<S: Sync, C: Clone + Send + Sync + 'static> FromRequestParts<S> for Member<C> {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut HttpParts, _: &S) -> impl Future<Output = Result<Self>> + Send {
        std::future::ready(parts.extensions.get::<Self>().cloned().ok_or(Refused(Code::NotFound)))
    }
}

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/tenants", get(mine::<A>).post(create::<A>))
        .route("/tenants/{name}/enter", post(enter::<A>))
        .route("/tenants/{name}/accept", post(accept::<A>))
        .route("/tenants/{name}/members", get(members::<A>).post(add::<A>))
        .route("/tenants/{name}/members/{user}", patch(set_state::<A>).delete(end::<A>))
        .route("/tenants/{name}/invites", get(invites::<A>).post(invite::<A>))
        .route("/tenants/{name}/invites/{id}", axum::routing::delete(cancel_invite::<A>))
        .route("/enter/start", get(enter_start::<A>))
        .route("/enter/code", get(enter_code::<A>))
        .route("/enter/finish", get(enter_finish::<A>))
}

pub(crate) fn root(who: &InPerson) -> Result<UserId> {
    if who.0.tenant() == Tenant::ROOT { Ok(who.user()?) } else { Err(Refused(Code::Forbidden)) }
}

pub(crate) async fn named<A: Service>(p: &Parts<'_, A>, name: &str) -> Result<TenantRow> {
    tenant::by_name(p.store, name).await?.ok_or(Refused(Code::NotFound))
}

#[derive(Serialize)]
struct TenantBody {
    id: Tenant,
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    state: Option<&'static str>,
}

async fn mine<A: Service>(who: InPerson, State(auth): St<A>) -> Result<Json<Vec<TenantBody>>> {
    let user = root(&who)?;
    let rows = tenant::tenants_of(auth.auth().store, user).await?;
    Ok(Json(rows.into_iter().map(|(t, s)| TenantBody { id: t.id, name: t.name, state: Some(s.as_str()) }).collect()))
}

#[derive(Deserialize)]
struct NameBody {
    name: String,
}

async fn create<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Json(b): Json<NameBody>,
) -> Result<Json<TenantBody>> {
    let user = root(&who)?;
    let p = auth.auth();
    if !p.hooks.may_create_tenant(&who.0).await {
        return Err(Refused(Code::Forbidden));
    }
    let taken_host =
        tenant_origin(p.tenancy, p.secure, &b.name).is_some_and(|o| p.config.origins.iter().any(|c| c.as_ref() == o));
    if taken_host {
        return Err(Refused(Code::Taken));
    }
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let made = tenant::create(&ctx, p.store, &mut p.draws(), &b.name, Some(user)).await?;
    let places = new_place(&p, &ctx, PlaceBy::Tenant, made.out.id.0).await?;
    let row = made.out.clone();
    p.store.commit(made.and(places).writes).await?;
    Ok(Json(TenantBody { id: row.id, name: row.name, state: None }))
}

async fn enter<A: Service>(
    who: InPerson,
    State(auth): St<A>,
    Public(ip): Public,
    Path(name): Path<String>,
    req: axum::extract::Request,
) -> Result<Response> {
    root(&who)?;
    let p = auth.auth();
    let (parts, _) = req.into_parts();
    let headers = &parts.headers;
    let t = named(&p, &name).await?;
    let bind = match crate::Caller::of(&parts)?.proof() {
        Some(proof) if who.0.binding() == Binding::Key(proof.jkt) => {
            Bind::key(proof, !headers.contains_key(header::ORIGIN))?
        }
        Some(_) => return Err(Refused(Code::Forbidden)),
        None if matches!(p.tenancy, Tenancy::Path { .. }) => {
            same_origin(&axum::http::Method::POST, headers, &p.config.origins)?;
            Bind::Cookie
        }
        None => return Err(Refused(Code::InvalidRequest)),
    };
    let ctx = auth_chad_core::Ctx { device: who.0.device(), ..p.ctx(t.id, ip.as_deref()) };
    let made = session::enter(&ctx, p.store, &mut p.draws(), &who.0, bind).await?;
    p.store.commit(made.writes).await?;
    let opened = made.out;
    let user = who.user()?;
    let here = Here { tenant: t.id, name: Some(name.into()) };
    let cookie = match bind {
        Bind::Cookie => {
            let name = cookie_for(p.tenancy, crate::extract::cookie_name(p.secure), &here);
            named_cookie(&name, p.secure, &opened.token, opened.expires_in, "Strict")
        }
        Bind::Key { .. } => None,
    };
    let body = SessionBody {
        user,
        session: opened.session,
        access_token: cookie.is_none().then_some(opened.token),
        expires_in: opened.expires_in,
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

const ENTER_COOKIE: &str = "__Host-enter";
const LOCAL_ENTER_COOKIE: &str = "enter";

const fn enter_cookie(secure: bool) -> &'static str {
    if secure { ENTER_COOKIE } else { LOCAL_ENTER_COOKIE }
}

/// A path on this site, or `/`.
fn local(path: Option<&str>) -> &str {
    let safe = |p: &&str| {
        p.starts_with('/')
            && !p.starts_with("//")
            && !p.contains('\\')
            && p.len() <= 2048
            && p.bytes().all(|b| b.is_ascii_graphic())
    };
    path.filter(safe).unwrap_or("/")
}

fn percent(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~/".contains(&b) {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").ok();
        }
    }
    out
}

fn see_other(location: &str) -> Result<Response> {
    let value = HeaderValue::from_str(location).map_err(|_| Refused(Code::InvalidRequest))?;
    let mut res = StatusCode::SEE_OTHER.into_response();
    res.headers_mut().insert(header::LOCATION, value);
    res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    Ok(res)
}

#[derive(Deserialize)]
struct Return {
    #[serde(default, rename = "return")]
    to: Option<String>,
}

/// At a tenant's host: keeps a verifier in a cookie of this host, and sends the browser to the login origin.
async fn enter_start<A: Service>(State(auth): St<A>, here: Here, Query(q): Query<Return>) -> Result<Response> {
    let p = auth.auth();
    let name = here.name.as_deref().filter(|_| matches!(p.tenancy, Tenancy::Host { .. })).ok_or(Code::NotFound)?;
    let login = p.config.origins.first().ok_or(Code::Backend)?;
    let verifier = p.draws().token("verifier");
    let challenge = b64(&sha256(verifier.as_bytes()));
    let to = local(q.to.as_deref());
    let mount = &p.paths.mount;
    let mut res =
        see_other(&format!("{login}{mount}/enter/code?tenant={name}&challenge={challenge}&return={}", percent(to)))?;
    if let Some(value) = named_cookie(enter_cookie(p.secure), p.secure, &verifier, 300, "Lax") {
        res.headers_mut().insert(header::SET_COOKIE, value);
    }
    Ok(res)
}

#[derive(Deserialize)]
struct CodeQuery {
    tenant: String,
    challenge: String,
    #[serde(default, rename = "return")]
    to: Option<String>,
}

/// At the login origin: a person with a session gets a one-use code for the tenant's host. Without a session, the login
/// page comes first.
async fn enter_code<A: Service>(
    State(auth): St<A>,
    Query(q): Query<CodeQuery>,
    req: axum::extract::Request,
) -> Result<Response> {
    let p = auth.auth();
    let (parts, _) = req.into_parts();
    let caller = crate::Caller::of(&parts)?;
    let to = local(q.to.as_deref());
    let who = match caller.in_person() {
        Ok(who) if who.tenant() == Tenant::ROOT => who,
        Ok(_) => return Err(Refused(Code::Forbidden)),
        Err(Refused(Code::Unauthenticated)) => {
            let mount = &p.paths.mount;
            let back =
                format!("{mount}/enter/code?tenant={}&challenge={}&return={}", q.tenant, q.challenge, percent(to));
            return see_other(&format!("{}?return={}", p.paths.login, percent(&back)));
        }
        Err(e) => return Err(e),
    };
    let t = named(&p, &q.tenant).await?;
    let origin = tenant_origin(p.tenancy, p.secure, &t.name).ok_or(Code::NotFound)?;
    let challenge = unb64_array::<32>(&q.challenge).map_err(|_| Code::InvalidRequest)?;
    let made = session::enter_code(&p.ctx(t.id, None), p.store, &mut p.draws(), who, challenge).await?;
    p.store.commit(made.writes).await?;
    let mount = &p.paths.mount;
    see_other(&format!("{origin}{mount}/enter/finish?code={}&return={}", made.out, percent(to)))
}

#[derive(Deserialize)]
struct FinishQuery {
    code: String,
    #[serde(default, rename = "return")]
    to: Option<String>,
}

/// At the tenant's host: the code and this host's verifier open a session with a cookie of this host.
async fn enter_finish<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    here: Here,
    headers: HeaderMap,
    Query(q): Query<FinishQuery>,
) -> Result<Response> {
    let p = auth.auth();
    if here.name.is_none() || !matches!(p.tenancy, Tenancy::Host { .. }) {
        return Err(Refused(Code::NotFound));
    }
    let verifier = cookie(&headers, enter_cookie(p.secure)).ok_or(Code::InvalidGrant)?;
    let ctx = p.ctx(here.tenant, ip.as_deref());
    let made = session::enter_with_code(&ctx, p.store, &mut p.draws(), &q.code, verifier, Bind::Cookie).await?;
    p.store.commit(made.writes).await?;
    let mut res = see_other(local(q.to.as_deref()))?;
    let name = crate::extract::cookie_name(p.secure);
    if let Some(value) = named_cookie(name, p.secure, &made.out.token, made.out.expires_in, "Strict") {
        res.headers_mut().insert(header::SET_COOKIE, value);
    }
    if let Some(value) = named_cookie(enter_cookie(p.secure), p.secure, "", 0, "Lax") {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    Ok(res)
}

/// The guard of the person's own membership, read before a hook decides who may do something in the tenant: the decision can
/// depend on the membership, so a change after this read, also during the hook, stops the commit. A suspended member is
/// refused whatever the hook says, because the root session of a suspended member stays open. Without a membership, the
/// hook decides alone.
pub(crate) async fn guard<A: Service>(p: &Parts<'_, A>, tenant: Tenant, user: UserId) -> Result<Option<Write>> {
    let found = p.store.get::<Membership>(&[tenant.store(), user.store()]).await?;
    if found.as_ref().is_some_and(|m| m.row.state != MemberState::Active) {
        return Err(Refused(Code::NotFound));
    }
    Ok(found.map(|m| m.require()))
}

async fn manager<A: Service>(
    p: &Parts<'_, A>,
    who: &InPerson,
    name: &str,
) -> Result<(UserId, TenantRow, Option<Write>)> {
    let user = root(who)?;
    let t = named(p, name).await?;
    let guard = guard(p, t.id, user).await?;
    if !p.hooks.may_manage(p.store, &who.0, t.id).await {
        return Err(Refused(Code::NotFound));
    }
    Ok((user, t, guard))
}

#[derive(Serialize)]
struct MemberRow {
    user: UserId,
    state: &'static str,
}

async fn members<A: Service>(
    who: InPerson,
    State(auth): St<A>,
    Path(name): Path<String>,
) -> Result<Json<Vec<MemberRow>>> {
    let p = auth.auth();
    let (_, t, _) = manager(&p, &who, &name).await?;
    let rows = tenant::members(p.store, t.id).await?;
    Ok(Json(rows.into_iter().map(|m| MemberRow { user: m.user, state: m.state.as_str() }).collect()))
}

#[derive(Deserialize)]
struct UserBody {
    user: UserId,
}

async fn add<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(name): Path<String>,
    Json(b): Json<UserBody>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let (by, t, guard) = manager(&p, &who, &name).await?;
    let done = tenant::join(&seen.ctx(&p, t.id), p.store, &mut p.draws(), Some(by), b.user).await?;
    p.store.commit(done.and(guard).writes).await?;
    Ok(StatusCode::CREATED)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum StateBody {
    Active,
    Suspended,
}

#[derive(Deserialize)]
struct SetState {
    state: StateBody,
}

async fn set_state<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path((name, user)): Path<(String, String)>,
    Json(b): Json<SetState>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let (by, t, guard) = manager(&p, &who, &name).await?;
    let user = UserId::parse(&user).ok_or(Code::NotFound)?;
    let state = match b.state {
        StateBody::Active => MemberState::Active,
        StateBody::Suspended => MemberState::Suspended,
    };
    let done = tenant::set_state(&seen.ctx(&p, t.id), p.store, &mut p.draws(), Some(by), user, state).await?;
    p.store.commit(done.and(guard.filter(|_| user != by)).writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn end<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path((name, user)): Path<(String, String)>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let (by, t, guard) = manager(&p, &who, &name).await?;
    let user = UserId::parse(&user).ok_or(Code::NotFound)?;
    let done = tenant::end(&seen.ctx(&p, t.id), p.store, &mut p.draws(), Some(by), user).await?;
    p.store.commit(done.and(guard.filter(|_| user != by)).writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn inviter<A: Service>(
    p: &Parts<'_, A>,
    who: &InPerson,
    name: &str,
) -> Result<(UserId, TenantRow, Option<Write>)> {
    let user = root(who)?;
    let t = named(p, name).await?;
    let guard = guard(p, t.id, user).await?;
    if !p.hooks.may_invite(p.store, &who.0, t.id).await {
        return Err(Refused(Code::NotFound));
    }
    Ok((user, t, guard))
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
    Path(name): Path<String>,
    Json(b): Json<InviteBody>,
) -> Result<Json<NewInvite>> {
    let p = auth.auth();
    let (user, t, guard) = inviter(&p, &who, &name).await?;
    let data = p.hooks.invite_data(p.store, &who.0, t.id, &b.data).await.ok_or(Code::Forbidden)?;
    let ctx = seen.ctx(&p, t.id);
    let made = signup::create_invite(&ctx, &mut p.draws(), Some(user), b.identifier.as_deref(), &data);
    let made = made.and(guard);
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

async fn invites<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(name): Path<String>,
) -> Result<Json<Vec<InviteRow>>> {
    let p = auth.auth();
    let (_, t, _) = inviter(&p, &who, &name).await?;
    let rows = signup::invites(&seen.ctx(&p, t.id), p.store).await?;
    Ok(Json(
        rows.into_iter()
            .map(|i| InviteRow { id: b64(&i.hash), identifier: i.identifier, data: i.data, expires: i.expires })
            .collect(),
    ))
}

async fn cancel_invite<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path((name, id)): Path<(String, String)>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let (user, t, _) = inviter(&p, &who, &name).await?;
    let hash = unb64_array(&id).map_err(|_| Code::NotFound)?;
    let done = signup::cancel_invite(&seen.ctx(&p, t.id), p.store, &mut p.draws(), user, hash).await?;
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AcceptBody {
    invite: String,
}

async fn accept<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(name): Path<String>,
    Json(b): Json<AcceptBody>,
) -> Result<StatusCode> {
    root(&who)?;
    let p = auth.auth();
    let t = named(&p, &name).await?;
    let done = tenant::accept(&seen.ctx(&p, t.id), p.store, &mut p.draws(), &who.0, &b.invite).await?;
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The tenant of a signup, by its name.
pub(crate) async fn signup_tenant<A: Service>(p: &Parts<'_, A>, name: Option<&str>) -> Result<Tenant> {
    match name {
        None => Ok(Tenant::ROOT),
        Some(name) => Ok(named(p, name).await?.id),
    }
}

/// The membership with the application's columns, for [`Member`].
pub(crate) async fn membership<A: Service>(p: &Parts<'_, A>, who: &Authenticated) -> Option<Member<A::Member>> {
    let auth_chad_core::Subject::User(user) = who.subject() else { return None };
    if who.tenant() == Tenant::ROOT {
        return None;
    }
    let found = auth_chad_core::member::read::<A::Member>(p.store, who.tenant(), user).await.ok()??;
    (found.state == MemberState::Active).then_some(Member(found))
}
