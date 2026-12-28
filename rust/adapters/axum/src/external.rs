use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::outbox::{IDENTITY_CHANGED, queue};
use auth_chad_core::{Authenticated, Code, Ctx, Decision, Store, Tenant, UnixTime, UserId, Write};
use auth_chad_email::sign_in::SignedIn;
use auth_chad_oidc::by_email::{self, WAITS};
use auth_chad_oidc::keys::KeyCache;
use auth_chad_oidc::sign_in::{self, CONFIRM, SIGN_IN};
use auth_chad_oidc::{self as oidc, Callback, Carrier, ExternalProvider, Identity, KeySet, apple, events};
use auth_chad_session as session;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Form, Path, Query, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header, request};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::extract::{
    Action, Caller, Confirmation, Confirmed, InPerson, MaybeProof, Public, Seen, Waiting, cookie, same_origin, single,
};
use crate::place::{PlaceBy, new_place};
use crate::routes::{SENSITIVE, notice_address, opened, page};
use crate::{Hooks, Parts, Refusal, Refused, Service, Tokens};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

/// The checked identity, and the ceremony of a provider that answers with a redirect.
const COOKIE: &str = "__Host-external";
const LOCAL_COOKIE: &str = "external";
/// The same for a login that confirms an action: a person can hold the identity to link and the proof of the link at
/// once.
const PROOF_COOKIE: &str = "__Host-external-proof";
const LOCAL_PROOF_COOKIE: &str = "external-proof";
/// The ceremony of a provider that answers with a form post from its own page.
const POST_COOKIE: &str = "__Host-external-post";
const LOCAL_POST_COOKIE: &str = "external-post";
/// `cookie`, or the identity of a native app.
const PROOF: &str = "external-proof";
/// The largest callback form, ID token request and notification.
const MAX_BODY: usize = 64 * 1024;
/// Other changes to the same identity that a notification can meet.
const EVENT_TRIES: usize = 5;

/// Another provider (`OpenID` Connect). Its redirect URI is `<issuer><mount>/external/<id>/callback`. Start from
/// [`External::google`], [`External::apple`] or the default.
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct External {
    /// A word for the URL.
    pub id: String,
    /// Exactly as the provider's ID tokens write it.
    pub issuer: String,
    /// The client of the web login.
    pub client_id: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    /// The address of the provider's keys.
    pub jwks_uri: String,
    /// The provider can revoke a token (RFC 7009). Then a login that confirms an action keeps one, encrypted, and the
    /// action revokes it.
    pub revocation_endpoint: Option<String>,
    /// The provider sends `iss` in its answer (RFC 9207).
    pub sends_iss: bool,
    /// Domains whose addresses this provider is trusted to verify.
    pub authoritative_for: Vec<String>,
    /// The `hd` claim names a domain that the provider hosts (Google). Then it is trusted for that domain too.
    pub hosted_domains: bool,
    /// The scopes to ask for. `openid email` if empty.
    pub scope: String,
    /// The provider answers with a form post. Apple needs it for a name or an address.
    pub form_post: bool,
    /// The `prompt` that makes the provider ask the person which account: for a login that confirms an action, and for a
    /// sign-in with "link by email". Google: `select_account`. Apple documents no such parameter.
    pub confirm_prompt: Option<String>,
    /// The client IDs of native apps. Empty turns the native login off.
    pub native_client_ids: Vec<String>,
    /// Server-to-server notifications, at `<mount>/external/<id>/events`.
    pub events: ExternalEvents,
}

/// The notifications of a provider.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum ExternalEvents {
    #[default]
    Off,
    /// Sign in with Apple: `{"payload": "<JWT>"}`.
    Apple,
}

impl External {
    /// Google, with the ID `google` and the client ID of a web client.
    pub fn google(client_id: &str) -> Self {
        Self {
            id: "google".into(),
            issuer: "https://accounts.google.com".into(),
            client_id: client_id.into(),
            authorization_endpoint: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            token_endpoint: "https://oauth2.googleapis.com/token".into(),
            jwks_uri: "https://www.googleapis.com/oauth2/v3/certs".into(),
            revocation_endpoint: Some("https://oauth2.googleapis.com/revoke".into()),
            sends_iss: true,
            authoritative_for: vec!["gmail.com".into()],
            hosted_domains: true,
            scope: "openid email profile".into(),
            confirm_prompt: Some("select_account".into()),
            ..Self::default()
        }
    }

    /// Apple, with the ID `apple` and a Services ID. Turn [`External::events`] on when its address is registered.
    pub fn apple(services_id: &str) -> Self {
        Self {
            id: "apple".into(),
            issuer: apple::ISSUER.into(),
            client_id: services_id.into(),
            authorization_endpoint: "https://appleid.apple.com/auth/authorize".into(),
            token_endpoint: "https://appleid.apple.com/auth/token".into(),
            jwks_uri: "https://appleid.apple.com/auth/keys".into(),
            revocation_endpoint: Some("https://appleid.apple.com/auth/revoke".into()),
            authoritative_for: vec![apple::RELAY_DOMAIN.into()],
            scope: "openid email name".into(),
            form_post: true,
            ..Self::default()
        }
    }
}

/// The keys of one provider. One task fetches, and the requests wait for it.
#[derive(Debug, Default)]
pub(crate) struct KeySlot {
    cache: Mutex<KeyCache>,
    fetching: Arc<tokio::sync::Mutex<()>>,
}

impl KeySlot {
    fn cache(&self) -> std::sync::MutexGuard<'_, KeyCache> {
        self.cache.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// The longest wait for a hook that fetches keys or revokes a token.
const HOOK_LIMIT: Duration = Duration::from_secs(10);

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
    /// Sign in, if the configuration allows it for this provider.
    SignIn,
    /// Confirm the action of the body.
    Confirm,
}

impl Purpose {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Signup => "signup",
            Self::Link => oidc::LINK,
            Self::Refresh => "refresh",
            Self::SignIn => SIGN_IN,
            Self::Confirm => CONFIRM,
        }
    }
}

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    let small = || DefaultBodyLimit::max(MAX_BODY);
    router
        .route("/external", get(list::<A>))
        .route("/external/link", post(link::<A>))
        .route("/external/waiting", get(waiting::<A>))
        .route("/external/unlink", post(unlink::<A>))
        .route("/external/{id}/start", post(start::<A>))
        .route("/external/{id}/callback", get(callback::<A>).post(posted::<A>).layer(small()))
        .route("/external/{id}/nonce", post(native_start::<A>))
        .route("/external/{id}/token", post(native_token::<A>).layer(small()))
        .route("/external/{id}/events", post(notified::<A>).layer(small()))
        .route("/sign-in/external", post(finish::<A>))
}

/// Runs `f` with the provider `id`.
fn with<A: Service, T>(
    p: &Parts<'_, A>,
    id: &str,
    f: impl FnOnce(&External, ExternalProvider<'_>) -> Result<T>,
) -> Result<T> {
    let found = p.external.iter().find(|e| e.id == id).ok_or(Code::NotFound)?;
    let redirect_uri = format!("{}{}/external/{id}/callback", p.config.issuer, p.paths.mount);
    let domains: Vec<&str> = found.authoritative_for.iter().map(String::as_str).collect();
    let native: Vec<&str> = found.native_client_ids.iter().map(String::as_str).collect();
    let provider = ExternalProvider {
        issuer: &found.issuer,
        client_id: &found.client_id,
        redirect_uri: &redirect_uri,
        authorization_endpoint: &found.authorization_endpoint,
        token_endpoint: &found.token_endpoint,
        sends_iss: found.sends_iss,
        authoritative_for: &domains,
        hosted_domains: found.hosted_domains,
        scope: &found.scope,
        form_post: found.form_post,
        confirm_prompt: found.confirm_prompt.as_deref(),
        native_client_ids: &native,
    };
    f(found, provider)
}

fn cookie_name(secure: bool, purpose: &str) -> &'static str {
    match (secure, purpose == CONFIRM) {
        (true, false) => COOKIE,
        (false, false) => LOCAL_COOKIE,
        (true, true) => PROOF_COOKIE,
        (false, true) => LOCAL_PROOF_COOKIE,
    }
}

const fn post_cookie_name(secure: bool) -> &'static str {
    if secure { POST_COOKIE } else { LOCAL_POST_COOKIE }
}

/// `Lax`: the provider's redirect comes from another site.
fn set_cookie<A: Service>(p: &Parts<'_, A>, purpose: &str, value: &str, max_age: u64) -> Result<HeaderValue> {
    let flag = if p.secure { "; Secure" } else { "" };
    let name = cookie_name(p.secure, purpose);
    let text = format!("{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{flag}");
    HeaderValue::from_str(&text).map_err(|_| Refused(Code::Backend))
}

/// `None`: a browser sends no `Lax` cookie with a form post from another site. Browsers need `Secure` with it, also on this
/// computer. It holds only the ceremony of one login, which is nothing without the `state` that the provider sends back.
fn set_post_cookie<A: Service>(p: &Parts<'_, A>, value: &str, max_age: u64) -> Result<HeaderValue> {
    let name = post_cookie_name(p.secure);
    let text = format!("{name}={value}; Path=/; HttpOnly; SameSite=None; Secure; Max-Age={max_age}");
    HeaderValue::from_str(&text).map_err(|_| Refused(Code::Backend))
}

/// Takes back every login at another provider that waits in the browser: the next person there must not use it.
pub(crate) fn forget<A: Service>(p: &Parts<'_, A>, res: &mut Response) {
    if p.external.is_empty() {
        return;
    }
    let all = [set_cookie(p, "", "", 0), set_cookie(p, CONFIRM, "", 0), set_post_cookie(p, "", 0)];
    for value in all.into_iter().flatten() {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
}

/// The checked identity of the cookie, for a page.
pub(crate) fn checked<A: Service>(
    p: &Parts<'_, A>,
    headers: &HeaderMap,
    purposes: &[&str],
) -> Result<(Identity, Vec<Write>)> {
    let name = cookie_name(p.secure, purposes.first().copied().unwrap_or_default());
    let text = cookie(headers, name).ok_or(Code::Ceremony)?;
    let done = oidc::carried(&p.ctx(Tenant::ROOT, None), text, Carrier::Cookie, purposes)?;
    Ok((done.out, done.writes))
}

/// The checked identity of the cookie, or of the native app that has the key of this request.
fn taken<A: Service>(
    p: &Parts<'_, A>,
    headers: &HeaderMap,
    jkt: Option<[u8; 32]>,
    text: Option<&str>,
    purposes: &[&str],
) -> Result<(Identity, Vec<Write>)> {
    let Some(text) = text else { return checked(p, headers, purposes) };
    let carrier = Carrier::Key(jkt.ok_or(Code::DpopProof)?);
    let done = oidc::carried(&p.ctx(Tenant::ROOT, None), text, carrier, purposes)?;
    Ok((done.out, done.writes))
}

/// The login at a provider that a request has for its action. It is checked here; its writes, the single-use mark among
/// them, wait for a route that takes it.
pub(crate) async fn login_of<A: Service>(
    p: &Parts<'_, A>,
    ctx: &Ctx<'_>,
    parts: &request::Parts,
    who: &Authenticated,
    jkt: Option<[u8; 32]>,
) -> Option<Waiting<sign_in::Confirmed>> {
    if p.external.is_empty() {
        return None;
    }
    let text = match single(&parts.headers, PROOF) {
        Ok(text) => text?,
        Err(e) => return Some(Waiting::refused(e)),
    };
    Some(match check_login(p, ctx, &parts.headers, who, jkt, Some(text).filter(|t| *t != "cookie")).await {
        Ok((out, writes)) => Waiting { out: Ok(out), writes, used: Refused::from },
        Err(e) => Waiting::refused(e),
    })
}

async fn check_login<A: Service>(
    p: &Parts<'_, A>,
    ctx: &Ctx<'_>,
    headers: &HeaderMap,
    who: &Authenticated,
    jkt: Option<[u8; 32]>,
    text: Option<&str>,
) -> Result<(sign_in::Confirmed, Vec<Write>)> {
    let (identity, mut writes) = taken(p, headers, jkt, text, &[CONFIRM])?;
    let done = sign_in::confirm(ctx, p.store, who, &identity).await?;
    writes.extend(done.writes);
    Ok((done.out, writes))
}

fn slot<'a, A: Service>(p: &Parts<'a, A>, found: &External) -> Option<&'a KeySlot> {
    p.external.iter().position(|e| e.id == found.id).and_then(|i| p.external_keys.get(i))
}

/// The keys for a token of the provider. The cache decides when the hook fetches.
///
/// The fetch is a task of its own: a client that goes away must not stop it, because nobody else fetches for a minute.
/// The task holds the lock, also if the hook panics, and the limit ends a hook that never returns.
async fn keys<A: Service>(auth: &Arc<A>, found: &External, token: &str) -> Result<KeySet> {
    let p = auth.auth();
    let slot = slot(&p, found).ok_or(Code::Backend)?;
    if !slot.cache().knows(p.now, token) {
        let one = Arc::clone(&slot.fetching).lock_owned().await;
        // No await between the mark and the task.
        let must = slot.cache().must_fetch(p.now, token);
        let fetch = must.then(|| {
            slot.cache().started(p.now);
            tokio::spawn(fetch(Arc::clone(auth), found.clone(), p.now, one))
        });
        if let Some(fetch) = fetch {
            fetch.await.ok();
        }
    }
    let usable = slot.cache().usable(p.now).cloned();
    usable.ok_or(Refused(Code::External))
}

async fn fetch<A: Service>(auth: Arc<A>, found: External, now: UnixTime, _one: tokio::sync::OwnedMutexGuard<()>) {
    let p = auth.auth();
    let keys = tokio::time::timeout(HOOK_LIMIT, p.hooks.provider_keys(&found)).await.ok().flatten();
    if let Some(slot) = slot(&p, &found) {
        slot.cache().fetched(now, keys);
    }
}

#[derive(Deserialize)]
struct Start {
    purpose: Purpose,
    /// With `confirm`: the action.
    #[serde(default)]
    action: Option<String>,
}

#[derive(Serialize)]
struct Redirect {
    redirect: String,
    /// With `confirm`: the login will be the proof of the action. `false`: the account has a passkey or an address for
    /// that, and the login only lets the action revoke the token.
    #[serde(skip_serializing_if = "Option::is_none")]
    proves: Option<bool>,
}

async fn purpose_of<A: Service>(
    p: &Parts<'_, A>,
    ctx: &Ctx<'_>,
    caller: &Caller,
    id: &str,
    b: &Start,
) -> Result<oidc::Purpose> {
    let issuer = with(p, id, |found, _| Ok(found.issuer.clone()))?;
    match b.purpose {
        Purpose::SignIn => {
            sign_in::settings(ctx, &issuer)?;
        }
        Purpose::Confirm => {
            let action = b.action.as_deref().ok_or(Code::InvalidRequest)?;
            return Ok(sign_in::to_confirm(ctx, p.store, caller.in_person()?, &issuer, action).await?);
        }
        // Only this session can then link it. Without a session, the person logs in before the link.
        Purpose::Link => match caller.in_person() {
            Ok(who) => return Ok(oidc::Purpose::link(who)?),
            Err(Refused(Code::Unauthenticated)) => {}
            Err(e) => return Err(e),
        },
        Purpose::Signup | Purpose::Refresh => {}
    }
    Ok(b.purpose.as_str().into())
}

async fn start<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Path(id): Path<String>,
    axum::Extension(caller): axum::Extension<Caller>,
    headers: HeaderMap,
    Json(b): Json<Start>,
) -> Result<Response> {
    let p = auth.auth();
    same_origin(&Method::POST, &headers, &p.config.origins)?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let purpose = purpose_of(&p, &ctx, &caller, &id, &b).await?;
    let proves = (b.purpose == Purpose::Confirm).then_some(purpose.proves());
    let (sent, form_post) =
        with(&p, &id, |found, provider| Ok((oidc::start(&ctx, &mut p.draws(), provider, purpose)?, found.form_post)))?;
    let life = p.config.limits.ceremony;
    let cookie = if form_post {
        set_post_cookie(&p, &sent.ceremony, life)?
    } else {
        set_cookie(&p, b.purpose.as_str(), &sent.ceremony, life)?
    };
    Ok(([(header::SET_COOKIE, cookie)], Json(Redirect { redirect: sent.url, proves })).into_response())
}

#[derive(Deserialize)]
struct Answer {
    code: Option<String>,
    state: Option<String>,
    iss: Option<String>,
    error: Option<String>,
    /// Apple, with the first login: text that nobody signed.
    user: Option<String>,
}

async fn check<A: Service>(
    auth: &Arc<A>,
    ip: Option<&str>,
    id: &str,
    headers: &HeaderMap,
    posted: bool,
    q: &Answer,
) -> Result<Identity> {
    let p = &auth.auth();
    let form_post = with(p, id, |found, _| Ok(found.form_post))?;
    if posted != form_post {
        return Err(Refused(Code::Ceremony));
    }
    let names = if posted {
        vec![post_cookie_name(p.secure)]
    } else {
        vec![cookie_name(p.secure, ""), cookie_name(p.secure, CONFIRM)]
    };
    let ceremonies: Vec<&str> = names.into_iter().filter_map(|name| cookie(headers, name)).collect();
    if ceremonies.is_empty() {
        return Err(Refused(Code::Ceremony));
    }
    if q.error.is_some() {
        return Err(Refused(Code::AccessDenied));
    }
    let ctx = p.ctx(Tenant::ROOT, ip);
    let answer = Callback { code: q.code.as_deref(), state: q.state.as_deref(), iss: q.iss.as_deref() };
    // Two logins can wait, each in its own cookie. The state says which one this answer is for.
    let (found, exchange) = with(p, id, |found, provider| {
        let mut result = Err(Refused(Code::Ceremony));
        for text in &ceremonies {
            result = oidc::callback(&ctx, provider, text, answer).map_err(Refused::from);
            if result.is_ok() {
                break;
            }
        }
        Ok((found.clone(), result?))
    })?;
    let tokens = p.hooks.tokens(&found, &exchange.form).await.ok_or(Code::External)?;
    let id_token = tokens.id_token.ok_or(Code::External)?;
    let keys = keys(auth, &found, &id_token).await?;
    let done = with(p, id, |_, provider| Ok(oidc::verify(&ctx, provider, &keys, exchange.into_pending(), &id_token)?))?;
    let mut writes = done.writes;
    if done.out.purpose() == Purpose::Refresh.as_str() {
        let user = oidc::linked_user(p.store, &done.out).await?.ok_or(Code::External)?;
        writes.extend(oidc::refresh(&ctx, p.store, user, &done.out).await?.writes);
    }
    p.store.commit(writes).await?;
    let name = q.user.as_deref().and_then(apple::name);
    let who = done.out.with_untrusted_name(name.as_deref());
    match tokens.revocable.filter(|_| found.revocation_endpoint.is_some()) {
        Some(token) => Ok(who.with_token(&ctx, &mut p.draws(), &token)?),
        None => Ok(who),
    }
}

async fn callback<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Path(id): Path<String>,
    headers: HeaderMap,
    Query(q): Query<Answer>,
) -> Result<Response> {
    back(&auth, ip.as_deref(), &id, &headers, false, &q).await
}

/// The form post of a provider. It comes from the provider's page, so the Origin rule of the other routes does not
/// apply: the `state` and the cookie of the ceremony bind the answer to the browser that started. It opens no session.
/// The only thing that it changes in an account is the time of a required company login.
async fn posted<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Path(id): Path<String>,
    headers: HeaderMap,
    Form(q): Form<Answer>,
) -> Result<Response> {
    let p = auth.auth();
    if !with(&p, &id, |found, _| Ok(found.form_post))? {
        return Err(Refused(Code::NotFound));
    }
    let mut res = back(&auth, ip.as_deref(), &id, &headers, true, &q).await?;
    res.headers_mut().append(header::SET_COOKIE, set_post_cookie(&p, "", 0)?);
    Ok(res)
}

/// Goes back to the application's page, with the checked identity in the cookie.
async fn back<A: Service>(
    auth: &Arc<A>,
    ip: Option<&str>,
    id: &str,
    headers: &HeaderMap,
    posted: bool,
    q: &Answer,
) -> Result<Response> {
    let p = &auth.auth();
    let join = if p.paths.external.contains('?') { '&' } else { '?' };
    let (end, cookie) = match check(auth, ip, id, headers, posted, q).await {
        Ok(who) => {
            let text = oidc::carry(&p.ctx(Tenant::ROOT, None), &mut p.draws(), &who)?;
            (format!("purpose={}", who.purpose()), set_cookie(p, who.purpose(), &text, p.config.limits.ceremony)?)
        }
        Err(Refused(code)) => (format!("error={}", code.as_str()), set_cookie(p, "", "", 0)?),
    };
    let to = HeaderValue::from_str(&format!("{}{join}{end}", p.paths.external)).map_err(|_| Code::Backend)?;
    Ok((StatusCode::SEE_OTHER, [(header::LOCATION, to), (header::SET_COOKIE, cookie)]).into_response())
}

/// The key of a request of a native app: of the proof of its session, or of a proof without one.
fn key_of(caller: &Caller, alone: Result<MaybeProof>) -> Result<[u8; 32]> {
    let proof = match caller.proof() {
        Some(proof) => proof.clone(),
        None => alone?.0.ok_or(Code::DpopProof)?,
    };
    match session::Bind::key(&proof, true)? {
        session::Bind::Key { jkt, .. } => Ok(jkt),
        session::Bind::Cookie => Err(Refused(Code::DpopProof)),
    }
}

async fn native_start<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Path(id): Path<String>,
    axum::Extension(caller): axum::Extension<Caller>,
    proof: Result<MaybeProof>,
    Json(b): Json<Start>,
) -> Result<Json<NativeStarted>> {
    let p = auth.auth();
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    if matches!(b.purpose, Purpose::Signup | Purpose::Refresh) {
        return Err(Refused(Code::InvalidRequest));
    }
    let jkt = key_of(&caller, proof)?;
    let purpose = purpose_of(&p, &ctx, &caller, &id, &b).await?;
    let proves = (b.purpose == Purpose::Confirm).then_some(purpose.proves());
    let login = with(&p, &id, |_, provider| Ok(oidc::native_start(&ctx, &mut p.draws(), provider, purpose, jkt)?))?;
    Ok(Json(NativeStarted { login, proves }))
}

#[derive(Serialize)]
struct NativeStarted {
    #[serde(flatten)]
    login: oidc::NativeStart,
    #[serde(skip_serializing_if = "Option::is_none")]
    proves: Option<bool>,
}

#[derive(Deserialize)]
struct NativeToken {
    state: String,
    id_token: String,
    /// The name that the system gave the app. Nobody signed it.
    #[serde(default)]
    name: Option<String>,
    /// The authorization code, only to revoke the token with the confirmed action.
    #[serde(default)]
    code: Option<String>,
}

#[derive(Serialize)]
struct CheckedBody {
    identity: String,
}

/// Checks the ID token that a native app got from its system. It opens no session.
async fn native_token<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Path(id): Path<String>,
    axum::Extension(caller): axum::Extension<Caller>,
    proof: Result<MaybeProof>,
    Json(b): Json<NativeToken>,
) -> Result<Json<CheckedBody>> {
    let p = auth.auth();
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let jkt = key_of(&caller, proof)?;
    let (found, pending) =
        with(&p, &id, |found, provider| Ok((found.clone(), oidc::native_answer(&ctx, provider, &b.state, jkt)?)))?;
    let keys = keys(&auth, &found, &b.id_token).await?;
    let done = with(&p, &id, |_, provider| Ok(oidc::verify(&ctx, provider, &keys, pending, &b.id_token)?))?;
    p.store.commit(done.writes).await?;
    let mut who = done.out.with_untrusted_name(b.name.as_deref());
    let wanted = who.purpose() == CONFIRM && found.revocation_endpoint.is_some();
    if let Some(code) = b.code.as_deref().filter(|_| wanted) {
        // Without a token the action still works: the person takes the permission back at the provider.
        let tokens = p.hooks.tokens(&found, &oidc::native_exchange(&who, code)).await;
        if let Some(token) = revocable(&auth, &ctx, &id, &found, &who, tokens).await {
            who = who.with_token(&ctx, &mut p.draws(), &token)?;
        }
    }
    Ok(Json(CheckedBody { identity: oidc::carry(&ctx, &mut p.draws(), &who)? }))
}

/// The token of a native app's code, if the code is of the same person as the checked identity. The app can send any
/// code, and the action must not revoke the permission of somebody else.
async fn revocable<A: Service>(
    auth: &Arc<A>,
    ctx: &Ctx<'_>,
    id: &str,
    found: &External,
    who: &Identity,
    tokens: Option<Tokens>,
) -> Option<Zeroizing<String>> {
    let tokens = tokens?;
    let id_token = tokens.id_token?;
    let keys = keys(auth, found, &id_token).await.ok()?;
    let same = with(&auth.auth(), id, |_, provider| Ok(oidc::same_person(ctx, provider, &keys, who, &id_token)));
    tokens.revocable.filter(|_| same.is_ok_and(|same| same))
}

#[derive(Deserialize)]
struct FinishBody {
    /// Of a native app. A page has it in the cookie.
    #[serde(default)]
    identity: Option<String>,
    /// The application's own data, for [`Hooks::commit_external_sign_in`].
    #[serde(default)]
    app: serde_json::Value,
}

/// Signs a person in with the checked identity. The page or the app asks for it, with the rules of a login.
async fn finish<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<FinishBody>,
) -> core::result::Result<Response, Refusal> {
    let p = auth.auth();
    if p.config.provider_sign_in.is_empty() {
        return Err(Code::NotFound.into());
    }
    let bind = page(&p, &headers, &proof)?;
    let jkt = proof.0.as_ref().map(|proof| proof.jkt);
    let (who, mut writes) = taken(&p, &headers, jkt, b.identity.as_deref(), &[SIGN_IN])?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let mut draws = p.draws();
    let done = sign_in::finish(&ctx, p.store, &mut draws, who).await?;
    writes.extend(done.writes);
    let (signed_in, user) = (&done.out, done.out.user.id);
    let next = session::open(&ctx, p.store, &mut draws, &signed_in.proved, bind).await?;
    writes.extend(next.writes);
    if signed_in.created {
        writes.extend(new_place(&p, &ctx, PlaceBy::User, user.0).await?);
    }
    p.hooks.commit_external_sign_in(p.store, signed_in, &b.app, writes).await?;
    let mut res = opened(&p, user, next.out, bind, None);
    if b.identity.is_none() && !p.config.links_by_email() {
        res.headers_mut().append(header::SET_COOKIE, set_cookie(&p, "", "", 0)?);
    }
    Ok(res)
}

/// A login that waits for a mail, as the client names it. A page has the login in the cookie and sends the name that it
/// showed (`GET external/waiting`). A native app sends the login itself.
#[derive(Deserialize)]
pub(crate) struct Login {
    #[serde(default)]
    link: Option<String>,
    #[serde(default)]
    identity: Option<String>,
}

impl Login {
    /// The login, and the name that the person agreed to. `None` if the request names none.
    async fn find<A: Service>(
        &self,
        p: &Parts<'_, A>,
        ctx: &Ctx<'_>,
        headers: &HeaderMap,
        jkt: Option<[u8; 32]>,
    ) -> Result<Option<(Decision<Identity>, [u8; 32])>> {
        let (text, carrier) = match (&self.link, &self.identity) {
            (None, None) => return Ok(None),
            (None, Some(text)) => (text.as_str(), Carrier::Key(jkt.ok_or(Code::DpopProof)?)),
            (Some(_), None) => (cookie(headers, cookie_name(p.secure, "")).ok_or(Code::Ceremony)?, Carrier::Cookie),
            (Some(_), Some(_)) => return Err(Refused(Code::InvalidRequest)),
        };
        let login = by_email::waiting(ctx, p.store, text, carrier).await?;
        let agreed = match &self.link {
            Some(name) => unb64_array(name).map_err(|_| Code::Ceremony)?,
            None => login.out.waiting_name(),
        };
        Ok(Some((login, agreed)))
    }
}

/// A login that waits for the mail of this request.
pub(crate) struct Waits {
    pub(crate) name: [u8; 32],
    pub(crate) writes: Vec<Write>,
    pub(crate) identity: Option<String>,
    pub(crate) cookie: Option<HeaderValue>,
}

/// Lets the login of this client wait for a mail, if the request names it.
pub(crate) async fn wait<A: Service>(
    p: &Parts<'_, A>,
    ctx: &Ctx<'_>,
    headers: &HeaderMap,
    proof: Result<MaybeProof>,
    login: &Login,
) -> Result<Option<Waits>> {
    // Without a login in the body, the route needs no proof.
    let jkt = if login.identity.is_some() { proof?.0.map(|proof| proof.jkt) } else { None };
    if login.link.is_some() {
        same_origin(&Method::POST, headers, &p.config.origins)?;
    }
    let Some((found, agreed)) = login.find(p, ctx, headers, jkt).await? else { return Ok(None) };
    let name = found.out.waiting_name();
    if agreed != name {
        return Err(Refused(Code::Ceremony));
    }
    let (text, end) = by_email::wait(ctx, &mut p.draws(), found.out)?;
    let (identity, cookie) = match login.identity {
        Some(_) => (Some(text), None),
        None => (None, Some(set_cookie(p, WAITS, &text, end.0.saturating_sub(ctx.now.0))?)),
    };
    Ok(Some(Waits { name, writes: found.writes, identity, cookie }))
}

/// Links the login that the person agreed to, in the commit of the sign-in. The answer is `linked` or the code of the refusal,
/// and the writes.
pub(crate) async fn link_waiting<A: Service>(
    p: &Parts<'_, A>,
    ctx: &Ctx<'_>,
    headers: &HeaderMap,
    proof: &MaybeProof,
    login: &Login,
    signed_in: &SignedIn,
) -> Result<Option<(&'static str, Vec<Write>)>> {
    let jkt = proof.0.as_ref().map(|proof| proof.jkt);
    let linked = async {
        let Some((found, agreed)) = login.find(p, ctx, headers, jkt).await? else { return Ok(None) };
        let issuer = found.out.issuer().to_owned();
        let done =
            by_email::link(ctx, p.store, &mut p.draws(), &signed_in.proved, signed_in.link, agreed, found).await?;
        Ok(Some((issuer, done)))
    };
    let (issuer, done) = match linked.await {
        Ok(None) => return Ok(None),
        Ok(Some(linked)) => linked,
        Err(Refused(Code::Backend)) => return Err(Refused(Code::Backend)),
        Err(Refused(code)) => return Ok(Some((code.as_str(), Vec::new()))),
    };
    let mut writes = done.writes;
    if done.out == by_email::Linked::Now {
        // The user can be new, so the store does not have the address yet.
        let (user, address) = (signed_in.user.id, signed_in.user.identifier.as_deref());
        let to = p.hooks.notice_address(p.store, user, address).await;
        writes.extend(to.map(|to| changed(p, ctx, &to, &issuer, "added")));
    }
    Ok(Some(("linked", writes)))
}

/// The cookie that takes a login back from the browser, if one can wait there for a mail.
pub(crate) fn drop_waiting<A: Service>(p: &Parts<'_, A>, headers: &HeaderMap) -> Option<HeaderValue> {
    cookie(headers, cookie_name(p.secure, ""))?;
    clear_waiting(p)
}

/// The same for a new session in a browser: a login that waits must not reach the session of the next person.
pub(crate) fn clear_waiting<A: Service>(p: &Parts<'_, A>) -> Option<HeaderValue> {
    p.config.links_by_email().then(|| set_cookie(p, "", "", 0).ok()).flatten()
}

/// The login that waits in this browser, for the question to the person.
#[derive(Serialize)]
struct WaitingRow {
    provider: Option<String>,
    /// Only an address that the provider calls verified: anybody can write another one.
    email: Option<String>,
    private_relay: bool,
    /// The name of the login. The requests that link it send it back, so that the person links what they saw.
    link: String,
}

async fn waiting<A: Service>(
    State(auth): St<A>,
    Public(_): Public,
    headers: HeaderMap,
) -> Result<Json<Option<WaitingRow>>> {
    let p = auth.auth();
    if !p.config.links_by_email() {
        return Err(Refused(Code::NotFound));
    }
    let Some(text) = cookie(&headers, cookie_name(p.secure, "")) else { return Ok(Json(None)) };
    let who = match by_email::waiting(&p.ctx(Tenant::ROOT, None), p.store, text, Carrier::Cookie).await {
        Ok(found) => found.out,
        Err(e) if e.0 == Code::Backend => return Err(e.into()),
        Err(_) => return Ok(Json(None)),
    };
    let email = who.claimed_email().filter(|c| c.verified);
    Ok(Json(Some(WaitingRow {
        provider: p.external.iter().find(|e| e.issuer == who.issuer()).map(|e| e.id.clone()),
        private_relay: email.is_some_and(|c| c.private_relay),
        email: email.map(|c| c.address.clone()),
        link: b64(&who.waiting_name()),
    })))
}

struct LinkIdentity;

impl Action for LinkIdentity {
    const NAME: &'static str = oidc::LINK_ACTION;
}

struct UnlinkIdentity;

impl Action for UnlinkIdentity {
    const NAME: &'static str = oidc::UNLINK_ACTION;
}

/// Tells the owner that a way to sign in came or went, as for a passkey.
async fn notice<A: Service>(
    p: &Parts<'_, A>,
    ctx: &Ctx<'_>,
    user: UserId,
    issuer: &str,
    change: &str,
) -> Result<Option<Write>> {
    if p.config.signs_in(issuer).is_none() {
        return Ok(None);
    }
    let to = notice_address(p, user).await?;
    Ok(to.map(|to| changed(p, ctx, &to, issuer, change)))
}

fn changed<A: Service>(p: &Parts<'_, A>, ctx: &Ctx<'_>, to: &str, issuer: &str, change: &str) -> Write {
    queue(ctx, &mut p.draws(), IDENTITY_CHANGED, to, format!("{change} {issuer}"))
}

#[derive(Deserialize, Default)]
struct LinkBody {
    #[serde(default)]
    identity: Option<String>,
    /// The name of a login that waited for a mail, as `GET external/waiting` answered it.
    #[serde(default)]
    link: Option<String>,
}

/// The identity of a sign-in can be linked too: the person found out that they have an account, and proves it.
async fn link<A: Service>(
    seen: Seen,
    confirmed: Confirmed<LinkIdentity, SENSITIVE>,
    State(auth): St<A>,
    axum::Extension(caller): axum::Extension<Caller>,
    headers: HeaderMap,
    body: Option<Json<LinkBody>>,
) -> Result<Response> {
    let p = auth.auth();
    let LinkBody { identity: text, link: name } = body.map_or_default(|b| b.0);
    let jkt = caller.proof().map(|proof| proof.jkt);
    let (who, mut writes) = taken(&p, &headers, jkt, text.as_deref(), &[Purpose::Link.as_str(), SIGN_IN, WAITS])?;
    // A login waits longer in a browser than the others, so the page must name the one that the person saw.
    let named = name.is_some() || (who.purpose() == WAITS && text.is_none());
    if named && name.as_deref() != Some(b64(&who.waiting_name()).as_str()) {
        return Err(Refused(Code::Ceremony));
    }
    let (ctx, mut draws) = (seen.ctx(&p, Tenant::ROOT), p.draws());
    let user = confirmed.0.user();
    let done = match confirmed.0 {
        Confirmation::Passkey(fresh) => oidc::link(&ctx, p.store, &mut draws, fresh, &who).await?,
        Confirmation::Email(proof) => oidc::link_confirmed(&ctx, p.store, &mut draws, &proof, &who).await?,
        Confirmation::Provider(proof) => oidc::link_confirmed(&ctx, p.store, &mut draws, &proof, &who).await?,
        Confirmation::Password(proof) => oidc::link_confirmed(&ctx, p.store, &mut draws, &proof, &who).await?,
    };
    writes.extend(done.writes);
    writes.extend(notice(&p, &ctx, user, who.issuer(), "added").await?);
    p.store.commit(writes).await?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, set_cookie(&p, "", "", 0)?)]).into_response())
}

#[derive(Serialize)]
struct Row {
    provider: Option<String>,
    issuer: String,
    subject: String,
    email: Option<String>,
    linked: UnixTime,
    /// The identity can sign in to an account without a passkey.
    signs_in: bool,
}

async fn list<A: Service>(who: InPerson, State(auth): St<A>) -> Result<Json<Vec<Row>>> {
    let p = auth.auth();
    let rows = oidc::linked(p.store, who.user()?).await?;
    let row = |i: auth_chad_core::rows::ExternalIdentity| Row {
        provider: p.external.iter().find(|e| e.issuer == i.issuer).map(|e| e.id.clone()),
        signs_in: p.config.signs_in(&i.issuer).is_some(),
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
    confirmed: Confirmed<UnlinkIdentity, SENSITIVE>,
    State(auth): St<A>,
    axum::Extension(caller): axum::Extension<Caller>,
    Json(b): Json<Unlink>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let (ctx, mut draws) = (seen.ctx(&p, Tenant::ROOT), p.draws());
    let user = confirmed.0.user();
    let (issuer, subject) = (b.issuer.as_str(), b.subject.as_str());
    let mut done = match confirmed.0 {
        Confirmation::Passkey(fresh) => oidc::unlink(&ctx, p.store, &mut draws, fresh, issuer, subject).await?,
        Confirmation::Email(proof) => {
            sign_in::unlink_confirmed(&ctx, p.store, &mut draws, &proof, issuer, subject).await?
        }
        Confirmation::Provider(proof) => {
            sign_in::unlink_confirmed(&ctx, p.store, &mut draws, &proof, issuer, subject).await?
        }
        Confirmation::Password(proof) => {
            sign_in::unlink_confirmed(&ctx, p.store, &mut draws, &proof, issuer, subject).await?
        }
    };
    // The login that confirms can be at the provider that stays. Its token is for something else then.
    let revocation = caller.revocation().filter(|r| r.is_of(issuer, subject));
    done.writes.extend(revocation.and_then(|r| r.queue(&ctx, &mut draws, oidc::UNLINK_ACTION)));
    done.writes.extend(notice(&p, &ctx, user, issuer, "removed").await?);
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// A server-to-server notification. The signature proves the sender. A failure answers an error, so that the provider
/// sends it again. There is no limit for an address, because one sender has the notifications of everybody: a wrong one
/// costs the check of a signature and writes nothing.
async fn notified<A: Service>(
    State(auth): St<A>,
    Path(id): Path<String>,
    body: Bytes,
) -> core::result::Result<StatusCode, Refusal> {
    let p = auth.auth();
    let found = with(&p, &id, |found, _| Ok(found.clone()))?;
    match found.events {
        ExternalEvents::Off => return Err(Code::NotFound.into()),
        ExternalEvents::Apple => {}
    }
    let payload = apple::payload(&body)?;
    let keys = keys(&auth, &found, &payload).await?;
    let ctx = p.ctx(Tenant::ROOT, None);
    let event = with(&p, &id, |_, provider| Ok(apple::notification(&ctx, provider, &keys, &payload)?))?;
    let Some(event) = event else { return Ok(StatusCode::OK) };
    for _ in 0..EVENT_TRIES {
        let done = events::apply(&ctx, p.store, &mut p.draws(), &event).await?;
        let result = match done.out {
            Some(user) => p.hooks.commit_external_event(p.store, user, &event, done.writes).await,
            None => p.store.commit(done.writes).await.map_err(Refusal::from),
        };
        match result {
            Err(Refusal::Auth(Code::Conflict)) => {}
            Err(e) => return Err(e),
            Ok(()) => return Ok(StatusCode::OK),
        }
    }
    Err(Code::Conflict.into())
}

/// Sends a token that waits to its provider. `true` also if nobody can revoke it any more.
pub(crate) async fn revoke<A: Service>(auth: &A, issuer: &str, data: &str) -> bool {
    let p = auth.auth();
    let Some(found) = p.external.iter().find(|e| e.issuer == issuer && e.revocation_endpoint.is_some()) else {
        return true;
    };
    match oidc::open_revocation(p.keys, &p.config.namespace, issuer, data) {
        Some(form) => tokio::time::timeout(HOOK_LIMIT, p.hooks.revoke_token(found, &form)).await.unwrap_or(false),
        None => true,
    }
}
