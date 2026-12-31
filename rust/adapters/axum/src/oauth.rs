use std::sync::Arc;

use auth_chad_core::encoding::unb64;
use auth_chad_core::rows::{DeviceKind, DeviceSuite};
use auth_chad_core::{
    Code, CommitError, Ctx, DeviceId, Fresh, GrantId, Reader, Store, Tenant, UnixTime, UserId, Write, owner, shared,
};
use auth_chad_device::{self as device, APPROVE_FRESH, Poll};
use auth_chad_jose::KeySet;
use auth_chad_provider::{
    self as provider, AuthorizeError, Choice, ClientAuth, DeviceAsk, Exchange, Exchanged, Parameters, TokenRequest,
    authorize,
};
use axum::extract::rejection::{FormRejection, QueryRejection};
use axum::extract::{Form, FromRequestParts, Path, Query, State};
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::e2ee::{self, DeviceEnvelope};
use crate::extract::{Caller, InPerson, MaybeProof, Public, Seen};
use crate::{By, DECISIONS, Hooks, Parts, Refusal, Refused, Service, committed};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

/// `OAuth` endpoints at fixed paths.
pub(crate) fn router<A: Service, T>(auth: Arc<A>) -> Router<T> {
    Router::new()
        .route("/.well-known/oauth-authorization-server", get(server_metadata::<A>))
        .route("/.well-known/openid-configuration", get(server_metadata::<A>))
        .route("/.well-known/oauth-protected-resource", get(resource_metadata::<A>))
        .route("/.well-known/oauth-protected-resource/{*rest}", get(resource_metadata::<A>))
        .route("/oauth/jwks", get(jwks::<A>))
        .route("/oauth/authorize", get(authorize_page::<A>))
        .route("/oauth/par", post(par::<A>))
        .route("/oauth/token", post(token::<A>))
        .route("/oauth/revoke", post(revoke::<A>))
        .route("/oauth/register", post(register::<A>))
        .route("/oauth/device_authorization", post(device_authorization::<A>))
        .layer(axum::middleware::from_fn_with_state(Arc::clone(&auth), crate::routes::nonce::<A>))
        .layer(axum::middleware::from_fn(cors))
        .with_state(auth)
}

/// The account's side: consent, connected apps, devices.
pub(crate) fn account_routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/consent/{id}", get(consent::<A>).post(decide::<A>))
        .route("/consent/device/{code}", get(device_consent::<A>).post(device_decide::<A>))
        .route("/apps", get(apps::<A>))
        .route("/apps/{id}", delete(end_app::<A>))
        .route("/device/{code}", get(waiting::<A>))
        .route("/device/{code}/approve", post(approve::<A>))
        .route("/device/{code}/deny", post(deny::<A>))
        .route("/devices", get(devices::<A>))
        .route("/devices/{id}", delete(revoke_device::<A>).patch(rename_device::<A>))
}

/// Browser clients read metadata and call the token endpoint. No endpoint here uses cookies, except the page of
/// `authorize`, which a browser opens itself.
async fn cors(req: axum::extract::Request, next: axum::middleware::Next) -> Response {
    let preflight = req.method() == axum::http::Method::OPTIONS;
    let mut res = if preflight { StatusCode::NO_CONTENT.into_response() } else { next.run(req).await };
    let headers = res.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, HeaderValue::from_static("*"));
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("authorization, content-type, dpop, mcp-protocol-version"),
    );
    headers.insert(header::ACCESS_CONTROL_EXPOSE_HEADERS, HeaderValue::from_static("dpop-nonce, www-authenticate"));
    res
}

/// `{"error": "..."}` as RFC 6749 wants it.
fn oauth_error(code: Code) -> Response {
    let status = match code {
        Code::InvalidClient => StatusCode::UNAUTHORIZED,
        Code::Backend => StatusCode::SERVICE_UNAVAILABLE,
        Code::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        _ => StatusCode::BAD_REQUEST,
    };
    let name = match code {
        Code::Conflict | Code::NotFound | Code::Forbidden => Code::InvalidGrant.as_str(),
        Code::Backend => "server_error",
        c => c.as_str(),
    };
    (status, Json(json!({ "error": name }))).into_response()
}

struct Token(Code);

impl From<Refused> for Token {
    fn from(r: Refused) -> Self {
        Self(r.0)
    }
}

impl From<auth_chad_core::Error> for Token {
    fn from(e: auth_chad_core::Error) -> Self {
        Self(e.code())
    }
}

impl From<auth_chad_core::CommitError> for Token {
    fn from(e: auth_chad_core::CommitError) -> Self {
        auth_chad_core::Error::from(e).into()
    }
}

impl From<Code> for Token {
    fn from(c: Code) -> Self {
        Self(c)
    }
}

impl IntoResponse for Token {
    fn into_response(self) -> Response {
        oauth_error(self.0)
    }
}

fn base<A: Service>(auth: &A) -> String {
    format!("{}/oauth", auth.auth().config.issuer)
}

async fn server_metadata<A: Service>(State(auth): St<A>) -> Json<Value> {
    let p = auth.auth();
    Json(provider::authorization_server(&p.ctx(Tenant::ROOT, None), p.provider, &base(auth.as_ref())))
}

async fn resource_metadata<A: Service>(State(auth): St<A>) -> Json<Value> {
    let p = auth.auth();
    Json(provider::protected_resource(&p.ctx(Tenant::ROOT, None), p.provider, &p.paths.audience))
}

async fn jwks<A: Service>(State(auth): St<A>) -> Json<KeySet> {
    let p = auth.auth();
    Json(KeySet { keys: p.provider.id_token_keys.iter().map(|k| k.key.public().jwk().named(&k.kid)).collect() })
}

/// A known client, or its metadata document.
async fn ensure_client<A: Service>(auth: &A, id: &str) -> core::result::Result<(), Code> {
    let p = auth.auth();
    let ctx = p.ctx(Tenant::ROOT, None);
    if provider::client(&ctx, p.store, id).await.is_ok() || !id.starts_with("https://") {
        return Ok(());
    }
    let document = p.hooks.fetch_client(id).await.ok_or(Code::InvalidClient)?;
    let row = provider::from_document(&ctx, id, &document).map_err(auth_chad_core::Error::code)?;
    let key = [auth_chad_core::row::Field::store(id.to_owned())];
    let old = auth_chad_core::Reader::get::<auth_chad_core::rows::Client>(p.store, &key).await;
    let write = match old.map_err(|_| Code::Backend)? {
        Some(old) => old.replace(row),
        None => Write::insert(row),
    };
    p.store.commit(vec![write]).await.or_else(|e| match e {
        auth_chad_core::CommitError::Backend => Err(Code::Backend),
        _ => Ok(()),
    })
}

#[derive(Deserialize)]
struct AuthorizeQuery {
    #[serde(default)]
    request_uri: Option<String>,
    #[serde(flatten)]
    parameters: Parameters,
}

const REQUEST_URN: &str = "urn:ietf:params:oauth:request_uri:";

fn redirect(to: &str) -> Response {
    match HeaderValue::from_str(to) {
        Ok(value) => (StatusCode::SEE_OTHER, [(header::LOCATION, value)]).into_response(),
        Err(_) => Refused(Code::InvalidRequest).into_response(),
    }
}

async fn authorize_page<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Query(q): Query<AuthorizeQuery>,
) -> Response {
    let p = auth.auth();
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let found = if let Some(uri) = &q.request_uri {
        match uri.strip_prefix(REQUEST_URN) {
            Some(id) => provider::resume(&ctx, p.store, id, &q.parameters.client_id)
                .await
                .map(|()| id.to_owned())
                .map_err(|e| AuthorizeError::Page(e.code())),
            None => Err(AuthorizeError::Page(Code::InvalidRequest)),
        }
    } else {
        if let Err(code) = ensure_client(auth.as_ref(), &q.parameters.client_id).await {
            return Refused(code).into_response();
        }
        match authorize(&ctx, p.store, &mut p.draws(), p.provider, &q.parameters).await {
            Ok(d) => match p.store.commit(d.writes).await {
                Ok(()) => Ok(d.out),
                Err(e) => return Refused::from(e).into_response(),
            },
            Err(e) => Err(e),
        }
    };
    match found {
        Ok(id) => redirect(&format!("{}?request={id}", p.paths.consent)),
        Err(AuthorizeError::Page(code) | AuthorizeError::Failed(code)) => Refused(code).into_response(),
    }
}

#[derive(Deserialize, Default)]
struct ClientForm {
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_assertion: Option<String>,
}

#[derive(Deserialize)]
struct ParForm {
    #[serde(flatten)]
    client: ClientForm,
    #[serde(flatten)]
    parameters: ParParameters,
}

/// `client_id` is in both, and a flattened form can give it to one only.
#[derive(Deserialize)]
struct ParParameters {
    response_type: String,
    redirect_uri: String,
    scope: String,
    #[serde(default)]
    state: Option<String>,
    code_challenge: String,
    code_challenge_method: String,
    resource: String,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    dpop_jkt: Option<String>,
}

#[allow(clippy::many_single_char_names)]
async fn par<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    form: core::result::Result<Form<ParForm>, FormRejection>,
) -> core::result::Result<Response, Token> {
    let Form(f) = form.map_err(|_| Code::InvalidRequest)?;
    let p = auth.auth();
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    ensure_client(auth.as_ref(), &f.client.client_id).await?;
    let c = provider::client(&ctx, p.store, &f.client.client_id).await?.row;
    let urls = [p.config.issuer.as_ref(), &format!("{}/token", base(auth.as_ref()))];
    provider::check_client(&ctx, p.store, &c, f.client.client_assertion.as_deref(), &urls).await?;
    let r = f.parameters;
    let parameters = Parameters {
        response_type: r.response_type,
        client_id: f.client.client_id,
        redirect_uri: r.redirect_uri,
        scope: r.scope,
        state: r.state,
        code_challenge: r.code_challenge,
        code_challenge_method: r.code_challenge_method,
        resource: r.resource,
        nonce: r.nonce,
        dpop_jkt: r.dpop_jkt,
    };
    let d = provider::push(&ctx, &mut p.draws(), p.provider, &c, &parameters)?;
    p.store.commit(d.writes).await?;
    let body = json!({ "request_uri": format!("{REQUEST_URN}{}", d.out), "expires_in": p.config.limits.ceremony });
    Ok((StatusCode::CREATED, Json(body)).into_response())
}

#[derive(Deserialize)]
struct TokenForm {
    grant_type: String,
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_assertion: Option<String>,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    code_verifier: Option<String>,
    #[serde(default)]
    redirect_uri: Option<String>,
    #[serde(default)]
    refresh_token: Option<String>,
    #[serde(default)]
    device_code: Option<String>,
    #[serde(default)]
    assertion: Option<String>,
}

#[derive(Serialize)]
struct DeviceToken<'a> {
    access_token: &'a str,
    token_type: &'a str,
    expires_in: u64,
    scope: &'a str,
    device_id: DeviceId,
    /// The user that a user device acts as.
    #[serde(skip_serializing_if = "Option::is_none")]
    user: Option<UserId>,
    /// With end-to-end encryption: the identity key, sealed to the device's encryption key at the approval.
    #[serde(skip_serializing_if = "Option::is_none")]
    envelope: Option<DeviceEnvelope>,
}

/// The token answer, with the device's envelope when it has one.
async fn device_token<A: Service>(p: &Parts<'_, A>, issued: &device::Issued) -> core::result::Result<Response, Token> {
    let envelope = match issued.user {
        Some(user) if p.e2ee => e2ee::of_device(p.store, &p.config.policy, p.now, user, issued.device).await?,
        _ => None,
    };
    Ok(Json(DeviceToken {
        access_token: &issued.access_token,
        token_type: "DPoP",
        expires_in: issued.expires_in,
        scope: &issued.scope,
        device_id: issued.device,
        user: issued.user,
        envelope,
    })
    .into_response())
}

async fn connected_code<A: Service>(p: &Parts<'_, A>, code: Option<&str>) -> core::result::Result<bool, Token> {
    Ok(match code {
        Some(code) => provider::is_device_code(p.store, code).await?,
        None => false,
    })
}

/// A new grant goes through the application's hook. The app gets the codes of `OAuth` only, so a refusal of the hook is
/// `invalid_grant`, except a conflict and a failure of the server.
async fn commit_exchange<A: Service>(
    p: &Parts<'_, A>,
    out: &core::result::Result<Exchanged, Code>,
    writes: Vec<Write>,
) -> core::result::Result<(), Code> {
    let done = match out.as_ref().ok().and_then(|e| e.new.as_ref()) {
        Some(new) => p.hooks.commit_grant(p.store, new, writes).await,
        None => p.store.commit(writes).await.map_err(Refusal::from),
    };
    done.map_err(|refusal| match refusal {
        Refusal::Auth(code @ (Code::Conflict | Code::Backend)) => code,
        Refusal::Auth(_) | Refusal::App(..) => Code::InvalidGrant,
    })
}

async fn token<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: core::result::Result<MaybeProof, Refused>,
    form: core::result::Result<Form<TokenForm>, FormRejection>,
) -> core::result::Result<Response, Token> {
    let Form(f) = form.map_err(|_| Code::InvalidRequest)?;
    let proof = proof?.0;
    let p = auth.auth();
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let mut draws = p.draws();
    let need = |v: &Option<String>| v.clone().ok_or(Token::from(Code::InvalidRequest));
    match f.grant_type.as_str() {
        device::DEVICE_CODE_GRANT => {
            let code = f.device_code.as_deref();
            if p.provider.device_flow && (proof.is_none() || connected_code(&p, code).await?) {
                let (client_id, device_code) = (need(&f.client_id)?, need(&f.device_code)?);
                let url = format!("{}/token", base(auth.as_ref()));
                let assertion = f.client_assertion.as_deref();
                let client = ClientAuth { client_id: &client_id, assertion, token_endpoint: &url };
                let request = TokenRequest::Device { device_code: &device_code };
                let call = Exchange { auth: client, request, proof: proof.as_ref() };
                let d = provider::exchange(&ctx, p.store, &mut draws, p.provider, call).await?;
                return match (commit_exchange(&p, &d.out, d.writes).await, d.out) {
                    (Ok(()), out) => Ok(Json(out?.tokens).into_response()),
                    (Err(Code::Conflict), Ok(_)) => Err(Code::Pending.into()),
                    (Err(Code::Conflict), Err(code)) | (Err(code), _) => Err(code.into()),
                };
            }
            let proof = proof.ok_or(Code::DpopProof)?;
            let code = need(&f.device_code)?;
            let d = device::poll(&ctx, p.store, &mut draws, &code, &proof).await?;
            match p.store.commit(d.writes).await {
                Err(CommitError::Stale(_)) if matches!(d.out, Poll::Pending | Poll::SlowDown) => {}
                done => done?,
            }
            match d.out {
                Poll::Issued(issued) => device_token(&p, &issued).await,
                Poll::Pending => Err(Code::Pending.into()),
                Poll::SlowDown => Err(Code::SlowDown.into()),
                Poll::Denied => Err(Code::AccessDenied.into()),
            }
        }
        device::JWT_BEARER_GRANT => {
            let proof = proof.ok_or(Code::DpopProof)?;
            let text = need(&f.assertion)?;
            let url = format!("{}/token", base(auth.as_ref()));
            let d = device::assertion_grant(&ctx, p.store, &mut draws, &text, &proof, &url).await?;
            p.store.commit(d.writes).await?;
            device_token(&p, &d.out).await
        }
        "authorization_code" | "refresh_token" => {
            let client_id = need(&f.client_id)?;
            let (code, verifier, redirect_uri, refresh);
            let request = if f.grant_type == "refresh_token" {
                refresh = need(&f.refresh_token)?;
                TokenRequest::Refresh { refresh_token: &refresh }
            } else {
                (code, verifier, redirect_uri) = (need(&f.code)?, need(&f.code_verifier)?, need(&f.redirect_uri)?);
                TokenRequest::Code { code: &code, verifier: &verifier, redirect_uri: &redirect_uri }
            };
            ensure_client(auth.as_ref(), &client_id).await?;
            let url = format!("{}/token", base(auth.as_ref()));
            let assertion = f.client_assertion.as_deref();
            let client = ClientAuth { client_id: &client_id, assertion, token_endpoint: &url };
            let call = Exchange { auth: client, request, proof: proof.as_ref() };
            let d = provider::exchange(&ctx, p.store, &mut draws, p.provider, call).await?;
            commit_exchange(&p, &d.out, d.writes).await?;
            Ok(Json(d.out?.tokens).into_response())
        }
        _ => Err(Code::UnsupportedGrant.into()),
    }
}

#[derive(Deserialize)]
struct RevokeForm {
    token: String,
    #[serde(flatten)]
    client: ClientForm,
}

async fn revoke<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Form(f): Form<RevokeForm>,
) -> core::result::Result<StatusCode, Token> {
    let p = auth.auth();
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    ensure_client(auth.as_ref(), &f.client.client_id).await?;
    let c = provider::client(&ctx, p.store, &f.client.client_id).await?.row;
    let urls = [p.config.issuer.as_ref(), &format!("{}/token", base(auth.as_ref()))];
    provider::check_client(&ctx, p.store, &c, f.client.client_assertion.as_deref(), &urls).await?;
    let d = provider::revoke(&ctx, p.store, &c.id, &f.token).await?;
    p.store.commit(d.writes).await?;
    Ok(StatusCode::OK)
}

async fn register<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    body: String,
) -> core::result::Result<Response, Token> {
    let p = auth.auth();
    if !p.provider.dynamic_registration {
        return Err(Code::InvalidRequest.into());
    }
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let d = provider::register(&ctx, &mut p.draws(), p.provider, &body)?;
    p.store.commit(d.writes).await?;
    let uris: Vec<String> = serde_json::from_str(&d.out.redirect_uris).unwrap_or_default();
    let redirects = !uris.is_empty();
    let mut grants: Vec<&str> = redirects.then_some("authorization_code").into_iter().collect();
    grants.push("refresh_token");
    grants.extend(p.provider.device_flow.then_some(device::DEVICE_CODE_GRANT));
    let responses: &[&str] = if redirects { &["code"] } else { &[] };
    let out = json!({
        "client_id": d.out.id,
        "client_name": d.out.name,
        "redirect_uris": uris,
        "token_endpoint_auth_method": "none",
        "grant_types": grants,
        "response_types": responses,
        "client_id_issued_at": d.out.created,
    });
    Ok((StatusCode::CREATED, Json(out)).into_response())
}

#[derive(Deserialize)]
struct DeviceForm {
    #[serde(default)]
    device_name: Option<String>,
    /// A connected app sends its ID, and no proof.
    #[serde(default)]
    client_id: Option<String>,
    /// For a connected app: the API that the token is for.
    #[serde(default)]
    resource: Option<String>,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    data: String,
    /// With end-to-end encryption: the device's public encryption key, base64url.
    #[serde(default)]
    enc_key: Option<String>,
    /// The suite of `enc_key`: `xwing`, or `x25519`, which is also the default for a client from before the suites.
    #[serde(default)]
    enc_suite: Option<String>,
    /// An approved user device that asks to be approved again with a new `enc_key`. The `DPoP` proof is of its key.
    #[serde(default)]
    device_id: Option<String>,
}

/// The encryption key of a device request, if it has one. A suite without a key is refused.
fn enc_key<'a>(f: &DeviceForm, bytes: Option<&'a [u8]>) -> core::result::Result<Option<device::EncKey<'a>>, Code> {
    let suite = f.enc_suite.as_deref().map(|t| DeviceSuite::parse(t).ok_or(Code::InvalidRequest)).transpose()?;
    match (bytes, suite) {
        (Some(key), suite) => Ok(Some(device::EncKey { suite: DeviceSuite::or_old(suite), key })),
        (None, None) => Ok(None),
        (None, Some(_)) => Err(Code::InvalidRequest),
    }
}

async fn device_authorization<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: core::result::Result<MaybeProof, Refused>,
    form: core::result::Result<Form<DeviceForm>, FormRejection>,
) -> core::result::Result<Json<Value>, Token> {
    let Form(f) = form.map_err(|_| Code::InvalidRequest)?;
    let p = auth.auth();
    if let (true, Ok(MaybeProof(None)), Some(client_id)) = (p.provider.device_flow, &proof, &f.client_id) {
        return connected_device(&p, ip.as_deref(), client_id, &f).await;
    }
    let name = f.device_name.as_deref().ok_or(Code::InvalidRequest)?;
    let proof = proof?.0.ok_or(Code::DpopProof)?;
    if !p.hooks.may_request_device(&f.scope, &f.data).await {
        return Err(Code::InvalidScope.into());
    }
    let bytes = f.enc_key.as_deref().map(unb64).transpose().map_err(|_| Code::InvalidRequest)?;
    let enc_key = enc_key(&f, bytes.as_deref())?;
    if enc_key.is_some() && !p.e2ee {
        return Err(Code::InvalidRequest.into());
    }
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let ask = device::Request { name, scope: &f.scope, data: &f.data, enc_key };
    let d = match f.device_id.as_deref() {
        Some(id) => {
            let id = DeviceId::parse(id).ok_or(Code::InvalidRequest)?;
            device::request_again(&ctx, p.store, &mut p.draws(), &proof, ask, id).await?
        }
        None => device::request(&ctx, &mut p.draws(), &proof, ask)?,
    };
    p.store.commit(d.writes).await?;
    let page = page(&p, &p.paths.device);
    Ok(Json(json!({
        "device_code": d.out.device_code,
        "user_code": d.out.user_code,
        "verification_uri": page,
        "verification_uri_complete": format!("{page}?user_code={}", d.out.user_code),
        "expires_in": d.out.expires_in,
        "interval": d.out.interval,
        "device_id": d.out.device,
    })))
}

/// The address of a page of the application.
fn page<A: Service>(p: &Parts<'_, A>, path: &str) -> String {
    format!("{}{path}", p.config.origins.first().map_or("", AsRef::as_ref))
}

/// The device flow of a connected app: a registered client without a key.
async fn connected_device<A: Service>(
    p: &Parts<'_, A>,
    ip: Option<&str>,
    client_id: &str,
    f: &DeviceForm,
) -> core::result::Result<Json<Value>, Token> {
    let ctx = p.ctx(Tenant::ROOT, ip);
    let ask = DeviceAsk { client_id, scope: &f.scope, resource: f.resource.as_deref() };
    for _ in 0..DECISIONS {
        let made = provider::device_start(&ctx, p.store, &mut p.draws(), p.provider, ip, ask).await?;
        let Some(d) = committed(p.store, made).await? else { continue };
        let page = page(p, &p.paths.app_device);
        return Ok(Json(json!({
            "device_code": d.device_code,
            "user_code": d.user_code,
            "verification_uri": page,
            "verification_uri_complete": format!("{page}?user_code={}", d.user_code),
            "expires_in": d.expires_in,
            "interval": d.interval,
        })));
    }
    Err(Code::RateLimited.into())
}

#[derive(Serialize)]
struct ConsentBody {
    client_name: String,
    client_id: String,
    /// Show this: a name proves nothing.
    redirect_uri: String,
    audience: String,
    scopes: Vec<ScopeBody>,
    first_party: bool,
    needs_fresh: bool,
}

#[derive(Serialize)]
struct ScopeBody {
    name: String,
    description: String,
    write: bool,
}

impl From<provider::Scope> for ScopeBody {
    fn from(s: provider::Scope) -> Self {
        Self { name: s.name, description: s.description, write: s.write }
    }
}

/// Write scopes need no proof in a session of a recent sign-in that approves them ([`owner::signed_in`]).
async fn needs_proof(ctx: &Ctx<'_>, store: &impl Reader, who: &InPerson, needs_fresh: bool) -> bool {
    needs_fresh && owner::signed_in(ctx, store, &who.0).await.is_err()
}

async fn consent<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(id): Path<String>,
) -> Result<Json<ConsentBody>> {
    let p = auth.auth();
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let c = provider::consent(&ctx, p.store, p.provider, &id).await?;
    let needs_fresh = needs_proof(&ctx, p.store, &who, c.needs_fresh).await;
    Ok(Json(ConsentBody {
        client_name: c.client.name,
        client_id: c.client.id,
        redirect_uri: c.redirect_uri,
        audience: c.audience,
        scopes: c.scopes.into_iter().map(Into::into).collect(),
        first_party: c.first_party,
        needs_fresh,
    }))
}

#[derive(Deserialize)]
struct DecideBody {
    allow: bool,
    /// Some of the scopes that the app asked for. Without them, all.
    #[serde(default)]
    scopes: Option<Vec<String>>,
}

impl DecideBody {
    async fn choice<'a>(&self, scopes: Option<&'a [&'a str]>, caller: &'a Caller) -> Result<Choice<'a>> {
        Ok(if self.allow { Choice::Allow { scopes, proof: caller.action_proof().await? } } else { Choice::Deny })
    }

    fn scopes(&self) -> Option<Vec<&str>> {
        self.scopes.as_ref().map(|s| s.iter().map(String::as_str).collect())
    }
}

async fn decide<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Path(id): Path<String>,
    Json(b): Json<DecideBody>,
) -> core::result::Result<Json<Value>, Refusal> {
    let p = auth.auth();
    let scopes = b.scopes();
    let choice = b.choice(scopes.as_deref(), &caller).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let d = provider::decide(&ctx, p.store, &mut p.draws(), p.provider, &who.0, &id, choice).await?;
    match &d.out.granted {
        Some(granted) => p.hooks.commit_consent(p.store, By { who: &who.0, ip: ctx.ip }, granted, d.writes).await?,
        None => p.store.commit(d.writes).await.map_err(Refused::from)?,
    }
    Ok(Json(json!({ "redirect": d.out.redirect })))
}

#[derive(Serialize)]
struct DeviceConsentBody {
    /// The app chose it. It proves nothing.
    client_name: String,
    client_id: String,
    /// When the app registered.
    client_created: UnixTime,
    /// The person compares it with the code on the device.
    user_code: String,
    audience: String,
    scopes: Vec<ScopeBody>,
    needs_fresh: bool,
    ip: Option<String>,
    created: UnixTime,
}

async fn device_consent<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(code): Path<String>,
) -> Result<Json<DeviceConsentBody>> {
    let p = auth.auth();
    per_user(&p, &who).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    for _ in 0..DECISIONS {
        let made = provider::device_consent(&ctx, p.store, p.provider, who.user()?, &code).await?;
        let Some(found) = committed(p.store, made).await? else { continue };
        let c = found.map_err(Refused)?;
        let needs_fresh = needs_proof(&ctx, p.store, &who, c.needs_fresh).await;
        return Ok(Json(DeviceConsentBody {
            client_name: c.client.name,
            client_id: c.client.id,
            client_created: c.client.created,
            user_code: c.user_code,
            audience: c.audience,
            scopes: c.scopes.into_iter().map(Into::into).collect(),
            needs_fresh,
            ip: c.ip,
            created: c.created,
        }));
    }
    Err(Refused(Code::Conflict))
}

async fn device_decide<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(code): Path<String>,
    caller: Caller,
    Json(b): Json<DecideBody>,
) -> core::result::Result<StatusCode, Refusal> {
    let p = auth.auth();
    per_user(&p, &who).await?;
    let scopes = b.scopes();
    let choice = b.choice(scopes.as_deref(), &caller).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    for _ in 0..DECISIONS {
        let made = provider::device_decide(&ctx, p.store, &mut p.draws(), p.provider, &who.0, &code, choice).await?;
        let done = match &made.out {
            Ok(Some(granted)) => {
                p.hooks.commit_consent(p.store, By { who: &who.0, ip: ctx.ip }, granted, made.writes).await
            }
            _ => p.store.commit(made.writes).await.map_err(Refusal::from),
        };
        match done {
            Err(Refusal::Auth(Code::Conflict)) => {}
            Err(e) => return Err(e),
            Ok(()) => return made.out.map(|_| StatusCode::NO_CONTENT).map_err(|code| Refused(code).into()),
        }
    }
    Err(Refused(Code::Conflict).into())
}

#[derive(Serialize)]
struct AppRow {
    id: GrantId,
    client: String,
    /// As the app calls itself. Nobody checked it.
    client_name: Option<String>,
    scope: String,
    created: UnixTime,
    last_used: UnixTime,
}

async fn apps<A: Service>(seen: Seen, who: InPerson, State(auth): St<A>) -> Result<Json<Vec<AppRow>>> {
    let p = auth.auth();
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let mut rows = Vec::new();
    for g in provider::grants(p.store, who.user()?).await? {
        let name = match provider::client(&ctx, p.store, &g.client).await {
            Ok(client) => Some(client.row.name),
            // The registration is gone. The person can still end the grant.
            Err(auth_chad_core::Error(Code::InvalidClient)) => None,
            Err(e) => return Err(e.into()),
        };
        rows.push(AppRow {
            id: g.id,
            client: g.client,
            client_name: name.filter(|name| !name.is_empty()),
            scope: g.scope,
            created: g.created,
            last_used: g.last_used,
        });
    }
    Ok(Json(rows))
}

async fn end_app<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(id): Path<String>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let id = GrantId::parse(&id).ok_or(Code::NotFound)?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let d = provider::revoke_grant(&ctx, p.store, &mut p.draws(), who.user()?, id).await?;
    p.store.commit(d.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize)]
struct WaitingBody {
    device: DeviceId,
    name: String,
    /// The person compares this with the device.
    fingerprint: String,
    /// The device's key, as a canonical JWK, for an application that shows a fingerprint of its own.
    public_key: String,
    /// With end-to-end encryption: the device's public encryption key. The approving client seals the identity key to
    /// it.
    #[serde(skip_serializing_if = "Option::is_none", with = "auth_chad_core::encoding::serde_b64::option")]
    enc_key: Option<Vec<u8>>,
    /// The suite of `enc_key`.
    #[serde(skip_serializing_if = "Option::is_none")]
    enc_suite: Option<DeviceSuite>,
    /// The request approves an existing device again, with a new encryption key: its old envelope is replaced.
    again: bool,
    #[serde(flatten)]
    needs: Option<Needs>,
    scope: String,
    data: String,
    ip: Option<String>,
    created: UnixTime,
}

/// What the approval needs, with `Config::with_machine_proofs`.
#[derive(Serialize)]
struct Needs {
    /// What an approval with the same `machine` makes, `user` or `machine`. `null`: the application refuses it.
    kind: Option<&'static str>,
    /// The approval as `kind` needs a passkey use now or, as a machine only, for a person without a passkey, a proof.
    needs_fresh: bool,
}

#[derive(Deserialize)]
struct WaitingQuery {
    /// As in the body of the approval.
    #[serde(default)]
    machine: bool,
}

/// The kind of an approved device, from the kind that the page asks for.
fn kind_of<A: Service>(p: &Parts<'_, A>, w: &device::Waiting, machine: bool) -> Result<DeviceKind> {
    let asked = if machine { DeviceKind::Machine } else { DeviceKind::User };
    let r = w.request();
    p.hooks.device_kind(&r.scope, &r.data, asked).ok_or(Refused(Code::Forbidden))
}

async fn waiting<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    State(auth): St<A>,
    Path(code): Path<String>,
    query: core::result::Result<Query<WaitingQuery>, QueryRejection>,
) -> Result<Json<WaitingBody>> {
    let p = auth.auth();
    per_user(&p, &who).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let w = device::find(&ctx, p.store, &code).await?;
    let r = w.request();
    if !p.hooks.may_approve(&who.0, &r.scope, &r.data).await {
        return Err(Refused(Code::Forbidden));
    }
    let needs = if p.config.machine_proofs {
        let kind = kind_of(&p, &w, query.is_ok_and(|q| q.machine)).ok();
        // Only a user device is approved again.
        let kind = kind.filter(|k| *k == DeviceKind::User || !w.again());
        let stale = caller.fresh::<APPROVE_FRESH>().is_err();
        let needs_fresh = match kind {
            Some(DeviceKind::Machine) => needs_proof(&ctx, p.store, &who, stale).await,
            _ => stale,
        };
        Some(Needs { kind: kind.map(DeviceKind::as_str), needs_fresh })
    } else {
        None
    };
    Ok(Json(WaitingBody {
        device: r.device,
        name: r.name.clone(),
        fingerprint: w.fingerprint(),
        public_key: r.public_key.clone(),
        enc_key: r.enc_key.clone(),
        enc_suite: w.enc_suite(),
        again: w.again(),
        needs,
        scope: r.scope.clone(),
        data: r.data.clone(),
        ip: r.ip.clone(),
        created: r.created,
    }))
}

/// What the mail of a proof says about a request that the caller may approve as a machine.
pub(crate) struct MachineAsk {
    pub action: String,
    pub name: String,
    pub scope: String,
    pub user_code: String,
    pub fingerprint: String,
    pub data: String,
}

/// The waiting request of `code`, if the caller may approve it as a machine. A user device needs a passkey use, so it gets
/// `step_up_required` and no proof.
pub(crate) async fn machine_ask<A: Service>(
    p: &Parts<'_, A>,
    ctx: &Ctx<'_>,
    who: &InPerson,
    code: &str,
) -> Result<MachineAsk> {
    per_user(p, who).await?;
    let w = device::find(ctx, p.store, code).await?;
    let r = w.request();
    if w.again() || !p.hooks.may_approve(&who.0, &r.scope, &r.data).await {
        return Err(Refused(Code::Forbidden));
    }
    if kind_of(p, &w, true)? != DeviceKind::Machine {
        return Err(Refused(Code::StepUp));
    }
    Ok(MachineAsk {
        action: w.machine_action()?,
        name: r.name.clone(),
        scope: r.scope.clone(),
        user_code: w.user_code(),
        fingerprint: w.fingerprint(),
        data: r.data.clone(),
    })
}

/// Looking up user codes is limited for each user, so that nobody can try many.
pub(crate) async fn per_user<A: Service>(p: &crate::Parts<'_, A>, who: &InPerson) -> Result<()> {
    let key = format!("user.{}", who.user()?);
    match p.limit {
        Some(n) if !shared::allow(p.store, &mut p.draws(), &key, p.now, n).await? => Err(Refused(Code::RateLimited)),
        _ => Ok(()),
    }
}

#[derive(Deserialize, Default)]
struct ApproveBody {
    /// The device acts as itself, and not as the user.
    #[serde(default)]
    machine: bool,
    /// The application's own data, for [`Hooks::commit_approve`](crate::Hooks::commit_approve).
    #[serde(default)]
    app: Value,
    /// With end-to-end encryption, for a user device that sent an encryption key: the identity key, sealed to it.
    #[serde(default)]
    envelope: Option<DeviceEnvelope>,
}

/// The passkey use of the person who approves, or none where `Config::with_machine_proofs` lets a machine take a proof. As
/// [`FreshLogin`], it refuses before the path and the body are read.
struct Approver(Option<Fresh<APPROVE_FRESH>>);

impl<A: Service> FromRequestParts<Arc<A>> for Approver {
    type Rejection = Refused;

    fn from_request_parts(
        parts: &mut axum::http::request::Parts,
        auth: &Arc<A>,
    ) -> impl Future<Output = Result<Self>> + Send {
        std::future::ready(match Caller::of(parts).and_then(Caller::fresh) {
            Ok(fresh) => Ok(Self(Some(fresh))),
            Err(Refused(Code::StepUp)) if auth.auth().config.machine_proofs => Ok(Self(None)),
            Err(e) => Err(e),
        })
    }
}

/// How often a decision starts again because the device polled at the same moment.
const POLL_RETRIES: usize = 3;

/// A user device needs a passkey use, on every path. The kind comes from the hook, in this request: a proof that the person
/// made for a machine is not read for a user device.
async fn approve<A: Service>(
    seen: Seen,
    who: InPerson,
    caller: Caller,
    Approver(fresh): Approver,
    State(auth): St<A>,
    Path(code): Path<String>,
    Json(b): Json<ApproveBody>,
) -> core::result::Result<StatusCode, Refusal> {
    let p = auth.auth();
    per_user(&p, &who).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let mut w = device::find(&ctx, p.store, &code).await?;
    if !p.hooks.may_approve(&who.0, &w.request().scope, &w.request().data).await {
        return Err(Code::Forbidden.into());
    }
    let kind = kind_of(&p, &w, b.machine)?;
    if fresh.is_none() && kind != DeviceKind::Machine {
        return Err(Code::StepUp.into());
    }
    let sealed = p.e2ee && kind == DeviceKind::User && w.request().enc_key.is_some();
    e2ee::expect(sealed, b.envelope.as_ref())?;
    let proof = if fresh.is_none() { caller.action_proof().await? } else { None };
    let mut retries = POLL_RETRIES;
    loop {
        let mut d = match fresh {
            Some(fresh) => device::approve(&ctx, p.store, &mut p.draws(), fresh, &w, kind).await?,
            None => device::approve_machine(&ctx, p.store, &mut p.draws(), &who.0, proof, &w).await?,
        };
        if let Some(envelope) = &b.envelope {
            d.writes.push(e2ee::device(&ctx, p.store, d.out.user, d.out.id, w.enc_suite(), envelope).await?);
        }
        let by = By { who: &who.0, ip: ctx.ip };
        match p.hooks.commit_approve(p.store, by, w.request(), kind, &b.app, d.writes).await {
            Err(Refusal::Auth(Code::Conflict)) if retries > 0 => {
                w = w.after_poll(&ctx, p.store).await?.ok_or(Code::Conflict)?;
                retries -= 1;
            }
            done => return done.map(|()| StatusCode::NO_CONTENT),
        }
    }
}

async fn deny<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(code): Path<String>,
) -> Result<StatusCode> {
    let p = auth.auth();
    per_user(&p, &who).await?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let mut w = device::find(&ctx, p.store, &code).await?;
    if !p.hooks.may_approve(&who.0, &w.request().scope, &w.request().data).await {
        return Err(Refused(Code::Forbidden));
    }
    let mut retries = POLL_RETRIES;
    loop {
        let d = device::deny(&ctx, &mut p.draws(), who.user()?, &w);
        match p.store.commit(d.writes).await {
            Err(CommitError::Stale(_)) if retries > 0 => {
                w = w.after_poll(&ctx, p.store).await?.ok_or(Code::Conflict)?;
                retries -= 1;
            }
            done => return Ok(done.map(|()| StatusCode::NO_CONTENT)?),
        }
    }
}

#[derive(Serialize)]
struct DeviceRow {
    id: DeviceId,
    name: String,
    kind: &'static str,
    scope: String,
    /// The device's key, as a canonical JWK.
    public_key: String,
    /// The application's own data, from the request.
    data: String,
    created: UnixTime,
    revoked: bool,
}

#[derive(Deserialize)]
struct DeviceQuery {
    /// `user` or `machine`: only devices of this kind.
    #[serde(default)]
    kind: Option<String>,
}

async fn devices<A: Service>(
    who: InPerson,
    State(auth): St<A>,
    Query(q): Query<DeviceQuery>,
) -> Result<Json<Vec<DeviceRow>>> {
    let mut rows = device::list(auth.auth().store, who.user()?).await?;
    if let Some(kind) = q.kind.as_deref() {
        if !matches!(kind, "user" | "machine") {
            return Err(Refused(Code::InvalidRequest));
        }
        rows.retain(|d| d.kind.as_str() == kind);
    }
    let row = |d: auth_chad_core::rows::Device| DeviceRow {
        id: d.id,
        name: d.name,
        kind: d.kind.as_str(),
        scope: d.scope,
        public_key: d.public_key,
        data: d.data,
        created: d.created,
        revoked: d.revoked,
    };
    Ok(Json(rows.into_iter().map(row).collect()))
}

async fn revoke_device<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(id): Path<String>,
) -> core::result::Result<StatusCode, Refusal> {
    let user = who.user()?;
    let p = auth.auth();
    let id = DeviceId::parse(&id).ok_or(Code::NotFound)?;
    let found = device::list(p.store, user).await?.into_iter().find(|d| d.id == id).ok_or(Code::NotFound)?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let d = device::revoke(&ctx, p.store, &mut p.draws(), user, id).await?;
    p.hooks.commit_revoke(p.store, By { who: &who.0, ip: ctx.ip }, &found, d.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct RenameBody {
    name: String,
}

async fn rename_device<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Path(id): Path<String>,
    Json(b): Json<RenameBody>,
) -> core::result::Result<StatusCode, Refusal> {
    let user = who.user()?;
    let p = auth.auth();
    let id = DeviceId::parse(&id).ok_or(Code::NotFound)?;
    let found = device::list(p.store, user).await?.into_iter().find(|d| d.id == id).ok_or(Code::NotFound)?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let d = device::rename(&ctx, p.store, &mut p.draws(), user, id, &b.name).await?;
    p.hooks.commit_rename(p.store, By { who: &who.0, ip: ctx.ip }, &found, d.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}
