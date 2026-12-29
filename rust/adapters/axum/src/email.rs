use std::sync::Arc;

use auth_chad_api_key as api_key;
use auth_chad_core::Tenant;
use auth_chad_core::{Code, CommitError, EmailLinks, Store as _};
use auth_chad_email::About;
use auth_chad_email::confirm;
use auth_chad_email::sign_in::{self, Answer, Asked};
use auth_chad_email::{
    self as email, CODE_MINUTES, CODES_PER_MINUTE, Checked, OpenSignup, Outbox, SIGNUP_INVITE_MINUTES,
};
use auth_chad_provider as provider;
use auth_chad_recovery::Machine;
use auth_chad_session as session;
use axum::extract::rejection::JsonRejection;
use axum::extract::{FromRequest, Request, State};
use axum::http::{HeaderMap, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::external::{self, Login};
use crate::extract::{FreshLogin, InPerson, MaybeProof, Public, Seen};
use crate::key_change::{Target, Whose, target};
use crate::oauth::{MachineAsk, machine_ask, per_user};
use crate::place::{PlaceBy, new_place};
use crate::routes::{SENSITIVE, opened_with, page};
use crate::{CaptchaFor, DECISIONS, Hooks, Parts, Refusal, Refused, Service, committed, deliver};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/me/identifier/start", post(start::<A>))
        .route("/me/identifier", post(finish::<A>))
        .route("/signup/code/start", post(signup_start::<A>))
        .route("/signup/code", post(signup_finish::<A>))
        .route("/sign-in/email", post(sign_in_start::<A>))
        .route("/sign-in/email/finish", post(sign_in_finish::<A>))
        .route("/sign-in/email/peek", post(sign_in_peek::<A>))
        .route("/confirm/email", post(confirm_start::<A>))
}

#[derive(Deserialize)]
struct StartBody {
    address: String,
}

#[derive(Serialize)]
struct Started {
    state: String,
    minutes: u64,
    /// Of a native app: the login at another provider that now waits for this mail.
    #[serde(skip_serializing_if = "Option::is_none")]
    identity: Option<String>,
}

#[derive(Deserialize)]
struct SignInStart {
    address: String,
    /// The login to link, if the person wants that.
    #[serde(flatten)]
    login: Login,
    /// For [`Hooks::captcha`].
    #[serde(default)]
    captcha: Option<String>,
}

async fn start<A: Service>(
    seen: Seen,
    who: InPerson,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<StartBody>,
) -> Result<Json<Started>> {
    let p = auth.auth();
    if p.email.is_none() {
        return Err(Refused(Code::NotFound));
    }
    let ctx = seen.ctx(&p, who.0.tenant());
    let made = email::change_start(&ctx, p.store, &mut p.draws(), &Outbox, fresh.0, seen.ip(), &b.address).await?;
    p.store.commit(made.writes).await?;
    Ok(Json(Started { state: made.out, minutes: CODE_MINUTES, identity: None }))
}

#[derive(Deserialize)]
struct FinishBody {
    state: String,
    code: String,
}

#[derive(Serialize)]
struct Changed {
    identifier: String,
}

async fn finish<A: Service>(
    seen: Seen,
    who: InPerson,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<FinishBody>,
) -> core::result::Result<Json<Changed>, Refusal> {
    let p = auth.auth();
    if p.email.is_none() {
        return Err(Code::NotFound.into());
    }
    let ctx = seen.ctx(&p, who.0.tenant());
    let done =
        email::change_finish(&ctx, p.store, &mut p.draws(), &Outbox, fresh.0, seen.ip(), &b.state, &b.code).await?;
    match done.out {
        Checked::Wrong => {
            p.store.commit(done.writes).await?;
            Err(Code::WrongCode.into())
        }
        Checked::Right(address) => {
            let user = who.0.in_person()?;
            p.hooks.commit_identifier(p.store, user, &address, done.writes).await?;
            Ok(Json(Changed { identifier: address.key }))
        }
    }
}

#[derive(Deserialize)]
struct SignupStart {
    address: String,
    /// For [`Hooks::captcha`].
    #[serde(default)]
    captcha: Option<String>,
}

async fn signup_start<A: Service>(
    ip: Public,
    State(auth): St<A>,
    headers: HeaderMap,
    Json(b): Json<SignupStart>,
) -> Result<Json<Started>> {
    let p = auth.auth();
    let settings = p.email.and_then(|e| e.signup.as_ref()).ok_or(Code::SignupClosed)?;
    p.captcha(CaptchaFor::SignupCode, b.captcha.as_deref(), ip.0.as_deref(), &headers).await?;
    let ctx = p.ctx(Tenant::ROOT, ip.0.as_deref());
    let made =
        email::signup_start(&ctx, p.store, &mut p.draws(), &Outbox, settings, ip.0.as_deref(), &b.address).await?;
    p.store.commit(made.writes).await?;
    Ok(Json(Started { state: made.out, minutes: CODE_MINUTES, identity: None }))
}

#[derive(Serialize)]
struct Invited {
    invite: String,
    minutes: u64,
}

async fn signup_finish<A: Service>(ip: Public, State(auth): St<A>, Json(b): Json<FinishBody>) -> Result<Json<Invited>> {
    let p = auth.auth();
    p.email.and_then(|e| e.signup.as_ref()).ok_or(Code::SignupClosed)?;
    let ctx = p.ctx(Tenant::ROOT, ip.0.as_deref());
    let data = |a: &auth_chad_core::email::Address| p.hooks.open_invite_data(a);
    let done = email::signup_finish(&ctx, p.store, &mut p.draws(), ip.0.as_deref(), &b.state, &b.code, data).await?;
    p.store.commit(done.writes).await?;
    match done.out {
        Checked::Wrong => Err(Refused(Code::WrongCode)),
        Checked::Right(invite) => Ok(Json(Invited { invite, minutes: SIGNUP_INVITE_MINUTES })),
    }
}

/// Sign-in by email link needs the setting and email identity, so that every identifier is a proved address.
pub(crate) fn links<A: Service>(p: &Parts<'_, A>) -> Result<EmailLinks> {
    p.config.email_links.filter(|_| p.email.is_some()).ok_or(Refused(Code::NotFound))
}

async fn mail_link<A: Service>(auth: &A, ip: Option<&str>, asked: &Asked) -> Result<()> {
    let p = auth.auth();
    let may_join = p.hooks.may_join(p.store, asked.address()).await;
    let defaults = OpenSignup::default();
    let lists = p.email.and_then(|e| e.signup.as_ref()).unwrap_or(&defaults);
    let ctx = p.ctx(Tenant::ROOT, ip);
    // Each conflict is another code to this address that took its place in the limit, so the limit ends this.
    for _ in 0..=CODES_PER_MINUTE {
        let made = sign_in::mail(&ctx, p.store, &mut p.draws(), &Outbox, lists, ip, asked, may_join).await?;
        match p.store.commit(made.writes).await {
            Ok(()) => {
                deliver(auth).await?;
                return Ok(());
            }
            Err(CommitError::Backend) => return Err(Refused(Code::Backend)),
            Err(CommitError::Duplicate(_) | CommitError::Stale(_)) => {}
        }
    }
    Err(Refused(Code::Conflict))
}

/// Answers before the work that depends on the address, so that neither the answer nor its time shows if there is an
/// account.
async fn sign_in_start<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: Result<MaybeProof>,
    headers: HeaderMap,
    Json(b): Json<SignInStart>,
) -> Result<Response> {
    let p = auth.auth();
    links(&p)?;
    p.captcha(CaptchaFor::EmailSignIn, b.captcha.as_deref(), ip.as_deref(), &headers).await?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let waits = external::wait(&p, &ctx, &headers, proof, &b.login).await?;
    let name = waits.as_ref().map(|w| w.name);
    let mut made = sign_in::start(&ctx, p.store, &mut p.draws(), ip.as_deref(), &b.address, name).await?;
    let (identity, cookie) = match waits {
        Some(w) => {
            made.writes.extend(w.writes);
            (w.identity, w.cookie)
        }
        // The person signs in without the login that waits here, so nobody can link it later.
        None => (None, external::drop_waiting(&p, &headers)),
    };
    p.store.commit(made.writes).await?;
    let (state, asked) = made.out;
    let mut res = Json(Started { state, minutes: sign_in::minutes(&ctx), identity }).into_response();
    if let Some(value) = cookie {
        res.headers_mut().append(header::SET_COOKIE, value);
    }
    let worker = Arc::clone(&auth);
    tokio::spawn(async move { mail_link(worker.as_ref(), ip.as_deref(), &asked).await.ok() });
    Ok(res)
}

/// The link: `token`, with the `state` of the client that asked or the typed `address`, or alone with
/// `EmailLinks::confirm_by_press`. The code: `state` and `code`.
#[derive(Deserialize)]
struct SignInBody {
    #[serde(default)]
    token: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    address: Option<String>,
    #[serde(default)]
    code: Option<String>,
    /// The login that the person agreed to link. Without it, the sign-in links nothing.
    #[serde(flatten)]
    login: Login,
    /// The application's own data, for [`Hooks::commit_sign_in`].
    #[serde(default)]
    app: serde_json::Value,
}

async fn sign_in_finish<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<SignInBody>,
) -> core::result::Result<Response, Refusal> {
    let p = auth.auth();
    links(&p)?;
    let answer = match (&b.token, &b.code, &b.state) {
        (Some(token), None, state) => Answer::Link { token, state: state.as_deref(), address: b.address.as_deref() },
        (None, Some(code), Some(state)) => Answer::Code { state, code },
        _ => return Err(Code::InvalidRequest.into()),
    };
    let bind = page(&p, &headers, &proof)?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let mut draws = p.draws();
    let done = sign_in::finish(&ctx, p.store, &mut draws, ip.as_deref(), answer).await?;
    let mut writes = done.writes;
    let Checked::Right(signed_in) = done.out else {
        p.store.commit(writes).await?;
        return Err(Code::WrongCode.into());
    };
    let user = signed_in.user.id;
    let next = session::open(&ctx, p.store, &mut draws, &signed_in.proved, bind).await?;
    writes.extend(next.writes);
    if signed_in.created {
        writes.extend(new_place(&p, &ctx, PlaceBy::User, user.0).await?);
    }
    // The mail is the harder part for the person, so a login that cannot be linked does not stop the sign-in.
    let linked = external::link_waiting(&p, &ctx, &headers, &proof, &b.login, &signed_in).await?;
    let link = linked.map(|(outcome, more)| {
        writes.extend(more);
        outcome
    });
    p.hooks.commit_sign_in(p.store, &signed_in, &b.app, writes).await?;
    Ok(opened_with(&p, user, next.out, bind, None, link))
}

#[derive(Deserialize)]
struct PeekBody {
    token: String,
}

#[derive(Serialize)]
struct Peeked {
    address: String,
}

/// The masked address of a link, for its page in another browser (`EmailLinks::confirm_by_press`). It uses nothing up.
async fn sign_in_peek<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Json(b): Json<PeekBody>,
) -> Result<Json<Peeked>> {
    let p = auth.auth();
    links(&p)?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    Ok(Json(Peeked { address: sign_in::peek(&ctx, p.store, &b.token).await? }))
}

#[derive(Deserialize)]
struct ConfirmBody {
    /// Without details: the name of the action. With them, it is optional, and it must be theirs.
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    api_key: Option<KeyAsk>,
    #[serde(default)]
    tenant_key: Option<TenantKeyAsk>,
    #[serde(default)]
    owner_key: Option<OwnerKeyAsk>,
    #[serde(default)]
    rotate_key: Option<RotateKeyAsk>,
    #[serde(default)]
    renew_key: Option<RenewKeyAsk>,
    #[serde(default)]
    connect_app: Option<AppAsk>,
    #[serde(skip)]
    approve_machine: Option<MachineCodeAsk>,
}

/// With `Config::with_machine_proofs` only. Without it, the field is one that the route does not know.
#[derive(Deserialize)]
struct ConfirmMachineBody {
    #[serde(flatten)]
    body: ConfirmBody,
    #[serde(default)]
    approve_machine: Option<MachineCodeAsk>,
}

struct ConfirmAsk(ConfirmBody);

impl<A: Service> FromRequest<Arc<A>> for ConfirmAsk {
    type Rejection = JsonRejection;

    async fn from_request(req: Request, auth: &Arc<A>) -> core::result::Result<Self, JsonRejection> {
        if !auth.auth().config.machine_proofs {
            return Json::from_request(req, auth).await.map(|Json(body)| Self(body));
        }
        let Json(ConfirmMachineBody { body, approve_machine }) = Json::from_request(req, auth).await?;
        Ok(Self(ConfirmBody { approve_machine, ..body }))
    }
}

/// The request of a program that the person approves as a machine.
#[derive(Deserialize)]
struct MachineCodeAsk {
    user_code: String,
}

/// The details of a new API key, as `POST /keys` gets them.
#[derive(Deserialize)]
struct KeyAsk {
    name: String,
    scopes: Vec<String>,
    lifetime: u64,
}

/// The details of a new API key of a tenant, as `POST /tenants/{name}/keys` gets them.
#[derive(Deserialize)]
struct TenantKeyAsk {
    /// The name of the tenant.
    tenant: String,
    #[serde(flatten)]
    key: KeyAsk,
}

/// The details of a new API key of an owner, as `POST /owners/{owner}/keys` gets them.
#[derive(Deserialize)]
struct OwnerKeyAsk {
    owner: String,
    label: String,
    #[serde(flatten)]
    key: KeyAsk,
}

/// A key that exists: of the tenant with this name, of this owner, or, without both, of the person.
#[derive(Deserialize)]
struct KeyNamed {
    id: String,
    #[serde(default)]
    tenant: Option<String>,
    #[serde(default)]
    owner: Option<String>,
}

impl KeyNamed {
    fn whose(&self) -> Result<Whose<'_>> {
        match (&self.tenant, &self.owner) {
            (None, None) => Ok(Whose::Own),
            (Some(name), None) => Ok(Whose::Tenant(name)),
            (None, Some(owner)) => Ok(Whose::Owner(owner)),
            (Some(_), Some(_)) => Err(Refused(Code::InvalidRequest)),
        }
    }
}

#[derive(Deserialize)]
struct RotateKeyAsk {
    #[serde(flatten)]
    key: KeyNamed,
    overlap: u64,
}

#[derive(Deserialize)]
struct RenewKeyAsk {
    #[serde(flatten)]
    key: KeyNamed,
    lifetime: u64,
}

/// The details of a consent: the request of the consent page or a user code, and the scopes that the person grants.
#[derive(Deserialize)]
struct AppAsk {
    #[serde(default)]
    request: Option<String>,
    #[serde(default)]
    user_code: Option<String>,
    scopes: Vec<String>,
}

/// What a confirmed action approves, as the mail shows it.
enum Details {
    Key { name: String, scopes: String, lifetime: u64 },
    TenantKey { tenant: String, name: String, scopes: String, lifetime: u64 },
    OwnerKey { owner: String, label: String, name: String, scopes: String, lifetime: u64 },
    RotateKey { key: Target, overlap: u64 },
    RenewKey { key: Target, lifetime: u64 },
    App { app: String, scopes: String },
    Machine(MachineAsk),
}

impl Details {
    /// What the mail shows as [`About`]. A machine has a mail of its own.
    fn about(&self) -> Option<About<'_>> {
        Some(match self {
            Self::Key { name, scopes, lifetime } => About::ApiKey { name, scopes, lifetime: *lifetime },
            Self::TenantKey { tenant, name, scopes, lifetime } => {
                About::TenantKey { tenant, name, scopes, lifetime: *lifetime }
            }
            Self::OwnerKey { owner, label, name, scopes, lifetime } => {
                About::OwnerKey { owner, label, name, scopes, lifetime: *lifetime }
            }
            Self::RotateKey { key: Target { owner, name, scope, .. }, overlap } => {
                About::RotateKey { owner, name, scopes: scope, overlap: *overlap }
            }
            Self::RenewKey { key: Target { owner, name, scope, .. }, lifetime } => {
                About::RenewKey { owner, name, scopes: scope, lifetime: *lifetime }
            }
            Self::App { app, scopes } => About::ConnectApp { app, scopes },
            Self::Machine(_) => return None,
        })
    }
}

fn sorted(scopes: &[String]) -> Vec<&str> {
    let mut out: Vec<&str> = scopes.iter().map(String::as_str).collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// [`details`] of a key of an owner, a rotation or a renewal.
async fn key_details<A: Service>(
    p: &Parts<'_, A>,
    seen: &Seen,
    who: &InPerson,
    b: &ConfirmBody,
) -> Result<(String, Details)> {
    match (&b.owner_key, &b.rotate_key, &b.renew_key) {
        (Some(OwnerKeyAsk { owner, label, key }), None, None) => {
            let asked: Vec<&str> = key.scopes.iter().map(String::as_str).collect();
            let owner = crate::owner_key::manager(p, who, owner, &asked).await?;
            let keys = p.owner_keys.ok_or(Code::NotFound)?;
            let request = api_key::Request { name: &key.name, scopes: &asked, lifetime: key.lifetime };
            let scopes = api_key::owner::check(&seen.ctx(p, Tenant::ROOT), keys, label, &request)?.join(" ");
            let action = api_key::owner::action(owner, label, &request);
            let (name, label) = (key.name.trim_ascii().into(), label.clone());
            Ok((action, Details::OwnerKey { owner: owner.to_string(), label, name, scopes, lifetime: key.lifetime }))
        }
        (None, Some(RotateKeyAsk { key, overlap }), None) => {
            if *overlap > p.config.limits.key_overlap {
                return Err(Refused(Code::InvalidRequest));
            }
            let key = target(p, who, key.whose()?, &key.id).await?;
            Ok((api_key::rotate_key_action(key.id, *overlap), Details::RotateKey { key, overlap: *overlap }))
        }
        (None, None, Some(RenewKeyAsk { key, lifetime })) => {
            let whose = key.whose()?;
            let longest = match whose {
                Whose::Own => p.config.limits.api_key,
                Whose::Tenant(_) => p.config.limits.tenant_key,
                Whose::Owner(_) => p.config.limits.owner_key,
            };
            if !(1..=longest).contains(lifetime) {
                return Err(Refused(Code::InvalidRequest));
            }
            let key = target(p, who, whose, &key.id).await?;
            Ok((api_key::renew_key_action(key.id, *lifetime), Details::RenewKey { key, lifetime: *lifetime }))
        }
        _ => Err(Refused(Code::InvalidRequest)),
    }
}

/// The action of the details in the body and what the mail shows, from the server's own rows: the name of an app is
/// the one that it registered.
async fn details<A: Service>(
    p: &Parts<'_, A>,
    seen: &Seen,
    who: &InPerson,
    b: &ConfirmBody,
) -> Result<(String, Option<Details>)> {
    let ctx = seen.ctx(p, Tenant::ROOT);
    let machine = b.approve_machine.as_ref();
    let keyed = b.owner_key.is_some() || b.rotate_key.is_some() || b.renew_key.is_some();
    let other = b.api_key.is_some() || b.tenant_key.is_some() || b.connect_app.is_some() || machine.is_some();
    let detailed = keyed || other;
    if detailed && !ctx.config.email_links.is_some_and(|l| l.approve_access) {
        return Err(Refused(Code::Forbidden));
    }
    if keyed && other {
        return Err(Refused(Code::InvalidRequest));
    }
    let (action, details) = match (&b.api_key, &b.tenant_key, &b.connect_app, machine) {
        (None, None, None, None) if keyed => key_details(p, seen, who, b).await?,
        (None, None, None, None) => return b.action.clone().map(|a| (a, None)).ok_or(Refused(Code::InvalidRequest)),
        (Some(k), None, None, None) => {
            let keys = p.api_keys.ok_or(Code::NotFound)?;
            let asked: Vec<&str> = k.scopes.iter().map(String::as_str).collect();
            let request = api_key::Request { name: &k.name, scopes: &asked, lifetime: k.lifetime };
            let scopes = api_key::check(&seen.ctx(p, who.0.tenant()), keys, &request)?;
            if !p.hooks.may_create_key(&who.0, &scopes).await {
                return Err(Refused(Code::Forbidden));
            }
            let action = api_key::action(&request);
            let name = k.name.trim_ascii().into();
            (action, Details::Key { name, scopes: scopes.join(" "), lifetime: k.lifetime })
        }
        (None, Some(TenantKeyAsk { tenant, key }), None, None) => {
            let keys = p.tenant_keys.ok_or(Code::NotFound)?;
            let asked: Vec<&str> = key.scopes.iter().map(String::as_str).collect();
            let (_, t, _) = crate::tenant_key::manager(p, who, tenant, &asked).await?;
            let request = api_key::Request { name: &key.name, scopes: &asked, lifetime: key.lifetime };
            let scopes = api_key::tenant::check(&ctx, keys, &request)?.join(" ");
            let action = api_key::tenant::action(t.id, &request);
            let name = key.name.trim_ascii().into();
            (action, Details::TenantKey { tenant: t.name, name, scopes, lifetime: key.lifetime })
        }
        (None, None, Some(a), None) => {
            let scopes = sorted(&a.scopes);
            let (action, app, asked) = match (&a.request, &a.user_code) {
                (Some(id), None) => {
                    let c = provider::consent(&ctx, p.store, p.provider, id).await?;
                    (provider::consent_action(id, &scopes), c.client.name, c.scopes)
                }
                (None, Some(code)) => {
                    per_user(p, who).await?;
                    let c = device_shown(p, &ctx, who, code).await?;
                    let action = provider::device_consent_action(code, &scopes).ok_or(Code::NotFound)?;
                    (action, c.client.name, c.scopes)
                }
                _ => return Err(Refused(Code::InvalidRequest)),
            };
            if scopes.is_empty() || !scopes.iter().all(|s| asked.iter().any(|a| a.name == *s)) {
                return Err(Refused(Code::InvalidScope));
            }
            // Scopes without a write scope need no proof, so they get no mail.
            if !provider::needs_fresh(p.provider, &scopes.join(" ")) {
                return Err(Refused(Code::InvalidRequest));
            }
            (action, Details::App { app, scopes: scopes.join(" ") })
        }
        (None, None, None, Some(m)) => {
            let ask = machine_ask(p, &ctx, who, &m.user_code).await?;
            (ask.action.clone(), Details::Machine(ask))
        }
        _ => return Err(Refused(Code::InvalidRequest)),
    };
    match &b.action {
        Some(named) if *named != action => Err(Refused(Code::InvalidRequest)),
        _ => Ok((action, Some(details))),
    }
}

/// The request of a user code, as its consent page shows it. It counts wrong codes.
async fn device_shown<A: Service>(
    p: &Parts<'_, A>,
    ctx: &auth_chad_core::Ctx<'_>,
    who: &InPerson,
    code: &str,
) -> Result<provider::DeviceConsent> {
    for _ in 0..DECISIONS {
        let made = provider::device_consent(ctx, p.store, p.provider, who.user()?, code).await?;
        if let Some(found) = committed(p.store, made).await? {
            return found.map_err(Refused);
        }
    }
    Err(Refused(Code::Conflict))
}

/// Mails a code that confirms an action. The client sends `<state>:<code>` in the header `email-proof` of that action.
async fn confirm_start<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    ConfirmAsk(b): ConfirmAsk,
) -> Result<Json<Started>> {
    let p = auth.auth();
    links(&p)?;
    let (action, details) = details(&p, &seen, &who, &b).await?;
    let ctx = seen.ctx(&p, who.0.tenant());
    let mut draws = p.draws();
    let made = if let Some(Details::Machine(ask)) = &details {
        let machine = Machine::new(&ask.name, &ask.scope, &ask.user_code, &ask.fingerprint).with_data(&ask.data);
        confirm::start_machine(&ctx, p.store, &mut draws, &who.0, machine).await?
    } else {
        let about = details.as_ref().and_then(Details::about);
        confirm::start(&ctx, p.store, &mut draws, &Outbox, &who.0, &action, about).await?
    };
    p.store.commit(made.writes).await?;
    Ok(Json(Started { state: made.out, minutes: sign_in::minutes(&ctx), identity: None }))
}
