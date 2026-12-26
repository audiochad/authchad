//! Sign-in with a password (spec 22), with the feature `password`: the routes, and the hashes on blocking threads.
//!
//! A bounded number of hashes run at once (`Auth::with_password_hashes`), each with the memory of
//! [`auth_chad_password::Argon2id::memory_kib`].
//! A request waits up to [`WAIT`] for its turn, then gets `rate_limited` with `Retry-After: 5`, the same for every
//! identifier.
//!
//! The routes are there only while sign-in with a password is on when the router is built. Every count needs the client
//! address (`ConnectInfo`, or the proxy settings): without it a route answers `backend`.

use std::sync::Arc;
use std::time::Duration;

use auth_chad_core::{Approval, Code, Ctx, Decision, Draws as _, Error, Keys, PasswordSignIn, Store as _, Tenant};
use auth_chad_password::device::DEVICE_SECS;
use auth_chad_password::manage::{self, REMOVE_ACTION, SET_ACTION};
use auth_chad_password::{Argon2id, Check, Hasher as _, NewHash, Password, Salt, Verified, proof, sign_in};
use auth_chad_session as session;
use auth_chad_signup::Permission;
use axum::extract::State;
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::extract::{Action, Confirmed, InPerson, MaybeProof, Public, Seen, cookie};
use crate::place::{PlaceBy, new_place};
use crate::routes::{SENSITIVE, forget, opened, opened_device, page};
use crate::tenant::{Here, signup_tenant};
use crate::{CaptchaFor, DECISIONS, Hooks, OsDraws, Parts, Refusal, Refused, Service, committed};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;
type Answered<T> = core::result::Result<T, Answer>;

/// The longest wait for a turn to hash.
pub const WAIT: Duration = Duration::from_secs(5);

/// The cookie of a device token, scoped to the auth path. Browsers refuse `__Secure-` cookies without TLS.
const DEVICE_COOKIE: &str = "__Secure-password-device";
const LOCAL_DEVICE_COOKIE: &str = "password-device";

const fn device_cookie_name(secure: bool) -> &'static str {
    if secure { DEVICE_COOKIE } else { LOCAL_DEVICE_COOKIE }
}

/// `HttpOnly`, `Secure` with TLS, `SameSite=Strict`, for the auth path only.
pub(crate) fn device_cookie<A: Service>(p: &Parts<'_, A>, token: &str) -> Option<HeaderValue> {
    let path = if p.paths.mount.is_empty() { "/" } else { &p.paths.mount };
    let flag = if p.secure { "; Secure" } else { "" };
    let name = device_cookie_name(p.secure);
    let text = format!("{name}={token}; Path={path}; HttpOnly; SameSite=Strict; Max-Age={DEVICE_SECS}{flag}");
    HeaderValue::from_str(&text).ok()
}

/// A refusal of a password route. A busy hasher is `rate_limited` with `Retry-After: 5`.
#[derive(Debug)]
enum Answer {
    Refusal(Refusal),
    Busy,
}

impl From<Refusal> for Answer {
    fn from(r: Refusal) -> Self {
        Self::Refusal(r)
    }
}

impl From<Refused> for Answer {
    fn from(r: Refused) -> Self {
        Self::Refusal(Refusal::Auth(r.0))
    }
}

impl From<Code> for Answer {
    fn from(c: Code) -> Self {
        Self::Refusal(Refusal::Auth(c))
    }
}

impl From<auth_chad_core::store::CommitError> for Answer {
    fn from(e: auth_chad_core::store::CommitError) -> Self {
        Self::Refusal(e.into())
    }
}

impl From<Error> for Answer {
    fn from(e: Error) -> Self {
        Self::from(Refused::from(e))
    }
}

impl axum::response::IntoResponse for Answer {
    fn into_response(self) -> Response {
        match self {
            Self::Refusal(r) => r.into_response(),
            Self::Busy => {
                let mut res = Refused(Code::RateLimited).into_response();
                res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("5"));
                res
            }
        }
    }
}

/// The hasher of a server and the bound of hashes at once.
#[derive(Clone)]
pub(crate) struct Passwords {
    hasher: Argon2id,
    slots: Arc<Semaphore>,
}

impl core::fmt::Debug for Passwords {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Passwords({:?}, {} free)", self.hasher, self.slots.available_permits())
    }
}

/// The default bound: the processors of the machine, at most 8. With the profile that is at most 152 MiB at once.
fn default_slots() -> usize {
    std::thread::available_parallelism().map_or(1, usize::from).min(8)
}

impl Passwords {
    /// One Argon2id now, for the dummy hash.
    pub(crate) fn new(keys: &Keys, settings: &PasswordSignIn) -> core::result::Result<Self, Error> {
        let hasher = Argon2id::new(keys, settings, &mut OsDraws)?;
        Ok(Self { hasher, slots: Arc::new(Semaphore::new(default_slots())) })
    }

    pub(crate) fn with_previous(self, keys: &Keys) -> Self {
        Self { hasher: self.hasher.with_previous(keys), ..self }
    }

    pub(crate) fn with_imports(self, samples: &[&str]) -> core::result::Result<Self, Error> {
        Ok(Self { hasher: self.hasher.with_imports(samples)?, ..self })
    }

    pub(crate) fn with_previous_costs(self, memory_kib: u32, passes: u32) -> core::result::Result<Self, Error> {
        Ok(Self { hasher: self.hasher.with_previous_costs(memory_kib, passes)?, ..self })
    }

    pub(crate) fn with_slots(self, slots: usize) -> Self {
        Self { slots: Arc::new(Semaphore::new(slots.max(1))), ..self }
    }

    /// Runs `work` on a blocking thread in a free slot.
    async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Argon2id) -> T + Send + 'static,
    ) -> core::result::Result<T, Answer> {
        let slot = tokio::time::timeout(WAIT, Arc::clone(&self.slots).acquire_owned()).await;
        let Ok(Ok(slot)) = slot else { return Err(Answer::Busy) };
        let me = Arc::clone(self);
        let done = tokio::task::spawn_blocking(move || {
            let out = work(&me.hasher);
            drop(slot);
            out
        });
        done.await.map_err(|_| Code::Backend.into())
    }

    async fn verify(self: &Arc<Self>, check: Check, password: Password, salt: Salt) -> Answered<Verified> {
        self.run(move |h| h.verify(&check, &password, &salt)).await
    }

    async fn hash(self: &Arc<Self>, password: Password, salt: Salt) -> Answered<NewHash> {
        Ok(self.run(move |h| h.hash(&password, &salt)).await??)
    }
}

/// Is sign-in with a password on? The router mounts the routes only then.
pub(crate) fn mounted<A: Service>(p: &Parts<'_, A>) -> bool {
    on(p).is_ok()
}

pub(crate) fn routes<A: Service>(p: &Parts<'_, A>, router: Router<Arc<A>>) -> Router<Arc<A>> {
    #[cfg(not(feature = "totp"))]
    let _ = p;
    let router = router
        .route("/sign-in/password", post(sign_in::<A>))
        .route("/signup/password", post(signup::<A>))
        .route("/confirm/password", post(confirm::<A>))
        .route("/me/password", get(status::<A>).put(set::<A>).delete(remove::<A>));
    #[cfg(feature = "totp")]
    let router = if crate::totp::mounted(p) { crate::totp::routes(router) } else { router };
    router
}

/// The hasher, or `not_found` while sign-in with a password is off.
fn on<'a, A: Service>(p: &Parts<'a, A>) -> Result<&'a Arc<Passwords>> {
    p.passwords.filter(|_| p.config.passwords().is_some()).ok_or(Refused(Code::NotFound))
}

#[derive(Deserialize)]
struct SignInBody {
    identifier: String,
    password: String,
    /// The device token of an earlier sign-in, from a client with a key. A page sends it in its cookie.
    #[serde(default)]
    device_token: Option<String>,
}

async fn sign_in<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<SignInBody>,
) -> Answered<Response> {
    let p = auth.auth();
    let hasher = on(&p)?;
    let password = Password::new(&b.password)?;
    let bind = page(&p, &headers, &proof)?;
    let device = b.device_token.as_deref().or_else(|| cookie(&headers, device_cookie_name(p.secure)));
    let mut draws = p.draws();
    for _ in 0..DECISIONS {
        let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
        let made = sign_in::start(&ctx, p.store, &mut draws, ip.as_deref(), &b.identifier, device).await?;
        let Some(pending) = committed(p.store, made).await? else { continue };
        let verified = hasher.verify(pending.check().clone(), password.clone(), *pending.salt()).await?;
        let p = auth.auth();
        let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
        let Decision { out, writes } = sign_in::finish(&ctx, &mut draws, pending, verified)?;
        let done = match out {
            sign_in::Outcome::SignedIn(done) => done,
            #[cfg(feature = "totp")]
            sign_in::Outcome::CodeNeeded(needed) => {
                let answer = crate::totp::second_step(&p, &ctx, &mut draws, &needed, bind)?;
                p.store.commit(writes).await?;
                return Ok(answer);
            }
            // `Auth::new` refuses TOTP without the feature.
            #[cfg(not(feature = "totp"))]
            sign_in::Outcome::CodeNeeded(_) => return Err(Code::Backend.into()),
        };
        let (user, device) = (done.user.id, done.device);
        let next = session::open(&ctx, p.store, &mut draws, &done.proved, bind).await?.and(writes);
        p.store.commit(next.writes).await?;
        return Ok(opened_device(&p, user, next.out, bind, device.as_str()));
    }
    Err(Code::Conflict.into())
}

#[derive(Deserialize)]
struct SignupBody {
    #[serde(default)]
    invite: Option<String>,
    #[serde(default)]
    identifier: Option<String>,
    display_name: String,
    password: String,
    /// The name of the tenant whose invite this is.
    #[serde(default)]
    tenant: Option<String>,
    /// The application's own data, for [`Hooks::commit_signup`].
    #[serde(default)]
    app: serde_json::Value,
    /// For [`Hooks::captcha`].
    #[serde(default)]
    captcha: Option<String>,
}

/// A new password: long enough, and allowed by [`Hooks::password_allowed`] (`weak_password`).
async fn new_password<A: Service>(p: &Parts<'_, A>, identifier: Option<&str>, text: &str) -> Result<Password> {
    let settings = p.config.passwords().ok_or(Refused(Code::NotFound))?;
    let password = Password::new(text)?;
    auth_chad_password::check_new(&settings, &password)?;
    if p.hooks.password_allowed(identifier, password.text()).await {
        Ok(password)
    } else {
        Err(Refused(Code::WeakPassword))
    }
}

fn salt<A: Service>(p: &Parts<'_, A>) -> Salt {
    Salt::new(p.draws().bytes("password_salt"))
}

/// The checks of the signup and of the new password come first, then the commit of the count, and only then the hash.
async fn signup<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<SignupBody>,
) -> Answered<Response> {
    let p = auth.auth();
    let hasher = on(&p)?;
    auth_chad_password::client(ip.as_deref())?;
    let bind = page(&p, &headers, &proof)?;
    p.captcha(CaptchaFor::PasswordSignup, b.captcha.as_deref(), ip.as_deref(), &headers).await?;
    if !p.hooks.valid_names(b.identifier.as_deref(), &b.display_name) {
        return Err(Code::InvalidRequest.into());
    }
    let tenant = signup_tenant(&p, b.tenant.as_deref()).await?;
    let ctx = p.ctx(tenant, ip.as_deref());
    let permission = || b.invite.as_deref().map_or(Permission::Open, Permission::Invite);
    let (identifier, name) = (b.identifier.as_deref(), b.display_name.as_str());
    let may = manage::may_sign_up(&ctx, p.store, ip.as_deref(), permission(), identifier, name).await?;
    // A refused password uses no place of the count.
    let password = new_password(&p, identifier, &b.password).await?;
    p.store.commit(may.writes).await?;
    let new = hasher.hash(password, salt(&p)).await?;
    let p = auth.auth();
    let ctx = p.ctx(tenant, ip.as_deref());
    let root = p.ctx(Tenant::ROOT, ip.as_deref());
    let permission = permission();
    let mut draws = p.draws();
    let made =
        manage::signup(&ctx, p.store, &mut draws, permission, b.identifier.as_deref(), &b.display_name, &new).await?;
    let next = session::open(&root, p.store, &mut draws, &made.out.proved, bind).await?;
    let mut writes = made.writes;
    writes.extend(next.writes);
    writes.extend(new_place(&p, &root, PlaceBy::User, made.out.user.id.0).await?);
    p.hooks.commit_signup(p.store, &made.out, &b.app, writes).await?;
    Ok(opened(&p, made.out.user.id, next.out, bind, None))
}

#[derive(Deserialize)]
struct ConfirmBody {
    action: String,
    password: String,
}

#[derive(Serialize)]
struct Proof {
    /// For the header `password-proof` of the request of the action.
    proof: String,
}

async fn confirm<A: Service>(
    seen: Seen,
    who: InPerson,
    State(auth): St<A>,
    Json(b): Json<ConfirmBody>,
) -> Answered<Json<Proof>> {
    let p = auth.auth();
    let hasher = on(&p)?;
    let password = Password::new(&b.password)?;
    let mut draws = p.draws();
    for _ in 0..DECISIONS {
        let ctx = seen.ctx(&p, who.0.tenant());
        let made = proof::start(&ctx, p.store, &mut draws, seen.ip(), &who.0, &b.action).await?;
        let Some(pending) = committed(p.store, made).await? else { continue };
        let verified = hasher.verify(pending.check().clone(), password.clone(), *pending.salt()).await?;
        let p = auth.auth();
        let ctx = seen.ctx(&p, who.0.tenant());
        let made = proof::finish(&ctx, &mut draws, pending, &verified)?;
        let Some(proof) = committed(p.store, made).await? else { continue };
        return Ok(Json(Proof { proof }));
    }
    Err(Code::Conflict.into())
}

async fn status<A: Service>(who: InPerson, State(auth): St<A>) -> Result<Json<manage::Status>> {
    let p = auth.auth();
    on(&p)?;
    let ctx = p.ctx(who.0.tenant(), None);
    let found = manage::status(&ctx, p.store, who.user()?).await?;
    Ok(Json(found.ok_or(Code::NotFound)?))
}

/// Adds or changes the password.
pub struct SetPassword;

impl Action for SetPassword {
    const NAME: &'static str = SET_ACTION;
}

/// Removes the password.
pub struct RemovePassword;

impl Action for RemovePassword {
    const NAME: &'static str = REMOVE_ACTION;
}

#[derive(Deserialize)]
struct SetBody {
    password: String,
}

pub(crate) fn approval<const S: u64>(confirmation: &crate::Confirmation<S>) -> Approval<'_, S> {
    match confirmation {
        crate::Confirmation::Passkey(fresh) => Approval::Passkey(*fresh),
        crate::Confirmation::Email(proof) => Approval::Proof(proof.into()),
        crate::Confirmation::Provider(proof) => Approval::Proof(proof.into()),
        crate::Confirmation::Password(proof) => Approval::Proof(proof.into()),
    }
}

async fn set<A: Service>(
    seen: Seen,
    confirmed: Confirmed<SetPassword, SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<SetBody>,
) -> Answered<StatusCode> {
    let p = auth.auth();
    let hasher = on(&p)?;
    let user = confirmed.0.user();
    let identifier = crate::routes::notice_address(&p, user).await?;
    let password = new_password(&p, identifier.as_deref(), &b.password).await?;
    let new = hasher.hash(password, salt(&p)).await?;
    let p = auth.auth();
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let made = manage::set(&ctx, p.store, &mut p.draws(), approval(&confirmed.0), &new, identifier.as_deref()).await?;
    p.store.commit(made.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn remove<A: Service>(
    seen: Seen,
    here: Here,
    confirmed: Confirmed<RemovePassword, SENSITIVE>,
    State(auth): St<A>,
) -> Result<Response> {
    let p = auth.auth();
    on(&p)?;
    let to = crate::routes::notice_address(&p, confirmed.0.user()).await?;
    let ctx: Ctx<'_> = seen.ctx(&p, Tenant::ROOT);
    let made = manage::remove(&ctx, p.store, &mut p.draws(), approval(&confirmed.0), to.as_deref()).await?;
    p.store.commit(made.writes).await?;
    let mut res = Json(Removed { session_ended: made.out }).into_response();
    // The session of the caller ended with the password: its cookie goes too.
    if made.out {
        for value in forget(&p, &here).headers().get_all(header::SET_COOKIE) {
            res.headers_mut().append(header::SET_COOKIE, value.clone());
        }
    }
    Ok(res)
}

#[derive(Serialize)]
struct Removed {
    /// The caller's session was one of the password, and ended: a client forgets it.
    session_ended: bool,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn a_busy_hasher_says_when_to_try_again() {
        let keys = Keys::new(&[1; 32], "test/v1").unwrap();
        let hasher = Argon2id::new(&keys, &PasswordSignIn::default(), &mut OsDraws).unwrap();
        let busy = Arc::new(Passwords { hasher, slots: Arc::new(Semaphore::new(0)) });
        let answer = busy.verify(Check::DUMMY, Password::new("x").unwrap(), Salt::new([0; 16])).await;
        let res = answer.unwrap_err().into_response();
        assert_eq!(res.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(res.headers().get(header::RETRY_AFTER).unwrap(), "5");
    }
}
