//! Sign-in with a password (spec 22), with the feature `password`: the routes, and the hashes on blocking threads.
//!
//! A bounded number of hashes run at once (`Auth::with_password_hashes`), each with the memory of
//! [`auth_chad_password::Argon2id::memory_kib`].
//! A request waits up to [`WAIT`] for its turn, then gets `rate_limited`, the same for every identifier.

use std::sync::Arc;
use std::time::Duration;

use auth_chad_core::{Approval, Code, Ctx, Draws as _, Error, Keys, PasswordSignIn, Store as _, Tenant};
use auth_chad_password::manage::{self, REMOVE_ACTION, SET_ACTION};
use auth_chad_password::{Argon2id, Check, Hasher as _, NewHash, Password, Salt, Verified, proof, sign_in};
use auth_chad_session as session;
use auth_chad_signup::Permission;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse as _, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use tokio::sync::Semaphore;

use crate::extract::{Action, Confirmed, InPerson, MaybeProof, Public, Seen};
use crate::place::{PlaceBy, new_place};
use crate::routes::{SENSITIVE, forget, opened, page};
use crate::tenant::{Here, signup_tenant};
use crate::{DECISIONS, Hooks, OsDraws, Parts, Refusal, Refused, Service, committed};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

/// The longest wait for a turn to hash.
pub const WAIT: Duration = Duration::from_secs(5);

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

    pub(crate) fn with_slots(self, slots: usize) -> Self {
        Self { slots: Arc::new(Semaphore::new(slots.max(1))), ..self }
    }

    /// Runs `work` on a blocking thread in a free slot.
    async fn run<T: Send + 'static>(self: &Arc<Self>, work: impl FnOnce(&Argon2id) -> T + Send + 'static) -> Result<T> {
        let slot = tokio::time::timeout(WAIT, Arc::clone(&self.slots).acquire_owned()).await;
        let Ok(Ok(slot)) = slot else { return Err(Refused(Code::RateLimited)) };
        let me = Arc::clone(self);
        let done = tokio::task::spawn_blocking(move || {
            let out = work(&me.hasher);
            drop(slot);
            out
        });
        done.await.map_err(|_| Refused(Code::Backend))
    }

    async fn verify(self: &Arc<Self>, check: Check, password: Password, salt: Salt) -> Result<Verified> {
        self.run(move |h| h.verify(&check, &password, &salt)).await
    }

    async fn hash(self: &Arc<Self>, password: Password, salt: Salt) -> Result<NewHash> {
        self.run(move |h| h.hash(&password, &salt)).await?.map_err(Refused::from)
    }
}

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/sign-in/password", post(sign_in::<A>))
        .route("/signup/password", post(signup::<A>))
        .route("/confirm/password", post(confirm::<A>))
        .route("/me/password", get(status::<A>).put(set::<A>).delete(remove::<A>))
}

/// The hasher, or `not_found` while sign-in with a password is off.
fn on<'a, A: Service>(p: &Parts<'a, A>) -> Result<&'a Arc<Passwords>> {
    p.passwords.filter(|_| p.config.passwords().is_some()).ok_or(Refused(Code::NotFound))
}

#[derive(Deserialize)]
struct SignInBody {
    identifier: String,
    password: String,
}

async fn sign_in<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<SignInBody>,
) -> core::result::Result<Response, Refusal> {
    let p = auth.auth();
    let hasher = on(&p)?;
    let password = Password::new(&b.password)?;
    let bind = page(&p, &headers, &proof)?;
    let mut draws = p.draws();
    for _ in 0..DECISIONS {
        let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
        let made = sign_in::start(&ctx, p.store, &mut draws, ip.as_deref(), &b.identifier).await?;
        let Some(pending) = committed(p.store, made).await? else { continue };
        let verified = hasher.verify(pending.check().clone(), password.clone(), *pending.salt()).await?;
        let p = auth.auth();
        let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
        let done = sign_in::finish(&ctx, &mut draws, pending, verified)?;
        let user = done.out.user.id;
        let next = session::open(&ctx, p.store, &mut draws, &done.out.proved, bind).await?.and(done.writes);
        p.store.commit(next.writes).await?;
        return Ok(opened(&p, user, next.out, bind, None));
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

async fn signup<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<SignupBody>,
) -> core::result::Result<Response, Refusal> {
    let p = auth.auth();
    let hasher = on(&p)?;
    let bind = page(&p, &headers, &proof)?;
    if !p.hooks.valid_names(b.identifier.as_deref(), &b.display_name) {
        return Err(Code::InvalidRequest.into());
    }
    let password = new_password(&p, b.identifier.as_deref(), &b.password).await?;
    let new = hasher.hash(password, salt(&p)).await?;
    let p = auth.auth();
    let tenant = signup_tenant(&p, b.tenant.as_deref()).await?;
    let ctx = p.ctx(tenant, ip.as_deref());
    let root = p.ctx(Tenant::ROOT, ip.as_deref());
    let permission = b.invite.as_deref().map_or(Permission::Open, Permission::Invite);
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
) -> Result<Json<Proof>> {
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
        return Ok(Json(Proof { proof: proof::finish(&ctx, &mut draws, pending, &verified)? }));
    }
    Err(Refused(Code::Conflict))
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

fn approval<const S: u64>(confirmation: &crate::Confirmation<S>) -> Approval<'_, S> {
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
) -> Result<StatusCode> {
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
    // The session of the caller ended with the password: its cookie goes too.
    Ok(if made.out { forget(&p, &here) } else { StatusCode::NO_CONTENT.into_response() })
}
