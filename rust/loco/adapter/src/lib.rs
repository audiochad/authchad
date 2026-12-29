//! authchad in a [Loco](https://loco.rs) application. `rust/loco/example` is a whole one.
//!
//! | Loco hook | Call |
//! |---|---|
//! | a migration | [`auth_chad_sea_orm::create`]; a later one [`auth_chad_sea_orm::upgrade`] |
//! | `after_context` | [`build`] and [`install`] |
//! | `initializers` | [`Tables`] |
//! | `before_routes` | [`routes`] |
//! | `middlewares` | [`middlewares`] |
//! | `register_tasks` | [`tasks::register`]: `auth_work` and the operator tasks below |
//!
//! | Task | Does |
//! |---|---|
//! | `auth_work` | Prunes, sends the mails that wait, runs the work of places ([`Work`]) |
//! | `auth_chad:invite email:<address> [mail:true]` | An invite for one account with that identifier: prints the link, or queues it for `Hooks::send` |
//! | `auth_chad:users` | Every account: ID, identifier, creation time, state. No credentials |
//! | `auth_chad:disable email:<address> [dry_run:true] [machines:true]` | Ends every session, revokes the devices, deletes the user's invites |
//! | `auth_chad:enable email:<address>` | Lets the account log in again |
//! | `auth_chad:doctor [site:<url>] [api:<url>]` | The checks of `auth-chad doctor` |
//! | `auth_chad:after_restore [dry_run:true] [keep_owner_keys:true]` | After a database restore: ends every session, token, code and API key, like `auth-chad after-restore` |
//! | `auth_chad:suites` | Counts the rows without post-quantum protection yet, like `auth-chad suites`. No rows |

use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use auth_chad_axum::{Auth, Hooks, Refused, Service, authenticate, oauth_router, router};
use auth_chad_core::{Config, Prefix};
use auth_chad_sea_orm::SeaOrmStore;
use axum::Router;
use axum::extract::{ConnectInfo, FromRequestParts, Request};
use axum::middleware::{Next, from_fn, from_fn_with_state};
use axum::response::Response;
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use loco_rs::app::{AppContext, Initializer};
use loco_rs::controller::ErrorDetail;
use loco_rs::controller::middleware::remote_ip::RemoteIP;
use loco_rs::controller::middleware::{MiddlewareLayer, default_middleware_stack};
use loco_rs::doctor::{Check, CheckStatus};
use loco_rs::task::{Task, TaskInfo, Vars};
use loco_rs::{Error, Result};
use serde::Deserialize;

pub mod tasks;

pub use auth_chad_axum as axum_adapter;
pub use auth_chad_sea_orm as sea_orm_adapter;

/// `settings.auth_chad` of the Loco configuration.
///
/// The master key is not here: `cargo loco doctor --config` prints the configuration.
#[derive(Clone, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    pub namespace: String,
    pub issuer: String,
    pub rp_id: String,
    pub rp_name: String,
    pub origins: Vec<String>,
    #[serde(default = "default_prefix")]
    pub prefix: String,
    /// The environment variable that has the master key: 32 random bytes, base64url without padding.
    #[serde(default = "default_master")]
    pub master_env: String,
    /// The path of the signup page on the first origin, for invite links. It reads `?invite=`.
    #[serde(default = "default_signup_page")]
    pub signup_page: String,
}

fn default_signup_page() -> String {
    "/signup".into()
}

fn default_prefix() -> String {
    "auth_".into()
}

fn default_master() -> String {
    "AUTH_CHAD_MASTER".into()
}

fn message(e: impl core::fmt::Display) -> Error {
    Error::Message(format!("authchad: {e}"))
}

impl Settings {
    pub fn load(ctx: &AppContext) -> Result<Self> {
        let found = ctx.config.settings.as_ref().and_then(|s| s.get("auth_chad"));
        let found = found.ok_or_else(|| message("no settings.auth_chad"))?;
        Self::deserialize(found).map_err(message)
    }

    pub fn config(&self) -> Result<Config> {
        let origins: Vec<&str> = self.origins.iter().map(String::as_str).collect();
        Config::new(&self.namespace, &self.issuer, &self.rp_id, &self.rp_name, &origins).map_err(message)
    }

    pub fn prefix(&self) -> Result<Prefix> {
        Prefix::new(&self.prefix).map_err(message)
    }

    fn master(&self, env: impl Fn(&str) -> Option<String>) -> Result<[u8; 32]> {
        let wrong = || message(format!("{} must have 32 bytes, base64url without padding", self.master_env));
        let text = env(&self.master_env).ok_or_else(wrong)?;
        URL_SAFE_NO_PAD.decode(text.trim()).ok().and_then(|b| b.try_into().ok()).ok_or_else(wrong)
    }
}

pub type LocoAuth<H> = Auth<SeaOrmStore, H>;

/// Makes the [`Auth`] of the application from its settings and database. Does not use the database yet.
///
/// `edit` changes the configuration, for example its policy.
pub fn build<H: Hooks<SeaOrmStore>>(
    ctx: &AppContext,
    hooks: H,
    edit: impl FnOnce(Config) -> Config,
) -> Result<LocoAuth<H>> {
    let settings = Settings::load(ctx)?;
    let store = SeaOrmStore::new(ctx.db.clone(), &settings.prefix()?).map_err(message)?;
    let master = settings.master(|name| std::env::var(name).ok())?;
    let auth = Auth::new(edit(settings.config()?), &master, store).map_err(message)?;
    Ok(auth.with_hooks(hooks))
}

struct Installed<A> {
    build: fn(&AppContext) -> Result<A>,
    auth: Arc<OnceLock<Arc<A>>>,
}

impl<A> Clone for Installed<A> {
    fn clone(&self) -> Self {
        Self { build: self.build, auth: Arc::clone(&self.auth) }
    }
}

/// Tells the context how to make the [`Auth`]. For `Hooks::after_context`, which Loco calls for each command: the master key
/// is read when the server starts, or when a task needs it, and not for a migration.
pub fn install<A: Service>(ctx: &AppContext, build: fn(&AppContext) -> Result<A>) {
    ctx.shared_store.insert(Installed { build, auth: Arc::default() });
}

/// The [`Auth`] of the application. The first call makes it.
pub fn get<A: Service>(ctx: &AppContext) -> Result<Arc<A>> {
    let found = ctx.shared_store.get::<Installed<A>>();
    let Installed { build, auth } = found.ok_or_else(|| message("not installed in after_context"))?;
    if let Some(made) = auth.get() {
        return Ok(Arc::clone(made));
    }
    let made = Arc::new(build(ctx)?);
    Ok(Arc::clone(auth.get_or_init(|| made)))
}

async fn check<A: Service<Store = SeaOrmStore>>(ctx: &AppContext) -> Result<()> {
    let auth = get::<A>(ctx)?;
    auth.auth().store.check().await.map_err(message)?;
    auth_chad_axum::check_tables(auth.as_ref()).await.map_err(message)
}

/// Refuses to start without the master key and the tables, and tells `cargo loco doctor`. For `Hooks::initializers`.
pub struct Tables<A>(PhantomData<fn() -> A>);

impl<A> Default for Tables<A> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

#[async_trait]
impl<A: Service<Store = SeaOrmStore>> Initializer for Tables<A> {
    fn name(&self) -> String {
        "auth_chad".into()
    }

    async fn before_run(&self, ctx: &AppContext) -> Result<()> {
        check::<A>(ctx).await
    }

    async fn check(&self, ctx: &AppContext) -> Result<Option<Check>> {
        let found = check::<A>(ctx).await.err();
        let status = if found.is_none() { CheckStatus::Ok } else { CheckStatus::NotOk };
        Ok(Some(Check { status, message: "authchad tables".into(), description: found.map(|e| e.to_string()) }))
    }
}

/// The account API and the `OAuth` endpoints. For `Hooks::before_routes`: in `after_routes` they would be outside of
/// Loco's middleware.
pub fn routes<A: Service>(ctx: &AppContext) -> Result<Router<AppContext>> {
    let auth = get::<A>(ctx)?;
    Ok(router(Arc::clone(&auth)).merge(oauth_router(auth)))
}

/// Loco's middleware, with [`Authenticate`] next to the handlers: after the remote IP is known, and not for assets.
///
/// Middleware that reads the caller goes to index 0.
pub fn middlewares<A: Service>(ctx: &AppContext) -> Vec<Box<dyn MiddlewareLayer>> {
    let mut stack = default_middleware_stack(ctx);
    stack.insert(0, Box::new(Authenticate::<A> { auth: get(ctx).ok(), marker: PhantomData }));
    stack
}

pub struct Authenticate<A> {
    auth: Option<Arc<A>>,
    marker: PhantomData<A>,
}

impl<A: Service> MiddlewareLayer for Authenticate<A> {
    fn name(&self) -> &'static str {
        "auth_chad"
    }

    fn config(&self) -> serde_json::Result<serde_json::Value> {
        Ok(serde_json::json!({ "installed": self.auth.is_some() }))
    }

    fn apply(&self, app: Router<AppContext>) -> Result<Router<AppContext>> {
        let auth = self.auth.as_ref().ok_or_else(|| message("not installed in after_context, or cannot be made"))?;
        // Also for paths without a route: the middleware writes nothing for a proof, the extractor that takes it does.
        Ok(app.layer(from_fn_with_state(Arc::clone(auth), authenticate::<A>)).layer(from_fn(client_ip)))
    }
}

/// Gives Loco's remote IP to authchad. Otherwise everybody behind a proxy has one address.
async fn client_ip(req: Request, next: Next) -> Response {
    let (mut parts, body) = req.into_parts();
    let found: Option<IpAddr> = match RemoteIP::from_request_parts(&mut parts, &()).await {
        Ok(RemoteIP::Forwarded(ip) | RemoteIP::Socket(ip)) => Some(ip),
        Ok(RemoteIP::None) | Err(_) => parts.extensions.get::<ConnectInfo<SocketAddr>>().map(|c| c.0.ip()),
    };
    if let Some(ip) = found {
        parts.extensions.insert(ip);
    }
    next.run(Request::from_parts(parts, body)).await
}

/// A refusal as a Loco error, for handlers that return `loco_rs::Result`. Extractors do not need it.
///
/// It keeps the status and the code, and loses the `WWW-Authenticate` header.
pub fn refused(e: impl Into<Refused>) -> Error {
    let Refused(code) = e.into();
    let detail = ErrorDetail { error: Some(code.as_str().into()), description: None, errors: None };
    Error::CustomError(auth_chad_axum::status(code), detail)
}

/// `cargo loco task auth_work`: removes expired rows, sends the mails that wait and runs the work of places. Run it
/// from Loco's scheduler every few seconds. Any number of processes can run it at once.
pub struct Work<A>(PhantomData<fn() -> A>);

impl<A> Default for Work<A> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

#[async_trait]
impl<A: Service> Task for Work<A> {
    fn task(&self) -> TaskInfo {
        TaskInfo { name: "auth_work".into(), detail: "Prune, send the mails that wait, run the work of places".into() }
    }

    async fn run(&self, ctx: &AppContext, _: &Vars) -> Result<()> {
        auth_chad_axum::work(get::<A>(ctx)?.as_ref()).await.map(|_| ()).map_err(message)
    }
}
