//! auth-chad in a [Loco](https://loco.rs) application. `rust/loco/example` is a whole one.
//!
//! | Loco hook | Call |
//! |---|---|
//! | a migration | [`auth_chad_sea_orm::create`] |
//! | `after_context` | [`build`] and [`install`] |
//! | `initializers` | [`Tables`] |
//! | `before_routes` | [`routes`] |
//! | `middlewares` | [`middlewares`] |
//! | `register_tasks` | [`Prune`], [`SendMail`] |

use std::marker::PhantomData;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use auth_chad_axum::{Auth, Hooks, Refused, Service, authenticate, deliver, oauth_router, router};
use auth_chad_core::{Config, Prefix, Store};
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
}

fn default_prefix() -> String {
    "auth_".into()
}

fn default_master() -> String {
    "AUTH_CHAD_MASTER".into()
}

fn message(e: impl core::fmt::Display) -> Error {
    Error::Message(format!("auth-chad: {e}"))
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
    get::<A>(ctx)?.auth().store.check().await.map_err(message)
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
        Ok(Some(Check { status, message: "auth-chad tables".into(), description: found.map(|e| e.to_string()) }))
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
        Ok(app.layer(from_fn_with_state(Arc::clone(auth), authenticate::<A>)).layer(from_fn(client_ip)))
    }
}

/// Gives Loco's remote IP to auth-chad. Otherwise everybody behind a proxy has one address.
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

/// `cargo loco task auth_prune`: removes expired rows. Schedule it.
pub struct Prune<A>(PhantomData<fn() -> A>);

impl<A> Default for Prune<A> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

#[async_trait]
impl<A: Service> Task for Prune<A> {
    fn task(&self) -> TaskInfo {
        TaskInfo { name: "auth_prune".into(), detail: "Remove expired sessions, tokens and ceremonies".into() }
    }

    async fn run(&self, ctx: &AppContext, _: &Vars) -> Result<()> {
        let auth = get::<A>(ctx)?;
        let p = auth.auth();
        // Each call removes a batch.
        while p.store.prune(p.now).await.map_err(message)? > 0 {}
        Ok(())
    }
}

/// `cargo loco task auth_mail`: sends the recovery mails that failed. Schedule it every few minutes. The words and the mailer
/// are in `auth_chad_axum::Hooks::send`.
pub struct SendMail<A>(PhantomData<fn() -> A>);

impl<A> Default for SendMail<A> {
    fn default() -> Self {
        Self(PhantomData)
    }
}

#[async_trait]
impl<A: Service> Task for SendMail<A> {
    fn task(&self) -> TaskInfo {
        TaskInfo { name: "auth_mail".into(), detail: "Send the account mails that wait".into() }
    }

    async fn run(&self, ctx: &AppContext, _: &Vars) -> Result<()> {
        deliver(get::<A>(ctx)?.as_ref()).await.map(|_| ()).map_err(message)
    }
}
