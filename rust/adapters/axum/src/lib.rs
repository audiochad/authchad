//! An authentication API for axum.
//!
//! 1. Make an [`Auth`] with a [`Config`] and a store.
//! 2. Mount [`Auth::router`] below `/auth`.
//! 3. Add [`Auth::layer`] to the application's routes.
//! 4. Add [`FirstParty`] or [`FreshLogin`] to the arguments of a handler, with any state.
//!
//! `examples/minimal` is a whole application.

mod error;
mod extract;
mod oauth;
mod routes;

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use auth_chad_core::{
    Authenticated, Clock, CommitError, Config, Ctx, Draws, Error, Keys, Replay, Store, Tenant, UnixTime, UserId, Writes,
};
use auth_chad_provider::Provider;
use auth_chad_signup::Created;

pub use auth_chad_core::{Limiter, MemoryReplay};
pub use error::{Refused, RefusedApp, status};
pub use extract::{Caller, ConnectedApp, FirstParty, FreshLogin, authenticate};

/// What the application decides. Every method has a default.
pub trait Hooks<S: Store>: Send + Sync + 'static {
    /// Commits a signup. An application with its own tables adds its rows to the same transaction.
    fn commit_signup(
        &self,
        store: &S,
        _created: &Created,
        writes: Writes,
    ) -> impl Future<Output = Result<(), CommitError>> + Send {
        store.commit(writes)
    }

    /// May this user enter this tenant? Called at login.
    fn may_enter(&self, _user: UserId, _tenant: Tenant) -> impl Future<Output = bool> + Send {
        std::future::ready(true)
    }

    /// May this user create and cancel invites?
    fn may_invite(&self, _who: &Authenticated) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// May this user approve a device with this scope and data?
    fn may_approve(&self, _who: &Authenticated, _scope: &str, _data: &str) -> impl Future<Output = bool> + Send {
        std::future::ready(true)
    }

    /// A client metadata document (an `https` URL), for connected apps. The application fetches it: public addresses
    /// only, no redirects, at most 64 KiB, with a timeout. Without this, only registered clients work.
    fn fetch_client(&self, _url: &str) -> impl Future<Output = Option<String>> + Send {
        std::future::ready(None)
    }
}

/// Every default.
#[derive(Clone, Copy, Default, Debug)]
pub struct NoHooks;

impl<S: Store> Hooks<S> for NoHooks {}

#[derive(Clone, Copy, Default, Debug)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixTime {
        UnixTime(SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()))
    }
}

/// The operating system's random source.
#[derive(Clone, Copy, Default, Debug)]
pub struct OsDraws;

impl Draws for OsDraws {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        // Without randomness nothing here is safe, and there is nothing to recover.
        if getrandom::fill(out).is_err() {
            std::process::abort();
        }
    }
}

/// Where the parts of the application are.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Paths {
    /// Where [`Auth::router`] is mounted, for example `/auth`.
    pub mount: Box<str>,
    /// The page that asks for consent. It gets `?request=<id>`.
    pub consent: Box<str>,
    /// The page that approves devices. It gets `?user_code=<code>`.
    pub device: Box<str>,
    /// The audience of bearer tokens that [`ConnectedApp`] accepts.
    pub audience: Arc<str>,
}

pub struct Auth<S, H = NoHooks, C = SystemClock, D = OsDraws, R = MemoryReplay> {
    pub(crate) config: Config,
    pub(crate) keys: Keys,
    pub(crate) store: S,
    pub(crate) hooks: H,
    pub(crate) clock: C,
    pub(crate) draws: D,
    pub(crate) replay: R,
    pub(crate) provider: Provider,
    pub(crate) paths: Paths,
    pub(crate) limiter: Option<Limiter>,
    pub(crate) secure: bool,
}

impl<S, H, C, D, R> core::fmt::Debug for Auth<S, H, C, D, R> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Auth({})", self.config.issuer)
    }
}

impl<S: Store> Auth<S> {
    /// `master` is 32 random bytes that the application keeps secret. A new value ends open ceremonies and links, not
    /// sessions.
    pub fn new(config: Config, master: &[u8; 32], store: S) -> Result<Self, Error> {
        let keys = Keys::new(master, &config.namespace)?;
        let secure = config.origins.iter().any(|o| o.starts_with("https://"));
        let paths = Paths {
            mount: "/auth".into(),
            consent: "/consent".into(),
            device: "/device".into(),
            audience: config.issuer.as_ref().into(),
        };
        Ok(Self {
            config,
            keys,
            store,
            hooks: NoHooks,
            clock: SystemClock,
            draws: OsDraws,
            replay: MemoryReplay::default(),
            provider: Provider::default(),
            paths,
            limiter: Some(Limiter::new(120)),
            secure,
        })
    }
}

impl<S, H, C, D, R> Auth<S, H, C, D, R> {
    pub fn with_hooks<H2>(self, hooks: H2) -> Auth<S, H2, C, D, R> {
        Auth {
            config: self.config,
            keys: self.keys,
            store: self.store,
            hooks,
            clock: self.clock,
            draws: self.draws,
            replay: self.replay,
            provider: self.provider,
            paths: self.paths,
            limiter: self.limiter,
            secure: self.secure,
        }
    }

    /// For tests: another clock and another random source.
    pub fn with_sources<C2, D2>(self, clock: C2, draws: D2) -> Auth<S, H, C2, D2, R> {
        Auth {
            config: self.config,
            keys: self.keys,
            store: self.store,
            hooks: self.hooks,
            clock,
            draws,
            replay: self.replay,
            provider: self.provider,
            paths: self.paths,
            limiter: self.limiter,
            secure: self.secure,
        }
    }

    /// A replay guard that several servers share. The default is in memory, for one server.
    pub fn with_replay<R2>(self, replay: R2) -> Auth<S, H, C, D, R2> {
        Auth {
            config: self.config,
            keys: self.keys,
            store: self.store,
            hooks: self.hooks,
            clock: self.clock,
            draws: self.draws,
            replay,
            provider: self.provider,
            paths: self.paths,
            limiter: self.limiter,
            secure: self.secure,
        }
    }

    /// Turns on connected apps.
    #[must_use]
    pub fn with_provider(mut self, provider: Provider) -> Self {
        if let Some(first) = provider.audiences.first() {
            self.paths.audience = first.as_str().into();
        }
        self.provider = provider;
        self
    }

    #[must_use]
    pub fn with_pages(mut self, consent: &str, device: &str) -> Self {
        self.paths.consent = consent.into();
        self.paths.device = device.into();
        self
    }

    #[must_use]
    pub fn mounted_at(mut self, path: &str) -> Self {
        self.paths.mount = path.into();
        self
    }

    /// Calls of unauthenticated endpoints per minute and address. `None` if a proxy does this.
    #[must_use]
    pub fn with_limit(mut self, per_minute: Option<u32>) -> Self {
        self.limiter = per_minute.map(Limiter::new);
        self
    }

    pub const fn store(&self) -> &S {
        &self.store
    }

    pub const fn config(&self) -> &Config {
        &self.config
    }

    pub const fn provider(&self) -> &Provider {
        &self.provider
    }
}

/// The bounds of a running [`Auth`].
pub trait Service: Send + Sync + 'static {
    type Store: Store + 'static;
    type Hooks: Hooks<Self::Store>;
    type Replay: Replay + Send + Sync + 'static;
    type Draws: Draws + Clone + Send + Sync + 'static;

    fn auth(&self) -> Parts<'_, Self>;
}

/// The parts of an [`Auth`], for handlers.
pub struct Parts<'a, T: Service + ?Sized> {
    pub config: &'a Config,
    pub keys: &'a Keys,
    pub store: &'a T::Store,
    pub hooks: &'a T::Hooks,
    pub replay: &'a T::Replay,
    pub provider: &'a Provider,
    pub paths: &'a Paths,
    pub now: UnixTime,
    pub millis: u16,
    pub(crate) limiter: Option<&'a Limiter>,
    pub(crate) secure: bool,
    draws: &'a T::Draws,
}

impl<T: Service + ?Sized> Parts<'_, T> {
    pub fn ctx<'a>(&'a self, tenant: Tenant, ip: Option<&'a str>) -> Ctx<'a> {
        Ctx { now: self.now, millis: self.millis, tenant, config: self.config, keys: self.keys, ip, device: None }
    }

    pub fn draws(&self) -> T::Draws {
        self.draws.clone()
    }
}

impl<S, H, C, D, R> Service for Auth<S, H, C, D, R>
where
    S: Store + 'static,
    H: Hooks<S>,
    C: Clock + Send + Sync + 'static,
    D: Draws + Clone + Send + Sync + 'static,
    R: Replay + Send + Sync + 'static,
{
    type Store = S;
    type Hooks = H;
    type Replay = R;
    type Draws = D;

    fn auth(&self) -> Parts<'_, Self> {
        let millis = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.subsec_millis());
        Parts {
            config: &self.config,
            keys: &self.keys,
            store: &self.store,
            hooks: &self.hooks,
            replay: &self.replay,
            provider: &self.provider,
            paths: &self.paths,
            now: self.clock.now(),
            millis: u16::try_from(millis).unwrap_or(0),
            limiter: self.limiter.as_ref(),
            secure: self.secure,
            draws: &self.draws,
        }
    }
}

/// The API below [`Paths::mount`], for a single tenant.
pub fn router<A: Service, T: Clone + Send + Sync + 'static>(auth: Arc<A>) -> axum::Router<T> {
    routes::router(auth)
}

/// The `OAuth` endpoints and metadata, at fixed paths: merge it at the root.
pub fn oauth_router<A: Service, T: Clone + Send + Sync + 'static>(auth: Arc<A>) -> axum::Router<T> {
    oauth::router(auth)
}

impl<S, H, C, D, R> Auth<S, H, C, D, R>
where
    Self: Service,
{
    /// The API below [`Paths::mount`], for a single tenant.
    pub fn router<T: Clone + Send + Sync + 'static>(self: &Arc<Self>) -> axum::Router<T> {
        routes::router(Arc::clone(self))
    }

    /// The OAuth endpoints and metadata, at fixed paths: merge it at the root.
    pub fn oauth_router<T: Clone + Send + Sync + 'static>(self: &Arc<Self>) -> axum::Router<T> {
        oauth::router(Arc::clone(self))
    }

    /// Adds [`authenticate`] to the routes that `router` has now. Their handlers can use the extractors.
    pub fn layer<T: Clone + Send + Sync + 'static>(self: &Arc<Self>, router: axum::Router<T>) -> axum::Router<T> {
        router.layer(axum::middleware::from_fn_with_state(Arc::clone(self), authenticate::<Self>))
    }
}
