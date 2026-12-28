//! A client of the account API, for a CLI and for wasm in a browser. It sends requests through [`Http`]. With the
//! [`Binding::Dpop`] binding it proves its key with `DPoP` on each request and renews its token; with
//! [`Binding::Cookie`], for a page on the server's own origin, the browser sends the server's session cookie. With the
//! `e2ee` feature it seals and opens the identity key, also for a user device.

#[cfg(feature = "browser")]
pub mod browser;

use core::fmt::Write as _;
use core::future::Future;

use auth_chad_core::encoding::b64;
use auth_chad_core::{Clock, DeviceId, Draws, SessionId, UnixTime, UserId};
use auth_chad_dpop::{Target, assertion, prove};
pub use auth_chad_e2ee::DeviceSuite;
use auth_chad_e2ee::{self as e2ee, Context, Envelope, Method, RECOVERY_KID, RecoveryKey, SECRET_LEN};
#[cfg(feature = "e2ee")]
pub use auth_chad_e2ee::{DeviceEnvelope, DeviceKey};
pub use auth_chad_keys::{Algorithm, SigningKey};
pub use auth_chad_passkey::{Assertion, CreationOptions, NewCredential, RequestOptions};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use zeroize::Zeroizing;

const JWT_BEARER: &str = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const DEVICE_CODE: &str = "urn:ietf:params:oauth:grant-type:device_code";
/// A token is renewed when it ends within this many seconds.
const RENEW_MARGIN: u64 = 30;
/// The identity key flows need the `e2ee` feature.
const E2EE: bool = cfg!(feature = "e2ee");

pub type Prf = Zeroizing<[u8; 32]>;
pub type Secret = Zeroizing<[u8; SECRET_LEN]>;

#[derive(Clone, PartialEq, Eq, Debug, thiserror::Error)]
pub enum Error {
    #[error("the network failed")]
    Network,
    #[error("the server's answer has an unexpected shape")]
    Malformed,
    /// `message` is the server's text for a person, if its answer has one. It is the server's words: show it as plain
    /// text.
    #[error("the server refused: {code} ({status})")]
    Refused { status: u16, code: String, message: Option<String> },
    #[error("use the passkey again first")]
    StepUp,
    #[error("the session ended: log in again")]
    LoggedOut,
    #[error("the passkey was not used: {0}")]
    Passkey(&'static str),
    #[error("this passkey cannot unlock the key: no PRF")]
    NoPrf,
    #[error("the key does not open")]
    Key,
    #[error("end-to-end encryption is not built in: the `e2ee` feature is off")]
    Unsupported,
}

impl Error {
    /// The server's error code, for example `step_up_required`.
    pub fn code(&self) -> Option<&str> {
        match self {
            Self::Refused { code, .. } => Some(code),
            _ => None,
        }
    }
}

/// How a session is bound to this client.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Binding {
    /// The token and the proof key are in this client: for a page on another origin, a native application or a CLI.
    Dpop,
    /// The server's `HttpOnly` session cookie, for a page on the server's own origin. The client keeps no token and no
    /// key, and the session survives a reload.
    Cookie,
}

/// One request. It has a `dpop` header unless the client has [`Binding::Cookie`]: then `browser::Fetch` sends the
/// cookies of the origin.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Request {
    pub method: &'static str,
    pub url: String,
    pub headers: Vec<(&'static str, String)>,
    pub body: Vec<u8>,
}

#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub struct Response {
    pub status: u16,
    pub dpop_nonce: Option<String>,
    pub body: Vec<u8>,
}

/// Sends one request. A CLI uses its HTTP library, a browser `browser::Fetch`.
pub trait Http {
    fn send(&self, request: Request) -> impl Future<Output = Result<Response, Error>>;
}

/// A new passkey, and its PRF output if the authenticator gave one.
pub struct Created {
    pub credential: NewCredential,
    pub prf: Option<Prf>,
}

/// A used passkey, and its PRF output if asked for.
pub struct Used {
    pub credential: Assertion,
    pub prf: Option<Prf>,
}

/// Makes and uses passkeys: `browser::Passkey` in a browser. `prf` is the input of the PRF extension, if the key
/// must be unlocked.
pub trait Passkeys {
    fn create(&self, options: &CreationOptions, prf: Option<&[u8]>) -> impl Future<Output = Result<Created, Error>>;
    fn get(&self, options: &RequestOptions, prf: Option<&[u8]>) -> impl Future<Output = Result<Used, Error>>;
    /// The PRF output of one passkey, for an authenticator that gave none at creation.
    fn prf(&self, credential: &[u8], prf: &[u8]) -> impl Future<Output = Result<Prf, Error>>;
}

/// A session as the server answers it.
#[derive(Clone, Debug, Deserialize)]
pub struct Session {
    pub user: UserId,
    pub session: SessionId,
    #[serde(default)]
    access_token: Option<String>,
    pub expires_in: u64,
    #[serde(default)]
    envelope: Option<Envelope>,
    /// After a sign-in by email link that should link a login at another provider: `linked`, or the code of the refusal.
    #[serde(default)]
    pub link: Option<String>,
}

/// The state of a mailed code, and the minutes that the code works.
#[derive(Clone, Deserialize)]
pub struct CodeSent {
    pub state: String,
    pub minutes: u64,
    /// The login at another provider that waits for this mail ([`Client::sign_in_by_email_to_link`]). It replaces the one
    /// that the client had.
    #[serde(default)]
    pub identity: Option<String>,
}

/// A login at another provider that a native application starts ([`Client::provider_nonce`]).
#[derive(Clone, Deserialize)]
pub struct ProviderLogin {
    /// Keep it for [`Client::provider_token`].
    pub state: String,
    /// Give it to the system's login as it is.
    pub nonce: String,
    /// With `confirm`: the login will be the proof of the action. `false`: the account has a passkey or an address for
    /// that, and the login only lets the action revoke the permission at the provider.
    #[serde(default)]
    pub proves: bool,
}

/// What the system gave the application after a login at another provider.
#[derive(Clone, Copy, Default)]
pub struct ProviderToken<'a> {
    pub id_token: &'a str,
    /// The person's name, if the system gave it.
    pub name: Option<&'a str>,
    /// The authorization code. Send it only to confirm an action that revokes the permission at the provider, such as
    /// the deletion of the account. For a sign-in, drop it.
    pub code: Option<&'a str>,
}

/// After a login, and with end-to-end encryption the identity secret.
pub struct LoggedIn {
    pub session: Session,
    pub secret: Option<Secret>,
}

/// After a signup: the recovery key to show once, and with end-to-end encryption the identity secret.
pub struct Keys {
    pub secret: Option<Secret>,
    pub recovery: RecoveryKey,
}

#[derive(Deserialize)]
struct SignupStarted {
    #[serde(flatten)]
    options: CreationOptions,
    /// The policy needs a recovery key in the signup.
    #[serde(default)]
    recovery_key: bool,
}

/// What a signup asks for.
#[derive(Clone, Default)]
pub struct Signup<'a> {
    pub invite: Option<&'a str>,
    pub identifier: Option<&'a str>,
    pub display_name: &'a str,
    /// The application's own data, for its signup hook.
    pub app: Value,
    /// With end-to-end encryption: the identity secret to seal. `None` makes a new one. An application that puts
    /// something that comes from the secret into `app`, for example public keys, makes it first.
    pub secret: Option<&'a Secret>,
}

impl core::fmt::Debug for Signup<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Signup")
            .field("invite", &self.invite.map(|_| "…"))
            .field("identifier", &self.identifier)
            .field("display_name", &self.display_name)
            .field("app", &self.app)
            .field("secret", &self.secret.map(|_| "…"))
            .finish()
    }
}

/// A device that waits for a person to approve it.
#[derive(Clone, Debug, Deserialize)]
pub struct DeviceCode {
    pub device_code: String,
    pub user_code: String,
    pub verification_uri: String,
    pub verification_uri_complete: String,
    pub expires_in: u64,
    pub interval: u64,
    pub device_id: DeviceId,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Poll {
    Pending,
    SlowDown,
    Approved,
}

#[derive(Deserialize)]
struct TokenAnswer {
    access_token: String,
    expires_in: u64,
    #[cfg(feature = "e2ee")]
    #[serde(default)]
    user: Option<UserId>,
    #[cfg(feature = "e2ee")]
    #[serde(default)]
    envelope: Option<DeviceEnvelope>,
}

/// A device request, as the approving person sees it. `fingerprint` comes from the keys here, so that a server cannot
/// show the fingerprint of other keys. The person compares it with the one that the device shows.
#[derive(Clone, Debug, Deserialize)]
pub struct WaitingDevice {
    pub device: DeviceId,
    pub name: String,
    /// The device's key, as a canonical JWK.
    pub public_key: String,
    /// The device's public encryption key, if it sent one for the identity key.
    #[serde(default, with = "auth_chad_core::encoding::serde_b64::option")]
    pub enc_key: Option<Vec<u8>>,
    /// The suite of `enc_key`. A server from before the suites names none: `x25519`.
    #[serde(default)]
    pub enc_suite: Option<DeviceSuite>,
    /// The request approves an existing device again: its envelope is replaced.
    #[serde(default)]
    pub again: bool,
    pub scope: String,
    pub data: String,
    #[serde(default)]
    pub ip: Option<String>,
    pub created: UnixTime,
    #[serde(skip)]
    pub fingerprint: String,
}

#[derive(Deserialize)]
struct ErrorBody {
    error: String,
    #[serde(default)]
    message: Option<String>,
}

#[derive(Deserialize)]
struct KeyOptions {
    #[serde(flatten)]
    options: CreationOptions,
    #[serde(default)]
    envelope: Option<Envelope>,
}

struct Token {
    value: Zeroizing<String>,
    expires: UnixTime,
}

/// One account's connection to one server.
pub struct Client<H, C, D> {
    pub http: H,
    pub clock: C,
    pub draws: D,
    origin: String,
    mount: String,
    namespace: String,
    /// `None` with [`Binding::Cookie`].
    key: Option<SigningKey>,
    token: Option<Token>,
    nonce: Option<String>,
    device: Option<DeviceId>,
    label: fn(UserId) -> String,
    captcha: Option<String>,
    #[cfg(feature = "e2ee")]
    sealed: Option<(UserId, DeviceEnvelope)>,
}

fn label(user: UserId) -> String {
    user.to_string()
}

fn code(res: &Response) -> String {
    serde_json::from_slice::<ErrorBody>(&res.body).map_or_else(|_| String::new(), |e| e.error)
}

fn refused(res: &Response) -> Error {
    let (code, message) =
        serde_json::from_slice::<ErrorBody>(&res.body).map_or_else(|_| (String::new(), None), |e| (e.error, e.message));
    Error::Refused { status: res.status, code, message }
}

fn parse<T: DeserializeOwned>(res: &Response) -> Result<T, Error> {
    serde_json::from_slice(&res.body).map_err(|_| Error::Malformed)
}

fn escape(text: &str, out: &mut String) {
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

/// `application/x-www-form-urlencoded`.
fn form(pairs: &[(&str, &str)]) -> Vec<u8> {
    let mut out = String::new();
    for (i, (k, v)) in pairs.iter().enumerate() {
        if i > 0 {
            out.push('&');
        }
        out.push_str(k);
        out.push('=');
        escape(v, &mut out);
    }
    out.into_bytes()
}

/// A new key for a client, from `draws`: [`Algorithm::Ed25519`] by default, [`Algorithm::Es256`], or
/// [`Algorithm::MlDsa44`] for a device that asks for it. A server accepts an ML-DSA-44 key for a device only
/// ([`Client::request_device`] and its tokens): a passkey login with it is refused. Keep its seed
/// ([`SigningKey::seed`]) as secret as the device's token.
pub fn new_key(algorithm: Algorithm, draws: &mut impl Draws) -> Result<SigningKey, Error> {
    let seed = Zeroizing::new(draws.bytes::<32>("client-key"));
    match algorithm {
        Algorithm::Ed25519 => Ok(SigningKey::ed25519(&seed)),
        Algorithm::MlDsa44 => Ok(SigningKey::mldsa44(&seed)),
        Algorithm::Es256 => SigningKey::es256(&seed)
            .or_else(|_| SigningKey::es256(&Zeroizing::new(draws.bytes::<32>("client-key"))))
            .map_err(|_| Error::Key),
        Algorithm::Rs256 => Err(Error::Key),
    }
}

impl<H: Http, C: Clock, D: Draws + Clone> Client<H, C, D> {
    /// `origin` is the server, for example `https://api.example.com`. `namespace` is the server's `Config` namespace.
    /// `key` is this client's own key: keep it as long as the session, or as the device. Make it with [`new_key`]; an
    /// ML-DSA-44 key works for device flows only.
    pub fn new(http: H, clock: C, draws: D, origin: &str, namespace: &str, key: SigningKey) -> Self {
        Self::bound(http, clock, draws, origin, namespace, Some(key))
    }

    /// A client of a page on the server's own origin, with [`Binding::Cookie`]: the server keeps the session in its
    /// `HttpOnly` cookie, and the client keeps no token and no key. Use `browser::Fetch` and `browser::page_origin()`
    /// as `origin`. The device requests and the native provider sign-in need [`Client::new`].
    pub fn with_cookie(http: H, clock: C, draws: D, origin: &str, namespace: &str) -> Self {
        Self::bound(http, clock, draws, origin, namespace, None)
    }

    fn bound(http: H, clock: C, draws: D, origin: &str, namespace: &str, key: Option<SigningKey>) -> Self {
        Self {
            http,
            clock,
            draws,
            origin: origin.trim_end_matches('/').into(),
            mount: "/auth".into(),
            namespace: namespace.into(),
            key,
            token: None,
            nonce: None,
            device: None,
            label,
            captcha: None,
            #[cfg(feature = "e2ee")]
            sealed: None,
        }
    }

    /// Where the server mounted the account API, starting with `/`. The default is `/auth`.
    #[must_use]
    pub fn mounted_at(mut self, path: &str) -> Self {
        self.mount = path.trim_end_matches('/').into();
        self
    }

    /// The text of a user in the envelopes of the identity key. The default is the user ID.
    #[must_use]
    pub fn with_label(mut self, label: fn(UserId) -> String) -> Self {
        self.label = label;
        self
    }

    /// This client's proof key. `None` with [`Binding::Cookie`].
    pub const fn key(&self) -> Option<&SigningKey> {
        self.key.as_ref()
    }

    pub const fn binding(&self) -> Binding {
        if self.key.is_some() { Binding::Dpop } else { Binding::Cookie }
    }

    /// The current token and its end, to keep it between runs. `None` with [`Binding::Cookie`].
    pub fn token(&self) -> Option<(&str, UnixTime)> {
        self.token.as_ref().map(|t| (t.value.as_str(), t.expires))
    }

    /// Continues with a token that this client had before. It does nothing with [`Binding::Cookie`].
    pub fn resume(&mut self, token: String, expires: UnixTime) {
        if self.key.is_none() {
            return;
        }
        self.token = Some(Token { value: Zeroizing::new(token), expires });
    }

    /// From now on this client is an approved device, and renews with its key.
    pub const fn set_device(&mut self, device: DeviceId) {
        self.device = Some(device);
    }

    fn set_token(&mut self, value: String, expires_in: u64) {
        if self.key.is_none() {
            return;
        }
        let expires = self.clock.now().plus(expires_in);
        self.token = Some(Token { value: Zeroizing::new(value), expires });
    }

    fn account(&self, path: &str) -> String {
        format!("{}{path}", self.mount)
    }

    async fn attempt(
        &mut self,
        method: &'static str,
        path: &str,
        token: Option<&str>,
        body: &Body<'_>,
    ) -> Result<Response, Error> {
        on_origin(path)?;
        let mut last = None;
        for _ in 0..2 {
            let mut headers = Vec::new();
            if let Some(key) = &self.key {
                let target = Target { method, path: path.split('?').next().unwrap_or(path), token };
                let mut draws = self.draws.clone();
                let proof = prove(key, self.clock.now(), &mut draws, &self.origin, target, self.nonce.as_deref())
                    .map_err(|_| Error::Key)?;
                headers.push(("dpop", proof));
                if let Some(t) = token {
                    headers.push(("authorization", format!("DPoP {t}")));
                }
            }
            let (kind, bytes) = match body {
                Body::None => (None, Vec::new()),
                Body::Json(v) => (Some("application/json"), serde_json::to_vec(v).map_err(|_| Error::Malformed)?),
                Body::Form(f) => (Some("application/x-www-form-urlencoded"), f.clone()),
                Body::Raw { headers: extra, json } => {
                    headers.extend(extra.iter().cloned());
                    (json.map(|_| "application/json"), json.map_or_default(<[u8]>::to_vec))
                }
            };
            if let Some(kind) = kind {
                headers.push(("content-type", kind.into()));
            }
            let url = format!("{}{path}", self.origin);
            let res = self.http.send(Request { method, url, headers, body: bytes }).await?;
            if let Some(n) = &res.dpop_nonce {
                self.nonce = Some(n.clone());
            }
            let again = self.key.is_some() && res.status >= 400 && code(&res) == "use_dpop_nonce";
            last = Some(res);
            if !again {
                break;
            }
        }
        last.ok_or(Error::Network)
    }

    /// A call without a login.
    async fn public<T: DeserializeOwned>(
        &mut self,
        method: &'static str,
        path: &str,
        body: Body<'_>,
    ) -> Result<T, Error> {
        let res = self.attempt(method, path, None, &body).await?;
        if res.status < 300 { parse(&res) } else { Err(refused(&res)) }
    }

    /// Renews the token: with the device key for a device, else with the session. After `conflict`, another renewal of
    /// the same session at the same moment, it asks once more with the same token. With [`Binding::Cookie`] it does
    /// nothing: the server keeps the cookie.
    pub async fn renew(&mut self) -> Result<(), Error> {
        let Some(key) = &self.key else { return Ok(()) };
        if let Some(device) = self.device {
            let url = format!("{}/oauth/token", self.origin);
            let mut draws = self.draws.clone();
            let signed =
                assertion(key, self.clock.now(), &mut draws, &device.to_string(), &url).map_err(|_| Error::Key)?;
            let body = Body::Form(form(&[("grant_type", JWT_BEARER), ("assertion", &signed)]));
            let got: TokenAnswer = self.public("POST", "/oauth/token", body).await?;
            self.keep_sealed(&got);
            self.set_token(got.access_token, got.expires_in);
            return Ok(());
        }
        let token = self.token.as_ref().map(|t| t.value.clone()).ok_or(Error::LoggedOut)?;
        let path = self.account("/session");
        let mut res = self.attempt("POST", &path, Some(&token), &Body::None).await?;
        if res.status == 409 && code(&res) == "conflict" {
            res = self.attempt("POST", &path, Some(&token), &Body::None).await?;
        }
        match res.status {
            200 => {
                let s: Session = parse(&res)?;
                self.set_token(s.access_token.ok_or(Error::Malformed)?, s.expires_in);
                Ok(())
            }
            401 | 403 => {
                self.token = None;
                Err(Error::LoggedOut)
            }
            _ => Err(refused(&res)),
        }
    }

    /// The token for a call: `None` with [`Binding::Cookie`].
    async fn current(&mut self) -> Result<Option<Zeroizing<String>>, Error> {
        if self.key.is_none() {
            return Ok(None);
        }
        let soon = self.clock.now().plus(RENEW_MARGIN);
        if self.token.as_ref().is_none_or(|t| t.expires <= soon) {
            self.renew().await?;
        }
        self.token.as_ref().map(|t| Some(t.value.clone())).ok_or(Error::LoggedOut)
    }

    /// A call with the login. It renews the token when needed, and gives [`Error::StepUp`] when the passkey must be
    /// used again. `path` starts with `/`, so that the request stays on the server's origin; another path is
    /// [`Error::Malformed`], and nothing is sent.
    pub async fn call(&mut self, method: &'static str, path: &str, body: Option<&Value>) -> Result<Response, Error> {
        let json = body.map(serde_json::to_vec).transpose().map_err(|_| Error::Malformed)?;
        self.call_with(method, path, &[], json.as_deref()).await
    }

    /// [`Client::call`] with more headers, for example `If-Match`, and a body that is already JSON. The client sets
    /// `authorization`, `dpop` and `content-type` itself and refuses them here. With [`Binding::Cookie`], the refusal
    /// `unauthenticated` is [`Error::LoggedOut`].
    pub async fn call_with(
        &mut self,
        method: &'static str,
        path: &str,
        headers: &[(&'static str, String)],
        json: Option<&[u8]>,
    ) -> Result<Response, Error> {
        if headers
            .iter()
            .any(|(k, _)| matches!(k.to_ascii_lowercase().as_str(), "authorization" | "dpop" | "content-type"))
        {
            return Err(Error::Malformed);
        }
        on_origin(path)?;
        let body = Body::Raw { headers, json };
        let token = self.current().await?;
        let mut res = self.attempt(method, path, token.as_deref().map(String::as_str), &body).await?;
        if res.status == 401 && code(&res) == "step_up_required" {
            return Err(Error::StepUp);
        }
        if res.status == 401 && self.key.is_none() {
            return Err(if code(&res) == "unauthenticated" { Error::LoggedOut } else { refused(&res) });
        }
        if res.status == 401 {
            self.renew().await?;
            let token = self.current().await?;
            res = self.attempt(method, path, token.as_deref().map(String::as_str), &body).await?;
        }
        if res.status < 300 { Ok(res) } else { Err(refused(&res)) }
    }

    /// [`Client::call`] on the account API, with a JSON answer.
    pub async fn get<T: DeserializeOwned>(&mut self, path: &str) -> Result<T, Error> {
        let path = self.account(path);
        parse(&self.call("GET", &path, None).await?)
    }

    /// The answer of the application's CAPTCHA, for the next signup or sign-in by email only. Without a right one, a server
    /// that asks for it answers `captcha_failed`.
    pub fn set_captcha(&mut self, answer: impl Into<String>) {
        self.captcha = Some(answer.into());
    }

    fn prf_input(&self) -> Vec<u8> {
        e2ee::prf_input(&self.namespace)
    }

    fn context<'a>(&'a self, user: &'a str, kid: &'a str, method: Method) -> Context<'a> {
        Context { namespace: &self.namespace, user, kid, method }
    }

    async fn prf_of(&self, passkeys: &impl Passkeys, credential: &[u8], given: Option<Prf>) -> Result<Prf, Error> {
        match given {
            Some(prf) => Ok(prf),
            None => passkeys.prf(credential, &self.prf_input()).await,
        }
    }

    fn opened(&mut self, session: Session) -> Session {
        if let Some(token) = &session.access_token {
            self.set_token(token.clone(), session.expires_in);
        }
        session
    }

    /// Creates an account with a new passkey. With `e2ee`, it makes the identity secret and a recovery key, and seals
    /// both envelopes. Without, it makes a recovery key when the server's policy needs one.
    pub async fn signup(
        &mut self,
        passkeys: &impl Passkeys,
        ask: Signup<'_>,
        e2ee: bool,
    ) -> Result<(Session, Option<Keys>), Error> {
        if e2ee && !E2EE {
            return Err(Error::Unsupported);
        }
        let start = json!({ "invite": ask.invite, "identifier": ask.identifier, "display_name": ask.display_name, "captcha": self.captcha.take() });
        let started: SignupStarted = self.public("POST", &self.account("/signup/start"), Body::Json(start)).await?;
        let options = started.options;
        let input = self.prf_input();
        let made = passkeys.create(&options, e2ee.then_some(input.as_slice())).await?;
        let mut body = json!({ "ceremony": options.ceremony, "credential": made.credential, "app": ask.app });
        let mut keys = None;
        if e2ee {
            let prf = self.prf_of(passkeys, &made.credential.id, made.prf).await?;
            let mut draws = self.draws.clone();
            let secret = ask.secret.map_or_else(|| Zeroizing::new(draws.bytes::<SECRET_LEN>("identity")), Clone::clone);
            let recovery = RecoveryKey::generate(&mut draws);
            let user = (self.label)(options.user_id);
            let kid = e2ee::passkey_kid(&made.credential.id);
            let envelope = e2ee::seal(&mut draws, &prf, self.context(&user, &kid, Method::Prf), &secret);
            let sealed = e2ee::seal(
                &mut draws,
                recovery.as_bytes(),
                self.context(&user, RECOVERY_KID, Method::Recovery),
                &secret,
            );
            let (ed25519, mldsa) = verifier(&self.namespace, &recovery)?;
            put(
                &mut body,
                "e2ee",
                json!({
                    "envelope": envelope.map_err(|_| Error::Key)?,
                    "recovery_envelope": sealed.map_err(|_| Error::Key)?,
                    "recovery_verifier": ed25519,
                    "recovery_verifier_mldsa": mldsa,
                }),
            );
            keys = Some(Keys { secret: Some(secret), recovery });
        } else if started.recovery_key {
            let recovery = RecoveryKey::generate(&mut self.draws.clone());
            let (ed25519, mldsa) = verifier(&self.namespace, &recovery)?;
            put(&mut body, "recovery_verifier", json!(ed25519));
            put(&mut body, "recovery_verifier_mldsa", json!(mldsa));
            keys = Some(Keys { secret: None, recovery });
        }
        let session: Session = self.public("POST", &self.account("/signup/finish"), Body::Json(body)).await?;
        Ok((self.opened(session), keys))
    }

    /// Logs in with a passkey. With end-to-end encryption, the answer has the envelope, and the PRF output opens it.
    pub async fn login(&mut self, passkeys: &impl Passkeys, e2ee: bool) -> Result<LoggedIn, Error> {
        if e2ee && !E2EE {
            return Err(Error::Unsupported);
        }
        let options: RequestOptions = self.public("POST", &self.account("/login/start"), Body::Json(json!({}))).await?;
        let input = self.prf_input();
        let used = passkeys.get(&options, e2ee.then_some(input.as_slice())).await?;
        let body = json!({ "ceremony": options.ceremony, "credential": used.credential });
        let session: Session = self.public("POST", &self.account("/login/finish"), Body::Json(body)).await?;
        let secret = match &session.envelope {
            Some(envelope) => {
                let prf = self.prf_of(passkeys, &used.credential.id, used.prf).await?;
                let user = (self.label)(session.user);
                let kid = e2ee::passkey_kid(&used.credential.id);
                Some(e2ee::open(&prf, self.context(&user, &kid, Method::Prf), envelope).map_err(|_| Error::Key)?)
            }
            None => None,
        };
        Ok(LoggedIn { session: self.opened(session), secret })
    }

    /// Uses the passkey again, for an action that needs a fresh login.
    pub async fn step_up(&mut self, passkeys: &impl Passkeys, action: &str) -> Result<(), Error> {
        let path = self.account("/step-up/start");
        let options: RequestOptions = parse(&self.call("POST", &path, Some(&json!({ "action": action }))).await?)?;
        let used = passkeys.get(&options, None).await?;
        let body = json!({ "action": action, "ceremony": options.ceremony, "credential": used.credential });
        let path = self.account("/step-up/finish");
        self.call("POST", &path, Some(&body)).await.map(|_| ())
    }

    /// Asks for a mail with a code that signs in without a passkey, if the server has this. The answer is the same for
    /// every address. A native application shows a field for the code.
    pub async fn sign_in_by_email(&mut self, address: &str) -> Result<CodeSent, Error> {
        let body = Body::Json(json!({ "address": address, "captcha": self.captcha.take() }));
        self.public("POST", &self.account("/sign-in/email"), body).await
    }

    /// [`Client::sign_in_by_email`] for a person who agreed to link a login at another provider that found no account:
    /// `identity` of [`Client::provider_token`]. Keep [`CodeSent::identity`] for the sign-in.
    pub async fn sign_in_by_email_to_link(&mut self, address: &str, identity: &str) -> Result<CodeSent, Error> {
        let body = Body::Json(json!({ "address": address, "identity": identity, "captcha": self.captcha.take() }));
        self.public("POST", &self.account("/sign-in/email"), body).await
    }

    /// Opens a session, bound to this client's key, with the code of the mail. A wrong code uses the state up.
    pub async fn sign_in_with_code(&mut self, state: &str, code: &str, app: Value) -> Result<Session, Error> {
        self.sign_in_with_code_and_link(state, code, None, app).await
    }

    /// [`Client::sign_in_with_code`] that also links the login `identity` of [`CodeSent::identity`], if the person agreed.
    /// [`Session::link`] says if it worked: the session opens also when it did not.
    pub async fn sign_in_with_code_and_link(
        &mut self,
        state: &str,
        code: &str,
        identity: Option<&str>,
        app: Value,
    ) -> Result<Session, Error> {
        let body = Body::Json(json!({ "state": state, "code": code, "identity": identity, "app": app }));
        let session: Session = self.public("POST", &self.account("/sign-in/email/finish"), body).await?;
        Ok(self.opened(session))
    }

    /// Mails a code that confirms one named action of this session, for a person without a passkey. Send
    /// `<state>:<code>` in the header `email-proof` of the action, with [`Client::call_with`].
    pub async fn confirm_by_email(&mut self, action: &str) -> Result<CodeSent, Error> {
        let path = self.account("/confirm/email");
        parse(&self.call("POST", &path, Some(&json!({ "action": action }))).await?)
    }

    /// Asks for the nonce of a login at another provider. `purpose` is `sign_in`, or with this session `link`, or `confirm`
    /// with an `action`.
    pub async fn provider_nonce(
        &mut self,
        provider: &str,
        purpose: &str,
        action: Option<&str>,
    ) -> Result<ProviderLogin, Error> {
        let path = self.account(&format!("/external/{provider}/nonce"));
        let body = json!({ "purpose": purpose, "action": action });
        if purpose != "sign_in" {
            return parse(&self.call("POST", &path, Some(&body)).await?);
        }
        self.public("POST", &path, Body::Json(body)).await
    }

    /// The server checks the ID token of the system. The answer is an identity that works once, for five minutes, with this
    /// client's key: for [`Client::sign_in_with_provider`], for the body of `/external/link`, or in the header
    /// `external-proof` of the confirmed action, with [`Client::call_with`].
    pub async fn provider_token(
        &mut self,
        provider: &str,
        state: &str,
        token: ProviderToken<'_>,
    ) -> Result<String, Error> {
        #[derive(Deserialize)]
        struct Checked {
            identity: String,
        }
        let path = self.account(&format!("/external/{provider}/token"));
        let body = json!({ "state": state, "id_token": token.id_token, "name": token.name, "code": token.code });
        let checked: Checked = self.public("POST", &path, Body::Json(body)).await?;
        Ok(checked.identity)
    }

    /// Opens a session, bound to this client's key, with a checked identity.
    pub async fn sign_in_with_provider(&mut self, identity: &str, app: Value) -> Result<Session, Error> {
        let body = Body::Json(json!({ "identity": identity, "app": app }));
        let session: Session = self.public("POST", &self.account("/sign-in/external"), body).await?;
        Ok(self.opened(session))
    }

    /// Adds a passkey. With end-to-end encryption, pass the secret: the new passkey gets its envelope.
    pub async fn add_passkey(
        &mut self,
        passkeys: &impl Passkeys,
        user_name: &str,
        display_name: &str,
        secret: Option<&Secret>,
    ) -> Result<(), Error> {
        if secret.is_some() && !E2EE {
            return Err(Error::Unsupported);
        }
        let path = self.account("/passkeys/start");
        let names = json!({ "user_name": user_name, "display_name": display_name });
        let options: CreationOptions = parse(&self.call("POST", &path, Some(&names)).await?)?;
        let input = self.prf_input();
        let made = passkeys.create(&options, secret.is_some().then_some(input.as_slice())).await?;
        let mut body = json!({ "ceremony": options.ceremony, "credential": made.credential });
        if let Some(secret) = secret {
            let prf = self.prf_of(passkeys, &made.credential.id, made.prf).await?;
            let user = (self.label)(options.user_id);
            let kid = e2ee::passkey_kid(&made.credential.id);
            let mut draws = self.draws.clone();
            let envelope =
                e2ee::seal(&mut draws, &prf, self.context(&user, &kid, Method::Prf), secret).map_err(|_| Error::Key)?;
            put(&mut body, "envelope", json!(envelope));
        }
        let path = self.account("/passkeys");
        self.call("POST", &path, Some(&body)).await.map(|_| ())
    }

    pub async fn remove_passkey(&mut self, credential: &[u8]) -> Result<(), Error> {
        let path = self.account(&format!("/passkeys/{}", b64(credential)));
        self.call("DELETE", &path, None).await.map(|_| ())
    }

    /// Replaces the recovery key. With end-to-end encryption, pass the user and the secret. Needs a fresh login.
    pub async fn new_recovery_key(&mut self, sealed_for: Option<(UserId, &Secret)>) -> Result<RecoveryKey, Error> {
        if sealed_for.is_some() && !E2EE {
            return Err(Error::Unsupported);
        }
        let mut draws = self.draws.clone();
        let recovery = RecoveryKey::generate(&mut draws);
        let (ed25519, mldsa) = verifier(&self.namespace, &recovery)?;
        let mut body = json!({ "verifier": ed25519, "verifier_mldsa": mldsa });
        if let Some((user, secret)) = sealed_for {
            let user = (self.label)(user);
            let context = self.context(&user, RECOVERY_KID, Method::Recovery);
            put(
                &mut body,
                "envelope",
                json!(e2ee::seal(&mut draws, recovery.as_bytes(), context, secret).map_err(|_| Error::Key)?),
            );
        }
        let path = self.account("/recovery/key");
        self.call("PUT", &path, Some(&body)).await?;
        Ok(recovery)
    }

    /// Recovers an account with its recovery key and a new passkey. With end-to-end encryption, the recovery key
    /// opens the identity secret, and the new passkey gets its envelope.
    pub async fn recover(
        &mut self,
        passkeys: &impl Passkeys,
        identifier: &str,
        display_name: &str,
        key: &RecoveryKey,
    ) -> Result<LoggedIn, Error> {
        let start = json!({ "identifier": identifier, "display_name": display_name });
        let got: KeyOptions = self.public("POST", &self.account("/recovery/key/start"), Body::Json(start)).await?;
        let user = (self.label)(got.options.user_id);
        let secret = match &got.envelope {
            Some(_) if !E2EE => return Err(Error::Unsupported),
            Some(envelope) => {
                let context = self.context(&user, RECOVERY_KID, Method::Recovery);
                Some(e2ee::open(key.as_bytes(), context, envelope).map_err(|_| Error::Key)?)
            }
            None => None,
        };
        let input = self.prf_input();
        let made = passkeys.create(&got.options, secret.is_some().then_some(input.as_slice())).await?;
        let message =
            auth_chad_recovery::recovery_message(&self.namespace, &got.options.challenge, got.options.user_id);
        let mut body = json!({ "ceremony": got.options.ceremony, "credential": made.credential });
        self.sign_composite(&mut body, key, &message)?;
        if let Some(secret) = &secret {
            let prf = self.prf_of(passkeys, &made.credential.id, made.prf).await?;
            let kid = e2ee::passkey_kid(&made.credential.id);
            let mut draws = self.draws.clone();
            put(
                &mut body,
                "envelope",
                json!(
                    e2ee::seal(&mut draws, &prf, self.context(&user, &kid, Method::Prf), secret)
                        .map_err(|_| Error::Key)?
                ),
            );
        }
        let session: Session = self.public("POST", &self.account("/recovery/key/finish"), Body::Json(body)).await?;
        Ok(LoggedIn { session: self.opened(session), secret })
    }

    /// Makes the verifier of the recovery key the composite of ML-DSA-65 and Ed25519. The person types the key once.
    /// Needs a fresh login; the stored verifier signs the server's challenge.
    pub async fn upgrade_recovery_key(&mut self, key: &RecoveryKey) -> Result<(), Error> {
        let path = self.account("/recovery/key/upgrade/start");
        let started: UpgradeStarted = parse(&self.call("POST", &path, Some(&json!({}))).await?)?;
        let message = auth_chad_recovery::upgrade_message(&self.namespace, &started.challenge, started.user);
        let mut body = json!({ "ceremony": started.ceremony });
        self.sign_composite(&mut body, key, &message)?;
        let path = self.account("/recovery/key/upgrade/finish");
        self.call("POST", &path, Some(&body)).await.map(|_| ())
    }

    /// Both signatures of the recovery key over `message`, and its ML-DSA-65 public key. ML-DSA signing is hedged.
    fn sign_composite(&self, body: &mut Value, key: &RecoveryKey, message: &[u8]) -> Result<(), Error> {
        let ed25519 = auth_chad_recovery::recovery_signer(&self.namespace, key.as_bytes()).map_err(|_| Error::Key)?;
        let mldsa =
            auth_chad_recovery::recovery_mldsa_signer(&self.namespace, key.as_bytes()).map_err(|_| Error::Key)?;
        let signature = mldsa.sign(message, &mut self.draws.clone()).map_err(|_| Error::Key)?;
        put(body, "signature", json!(b64(&ed25519.sign(message).map_err(|_| Error::Key)?)));
        put(body, "verifier_mldsa", json!(b64(&mldsa.public().to_bytes())));
        put(body, "signature_mldsa", json!(b64(&signature)));
        Ok(())
    }

    pub async fn logout(&mut self) -> Result<(), Error> {
        let path = self.account("/session");
        self.call("DELETE", &path, None).await?;
        self.token = None;
        Ok(())
    }

    /// Asks to log in as a device. Show `user_code`, the link and the fingerprint of this client's key.
    pub async fn request_device(&mut self, name: &str, scope: &str, data: &str) -> Result<DeviceCode, Error> {
        let body = Body::Form(form(&[("device_name", name), ("scope", scope), ("data", data)]));
        self.public("POST", "/oauth/device_authorization", body).await
    }

    /// [`Client::request_device`] for a device that holds the identity key: the approval seals it to `key`. Make the
    /// key with [`DeviceSuite::XWing`]. Show the fingerprint of both keys ([`auth_chad_device::fingerprint_of`]).
    #[cfg(feature = "e2ee")]
    pub async fn request_device_sealed(
        &mut self,
        name: &str,
        scope: &str,
        data: &str,
        key: &DeviceKey,
    ) -> Result<DeviceCode, Error> {
        let public = b64(&key.public().map_err(|_| Error::Key)?);
        let suite = key.suite().as_str();
        let pairs =
            [("device_name", name), ("scope", scope), ("data", data), ("enc_key", &public), ("enc_suite", suite)];
        self.public("POST", "/oauth/device_authorization", Body::Form(form(&pairs))).await
    }

    /// Asks that a person approve this device again, with a new encryption key `key`, for example to move from
    /// `x25519` to `xwing`. `scope` is the device's own (another gets `invalid_scope`); the server keeps its name and
    /// data. The device keeps its ID; the approval replaces its envelope. Poll as for a new device, then
    /// keep `key` and forget the old one.
    #[cfg(feature = "e2ee")]
    pub async fn request_device_again(
        &mut self,
        name: &str,
        scope: &str,
        data: &str,
        key: &DeviceKey,
    ) -> Result<DeviceCode, Error> {
        let device = self.device.ok_or(Error::LoggedOut)?.to_string();
        let public = b64(&key.public().map_err(|_| Error::Key)?);
        let suite = key.suite().as_str();
        let pairs = [
            ("device_name", name),
            ("scope", scope),
            ("data", data),
            ("enc_key", &public),
            ("enc_suite", suite),
            ("device_id", &device),
        ];
        self.public("POST", "/oauth/device_authorization", Body::Form(form(&pairs))).await
    }

    fn device_path(&self, user_code: &str, action: &str) -> String {
        let mut path = self.account("/device/");
        escape(user_code, &mut path);
        path.push_str(action);
        path
    }

    /// A device request by the code that the person typed, with the fingerprint of its keys.
    pub async fn waiting_device(&mut self, user_code: &str) -> Result<WaitingDevice, Error> {
        let path = self.device_path(user_code, "");
        let mut waiting: WaitingDevice = parse(&self.call("GET", &path, None).await?)?;
        let key = auth_chad_keys::from_canonical(&waiting.public_key).map_err(|_| Error::Malformed)?;
        if waiting.enc_key.as_ref().is_some_and(|k| k.len() != DeviceSuite::or_old(waiting.enc_suite).key_len()) {
            return Err(Error::Malformed);
        }
        waiting.fingerprint = auth_chad_device::fingerprint_of(&key, waiting.enc_key.as_deref());
        Ok(waiting)
    }

    /// Gives one of this account's devices a new name: trimmed, not blank, at most 64 characters, no control, format
    /// or separator characters.
    pub async fn rename_device(&mut self, device: DeviceId, name: &str) -> Result<(), Error> {
        let path = self.account(&format!("/devices/{device}"));
        self.call("PATCH", &path, Some(&json!({ "name": name }))).await.map(|_| ())
    }

    /// Approves a device. `app` is the application's own data. Needs a fresh login.
    pub async fn approve_device(&mut self, user_code: &str, machine: bool, app: &Value) -> Result<(), Error> {
        let path = self.device_path(user_code, "/approve");
        self.call("POST", &path, Some(&json!({ "machine": machine, "app": app }))).await.map(|_| ())
    }

    /// Approves a user device that sent an encryption key, and seals the identity secret to that key. Call it after the
    /// person compared the fingerprint of `waiting`. Needs a fresh login.
    #[cfg(feature = "e2ee")]
    pub async fn approve_user_device(
        &mut self,
        user_code: &str,
        waiting: &WaitingDevice,
        user: UserId,
        secret: &Secret,
        app: &Value,
    ) -> Result<(), Error> {
        let recipient = waiting.enc_key.as_deref().ok_or(Error::Key)?;
        let suite = DeviceSuite::or_old(waiting.enc_suite);
        let label = (self.label)(user);
        let context = e2ee::DeviceContext { namespace: &self.namespace, user: &label, device: waiting.device };
        let mut draws = self.draws.clone();
        let envelope = e2ee::seal_to_device(&mut draws, suite, recipient, context, secret).map_err(|_| Error::Key)?;
        let path = self.device_path(user_code, "/approve");
        let body = json!({ "machine": false, "app": app, "envelope": envelope });
        self.call("POST", &path, Some(&body)).await.map(|_| ())
    }

    /// The identity secret of an approved user device: the envelope from the last token answer, opened with `key`.
    /// `None` if the device has no envelope. Without an envelope at hand, it gets a new token first.
    #[cfg(feature = "e2ee")]
    pub async fn device_secret(&mut self, key: &DeviceKey) -> Result<Option<Secret>, Error> {
        let Some(device) = self.device else { return Ok(None) };
        if self.sealed.is_none() {
            self.renew().await?;
        }
        let Some((user, envelope)) = &self.sealed else { return Ok(None) };
        let label = (self.label)(*user);
        let context = e2ee::DeviceContext { namespace: &self.namespace, user: &label, device };
        e2ee::open_on_device(key, context, envelope).map(Some).map_err(|_| Error::Key)
    }

    #[cfg(feature = "e2ee")]
    fn keep_sealed(&mut self, got: &TokenAnswer) {
        self.sealed = match (got.user, &got.envelope) {
            (Some(user), Some(envelope)) => Some((user, envelope.clone())),
            _ => None,
        };
    }

    #[cfg(not(feature = "e2ee"))]
    #[allow(clippy::unused_self)]
    const fn keep_sealed(&self, _: &TokenAnswer) {}

    /// Asks once whether the person approved. Wait `interval` seconds between calls.
    pub async fn poll(&mut self, waiting: &DeviceCode) -> Result<Poll, Error> {
        let body = Body::Form(form(&[("grant_type", DEVICE_CODE), ("device_code", &waiting.device_code)]));
        let res = self.attempt("POST", "/oauth/token", None, &body).await?;
        if res.status == 200 {
            let got: TokenAnswer = parse(&res)?;
            self.keep_sealed(&got);
            self.set_device(waiting.device_id);
            self.set_token(got.access_token, got.expires_in);
            return Ok(Poll::Approved);
        }
        match code(&res).as_str() {
            "authorization_pending" => Ok(Poll::Pending),
            "slow_down" => Ok(Poll::SlowDown),
            // A rate limit means slow down (RFC 8628 §3.5): the approving browser often shares the address.
            _ if res.status == 429 => Ok(Poll::SlowDown),
            _ => Err(refused(&res)),
        }
    }
}

/// A path that keeps the request on the server's origin: `{origin}{path}` with a path that does not start with `/`
/// names another host, for example `.evil.com/x` or `@evil.com/x`. The token and the proof must not go there.
fn on_origin(path: &str) -> Result<(), Error> {
    if path.starts_with('/') { Ok(()) } else { Err(Error::Malformed) }
}

/// The composite verifier of a recovery key, as the server stores it: the Ed25519 and the ML-DSA-65 public key.
fn verifier(namespace: &str, key: &RecoveryKey) -> Result<(String, String), Error> {
    let verifier = auth_chad_recovery::Verifier::of(namespace, key.as_bytes()).map_err(|_| Error::Key)?;
    let mldsa = verifier.mldsa.as_deref().map(b64).ok_or(Error::Key)?;
    Ok((b64(&verifier.ed25519), mldsa))
}

#[derive(Deserialize)]
struct UpgradeStarted {
    ceremony: String,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    challenge: [u8; 32],
    user: UserId,
}

fn put(body: &mut Value, key: &str, value: Value) {
    if let Some(map) = body.as_object_mut() {
        map.insert(key.into(), value);
    }
}

enum Body<'a> {
    None,
    Json(Value),
    Form(Vec<u8>),
    Raw { headers: &'a [(&'static str, String)], json: Option<&'a [u8]> },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(status: u16, body: &str) -> Response {
        Response { status, body: body.as_bytes().to_vec(), ..Response::default() }
    }

    #[test]
    fn a_refusal_keeps_the_code_and_the_message() {
        let told = refused(&answer(403, r#"{"error":"frozen","message":"Changes resume at noon."}"#));
        assert_eq!(
            told,
            Error::Refused { status: 403, code: "frozen".into(), message: Some("Changes resume at noon.".into()) }
        );
        assert_eq!(told.code(), Some("frozen"));
        let plain = refused(&answer(409, r#"{"error":"conflict"}"#));
        assert_eq!(plain, Error::Refused { status: 409, code: "conflict".into(), message: None });
        let garbage = refused(&answer(502, "<html>"));
        assert_eq!(garbage, Error::Refused { status: 502, code: String::new(), message: None });
    }
}
