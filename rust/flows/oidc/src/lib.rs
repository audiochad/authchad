//! Another `OpenID` provider proves a claim: permission to sign up, a link, a company rule. Unless the configuration turns
//! [`sign_in`] on for a provider, it never logs a user in.
#![no_std]

extern crate alloc;

pub mod apple;
pub mod by_email;
pub mod events;
pub mod keys;
pub mod sign_in;
mod token;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use auth_chad_core::ceremony::{self, Finished};
use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::b64;
use auth_chad_core::row::Field;
use auth_chad_core::rows::ExternalIdentity;
use auth_chad_core::{
    ActionProof, Authenticated, Code, Ctx, Decision, Draws, Error, Fresh, Reader, SessionId, Stored, UnixTime, UserId,
    Write, owner,
};
pub use auth_chad_jose::KeySet;
use auth_chad_jose::{Audience, SKEW_SECS, Unverified};
use serde::{Deserialize, Serialize};
pub use token::{EXTERNAL_REVOKE, MAX_TOKEN, Revocation, Tokens, open_revocation};

const MAX_ID_TOKEN_AGE_SECS: u64 = 600;
/// The kind of the state of [`carry`].
const CHECKED: &str = "external_checked";

/// One provider, from the application's configuration. The application fetches `keys` and keeps them fresh.
#[derive(Clone, Copy, Debug, Default)]
pub struct ExternalProvider<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    /// One redirect URI for each provider.
    pub redirect_uri: &'a str,
    pub authorization_endpoint: &'a str,
    pub token_endpoint: &'a str,
    /// The provider sends `iss` in its answer (RFC 9207).
    pub sends_iss: bool,
    /// Domains whose addresses this provider is trusted to verify. `*` for all: only for a provider that hosts them.
    pub authoritative_for: &'a [&'a str],
    /// The `hd` claim names a domain that the provider hosts (Google): it is trusted for addresses of that domain too.
    pub hosted_domains: bool,
    /// The scopes to ask for. `openid email` if empty.
    pub scope: &'a str,
    /// The provider answers with a form that its page posts (`response_mode=form_post`). Apple needs it for a name or
    /// an address.
    pub form_post: bool,
    /// The `prompt` that makes the provider ask the person which account: for a login that confirms an action, and for a
    /// sign-in at a provider with "link by email", where a session at the provider of somebody else would be linked.
    pub confirm_prompt: Option<&'a str>,
    /// The client IDs of native apps, for ID tokens that an app gets from its system. The web login never accepts them,
    /// and an app never uses [`ExternalProvider::client_id`] unless it is here too.
    pub native_client_ids: &'a [&'a str],
}

/// The session and the action that a login confirms.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
struct Bound {
    user: UserId,
    session: SessionId,
    action: String,
}

/// What a login at a provider is for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Purpose {
    name: String,
    bound: Option<Bound>,
    proves: bool,
}

impl Purpose {
    /// A purpose without a session, for example `signup` or `sign_in`. [`Purpose::link`] and [`sign_in::to_confirm`]
    /// make the other kind.
    pub fn new(name: &str) -> Self {
        Self { name: name.into(), bound: None, proves: false }
    }

    /// [`LINK`] in the session of the caller: the identity can then be linked in that session only.
    pub fn link(who: &Authenticated) -> Result<Self, Error> {
        let user = who.in_person()?;
        let session = who.session().ok_or(Code::Forbidden)?;
        let bound = Bound { user, session, action: LINK_ACTION.into() };
        Ok(Self { name: LINK.into(), bound: Some(bound), proves: false })
    }

    /// Will the login be the proof of the action, if nothing changes until then?
    pub const fn proves(&self) -> bool {
        self.proves
    }
}

impl From<&str> for Purpose {
    fn from(name: &str) -> Self {
        Self::new(name)
    }
}

#[derive(Serialize, Deserialize)]
struct Data {
    issuer: String,
    purpose: String,
    state: String,
    nonce: String,
    verifier: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    bound: Option<Bound>,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Redirect {
    pub url: String,
    /// Keep it in a `__Host-` cookie for the callback: with `SameSite=Lax`, or with `SameSite=None` for a form post.
    pub ceremony: String,
}

/// Percent-encodes a query value.
pub fn encode(text: &str, out: &mut String) {
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            write!(out, "%{b:02X}").ok();
        }
    }
}

fn add(url: &mut String, name: &str, value: &str) {
    url.push(if url.contains('?') { '&' } else { '?' });
    url.push_str(name);
    url.push('=');
    encode(value, url);
}

/// Sends the browser to the provider. `purpose` comes back with the [`Identity`].
pub fn start(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    provider: ExternalProvider<'_>,
    purpose: impl Into<Purpose>,
) -> Result<Redirect, Error> {
    let purpose = purpose.into();
    let (state, nonce, verifier) = (draws.token("state"), draws.token("nonce"), draws.token("verifier"));
    let mut url = String::from(provider.authorization_endpoint);
    add(&mut url, "response_type", "code");
    add(&mut url, "client_id", provider.client_id);
    add(&mut url, "redirect_uri", provider.redirect_uri);
    add(&mut url, "scope", if provider.scope.is_empty() { "openid email" } else { provider.scope });
    if provider.form_post {
        add(&mut url, "response_mode", "form_post");
    }
    let links = || ctx.config.signs_in(provider.issuer).is_some_and(|s| s.link_by_email);
    let asks = purpose.name == sign_in::CONFIRM || (purpose.name == sign_in::SIGN_IN && links());
    if let Some(prompt) = provider.confirm_prompt.filter(|_| asks) {
        add(&mut url, "prompt", prompt);
    }
    add(&mut url, "state", &state);
    add(&mut url, "nonce", &nonce);
    add(&mut url, "code_challenge", &b64(&sha256(verifier.as_bytes())));
    add(&mut url, "code_challenge_method", "S256");
    let Purpose { name, bound, .. } = purpose;
    let data = Data { issuer: provider.issuer.into(), purpose: name, state, nonce, verifier, bound };
    let started = ceremony::start(ctx, draws, "external", data)?;
    Ok(Redirect { url, ceremony: started.ceremony })
}

/// The query or the form of the callback.
#[derive(Clone, Copy, Debug)]
pub struct Callback<'a> {
    pub code: Option<&'a str>,
    pub state: Option<&'a str>,
    pub iss: Option<&'a str>,
}

/// A code to exchange. The application sends `form` to `token_endpoint`, with its client authentication.
#[derive(Debug)]
pub struct Exchange {
    pub form: Vec<(&'static str, String)>,
    pending: Pending,
}

#[derive(Debug)]
pub struct Pending {
    nonce: String,
    purpose: String,
    bound: Option<Bound>,
    jkt: Option<[u8; 32]>,
    used: Write,
}

impl Exchange {
    pub fn into_pending(self) -> Pending {
        self.pending
    }
}

pub fn callback(
    ctx: &Ctx<'_>,
    provider: ExternalProvider<'_>,
    ceremony: &str,
    answer: Callback<'_>,
) -> Result<Exchange, Error> {
    let refused = Error(Code::External);
    let state = ceremony::finish::<Data>(ctx, "external", ceremony)?;
    let data = state.data;
    let iss_ok = match answer.iss {
        Some(iss) => iss == provider.issuer,
        None => !provider.sends_iss,
    };
    if data.issuer != provider.issuer || answer.state != Some(data.state.as_str()) || !iss_ok {
        return Err(refused);
    }
    let code = answer.code.ok_or(refused)?;
    let form = [
        ("grant_type", "authorization_code".into()),
        ("code", code.into()),
        ("redirect_uri", provider.redirect_uri.into()),
        ("client_id", provider.client_id.into()),
        ("code_verifier", data.verifier),
    ];
    let pending = Pending { nonce: data.nonce, purpose: data.purpose, bound: data.bound, jkt: None, used: state.used };
    Ok(Exchange { form: form.into(), pending })
}

#[derive(Serialize, Deserialize)]
struct NativeData {
    issuer: String,
    purpose: String,
    nonce: String,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    jkt: [u8; 32],
    bound: Option<Bound>,
}

/// What a native app needs to ask its system for an ID token.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct NativeStart {
    /// The app gives it back with the ID token.
    pub state: String,
    /// For the request to the system, unchanged.
    pub nonce: String,
}

/// Starts a login in a native app, for the key `jkt` of its proof. Refused for a provider without
/// [`ExternalProvider::native_client_ids`].
pub fn native_start(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    provider: ExternalProvider<'_>,
    purpose: impl Into<Purpose>,
    jkt: [u8; 32],
) -> Result<NativeStart, Error> {
    if provider.native_client_ids.is_empty() {
        return Err(Code::NotFound.into());
    }
    let Purpose { name, bound, .. } = purpose.into();
    let nonce = draws.token("nonce");
    let data = NativeData { issuer: provider.issuer.into(), purpose: name, nonce: nonce.clone(), jkt, bound };
    Ok(NativeStart { state: ceremony::start(ctx, draws, "external_native", data)?.ceremony, nonce })
}

/// Checks the state of [`native_start`], for the same key. Then fetch the keys and call [`verify`].
pub fn native_answer(
    ctx: &Ctx<'_>,
    provider: ExternalProvider<'_>,
    state: &str,
    jkt: [u8; 32],
) -> Result<Pending, Error> {
    let state = ceremony::finish::<NativeData>(ctx, "external_native", state)?;
    let d = state.data;
    if d.issuer != provider.issuer || d.jkt != jkt {
        return Err(Code::Ceremony.into());
    }
    Ok(Pending { nonce: d.nonce, purpose: d.purpose, bound: d.bound, jkt: Some(jkt), used: state.used })
}

/// The form that exchanges the authorization code of a native app. Only a token to revoke needs it: the ID token is the
/// proof. `identity` is the one of the same login.
pub fn native_exchange(identity: &Identity, code: &str) -> Vec<(&'static str, String)> {
    [("grant_type", "authorization_code".into()), ("code", code.into()), ("client_id", identity.0.client_id.clone())]
        .into()
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Flag {
    Bool(bool),
    Text(String),
}

#[derive(Deserialize)]
struct IdToken {
    iss: String,
    sub: String,
    aud: Audience,
    #[serde(default)]
    azp: Option<String>,
    iat: u64,
    exp: u64,
    nonce: String,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    email_verified: Option<Flag>,
    #[serde(default)]
    is_private_email: Option<Flag>,
    #[serde(default)]
    hd: Option<String>,
}

const MAX_EMAIL: usize = 254;
const MAX_NAME: usize = 64;

/// The address that the provider sent, as it said it.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct ClaimedEmail {
    pub address: String,
    /// The provider says that the person had this address once. Someone else can have it now: see
    /// [`Identity::verified_email`].
    pub verified: bool,
    /// The address only forwards to the person, and the person can turn that off (Apple).
    pub private_relay: bool,
}

/// A checked identity at another provider.
#[derive(Clone, PartialEq, Eq)]
pub struct Identity(Checked);

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Checked {
    issuer: String,
    subject: String,
    /// The audience of the ID token.
    client_id: String,
    email: Option<String>,
    claimed: Option<ClaimedEmail>,
    name: Option<String>,
    purpose: String,
    /// `iat` of the ID token: the time of the provider.
    issued: UnixTime,
    bound: Option<Bound>,
    #[serde(with = "auth_chad_core::encoding::serde_b64::option_array")]
    jkt: Option<[u8; 32]>,
    /// An encrypted token of the provider.
    token: Option<String>,
    /// With [`by_email::WAITS`]: the latest end of the wait.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    waits_until: Option<UnixTime>,
}

impl core::fmt::Debug for Identity {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Identity")
            .field("issuer", &self.0.issuer)
            .field("purpose", &self.0.purpose)
            .finish_non_exhaustive()
    }
}

impl Identity {
    pub fn issuer(&self) -> &str {
        &self.0.issuer
    }

    /// With the issuer, the only name of the person at the provider.
    pub fn subject(&self) -> &str {
        &self.0.subject
    }

    /// An address that this provider is trusted to verify. Never use it as a key for an account.
    pub fn verified_email(&self) -> Option<&str> {
        self.0.email.as_deref()
    }

    /// The address in the ID token, trusted or not.
    pub const fn claimed_email(&self) -> Option<&ClaimedEmail> {
        self.0.claimed.as_ref()
    }

    /// The name that came with the login, cleaned for display. The provider did not sign it, and the person can write
    /// anything in it.
    pub fn untrusted_name(&self) -> Option<&str> {
        self.0.name.as_deref()
    }

    pub fn purpose(&self) -> &str {
        &self.0.purpose
    }

    /// Adds a name from the callback or from the app. It is cut to 64 characters, without control characters.
    #[must_use]
    pub fn with_untrusted_name(mut self, name: Option<&str>) -> Self {
        self.0.name = name.and_then(clean);
        self
    }

    /// Keeps a token of the provider, encrypted, so that the confirmed action can revoke it. Only for a login that
    /// confirms an action; one longer than [`MAX_TOKEN`] is dropped.
    pub fn with_token(mut self, ctx: &Ctx<'_>, draws: &mut impl Draws, token: &str) -> Result<Self, Error> {
        if self.0.purpose == sign_in::CONFIRM && (1..=MAX_TOKEN).contains(&token.len()) {
            self.0.token = Some(token::seal(ctx, draws, &self.0.issuer, &self.0.client_id, token)?);
        }
        Ok(self)
    }
}

/// Text from outside, for display: one line without control characters, without characters that show nothing, and without
/// characters that change the direction of text.
fn clean(text: &str) -> Option<String> {
    let hidden = |c: char| {
        matches!(c, '\u{AD}' | '\u{34F}' | '\u{61C}' | '\u{115F}' | '\u{1160}' | '\u{17B4}' | '\u{17B5}')
            || matches!(c, '\u{180B}'..='\u{180F}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}')
            || matches!(c, '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF9}'..='\u{FFFB}')
            || matches!(c, '\u{E0000}'..='\u{E007F}')
    };
    let mut out = String::new();
    let seen: String = text.chars().take(4 * MAX_NAME).filter(|c| !hidden(*c)).collect();
    for word in seen.split(|c: char| c.is_whitespace() || c.is_control()) {
        if !word.is_empty() {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(word);
        }
    }
    let out: String = out.chars().take(MAX_NAME).collect();
    (!out.is_empty()).then_some(out)
}

fn trusted(provider: ExternalProvider<'_>, email: &str, hosted: Option<&str>) -> bool {
    let Some((local, domain)) = email.rsplit_once('@') else { return false };
    let domain = domain.to_ascii_lowercase();
    let hosted = hosted.is_some_and(|h| provider.hosted_domains && h.eq_ignore_ascii_case(&domain));
    !local.is_empty() && (hosted || provider.authoritative_for.iter().any(|d| *d == "*" || *d == domain))
}

const fn says(flag: Option<&Flag>) -> bool {
    match flag {
        Some(Flag::Bool(b)) => *b,
        Some(Flag::Text(t)) => matches!(t.as_bytes(), b"true"),
        None => false,
    }
}

/// The client ID that the token is for. In a native app the token can be for another client of the same owner than the
/// app that asked (`azp`): both must be in the list.
fn audience(provider: ExternalProvider<'_>, native: bool, claims: &IdToken) -> Option<String> {
    let known = |id: &str| if native { provider.native_client_ids.contains(&id) } else { id == provider.client_id };
    let azp_ok = claims.azp.as_deref().map_or(claims.aud.is_single(), known);
    let found = match &claims.aud {
        Audience::One(a) => known(a).then_some(a),
        Audience::Many(list) => list.iter().find(|a| known(a)),
    };
    found.filter(|_| azp_ok).cloned()
}

/// Checks the ID token of [`callback`] or [`native_answer`]. The signature is always verified, with the provider's keys.
pub fn verify(
    ctx: &Ctx<'_>,
    provider: ExternalProvider<'_>,
    keys: &KeySet,
    pending: Pending,
    id_token: &str,
) -> Result<Decision<Identity>, Error> {
    let refused = Error(Code::External);
    let jws = Unverified::parse(id_token).map_err(|_| refused)?;
    let key = keys.find(jws.header().kid.as_deref(), &jws.header().alg).ok_or(refused)?;
    let claims: IdToken = jws.verify(&key).map_err(|_| refused)?;
    let client_id = audience(provider, pending.jkt.is_some(), &claims).ok_or(refused)?;
    let time_ok = claims.iat <= ctx.now.0 + SKEW_SECS
        && claims.iat.saturating_add(MAX_ID_TOKEN_AGE_SECS) > ctx.now.0
        && claims.exp > ctx.now.0;
    let same = claims.iss == provider.issuer;
    let subject_ok = !claims.sub.is_empty() && claims.sub.len() <= 255;
    if !(time_ok && same && subject_ok && claims.nonce == pending.nonce) {
        return Err(refused);
    }
    let claimed = claims.email.filter(|e| e.len() <= MAX_EMAIL).map(|address| ClaimedEmail {
        address,
        verified: says(claims.email_verified.as_ref()),
        private_relay: says(claims.is_private_email.as_ref()),
    });
    let email = claimed.as_ref().filter(|c| c.verified && trusted(provider, &c.address, claims.hd.as_deref()));
    let out = Identity(Checked {
        email: email.map(|c| c.address.clone()),
        issuer: claims.iss,
        subject: claims.sub,
        client_id,
        claimed,
        name: None,
        purpose: pending.purpose,
        issued: UnixTime(claims.iat),
        bound: pending.bound,
        jkt: pending.jkt,
        token: None,
        waits_until: None,
    });
    Ok(Decision { out, writes: [pending.used].into() })
}

#[derive(Deserialize)]
struct ExchangedToken {
    iss: String,
    sub: String,
    aud: Audience,
    exp: u64,
}

/// Is the ID token of [`native_exchange`] for the person and the client of `who`? It checks the signature, the issuer,
/// the subject, the audience and the expiry. It does not check the nonce: the token comes from the provider's own
/// server and opens nothing, and a provider can leave the nonce out there.
pub fn same_person(
    ctx: &Ctx<'_>,
    provider: ExternalProvider<'_>,
    keys: &KeySet,
    who: &Identity,
    id_token: &str,
) -> bool {
    let claims = Unverified::parse(id_token).ok().and_then(|jws| {
        let key = keys.find(jws.header().kid.as_deref(), &jws.header().alg)?;
        jws.verify::<ExchangedToken>(&key).ok()
    });
    claims.is_some_and(|c| {
        let person = c.iss == provider.issuer && c.iss == who.issuer() && c.sub == who.subject();
        person && c.aud.is_single() && c.aud.contains(&who.0.client_id) && c.exp > ctx.now.0
    })
}

/// Takes a checked identity from the callback to the page that uses it, in a `__Host-` cookie: the callback comes from
/// another site, so the browser does not send the session there.
///
/// A native app gets the text in the answer and sends it back: it works with the key of [`native_start`] only.
pub fn carry(ctx: &Ctx<'_>, draws: &mut impl Draws, who: &Identity) -> Result<String, Error> {
    Ok(ceremony::start(ctx, draws, CHECKED, &who.0)?.ceremony)
}

/// Where the text of [`carry`] was.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Carrier {
    /// The cookie, which only this server sets.
    Cookie,
    /// A request of a native app, with a proof of this key.
    Key([u8; 32]),
}

/// The identity of [`carry`], for one of the purposes. Commit the writes if it must work once.
pub fn carried(ctx: &Ctx<'_>, text: &str, carrier: Carrier, purposes: &[&str]) -> Result<Decision<Identity>, Error> {
    let state = opened(ctx, text, carrier, purposes)?;
    Ok(Decision { out: Identity(state.data), writes: [state.used].into() })
}

fn opened(ctx: &Ctx<'_>, text: &str, carrier: Carrier, purposes: &[&str]) -> Result<Finished<Checked>, Error> {
    let state = ceremony::finish::<Checked>(ctx, CHECKED, text)?;
    let d = &state.data;
    let same = match carrier {
        Carrier::Cookie => d.jkt.is_none(),
        Carrier::Key(jkt) => d.jkt == Some(jkt),
    };
    if !same || !purposes.contains(&d.purpose.as_str()) {
        return Err(Code::Ceremony.into());
    }
    Ok(state)
}

/// The identities that the user linked.
pub async fn linked(reader: &impl Reader, user: UserId) -> Result<Vec<Stored<ExternalIdentity>>, Error> {
    Ok(reader.find_by::<ExternalIdentity>("user", user.store()).await?)
}

async fn stored(reader: &impl Reader, who: &Identity) -> Result<Option<Stored<ExternalIdentity>>, Error> {
    find(reader, who.issuer(), who.subject()).await
}

async fn find(reader: &impl Reader, issuer: &str, subject: &str) -> Result<Option<Stored<ExternalIdentity>>, Error> {
    Ok(reader.get(&[String::from(issuer).store(), String::from(subject).store()]).await?)
}

/// The user that this identity is linked to. It is not a login.
pub async fn linked_user(reader: &impl Reader, who: &Identity) -> Result<Option<UserId>, Error> {
    Ok(stored(reader, who).await?.map(|s| s.row.user))
}

/// The row after a login at the provider at this moment. Refused for an ID token from before the person took the
/// permission back.
fn checked_again(ctx: &Ctx<'_>, row: &ExternalIdentity, who: &Identity) -> Result<ExternalIdentity, Error> {
    if row.revoked.is_some_and(|at| who.0.issued <= at) {
        return Err(Code::External.into());
    }
    Ok(ExternalIdentity { checked: ctx.now.max(who.0.issued), ..row.clone() })
}

/// The purpose of a login whose identity the person links.
pub const LINK: &str = "link";
/// The action that a proof without a passkey must name to link an identity ([`link_confirmed`]).
pub const LINK_ACTION: &str = "link_identity";
/// The action that a proof without a passkey must name to unlink one ([`unlink_confirmed`](sign_in::unlink_confirmed)).
pub const UNLINK_ACTION: &str = "unlink_identity";

/// Links the identity to the caller. If the provider signs people in, it is from then on a way in to the account.
pub async fn link<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    who: &Identity,
) -> Result<Decision<()>, Error> {
    link_to(ctx, reader, draws, fresh.user(), fresh.session(), who).await
}

/// [`link`] for a person without a passkey, with a proof of [`LINK_ACTION`] by email or by a provider that is linked
/// already.
pub async fn link_confirmed<'p>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    proof: impl Into<ActionProof<'p>>,
    who: &Identity,
) -> Result<Decision<()>, Error> {
    let proof = proof.into();
    // The first passkey changes the user's version, which the link depends on.
    if proof.action() != LINK_ACTION || sign_in::has_passkey(reader, proof.user()).await? {
        return Err(Code::StepUp.into());
    }
    link_to(ctx, reader, draws, proof.user(), Some(proof.session()), who).await
}

async fn link_to(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    session: Option<SessionId>,
    who: &Identity,
) -> Result<Decision<()>, Error> {
    let here = who.0.bound.as_ref().is_none_or(|b| b.user == user && Some(b.session) == session);
    if !here || who.purpose() == sign_in::CONFIRM {
        return Err(Code::Ceremony.into());
    }
    let owner = owner::adding(reader, user, session).await?;
    if stored(reader, who).await?.is_some() {
        return Err(Code::Taken.into());
    }
    let event = ctx.event(draws, Some(user), "identity_link");
    Ok(Decision {
        out: (),
        writes: [owner.touch(), Write::insert(new_row(ctx, user, who)), Write::insert(event)].into(),
    })
}

fn new_row(ctx: &Ctx<'_>, user: UserId, who: &Identity) -> ExternalIdentity {
    ExternalIdentity {
        issuer: who.0.issuer.clone(),
        subject: who.0.subject.clone(),
        user,
        email: who.0.email.clone(),
        linked: ctx.now,
        checked: ctx.now.max(who.0.issued),
        revoked: None,
    }
}

/// Records that the identity was checked again, for a policy that needs a recent company login.
pub async fn refresh(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId, who: &Identity) -> Result<Decision<()>, Error> {
    let found = stored(reader, who).await?.filter(|s| s.row.user == user).ok_or(Code::External)?;
    let next = checked_again(ctx, &found.row, who)?;
    Ok(Decision { out: (), writes: [found.replace(next)].into() })
}

/// Unlinks an identity, and ends the sessions that it opened. The passkey stays a way in.
pub async fn unlink<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    issuer: &str,
    subject: &str,
) -> Result<Decision<()>, Error> {
    sign_in::remove(ctx, reader, draws, fresh.user(), issuer, subject).await
}
