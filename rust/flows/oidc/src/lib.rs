//! Another `OpenID` provider proves a claim: permission to sign up, a link, a company rule. It never logs a user in.
#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write as _;

use auth_chad_core::ceremony;
use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::b64;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{ExternalIdentity, User};
use auth_chad_core::{Code, Ctx, Decision, Draws, Error, Fresh, Reader, Stored, UserId, Write};
pub use auth_chad_jose::KeySet;
use auth_chad_jose::{Audience, SKEW_SECS, Unverified};
use serde::{Deserialize, Serialize};

const MAX_ID_TOKEN_AGE_SECS: u64 = 600;

/// One provider, from the application's configuration. The application fetches `keys` and keeps them fresh.
#[derive(Clone, Copy, Debug)]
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
}

#[derive(Serialize, Deserialize)]
struct Data {
    issuer: String,
    purpose: String,
    state: String,
    nonce: String,
    verifier: String,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Redirect {
    pub url: String,
    /// Keep it in a `__Host-` cookie with `SameSite=Lax`, for the callback.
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

/// Sends the browser to the provider. `purpose` comes back, for example `signup` or `link`.
pub fn start(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    provider: ExternalProvider<'_>,
    purpose: &str,
) -> Result<Redirect, Error> {
    let (state, nonce, verifier) = (draws.token("state"), draws.token("nonce"), draws.token("verifier"));
    let mut url = String::from(provider.authorization_endpoint);
    add(&mut url, "response_type", "code");
    add(&mut url, "client_id", provider.client_id);
    add(&mut url, "redirect_uri", provider.redirect_uri);
    add(&mut url, "scope", "openid email");
    add(&mut url, "state", &state);
    add(&mut url, "nonce", &nonce);
    add(&mut url, "code_challenge", &b64(&sha256(verifier.as_bytes())));
    add(&mut url, "code_challenge_method", "S256");
    let data = Data { issuer: provider.issuer.into(), purpose: purpose.into(), state, nonce, verifier };
    let started = ceremony::start(ctx, draws, "external", data)?;
    Ok(Redirect { url, ceremony: started.ceremony })
}

/// The query of the callback.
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
    Ok(Exchange { form: form.into(), pending: Pending { nonce: data.nonce, purpose: data.purpose, used: state.used } })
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
}

/// A checked identity at another provider.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Identity {
    issuer: String,
    subject: String,
    email: Option<String>,
    purpose: String,
}

impl Identity {
    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// An address that this provider is trusted to verify. Never use it as a key for an account.
    pub fn verified_email(&self) -> Option<&str> {
        self.email.as_deref()
    }

    pub fn purpose(&self) -> &str {
        &self.purpose
    }
}

fn trusted(provider: ExternalProvider<'_>, email: &str) -> bool {
    let Some((local, domain)) = email.rsplit_once('@') else { return false };
    let domain = domain.to_ascii_lowercase();
    !local.is_empty() && provider.authoritative_for.iter().any(|d| *d == "*" || *d == domain)
}

/// Checks the ID token. The signature is always verified, with the provider's keys.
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
    let azp_ok = claims.azp.as_deref().map_or(claims.aud.is_single(), |a| a == provider.client_id);
    let time_ok = claims.iat <= ctx.now.0 + SKEW_SECS
        && claims.iat.saturating_add(MAX_ID_TOKEN_AGE_SECS) > ctx.now.0
        && claims.exp > ctx.now.0;
    let same = claims.iss == provider.issuer && claims.aud.contains(provider.client_id);
    let subject_ok = !claims.sub.is_empty() && claims.sub.len() <= 255;
    if !(azp_ok && time_ok && same && subject_ok && claims.nonce == pending.nonce) {
        return Err(refused);
    }
    let verified = match claims.email_verified {
        Some(Flag::Bool(b)) => b,
        Some(Flag::Text(t)) => t == "true",
        None => false,
    };
    let email = claims.email.filter(|e| verified && trusted(provider, e));
    let out = Identity { issuer: claims.iss, subject: claims.sub, email, purpose: pending.purpose };
    Ok(Decision { out, writes: [pending.used].into() })
}

#[derive(Serialize, Deserialize)]
struct Carried {
    issuer: String,
    subject: String,
    email: Option<String>,
    purpose: String,
}

/// Takes a checked identity from the callback to the page that uses it, in a `__Host-` cookie: the callback comes from
/// another site, so the browser does not send the session there.
pub fn carry(ctx: &Ctx<'_>, draws: &mut impl Draws, who: &Identity) -> Result<String, Error> {
    let data = Carried {
        issuer: who.issuer.clone(),
        subject: who.subject.clone(),
        email: who.email.clone(),
        purpose: who.purpose.clone(),
    };
    Ok(ceremony::start(ctx, draws, "external_checked", data)?.ceremony)
}

/// The identity of [`carry`], for one purpose. Commit the writes if it must work once.
pub fn carried(ctx: &Ctx<'_>, text: &str, purpose: &str) -> Result<Decision<Identity>, Error> {
    let state = ceremony::finish::<Carried>(ctx, "external_checked", text)?;
    let d = state.data;
    if d.purpose != purpose {
        return Err(Code::Ceremony.into());
    }
    let out = Identity { issuer: d.issuer, subject: d.subject, email: d.email, purpose: d.purpose };
    Ok(Decision { out, writes: [state.used].into() })
}

/// The identities that the user linked.
pub async fn linked(reader: &impl Reader, user: UserId) -> Result<Vec<Stored<ExternalIdentity>>, Error> {
    Ok(reader.find_by::<ExternalIdentity>("user", user.store()).await?)
}

async fn stored(reader: &impl Reader, who: &Identity) -> Result<Option<Stored<ExternalIdentity>>, Error> {
    Ok(reader.get(&[who.issuer.clone().store(), who.subject.clone().store()]).await?)
}

/// The user that this identity is linked to. It is not a login.
pub async fn linked_user(reader: &impl Reader, who: &Identity) -> Result<Option<UserId>, Error> {
    Ok(stored(reader, who).await?.map(|s| s.row.user))
}

/// Links the identity to the caller.
pub async fn link<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    who: &Identity,
) -> Result<Decision<()>, Error> {
    let user = fresh.user();
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    if stored(reader, who).await?.is_some() {
        return Err(Code::Taken.into());
    }
    let row = ExternalIdentity {
        issuer: who.issuer.clone(),
        subject: who.subject.clone(),
        user,
        email: who.email.clone(),
        linked: ctx.now,
        checked: ctx.now,
    };
    let event = ctx.event(draws, Some(user), "identity_link");
    Ok(Decision { out: (), writes: [owner.require(), Write::insert(row), Write::insert(event)].into() })
}

/// Records that the identity was checked again, for a policy that needs a recent company login.
pub async fn refresh(ctx: &Ctx<'_>, reader: &impl Reader, user: UserId, who: &Identity) -> Result<Decision<()>, Error> {
    let found = stored(reader, who).await?.filter(|s| s.row.user == user).ok_or(Code::External)?;
    let next = ExternalIdentity { checked: ctx.now, ..found.row.clone() };
    Ok(Decision { out: (), writes: [found.replace(next)].into() })
}

pub async fn unlink<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    issuer: &str,
    subject: &str,
) -> Result<Decision<()>, Error> {
    let key = [String::from(issuer).store(), String::from(subject).store()];
    let found = reader.get::<ExternalIdentity>(&key).await?.filter(|s| s.row.user == fresh.user());
    let found = found.ok_or(Code::NotFound)?;
    let event = ctx.event(draws, Some(fresh.user()), "identity_unlink");
    Ok(Decision { out: (), writes: [found.delete(), Write::insert(event)].into() })
}
