use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::encoding::b64;
use auth_chad_core::proof::action_for;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{AuthCode, Client, ClientKind, CodeKind};
use auth_chad_core::{
    ActionProof, Authenticated, Code, Ctx, Decision, Draws, Error, Reader, Stored, Write, member, owner, token_hash,
};
use serde::{Deserialize, Serialize};

use crate::client::{allows_redirect, client};
use crate::{Provider, Scope};

pub(crate) const MAX_FIELD: usize = 1024;
const OPENID: &str = "openid";

/// The parameters of an authorization request.
#[derive(Clone, PartialEq, Eq, Debug, Default, Serialize, Deserialize)]
pub struct Parameters {
    #[serde(default)]
    pub response_type: String,
    #[serde(default)]
    pub client_id: String,
    #[serde(default)]
    pub redirect_uri: String,
    #[serde(default)]
    pub scope: String,
    #[serde(default)]
    pub state: Option<String>,
    #[serde(default)]
    pub code_challenge: String,
    #[serde(default)]
    pub code_challenge_method: String,
    #[serde(default)]
    pub resource: String,
    #[serde(default)]
    pub nonce: Option<String>,
    #[serde(default)]
    pub dpop_jkt: Option<String>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Saved {
    pub request: Parameters,
    pub first_party: bool,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AuthorizeError {
    /// Show an error page. Never redirect.
    Page(Code),
    Failed(Code),
}

impl From<Error> for AuthorizeError {
    fn from(e: Error) -> Self {
        Self::Failed(e.code())
    }
}

fn encode(text: &str, out: &mut String) {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(char::from(b));
        } else {
            out.push('%');
            for n in [b >> 4, b & 15] {
                out.extend(HEX.get(usize::from(n)).map(|c| char::from(*c)));
            }
        }
    }
}

fn answer(ctx: &Ctx<'_>, r: &Parameters, pairs: &[(&str, &str)]) -> String {
    let mut url = r.redirect_uri.clone();
    let state = r.state.as_deref().map(|s| ("state", s));
    let iss = ("iss", ctx.config.issuer.as_ref());
    for (name, value) in pairs.iter().copied().chain(state).chain([iss]) {
        url.push(if url.contains('?') { '&' } else { '?' });
        url.push_str(name);
        url.push('=');
        encode(value, &mut url);
    }
    url
}

fn names(scope: &str) -> impl Iterator<Item = &str> {
    scope.split(' ').filter(|s| !s.is_empty())
}

/// Checks a request. Anyone can register a client, so a bad request never redirects: that would make this server an open
/// redirector. Only the user's own choice redirects.
fn check(provider: &Provider, c: &Client, r: &Parameters) -> Result<(), AuthorizeError> {
    if !allows_redirect(c, &r.redirect_uri) {
        return Err(AuthorizeError::Page(Code::InvalidRequest));
    }
    let refuse = |code| Err(AuthorizeError::Page(code));
    let short = [&r.scope, &r.code_challenge, &r.resource].iter().all(|f| f.len() <= MAX_FIELD)
        && r.state.as_ref().is_none_or(|s| s.len() <= MAX_FIELD)
        && r.nonce.as_ref().is_none_or(|s| s.len() <= MAX_FIELD);
    if r.response_type != "code" {
        return refuse(Code::InvalidRequest);
    }
    let challenge_ok = r.code_challenge.len() == 43 && auth_chad_core::encoding::unb64(&r.code_challenge).is_ok();
    if !short || r.code_challenge_method != "S256" || !challenge_ok {
        return refuse(Code::InvalidRequest);
    }
    check_target(provider, c, &r.scope, &r.resource).map_err(AuthorizeError::Page)
}

/// The audience and the scopes that a client may ask for, in every flow.
pub(crate) fn check_target(provider: &Provider, c: &Client, scope: &str, resource: &str) -> Result<(), Code> {
    if !provider.audiences.iter().any(|a| a == resource) {
        return Err(Code::InvalidTarget);
    }
    let first = c.kind == ClientKind::Configured;
    let scope_ok = |name: &str| {
        (name == OPENID && !provider.id_token_keys.is_empty())
            || provider.scope(name).is_some_and(|s| first || s.connected)
    };
    if names(scope).next().is_none() || !names(scope).all(scope_ok) {
        return Err(Code::InvalidScope);
    }
    Ok(())
}

fn save(ctx: &Ctx<'_>, draws: &mut impl Draws, c: &Client, r: &Parameters) -> Result<(String, Write), Error> {
    let id = draws.token("request");
    let saved = Saved { request: r.clone(), first_party: c.kind == ClientKind::Configured };
    let row = AuthCode {
        hash: token_hash(&id),
        kind: CodeKind::Request,
        tenant: ctx.tenant,
        user: None,
        client: c.id.clone(),
        data: serde_json::to_string(&saved).map_err(|_| Code::Backend)?,
        grant: None,
        expires: ctx.now.plus(ctx.config.limits.ceremony),
    };
    Ok((id, Write::insert(row)))
}

/// A request in the browser, from a connected app. First-party apps push theirs. Returns the request's ID.
pub async fn authorize(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    provider: &Provider,
    request: &Parameters,
) -> Result<Decision<String>, AuthorizeError> {
    let c = match client(ctx, reader, &request.client_id).await {
        Ok(c) => c,
        Err(Error(Code::InvalidClient)) => return Err(AuthorizeError::Page(Code::InvalidClient)),
        Err(e) => return Err(e.into()),
    };
    check(provider, &c.row, request)?;
    if c.row.kind == ClientKind::Configured {
        return Err(AuthorizeError::Page(Code::InvalidRequest));
    }
    let (id, write) = save(ctx, draws, &c.row, request)?;
    Ok(Decision { out: id, writes: [write].into() })
}

/// RFC 9126: a first-party app pushes its request. The caller has checked the client's authentication.
pub fn push(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    provider: &Provider,
    c: &Client,
    request: &Parameters,
) -> Result<Decision<String>, Error> {
    if request.client_id != c.id {
        return Err(Code::InvalidClient.into());
    }
    check(provider, c, request).map_err(|e| match e {
        AuthorizeError::Page(code) | AuthorizeError::Failed(code) => code,
    })?;
    let (id, write) = save(ctx, draws, c, request)?;
    Ok(Decision { out: id, writes: [write].into() })
}

/// The ID of a pushed request, from the `request_uri` and `client_id` of the browser's request.
pub async fn resume(ctx: &Ctx<'_>, reader: &impl Reader, id: &str, client_id: &str) -> Result<(), Error> {
    let found = load(ctx, reader, id).await?;
    if found.0.row.client == client_id { Ok(()) } else { Err(Code::InvalidRequest.into()) }
}

async fn load(ctx: &Ctx<'_>, reader: &impl Reader, id: &str) -> Result<(Stored<AuthCode>, Saved), Error> {
    let found = reader.get::<AuthCode>(&[token_hash(id).store()]).await?;
    let found = found
        .filter(|c| c.row.kind == CodeKind::Request && c.row.tenant == ctx.tenant && c.row.expires > ctx.now)
        .ok_or(Code::NotFound)?;
    let saved = serde_json::from_str(&found.row.data).map_err(|_| Code::Backend)?;
    Ok((found, saved))
}

/// What the consent page shows. Show the host of `redirect_uri`: a name proves nothing.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Consent {
    pub client: Client,
    pub redirect_uri: String,
    pub audience: String,
    pub scopes: Vec<Scope>,
    pub first_party: bool,
    /// Consent needs a fresh login.
    pub needs_fresh: bool,
}

pub async fn consent(ctx: &Ctx<'_>, reader: &impl Reader, provider: &Provider, id: &str) -> Result<Consent, Error> {
    let (_, saved) = load(ctx, reader, id).await?;
    let r = saved.request;
    let c = client(ctx, reader, &r.client_id).await?.row;
    Ok(Consent {
        client: c,
        redirect_uri: r.redirect_uri,
        audience: r.resource,
        scopes: asked(provider, &r.scope),
        first_party: saved.first_party,
        needs_fresh: needs_fresh(provider, &r.scope),
    })
}

/// The scopes that a consent page shows: everything that [`check_target`] accepts. The application describes `openid` with a
/// scope of that name, or the page gets this text.
pub(crate) fn asked(provider: &Provider, scope: &str) -> Vec<Scope> {
    let openid = || Scope {
        name: OPENID.into(),
        description: "Sign you in, and know the ID of your account".into(),
        connected: true,
        write: false,
    };
    names(scope).filter_map(|n| provider.scope(n).cloned().or_else(|| (n == OPENID).then(openid))).collect()
}

pub(crate) fn needs_fresh(provider: &Provider, scope: &str) -> bool {
    names(scope).any(|n| provider.scope(n).is_some_and(|s| s.write))
}

/// Checks that the person may consent to `scope`, with the proof that this needs. Every flow that gives a grant to an app
/// asks here, and commits these writes with the consent: an operation that ends the person's access, everywhere or in the
/// tenant, changes one of the rows.
///
/// Write scopes need a recent passkey use or, for a person without a passkey, a proof of [`consent_action`] for `id` (a
/// request ID, or a user code in its canonical form) and `scope`, in the caller's session.
pub(crate) async fn consenting(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    provider: &Provider,
    who: &Authenticated,
    (id, scope): (&str, &str),
    proof: Option<ActionProof<'_>>,
) -> Result<Vec<Write>, Error> {
    let recent = || who.proved_at().is_some_and(|at| at.age(ctx.now) <= ctx.config.limits.fresh);
    let owner = if !needs_fresh(provider, scope) || recent() {
        owner::acting(reader, who).await?
    } else {
        let proof = proof.ok_or(Code::StepUp)?;
        if Ok(proof.user()) != who.in_person() || Some(proof.session()) != who.session() {
            return Err(Code::StepUp.into());
        }
        let scopes: Vec<&str> = names(scope).collect();
        owner::approving(ctx, reader, proof, &consent_action(id, &scopes)).await?
    };
    let member = member::active(ctx, reader, owner.row.id).await?;
    Ok([owner.touch()].into_iter().chain(member.map(|m| m.require())).collect())
}

/// The action that a proof without a passkey confirms for a consent: `connect_app_` and a digest of the request ID, or of
/// the user code in its canonical form ([`device_consent_action`](crate::device_consent_action)), and of the granted
/// scopes, sorted, with one space between them.
pub fn consent_action(id: &str, scopes: &[&str]) -> String {
    let mut sorted = scopes.to_vec();
    sorted.sort_unstable();
    sorted.dedup();
    action_for("connect_app", &[id, &sorted.join(" ")])
}

/// The person's choice.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Choice<'a> {
    Allow {
        /// The scopes that the person grants: some of those that the app asked for, at least one. `None` grants all.
        scopes: Option<&'a [&'a str]>,
        /// Without a passkey: the proof that write scopes need.
        proof: Option<ActionProof<'a>>,
    },
    Deny,
}

impl Choice<'_> {
    /// Everything that the app asked for, with the proof of the session.
    pub const ALLOW: Self = Self::Allow { scopes: None, proof: None };
}

/// What a person allowed an app.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Granted {
    pub client: String,
    pub audience: String,
    /// Space-separated.
    pub scope: String,
}

/// The answer of [`decide`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Decided {
    /// The address to send the browser to.
    pub redirect: String,
    /// `None` when the person denied.
    pub granted: Option<Granted>,
}

/// The scopes of `asked` that the person chose, in the order of the request. Never another one, and never none.
pub(crate) fn chosen(asked: &str, scopes: Option<&[&str]>) -> Result<String, Code> {
    let Some(scopes) = scopes else { return Ok(asked.into()) };
    if scopes.is_empty() || !scopes.iter().all(|s| names(asked).any(|n| n == *s)) {
        return Err(Code::InvalidScope);
    }
    let mut kept: Vec<&str> = Vec::new();
    for name in names(asked).filter(|n| scopes.contains(n)) {
        if !kept.contains(&name) {
            kept.push(name);
        }
    }
    Ok(kept.join(" "))
}

/// The user's choice, and the address to send the browser to.
pub async fn decide(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    provider: &Provider,
    who: &Authenticated,
    id: &str,
    choice: Choice<'_>,
) -> Result<Decision<Decided>, Error> {
    let user = who.in_person()?;
    let (found, mut saved) = load(ctx, reader, id).await?;
    let Choice::Allow { scopes, proof } = choice else {
        let redirect = answer(ctx, &saved.request, &[("error", "access_denied")]);
        return Ok(Decision { out: Decided { redirect, granted: None }, writes: [found.delete()].into() });
    };
    saved.request.scope = chosen(&saved.request.scope, scopes)?;
    let r = &saved.request;
    let mut writes = consenting(ctx, reader, provider, who, (id, &r.scope), proof).await?;
    let code = draws.token("code");
    let row = AuthCode {
        hash: token_hash(&code),
        kind: CodeKind::Code,
        tenant: ctx.tenant,
        user: Some(user),
        client: found.row.client.clone(),
        data: serde_json::to_string(&saved).map_err(|_| Code::Backend)?,
        grant: None,
        expires: ctx.now.plus(ctx.config.limits.code),
    };
    let mut event = ctx.event(draws, Some(user), "consent");
    event.target = Some(found.row.client.clone());
    let redirect = answer(ctx, r, &[("code", &code)]);
    let granted = Granted { client: found.row.client.clone(), audience: r.resource.clone(), scope: r.scope.clone() };
    writes.extend([found.delete(), Write::insert(row), Write::insert(event)]);
    Ok(Decision { out: Decided { redirect, granted: Some(granted) }, writes })
}

pub(crate) fn challenge(verifier: &str) -> Option<String> {
    let ok = (43..=128).contains(&verifier.len())
        && verifier.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'));
    ok.then(|| b64(&auth_chad_core::crypto::sha256(verifier.as_bytes())))
}
