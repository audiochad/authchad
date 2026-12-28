use alloc::string::{String, ToString};
use alloc::vec::Vec;

use auth_chad_core::encoding::b64;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{AuthCode, Client, ClientKind, CodeKind, Grant, Token, TokenKind, User};
use auth_chad_core::{
    Code, ConsentId, Ctx, Decision, Draws, Error, GrantId, Reader, Store, Stored, UserId, Write, token_hash,
};
use auth_chad_dpop::Proof;
use auth_chad_jose::{Header, sign};
use serde::{Deserialize, Serialize};

use crate::Provider;
use crate::authorize::{Saved, challenge};
use crate::client::{check_client, client, keep_alive};
use crate::device::from_device;

#[derive(Clone, Copy, Debug, Default)]
pub struct ClientAuth<'a> {
    pub client_id: &'a str,
    /// `private_key_jwt`.
    pub assertion: Option<&'a str>,
    /// The URL of the token endpoint: some clients use it as the audience, and not the issuer.
    pub token_endpoint: &'a str,
}

#[derive(Clone, Copy, Debug)]
pub enum TokenRequest<'a> {
    Code {
        code: &'a str,
        verifier: &'a str,
        redirect_uri: &'a str,
    },
    Refresh {
        refresh_token: &'a str,
    },
    /// RFC 8628, for a connected app that started with [`device_start`](crate::device_start).
    Device {
        device_code: &'a str,
    },
}

/// One call of the token endpoint.
#[derive(Clone, Copy, Debug)]
pub struct Exchange<'a> {
    pub auth: ClientAuth<'a>,
    pub request: TokenRequest<'a>,
    pub proof: Option<&'a Proof>,
}

pub(crate) type Answer = Decision<Result<Exchanged, Code>>;

/// The answer of [`exchange`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Exchanged {
    pub tokens: TokenResponse,
    /// The grant that a code gave. `None` for a refresh.
    pub new: Option<NewGrant>,
}

/// A grant that starts, after the consent of a person.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct NewGrant {
    /// The one of [`Granted`](crate::Granted). `None` only if the person consented before the server had consent IDs.
    pub consent: Option<ConsentId>,
    pub grant: Grant,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct TokenResponse {
    pub access_token: String,
    pub token_type: String,
    pub expires_in: u64,
    pub scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refresh_token: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id_token: Option<String>,
}

fn issue(ctx: &Ctx<'_>, draws: &mut impl Draws, grant: &Grant) -> (TokenResponse, [Write; 2]) {
    let (access, refresh) = (draws.token("access"), draws.token("refresh"));
    let lifetime = ctx.config.limits.connected_access;
    let row = |text: &str, kind, secs| Token {
        hash: token_hash(text),
        kind,
        tenant: ctx.tenant,
        user: Some(grant.user),
        device: None,
        session: None,
        grant: Some(grant.id),
        jkt: grant.jkt,
        used: false,
        expires: ctx.now.plus(secs),
    };
    let writes = [
        Write::insert(row(&access, TokenKind::Connected, lifetime)),
        Write::insert(row(&refresh, TokenKind::Refresh, ctx.config.limits.connected_refresh)),
    ];
    let out = TokenResponse {
        access_token: access,
        token_type: if grant.jkt.is_some() { "DPoP" } else { "Bearer" }.into(),
        expires_in: lifetime,
        scope: grant.scope.clone(),
        refresh_token: Some(refresh),
        id_token: None,
    };
    (out, writes)
}

#[derive(Serialize)]
struct IdToken<'a> {
    iss: &'a str,
    sub: String,
    aud: &'a str,
    iat: u64,
    exp: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    nonce: Option<&'a str>,
}

/// The end of a grant wins over a refresh at the same moment, so it does not depend on the grant's version. The grant is
/// first, here and in a refresh: the second commit waits for the row, and then sees the tokens of the first.
fn end_grant(id: GrantId) -> [Write; 2] {
    [Write::delete_where::<Grant>("id", id.store()), Write::delete_where::<Token>("grant", id.store())]
}

/// `out` is the response or the error of the token endpoint. Commit the decision in both cases: reuse of a code or of a
/// refresh token ends the grant. For [`TokenRequest::Device`], a conflict means that the app polled twice at once, or that
/// the account changed at that moment: answer `authorization_pending`, and the next poll sees the change. An application
/// that keeps something of the consent connects it to [`Exchanged::new`] in the same commit.
pub async fn exchange(
    ctx: &Ctx<'_>,
    store: &impl Store,
    draws: &mut impl Draws,
    provider: &Provider,
    call: Exchange<'_>,
) -> Result<Answer, Error> {
    if call.proof.is_some_and(Proof::device_only) {
        return Err(Code::DpopProof.into());
    }
    let stored = client(ctx, store, call.auth.client_id).await?;
    let c = stored.row.clone();
    check_client(ctx, store, &c, call.auth.assertion, &[&ctx.config.issuer, call.auth.token_endpoint]).await?;
    let done = answer(ctx, store, draws, provider, &c, call).await?;
    let keep = keep_alive(ctx, &stored).filter(|_| done.out.is_ok());
    Ok(done.and(keep))
}

async fn answer(
    ctx: &Ctx<'_>,
    store: &impl Store,
    draws: &mut impl Draws,
    provider: &Provider,
    c: &Client,
    call: Exchange<'_>,
) -> Result<Answer, Error> {
    match call.request {
        TokenRequest::Code { code, verifier, redirect_uri } => {
            let presented = Presented { code, verifier, redirect_uri };
            from_code(ctx, store, draws, provider, c, presented, call.proof).await
        }
        TokenRequest::Refresh { refresh_token } => {
            from_refresh(ctx, store, draws, &c.id, refresh_token, call.proof).await
        }
        TokenRequest::Device { device_code } => {
            from_device(ctx, store, draws, provider, c, device_code, call.proof).await
        }
    }
}

struct Presented<'a> {
    code: &'a str,
    verifier: &'a str,
    redirect_uri: &'a str,
}

async fn from_code(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    provider: &Provider,
    c: &Client,
    presented: Presented<'_>,
    proof: Option<&Proof>,
) -> Result<Answer, Error> {
    let Presented { code, verifier, redirect_uri } = presented;
    let refused = Error(Code::InvalidGrant);
    let found = reader.get::<AuthCode>(&[token_hash(code).store()]).await?;
    let found = found.filter(|f| f.row.kind == CodeKind::Code && f.row.tenant == ctx.tenant).ok_or(refused)?;
    if let Some(grant) = found.row.grant {
        return Ok(used_twice(grant));
    }
    let saved: Saved = serde_json::from_str(&found.row.data).map_err(|_| Code::Backend)?;
    let r = &saved.request;
    let bound = r.dpop_jkt.as_deref().is_none_or(|want| proof.is_some_and(|p| b64(&p.jkt) == want));
    let matches = found.row.client == c.id
        && r.redirect_uri == redirect_uri
        && challenge(verifier).as_deref() == Some(r.code_challenge.as_str())
        && bound;
    let key_needed = c.kind == ClientKind::Configured && proof.is_none();
    if !matches || key_needed || found.row.expires <= ctx.now {
        return Err(refused);
    }
    let user = found.row.user.ok_or(refused)?;
    let nonce = r.nonce.as_deref();
    let consent = Consented { id: saved.consent, user, scope: &r.scope, audience: &r.resource, nonce };
    let done = new_grant(ctx, reader, draws, provider, c, consent, proof).await?;
    let id = done.out.new.as_ref().map(|n| n.grant.id);
    Ok(done.and([found.replace(used(ctx, &found.row, user, id))]).map(Ok))
}

/// A code that gave `grant`. It stays for some minutes, so that a second use ends the grant.
pub(crate) fn used(ctx: &Ctx<'_>, code: &AuthCode, user: UserId, grant: Option<GrantId>) -> AuthCode {
    let expires = ctx.now.plus(ctx.config.limits.ceremony);
    AuthCode { user: Some(user), grant, expires, ..code.clone() }
}

/// The second use of a code ends the grant that the first one gave.
pub(crate) fn used_twice(grant: GrantId) -> Answer {
    Decision { out: Err(Code::InvalidGrant), writes: end_grant(grant).into() }
}

/// What a person consented to.
pub(crate) struct Consented<'a> {
    pub id: Option<ConsentId>,
    pub user: UserId,
    pub scope: &'a str,
    pub audience: &'a str,
    pub nonce: Option<&'a str>,
}

/// The grant of a consent, with its first tokens.
pub(crate) async fn new_grant(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    provider: &Provider,
    c: &Client,
    consent: Consented<'_>,
    proof: Option<&Proof>,
) -> Result<Decision<Exchanged>, Error> {
    let refused = Error(Code::InvalidGrant);
    let Consented { id, user, scope, audience, nonce } = consent;
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(refused)?;
    let grant = Grant {
        id: GrantId(draws.bytes("grant")),
        tenant: ctx.tenant,
        user,
        client: c.id.clone(),
        scope: scope.into(),
        audience: audience.into(),
        jkt: proof.map(|p| p.jkt),
        created: ctx.now,
        last_used: ctx.now,
    };
    let (mut out, tokens) = issue(ctx, draws, &grant);
    if scope.split(' ').any(|s| s == "openid")
        && let Some(signer) = provider.id_token_keys.first()
    {
        let claims = IdToken {
            iss: &ctx.config.issuer,
            sub: user.to_string(),
            aud: &c.id,
            iat: ctx.now.0,
            exp: ctx.now.plus(ctx.config.limits.ceremony).0,
            nonce,
        };
        let header = Header::new(&signer.key, "JWT").with_kid(&signer.kid);
        out.id_token = Some(sign(&signer.key, &header, &claims).map_err(|_| Code::Backend)?);
    }
    let mut writes = Vec::from([owner.require(), Write::insert(grant.clone())]);
    let member = auth_chad_core::member::active(ctx, reader, user).await.map_err(|_| refused)?;
    writes.extend(member.map(|m| m.require()));
    writes.extend(tokens);
    Ok(Decision { out: Exchanged { tokens: out, new: Some(NewGrant { consent: id, grant }) }, writes })
}

async fn from_refresh(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    client_id: &str,
    refresh: &str,
    proof: Option<&Proof>,
) -> Result<Answer, Error> {
    let refused = Error(Code::InvalidGrant);
    let found = reader.get::<Token>(&[token_hash(refresh).store()]).await?;
    let found = found.filter(|t| t.row.kind == TokenKind::Refresh && t.row.tenant == ctx.tenant).ok_or(refused)?;
    let id = found.row.grant.ok_or(refused)?;
    let grant: Stored<Grant> = reader.get(&[id.store()]).await?.ok_or(refused)?;
    if grant.row.client != client_id {
        return Err(refused);
    }
    if found.row.used {
        let mut event = ctx.event(draws, Some(grant.row.user), "refresh_reuse");
        event.target = Some(grant.row.client.clone());
        return Ok(used_twice(id).and([Write::insert(event)]));
    }
    if found.row.expires <= ctx.now || (grant.row.jkt.is_some() && grant.row.jkt != proof.map(|p| p.jkt)) {
        return Err(refused);
    }
    let owner = reader.get::<User>(&[grant.row.user.store()]).await?.filter(|u| !u.row.disabled).ok_or(refused)?;
    let next = Grant { last_used: ctx.now, jkt: proof.map_or(grant.row.jkt, |p| Some(p.jkt)), ..grant.row.clone() };
    let (tokens, writes) = issue(ctx, draws, &next);
    let mut all =
        Vec::from([owner.require(), grant.replace(next), found.replace(Token { used: true, ..found.row.clone() })]);
    all.extend(writes);
    Ok(Decision { out: Ok(Exchanged { tokens, new: None }), writes: all })
}

/// RFC 7009. An unknown token gives the same answer.
pub async fn revoke(ctx: &Ctx<'_>, reader: &impl Reader, client_id: &str, token: &str) -> Result<Decision<()>, Error> {
    let nothing = Decision { out: (), writes: Vec::new() };
    let Some(found) = reader.get::<Token>(&[token_hash(token).store()]).await? else { return Ok(nothing) };
    let Some(id) = found.row.grant.filter(|_| found.row.tenant == ctx.tenant) else { return Ok(nothing) };
    if reader.get::<Grant>(&[id.store()]).await?.is_none_or(|g| g.row.client != client_id) {
        return Ok(nothing);
    }
    let writes = match found.row.kind {
        TokenKind::Refresh => end_grant(id).into(),
        _ => [found.delete()].into(),
    };
    Ok(Decision { out: (), writes })
}

/// The apps that a user connected.
pub async fn grants(reader: &impl Reader, user: UserId) -> Result<Vec<Grant>, Error> {
    Ok(reader.find_by::<Grant>("user", user.store()).await?.into_iter().map(|g| g.row).collect())
}

/// The user ends a grant.
pub async fn revoke_grant(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    id: GrantId,
) -> Result<Decision<()>, Error> {
    let grant = reader.get::<Grant>(&[id.store()]).await?.filter(|g| g.row.user == user).ok_or(Code::NotFound)?;
    let mut event = ctx.event(draws, Some(user), "grant_revoke");
    event.target = Some(grant.row.client);
    Ok(Decision { out: (), writes: end_grant(id).into() }.and([Write::insert(event)]))
}
