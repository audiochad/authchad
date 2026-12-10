use alloc::string::ToString as _;
use alloc::vec::Vec;

use auth_chad_core::row::Field as _;
use auth_chad_core::rows::{Client, ClientKind, Grant, Token, TokenKind, Used};
use auth_chad_core::{Code, Ctx, Decision, Draws, Error, GrantId, Reader, UnixTime, UserId, Write, carry, member};

use crate::Provider;
use crate::authorize::check_target;
use crate::client::{client, keep_alive, registered};

const MAX_CLIENT_ID: usize = 255;

/// A token of the authorization server that the application had before. Never the token itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct OldToken {
    /// SHA-256 of the whole token, as the app sends it.
    pub sha256: [u8; 32],
    pub ends: UnixTime,
}

/// The access that a person gave to a connected app, in the authorization server that the application had before. To make
/// one is a promise of the application: the person `user` consented to these scopes for this app, nobody ended it, and the
/// refresh token is the last one and not used.
#[derive(Clone, Copy, Debug)]
pub struct OldGrant<'a> {
    pub user: UserId,
    /// A client that this server knows: see [`carry_over_client`].
    pub client: &'a str,
    /// Those that the person consented to and that the token has, with a space between them.
    pub scope: &'a str,
    pub audience: &'a str,
    pub created: UnixTime,
    pub last_used: UnixTime,
    pub refresh: OldToken,
    /// An access token that still works. Without it, the app uses its refresh token after one refusal.
    pub access: Option<OldToken>,
    /// The thumbprint (RFC 7638) of the `DPoP` key that the grant is bound to. The grant and its tokens stay with this key.
    pub jkt: Option<[u8; 32]>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Carried {
    Now(GrantId),
    /// A run before this one carried it over. It is not checked again, and it can be ended since.
    Before,
}

/// A client that an app registered at the server that the application had before, with its old ID. `document` is its
/// metadata, as in a registration. A secret is not carried over: the client is public from now on. A client that is known
/// stays as it is. Without a grant, it is removed after 7 days.
pub async fn carry_over_client(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    provider: &Provider,
    id: &str,
    document: &str,
) -> Result<Decision<()>, Error> {
    if !ctx.config.carry_over {
        return Err(Code::NotFound.into());
    }
    let id_ok = (1..=MAX_CLIENT_ID).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_graphic());
    if !id_ok || id.contains("://") {
        return Err(Code::InvalidClient.into());
    }
    let row = registered(ctx, id.into(), provider, document)?;
    let writes = match reader.get::<Client>(&[id.to_string().store()]).await? {
        None => [Write::insert(row)].into(),
        Some(known) if known.row.kind != ClientKind::Registered => return Err(Code::InvalidClient.into()),
        Some(known) if known.row.expires <= ctx.now => [known.replace(row)].into(),
        Some(_) => Vec::new(),
    };
    Ok(Decision { out: (), writes })
}

/// Carries over the access of one connected app, so that the person does not consent again. Afterwards it is a grant like
/// every other one: the refresh token works once, its reuse ends the grant, and the person sees it and can end it.
///
/// Commit each decision before the next one: grants of one person change the same account. After a conflict, call it again.
pub async fn carry_over(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    provider: &Provider,
    old: OldGrant<'_>,
) -> Result<Decision<Carried>, Error> {
    let l = &ctx.config.limits;
    let mark = carry::mark("grant", &old.refresh.sha256);
    if !ctx.config.carry_over {
        return Err(Code::NotFound.into());
    }
    if reader.get::<Used>(&[mark.hash.store()]).await?.is_some() {
        return Ok(Decision { out: Carried::Before, writes: Vec::new() });
    }
    let live = |t: &OldToken, secs: u64| t.ends > ctx.now && t.ends <= ctx.now.plus(secs);
    let times_ok = old.created <= old.last_used && old.last_used <= ctx.now;
    if !times_ok || !live(&old.refresh, l.connected_refresh) || !old.access.iter().all(|t| live(t, l.connected_access))
    {
        return Err(Code::InvalidRequest.into());
    }
    let c = client(ctx, reader, old.client).await?;
    if c.row.kind == ClientKind::Configured {
        return Err(Code::InvalidClient.into());
    }
    check_target(provider, &c.row, old.scope, old.audience)?;
    // Where a first passkey ends the connected apps of an account, it also ends those that wait in the old tables.
    let ends_apps = ctx.config.email_links.is_some() || !ctx.config.provider_sign_in.is_empty();
    let owner = carry::owner(ctx, reader, old.user, ends_apps).await.map_err(|e| match e.code() {
        Code::Unauthenticated => Code::Forbidden.into(),
        _ => e,
    })?;
    let member = member::active(ctx, reader, old.user).await?;
    let grant = Grant {
        id: GrantId(draws.bytes("grant")),
        tenant: ctx.tenant,
        user: old.user,
        client: c.row.id.clone(),
        scope: old.scope.into(),
        audience: old.audience.into(),
        jkt: old.jkt,
        created: old.created,
        last_used: old.last_used,
    };
    let row = |t: OldToken, kind| Token {
        hash: t.sha256,
        kind,
        tenant: ctx.tenant,
        user: Some(old.user),
        device: None,
        session: None,
        grant: Some(grant.id),
        jkt: old.jkt,
        used: false,
        expires: t.ends,
    };
    let mut event = ctx.event(draws, Some(old.user), "grant_carry_over");
    event.target = Some(c.row.id.clone());
    let mut writes = Vec::from([
        owner.touch(),
        Write::insert(mark),
        Write::insert(row(old.refresh, TokenKind::Refresh)),
        Write::insert(event),
    ]);
    writes.extend(old.access.map(|t| Write::insert(row(t, TokenKind::Connected))));
    writes.extend(keep_alive(ctx, &c).or_else(|| Some(c.require())));
    writes.extend(member.map(|m| m.require()));
    let id = grant.id;
    writes.push(Write::insert(grant));
    Ok(Decision { out: Carried::Now(id), writes })
}
