use alloc::string::{String, ToString};
use alloc::vec::Vec;

use auth_chad_core::device_code::DEVICE_CODE_GRANT;
use auth_chad_core::encoding::invisible;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Client, ClientKind};
use auth_chad_core::{Code, Ctx, Decision, Draws, Error, Reader, Store, Stored, UnixTime, Write};
use auth_chad_dpop::verify_assertion;
use auth_chad_jose::{KeySet, Unverified};
use serde::Deserialize;

use crate::Provider;

const DOCUMENT_SECS: u64 = 24 * 60 * 60;
/// A registered client that never got a token. Anyone can register one.
const UNUSED_SECS: u64 = 7 * 24 * 60 * 60;
/// How much longer than its refresh tokens a registered client lives, so that few exchanges change its row.
const SPARE_SECS: u64 = 30 * 24 * 60 * 60;
const MAX_REDIRECTS: usize = 10;
const MAX_URL: usize = 2048;

/// The parts of a URL that matter here. No user information, no fragment, no spaces, ASCII only.
struct Url<'a> {
    scheme: &'a str,
    host: &'a str,
    port: Option<&'a str>,
    rest: &'a str,
}

fn parse(url: &str) -> Option<Url<'_>> {
    let clean =
        |b: u8| b.is_ascii_graphic() && !matches!(b, b'"' | b'<' | b'>' | b'\\' | b'^' | b'`' | b'{' | b'|' | b'}');
    if url.len() > MAX_URL || !url.bytes().all(clean) || url.contains('#') {
        return None;
    }
    let (scheme, rest) = url.split_once("://")?;
    let at = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, rest) = rest.split_at(at);
    if authority.is_empty() || authority.contains('@') {
        return None;
    }
    let (host, port) = match authority.strip_prefix('[') {
        Some(v6) => {
            let (_, tail) = v6.split_once(']')?;
            let host = authority.get(..authority.len() - tail.len())?;
            (host, if tail.is_empty() { None } else { Some(tail.strip_prefix(':')?) })
        }
        None => authority.split_once(':').map_or((authority, None), |(h, p)| (h, Some(p))),
    };
    let port_ok = port.is_none_or(|p| !p.is_empty() && p.len() <= 5 && p.bytes().all(|b| b.is_ascii_digit()));
    (port_ok && !host.is_empty()).then_some(Url { scheme, host, port, rest })
}

fn loopback(host: &str) -> bool {
    matches!(host, "127.0.0.1" | "[::1]" | "localhost")
}

/// HTTPS, HTTP on a loopback address, or a private-use scheme with a dot (RFC 8252).
pub fn redirect_ok(uri: &str) -> bool {
    if let Some(u) = parse(uri) {
        return match u.scheme {
            "https" => true,
            "http" => loopback(u.host),
            s => private_scheme(s),
        };
    }
    uri.split_once(":/").is_some_and(|(s, rest)| {
        private_scheme(s) && !rest.contains('#') && uri.len() <= MAX_URL && uri.bytes().all(|b| b.is_ascii_graphic())
    })
}

fn private_scheme(s: &str) -> bool {
    s.contains('.')
        && s.bytes().next().is_some_and(|b| b.is_ascii_lowercase())
        && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'+'))
}

/// Exact, except for the port of a loopback address.
fn redirect_matches(registered: &str, given: &str) -> bool {
    if registered == given {
        return true;
    }
    match (parse(registered), parse(given)) {
        (Some(a), Some(b)) => {
            a.scheme == "http" && b.scheme == "http" && loopback(a.host) && a.host == b.host && a.rest == b.rest
        }
        _ => false,
    }
}

pub(crate) fn allows_redirect(client: &Client, given: &str) -> bool {
    let list: Vec<String> = serde_json::from_str(&client.redirect_uris).unwrap_or_default();
    redirect_ok(given) && list.iter().any(|r| redirect_matches(r, given))
}

#[derive(Deserialize)]
struct Metadata {
    #[serde(default)]
    client_id: Option<String>,
    #[serde(default)]
    client_name: Option<String>,
    #[serde(default)]
    redirect_uris: Vec<String>,
    #[serde(default)]
    grant_types: Option<Vec<String>>,
    #[serde(default)]
    token_endpoint_auth_method: Option<String>,
    #[serde(default)]
    jwks: Option<KeySet>,
    #[serde(default)]
    client_secret: Option<serde_json::Value>,
}

fn build(m: Metadata, id: String, kind: ClientKind, now: UnixTime, lifetime: u64) -> Result<Client, Error> {
    let refused = Error(Code::InvalidClient);
    let uris_ok = m.redirect_uris.len() <= MAX_REDIRECTS && m.redirect_uris.iter().all(|u| redirect_ok(u));
    let method = m.token_endpoint_auth_method.as_deref().unwrap_or("none");
    let keys_ok = m.jwks.as_ref().is_some_and(|k| !k.keys.is_empty() && k.keys.iter().all(|j| j.key().is_ok()));
    let method_ok = match method {
        "none" => true,
        "private_key_jwt" => keys_ok,
        _ => false,
    };
    let seen = |c: &char| !c.is_control() && !invisible(*c);
    let name: String = m.client_name.unwrap_or_default().chars().filter(seen).take(80).collect();
    if !uris_ok || !method_ok || m.client_secret.is_some() {
        return Err(refused);
    }
    let jwks = if method == "private_key_jwt" { m.jwks } else { None };
    Ok(Client {
        id,
        kind,
        name,
        redirect_uris: serde_json::to_string(&m.redirect_uris).map_err(|_| refused)?,
        jwks: jwks.map(|k| serde_json::to_string(&k)).transpose().map_err(|_| refused)?,
        created: now,
        expires: now.plus(lifetime),
    })
}

/// A Client ID Metadata Document that the application fetched from `url`.
pub fn from_document(ctx: &Ctx<'_>, url: &str, document: &str) -> Result<Client, Error> {
    let refused = Error(Code::InvalidClient);
    let u = parse(url).filter(|u| u.scheme == "https" && u.port.is_none() && u.rest.len() > 1).ok_or(refused)?;
    let dots = u.rest.split('/').any(|s| s == "." || s == "..");
    let metadata: Metadata = serde_json::from_str(document).map_err(|_| refused)?;
    if dots || u.rest.contains('?') || metadata.redirect_uris.is_empty() || metadata.client_id.as_deref() != Some(url) {
        return Err(refused);
    }
    build(metadata, url.into(), ClientKind::Document, ctx.now, DOCUMENT_SECS)
}

/// Does the client ask for the device flow, and for no flow with a redirect? Without `grant_types` it asks for the
/// authorization code flow (RFC 7591).
fn only_device_flow(m: &Metadata) -> bool {
    let grants = m.grant_types.as_deref().unwrap_or_default();
    grants.iter().any(|g| g == DEVICE_CODE_GRANT)
        && grants.iter().all(|g| g == DEVICE_CODE_GRANT || g == "refresh_token")
}

/// RFC 7591. Public clients only. While [`Provider::device_flow`] is on, a client that asks only for this flow needs no redirect
/// URI. Without one, every authorization request of it is refused.
pub fn register(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    provider: &Provider,
    document: &str,
) -> Result<Decision<Client>, Error> {
    let row = registered(ctx, draws.token("client"), provider, document)?;
    Ok(Decision { out: row.clone(), writes: [Write::insert(row)].into() })
}

pub(crate) fn registered(ctx: &Ctx<'_>, id: String, provider: &Provider, document: &str) -> Result<Client, Error> {
    let metadata: Metadata = serde_json::from_str(document).map_err(|_| Code::InvalidRequest)?;
    if metadata.token_endpoint_auth_method.as_deref().is_some_and(|m| m != "none") || metadata.client_id.is_some() {
        return Err(Code::InvalidRequest.into());
    }
    if metadata.redirect_uris.is_empty() && !(provider.device_flow && only_device_flow(&metadata)) {
        return Err(Code::InvalidRequest.into());
    }
    build(metadata, id, ClientKind::Registered, ctx.now, UNUSED_SECS)
}

/// A first-party client, from the application's configuration. Without keys it is a public client. Keys that no
/// assertion can use (for example a device-only key, ML-DSA-44) are skipped; a key set without a usable key is refused.
pub fn configured(id: &str, name: &str, redirect_uris: &[&str], jwks: Option<&KeySet>) -> Result<Client, Error> {
    let refused = Error(Code::InvalidClient);
    if redirect_uris.is_empty() || !redirect_uris.iter().all(|u| redirect_ok(u)) || id.contains("://") {
        return Err(refused);
    }
    if jwks.is_some_and(|k| !k.keys.iter().any(|j| j.key().is_ok())) {
        return Err(refused);
    }
    Ok(Client {
        id: id.into(),
        kind: ClientKind::Configured,
        name: name.into(),
        redirect_uris: serde_json::to_string(redirect_uris).map_err(|_| refused)?,
        jwks: jwks.map(serde_json::to_string).transpose().map_err(|_| refused)?,
        created: UnixTime(0),
        expires: UnixTime(i64::MAX.unsigned_abs()),
    })
}

/// A known client. For a metadata document, the application fetches it again when this fails.
pub async fn client(ctx: &Ctx<'_>, reader: &impl Reader, id: &str) -> Result<Stored<Client>, Error> {
    let found = reader.get::<Client>(&[id.to_string().store()]).await?;
    found.filter(|c| c.row.expires > ctx.now).ok_or_else(|| Code::InvalidClient.into())
}

/// A registered client lives at least as long as a refresh token that it gets now.
pub(crate) fn keep_alive(ctx: &Ctx<'_>, c: &Stored<Client>) -> Option<Write> {
    let needed = ctx.now.plus(ctx.config.limits.connected_refresh);
    let due = c.row.kind == ClientKind::Registered && c.row.expires < needed;
    due.then(|| c.replace(Client { expires: needed.plus(SPARE_SECS), ..c.row.clone() }))
}

/// Client authentication at the token and push endpoints. A client with keys must use them. Records the assertion as
/// used.
pub async fn check_client(
    ctx: &Ctx<'_>,
    store: &impl Store,
    client: &Client,
    assertion: Option<&str>,
    audiences: &[&str],
) -> Result<(), Error> {
    let refused = Error(Code::InvalidClient);
    let once = match (&client.jwks, assertion) {
        (None, None) => return Ok(()),
        (Some(jwks), Some(text)) => {
            let keys: KeySet = serde_json::from_str(jwks).map_err(|_| refused)?;
            let jws = Unverified::parse(text).map_err(|_| refused)?;
            let key = keys.find(jws.header().kid.as_deref(), &jws.header().alg).ok_or(refused)?;
            let mut fits = audiences.iter().filter_map(|aud| verify_assertion(ctx, text, &key, &client.id, aud).ok());
            fits.next().ok_or(refused)?
        }
        _ => return Err(refused),
    };
    once.first_use(store).await.map_err(|e| if e.0 == Code::InvalidGrant { refused } else { e })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redirect_uris() {
        for ok in [
            "https://app.example.com/cb",
            "https://app.example.com/cb?x=1",
            "http://127.0.0.1:1234/cb",
            "http://localhost/cb",
            "http://[::1]:8080/",
            "com.example.app:/cb",
            "com.example.app://cb",
        ] {
            assert!(redirect_ok(ok), "{ok}");
        }
        for bad in [
            "http://app.example.com/cb",
            "https://u@app.example.com/",
            "https://app.example.com/#x",
            "javascript:alert(1)",
            "data:text/html,x",
            "myapp:/cb",
            "https://",
            "https://a b/",
            "https://app.example.com:x/",
            "//app.example.com",
            "https:/app.example.com",
            "http://127.0.0.1.evil.com/",
            "https://app.example.com\\@evil.com/",
            "",
        ] {
            assert!(!redirect_ok(bad), "{bad}");
        }
    }

    #[test]
    fn only_the_loopback_port_may_differ() {
        assert!(redirect_matches("http://127.0.0.1/cb", "http://127.0.0.1:9999/cb"));
        assert!(redirect_matches("http://127.0.0.1:1/cb", "http://127.0.0.1:2/cb"));
        for (a, b) in [
            ("https://a.com/cb", "https://a.com:444/cb"),
            ("https://a.com/cb", "https://a.com/cb/"),
            ("https://a.com/cb", "https://a.com/cb?x"),
            ("http://127.0.0.1/cb", "http://localhost/cb"),
            ("http://127.0.0.1/cb", "http://127.0.0.1:1/other"),
            ("http://127.0.0.1/cb", "https://127.0.0.1:1/cb"),
        ] {
            assert!(!redirect_matches(a, b), "{a} {b}");
        }
    }
}
