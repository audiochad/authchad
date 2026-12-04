//! Checks a deployment from the outside: the page, the account API below `/auth`, HTTPS, headers and the clock.

use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore};
use serde_json::json;

const TIMEOUT: Duration = Duration::from_secs(10);

pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    /// What to do, if it is not.
    pub fix: &'static str,
    /// A failed advice is a warning: the deployment works, and [`passed`] ignores it.
    pub advice: bool,
}

impl Check {
    const fn must(name: &'static str, ok: bool, fix: &'static str) -> Self {
        Self { name, ok, fix, advice: false }
    }
}

/// Every check that is not advice is ok.
pub fn passed(checks: &[Check]) -> bool {
    checks.iter().all(|c| c.ok || c.advice)
}

struct Page {
    status: u16,
    headers: Vec<(String, String)>,
}

impl Page {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    fn has(&self, name: &str, part: &str) -> bool {
        self.header(name).is_some_and(|v| v.contains(part))
    }
}

/// aws-lc-rs offers the hybrid key exchange X25519MLKEM768 first, so that a recorded session stays secret against a
/// future quantum computer. X25519 and the NIST curves are the fallback.
fn tls_provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The host and the port of an `https://` address.
fn endpoint(url: &str) -> Option<(&str, u16)> {
    let authority = url.strip_prefix("https://")?.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, a)| a);
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) if !port.contains(']') => (host, port.parse().ok()?),
        _ => (authority, 443),
    };
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    (!host.is_empty()).then_some((host, port))
}

/// The key exchange group that the HTTPS endpoint chooses from the doctor's offer (X25519MLKEM768 first), after a
/// complete handshake with a verified certificate.
fn key_exchange(url: &str) -> Option<NamedGroup> {
    let (host, port) = endpoint(url)?;
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = ClientConfig::builder_with_provider(tls_provider())
        .with_safe_default_protocol_versions()
        .ok()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from(host.to_owned()).ok()?;
    let mut conn = ClientConnection::new(Arc::new(config), name).ok()?;
    let address = (host, port).to_socket_addrs().ok()?.next()?;
    let mut socket = TcpStream::connect_timeout(&address, TIMEOUT).ok()?;
    socket.set_read_timeout(Some(TIMEOUT)).ok()?;
    socket.set_write_timeout(Some(TIMEOUT)).ok()?;
    while conn.is_handshaking() {
        conn.complete_io(&mut socket).ok()?;
    }
    conn.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name)
}

/// The post-quantum TLS check: advice, for an `https://` API only. Without it, a recorded session (with its device
/// envelopes and tokens) opens to a future quantum computer.
fn hybrid_tls(api: &str, group: Option<NamedGroup>) -> Check {
    Check {
        name: "api uses the hybrid TLS key exchange X25519MLKEM768",
        ok: !api.starts_with("https://") || group == Some(NamedGroup::X25519MLKEM768),
        fix: "serve the API through a TLS terminator with X25519MLKEM768: Cloudflare, Caddy 2.10, nginx on OpenSSL 3.5",
        advice: true,
    }
}

fn get(url: &str) -> Option<Page> {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(tls_provider())
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(TIMEOUT))
        .http_status_as_error(false)
        .max_redirects(0)
        .build()
        .into();
    let res = agent.get(url).call().ok()?;
    let headers =
        res.headers().iter().map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or_default().to_owned())).collect();
    Some(Page { status: res.status().as_u16(), headers })
}

fn clock_ok(page: &Page, now: u64) -> bool {
    page.header("date").and_then(http_date).is_some_and(|t| t.abs_diff(now) <= 30)
}

/// `Sun, 06 Nov 1994 08:49:37 GMT`.
fn http_date(text: &str) -> Option<u64> {
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    let mut parts = text.split(' ').skip(1);
    let day: u64 = parts.next()?.parse().ok()?;
    let month = parts.next()?;
    let month = MONTHS.iter().position(|m| *m == month)? as u64 + 1;
    let year: u64 = parts.next()?.parse().ok()?;
    let mut clock = parts.next()?.split(':').map(|p| p.parse::<u64>().ok());
    let (h, m, s) = (clock.next()??, clock.next()??, clock.next()??);
    let (y, mo) = if month <= 2 { (year - 1, month + 9) } else { (year, month - 3) };
    let era_days = 365 * y + y / 4 - y / 100 + y / 400 + (mo * 306 + 5) / 10 + day - 1;
    Some((era_days - 719_468) * 86_400 + h * 3600 + m * 60 + s)
}

pub fn run(site: &str, api: &str) -> Vec<Check> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (page, session) = (get(site), get(&format!("{api}/auth/session")));
    let local = site.starts_with("http://localhost");
    let on_page = |f: &dyn Fn(&Page) -> bool| page.as_ref().is_some_and(f);
    let on_api = |f: &dyn Fn(&Page) -> bool| session.as_ref().is_some_and(f);
    let csp = |p: &Page| p.header("content-security-policy").unwrap_or_default().to_owned();
    vec![
        Check::must("page answers", page.is_some(), "start the application, or correct the address"),
        Check::must(
            "https",
            local || (site.starts_with("https://") && api.starts_with("https://")),
            "passkeys and __Host- cookies need HTTPS",
        ),
        Check::must(
            "api refuses anonymous callers",
            on_api(&|p| p.status == 401),
            "mount Auth::router below /auth; GET /auth/session must answer 401",
        ),
        Check::must(
            "api sends a DPoP nonce",
            on_api(&|p| p.header("dpop-nonce").is_some()),
            "use the router as it is: a proxy must not remove the dpop-nonce header",
        ),
        Check::must(
            "api answers are not cached",
            on_api(&|p| p.has("cache-control", "no-store")),
            "a proxy must not change cache-control",
        ),
        Check::must(
            "api allows no other site",
            on_api(&|p| !p.has("access-control-allow-origin", "*")),
            "remove the CORS layer from /auth",
        ),
        Check::must(
            "clock",
            on_api(&|p| clock_ok(p, now)),
            "the server's clock and this computer differ by more than 30 seconds: use NTP",
        ),
        Check::must(
            "page has a content security policy without inline scripts",
            on_page(&|p| {
                let text = csp(p);
                !text.is_empty() && !text.contains("'unsafe-inline'") && !text.contains("'unsafe-eval'")
            }),
            "send Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        ),
        Check::must(
            "page cannot be framed",
            on_page(&|p| csp(p).contains("frame-ancestors 'none'") || p.has("x-frame-options", "DENY")),
            "add frame-ancestors 'none' to the policy",
        ),
        Check::must(
            "strict transport security",
            local || on_page(&|p| p.has("strict-transport-security", "max-age=")),
            "send Strict-Transport-Security: max-age=31536000",
        ),
        hybrid_tls(api, if api.starts_with("https://") { key_exchange(api) } else { None }),
    ]
}

pub fn text(checks: &[Check]) -> String {
    let line = |c: &Check| match (c.ok, c.advice) {
        (true, _) => format!("ok    {}\n", c.name),
        (false, true) => format!("warn  {}\n      fix: {}\n", c.name, c.fix),
        (false, false) => format!("FAIL  {}\n      fix: {}\n", c.name, c.fix),
    };
    checks.iter().map(line).collect()
}

pub fn json(checks: &[Check]) -> String {
    let rows: Vec<_> =
        checks.iter().map(|c| json!({ "name": c.name, "ok": c.ok, "fix": c.fix, "advice": c.advice })).collect();
    json!({ "ok": passed(checks), "checks": rows }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_offers_the_hybrid_key_exchange_first() {
        let names: Vec<NamedGroup> = tls_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names[..2], [NamedGroup::X25519MLKEM768, NamedGroup::X25519]);
    }

    #[test]
    fn endpoints() {
        assert_eq!(endpoint("https://api.example.com/auth/session"), Some(("api.example.com", 443)));
        assert_eq!(endpoint("https://api.example.com:8443"), Some(("api.example.com", 8443)));
        assert_eq!(endpoint("https://[::1]:8443/x"), Some(("::1", 8443)));
        assert_eq!(endpoint("https://[::1]"), Some(("::1", 443)));
        assert_eq!(endpoint("https://u@example.com?q"), Some(("example.com", 443)));
        assert_eq!(endpoint("http://example.com"), None);
        assert_eq!(endpoint("https://example.com:x"), None);
        assert_eq!(endpoint("https://"), None);
    }

    #[test]
    fn the_hybrid_key_exchange_is_advice() {
        let https = "https://api.example.com";
        assert!(hybrid_tls(https, Some(NamedGroup::X25519MLKEM768)).ok);
        let classic = hybrid_tls(https, Some(NamedGroup::X25519));
        assert!(!classic.ok && classic.advice);
        assert!(!hybrid_tls(https, None).ok, "no handshake: no hybrid key exchange");
        assert!(hybrid_tls("http://localhost:3000", None).ok, "nothing to check without TLS");
        let fail = Check::must("clock", false, "use NTP");
        let ok = Check::must("page answers", true, "");
        assert!(passed(&[classic, ok]));
        let classic = hybrid_tls(https, Some(NamedGroup::X25519));
        let text = text(&[classic]);
        assert!(
            text.starts_with("warn  api uses the hybrid TLS key exchange X25519MLKEM768\n      fix: serve the API"),
            "{text}"
        );
        assert!(!passed(&[hybrid_tls(https, None), fail]));
        let out: serde_json::Value = serde_json::from_str(&json(&[hybrid_tls(https, None)])).unwrap();
        assert_eq!((&out["ok"], &out["checks"][0]["advice"]), (&json!(true), &json!(true)));
    }

    #[test]
    fn dates() {
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(http_date("Thu, 29 Feb 2024 12:00:00 GMT"), Some(1_709_208_000));
        assert_eq!(http_date("nonsense"), None);
    }
}
