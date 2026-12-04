//! Checks a deployment from the outside: the page, the account API below `/auth`, HTTPS, headers and the clock.

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore};
use serde_json::json;

const TIMEOUT: Duration = Duration::from_secs(10);
/// The time between the starts of two connection attempts (RFC 8305, "Connection Attempt Delay").
const ATTEMPT_DELAY: Duration = Duration::from_millis(250);

pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    /// What to do, if it is not.
    pub fix: &'static str,
    /// A failed advice is a warning: the deployment works, and [`passed`] ignores it.
    pub advice: bool,
}

impl Check {
    /// `ok`, `warn` (failed advice) or `fail`.
    pub const fn level(&self) -> &'static str {
        match (self.ok, self.advice) {
            (true, _) => "ok",
            (false, true) => "warn",
            (false, false) => "fail",
        }
    }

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

/// The result of the doctor's own TLS handshake with the API.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Tls {
    /// A complete handshake with a verified certificate: the group that the server chose, if any.
    Chose(Option<NamedGroup>),
    /// No address gave a complete handshake: DNS, the connection or the certificate failed, or a timeout.
    Unchecked,
}

/// The addresses of `host`, with a timeout: the system resolver has none.
fn resolve(host: &str, port: u16) -> Vec<SocketAddr> {
    let (send, receive) = mpsc::channel();
    let host = host.to_owned();
    thread::spawn(move || send.send((host.as_str(), port).to_socket_addrs().map(Iterator::collect)));
    receive.recv_timeout(TIMEOUT).ok().and_then(Result::ok).unwrap_or_default()
}

/// The addresses in the order of the attempts (RFC 8305, section 4): the family of the first address, then the other
/// family, in turns. The order in a family is the order of the resolver.
fn interleave(addresses: &[SocketAddr]) -> Vec<SocketAddr> {
    let first = addresses.first().map(SocketAddr::is_ipv6);
    let (same, other): (Vec<_>, Vec<_>) = addresses.iter().partition(|a| Some(a.is_ipv6()) == first);
    let (mut same, mut other) = (same.into_iter(), other.into_iter());
    let mut order = Vec::with_capacity(addresses.len());
    loop {
        match (same.next(), other.next()) {
            (None, None) => return order,
            (a, b) => order.extend(a.into_iter().chain(b).copied()),
        }
    }
}

/// Happy Eyeballs (RFC 8305): one attempt per address in the order of [`interleave`], each in its own thread. An
/// attempt starts [`ATTEMPT_DELAY`] after the previous one, or at once when an attempt fails. The first attempt that
/// succeeds wins; the others end in their threads. `connect` gets the address and the deadline.
fn race<T, F>(addresses: &[SocketAddr], delay: Duration, deadline: Instant, connect: F) -> Option<T>
where
    T: Send + 'static,
    F: Fn(SocketAddr, Instant) -> Option<T> + Send + Sync + 'static,
{
    let connect = Arc::new(connect);
    let (send, receive) = mpsc::channel();
    let mut waiting = interleave(addresses).into_iter();
    let mut running = 0_usize;
    let mut next_start = Instant::now();
    loop {
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        if now >= next_start
            && let Some(address) = waiting.next()
        {
            let (send, connect) = (send.clone(), Arc::clone(&connect));
            thread::spawn(move || send.send(connect(address, deadline)));
            running += 1;
            next_start = now + delay;
        }
        if running == 0 {
            return None;
        }
        let wake = if waiting.len() > 0 { next_start.min(deadline) } else { deadline };
        match receive.recv_timeout(wake.saturating_duration_since(Instant::now())) {
            Ok(Some(winner)) => return Some(winner),
            Ok(None) => {
                running -= 1;
                next_start = Instant::now();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => return None,
        }
    }
}

fn left(deadline: Instant) -> Option<Duration> {
    deadline.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())
}

/// A TCP connection and a complete TLS handshake with `address`, before `deadline`.
fn handshake(
    config: &Arc<ClientConfig>,
    name: &ServerName<'static>,
    address: SocketAddr,
    deadline: Instant,
) -> Option<Tls> {
    let mut conn = ClientConnection::new(Arc::clone(config), name.clone()).ok()?;
    let mut socket = TcpStream::connect_timeout(&address, left(deadline)?).ok()?;
    while conn.is_handshaking() {
        socket.set_read_timeout(Some(left(deadline)?)).ok()?;
        socket.set_write_timeout(Some(left(deadline)?)).ok()?;
        conn.complete_io(&mut socket).ok()?;
    }
    Some(Tls::Chose(conn.negotiated_key_exchange_group().map(rustls::crypto::SupportedKxGroup::name)))
}

/// The key exchange group that the HTTPS endpoint chooses from the doctor's offer (X25519MLKEM768 first), after a
/// complete handshake with a verified certificate. Each attempt of [`race`] is a TCP connection and a handshake, so a
/// failed or slow handshake on one address starts the next: a host with a broken IPv6 (or IPv4) path is still checked.
/// A handshake that chooses a classical group is an answer, and it wins.
fn key_exchange(url: &str) -> Tls {
    let Some((host, port)) = endpoint(url) else { return Tls::Unchecked };
    let roots = RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let Ok(builder) = ClientConfig::builder_with_provider(tls_provider()).with_safe_default_protocol_versions() else {
        return Tls::Unchecked;
    };
    let config = Arc::new(builder.with_root_certificates(roots).with_no_client_auth());
    let Ok(name) = ServerName::try_from(host.to_owned()) else { return Tls::Unchecked };
    let addresses = resolve(host, port);
    let attempt = move |address, deadline| handshake(&config, &name, address, deadline);
    race(&addresses, ATTEMPT_DELAY, Instant::now() + TIMEOUT, attempt).unwrap_or(Tls::Unchecked)
}

const HYBRID: &str = "api uses the hybrid TLS key exchange X25519MLKEM768";

/// The post-quantum TLS check: advice, for an `https://` API only. Without it, a recorded session (with its device
/// envelopes and tokens) opens to a future quantum computer.
fn hybrid_tls(api: &str, tls: Tls) -> Check {
    let https = api.starts_with("https://");
    let (ok, fix) = match tls {
        _ if !https => (true, ""),
        Tls::Chose(Some(NamedGroup::X25519MLKEM768)) => (true, ""),
        Tls::Chose(_) => (
            false,
            "serve the API through a TLS terminator with X25519MLKEM768: Cloudflare, Caddy 2.10, nginx on OpenSSL 3.5",
        ),
        Tls::Unchecked => {
            (false, "could not check: no TLS handshake with the API (DNS, connection, certificate or timeout)")
        }
    };
    Check { name: HYBRID, ok, fix, advice: true }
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
        hybrid_tls(api, if api.starts_with("https://") { key_exchange(api) } else { Tls::Unchecked }),
    ]
}

pub fn text(checks: &[Check]) -> String {
    let line = |c: &Check| match c.level() {
        "ok" => format!("ok    {}\n", c.name),
        "warn" => format!("warn  {}\n      fix: {}\n", c.name, c.fix),
        _ => format!("FAIL  {}\n      fix: {}\n", c.name, c.fix),
    };
    checks.iter().map(line).collect()
}

/// `{"ok", "checks": [{"name", "level", "ok", "fix"}]}`. `level` is `ok`, `warn` or `fail`. A check's `ok` is false
/// only for `fail`: a warning does not fail the run.
pub fn json(checks: &[Check]) -> String {
    let row = |c: &Check| json!({ "name": c.name, "level": c.level(), "ok": c.level() != "fail", "fix": c.fix });
    let rows: Vec<_> = checks.iter().map(row).collect();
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
        assert!(hybrid_tls(https, Tls::Chose(Some(NamedGroup::X25519MLKEM768))).ok);
        let classic = hybrid_tls(https, Tls::Chose(Some(NamedGroup::X25519)));
        assert_eq!((classic.ok, classic.level()), (false, "warn"));
        assert!(classic.fix.starts_with("serve the API through a TLS terminator"));
        assert!(hybrid_tls(https, Tls::Chose(None)).fix.starts_with("serve the API"), "TLS 1.2 without a group");
        let unchecked = hybrid_tls(https, Tls::Unchecked);
        assert_eq!(unchecked.level(), "warn");
        assert!(unchecked.fix.starts_with("could not check"), "no terminator advice without a handshake");
        assert!(hybrid_tls("http://localhost:3000", Tls::Unchecked).ok, "nothing to check without TLS");
        let fail = Check::must("clock", false, "use NTP");
        assert!(passed(&[hybrid_tls(https, Tls::Unchecked), Check::must("page answers", true, "")]));
        let text = text(&[hybrid_tls(https, Tls::Chose(Some(NamedGroup::X25519)))]);
        assert!(text.starts_with(&format!("warn  {HYBRID}\n      fix: serve the API")), "{text}");
        assert!(!passed(&[hybrid_tls(https, Tls::Unchecked), fail]));
        let fail = Check::must("clock", false, "use NTP");
        let out: serde_json::Value = serde_json::from_str(&json(&[hybrid_tls(https, Tls::Unchecked), fail])).unwrap();
        assert_eq!(out["ok"], json!(false));
        assert_eq!((&out["checks"][0]["level"], &out["checks"][0]["ok"]), (&json!("warn"), &json!(true)));
        assert_eq!((&out["checks"][1]["level"], &out["checks"][1]["ok"]), (&json!("fail"), &json!(false)));
    }

    #[test]
    fn an_unreachable_api_is_unchecked() {
        assert_eq!(key_exchange("https://127.0.0.1:9"), Tls::Unchecked, "connection refused");
        assert_eq!(key_exchange("https://name.invalid"), Tls::Unchecked, "no address");
        assert_eq!(key_exchange("http://example.com"), Tls::Unchecked);
    }

    fn v6(n: u16) -> SocketAddr {
        SocketAddr::from(([0x2001, 0xdb8, 0, 0, 0, 0, 0, n], 443))
    }

    fn v4(n: u8) -> SocketAddr {
        SocketAddr::from(([192, 0, 2, n], 443))
    }

    #[test]
    fn attempts_alternate_the_families() {
        assert_eq!(interleave(&[v6(1), v6(2), v6(3), v4(1), v4(2)]), [v6(1), v4(1), v6(2), v4(2), v6(3)]);
        assert_eq!(interleave(&[v4(1), v4(2), v6(1)]), [v4(1), v6(1), v4(2)], "the first family starts");
        assert_eq!(interleave(&[v6(1), v6(2)]), [v6(1), v6(2)]);
        assert_eq!(interleave(&[]), []);
    }

    /// A fake connection: each address answers after its time, or never (`None`).
    fn fake(plan: Vec<(SocketAddr, Option<u64>)>) -> impl Fn(SocketAddr, Instant) -> Option<SocketAddr> {
        move |address, deadline| {
            let after = plan.iter().find(|(a, _)| *a == address).and_then(|(_, after)| *after);
            let Some(ms) = after else {
                thread::sleep(deadline.saturating_duration_since(Instant::now()));
                return None;
            };
            thread::sleep(Duration::from_millis(ms));
            Some(address)
        }
    }

    const DELAY: Duration = Duration::from_millis(100);

    #[test]
    fn a_hanging_ipv6_address_loses_to_ipv4() {
        let start = Instant::now();
        let won = race(&[v6(1), v6(2), v4(1)], DELAY, start + Duration::from_secs(5), fake(vec![(v4(1), Some(0))]));
        assert_eq!(won, Some(v4(1)));
        let took = start.elapsed();
        assert!(took >= DELAY && took < Duration::from_secs(2), "the second attempt starts after the delay: {took:?}");
    }

    #[test]
    fn the_first_connection_wins() {
        let plan = vec![(v6(1), Some(400)), (v4(1), Some(0))];
        let won = race(&[v6(1), v4(1)], DELAY, Instant::now() + Duration::from_secs(5), fake(plan));
        assert_eq!(won, Some(v4(1)), "a later attempt that connects first wins");
        let plan = vec![(v6(1), Some(0)), (v4(1), Some(0))];
        let won = race(&[v6(1), v4(1)], DELAY, Instant::now() + Duration::from_secs(5), fake(plan));
        assert_eq!(won, Some(v6(1)), "the next attempt waits for the delay");
    }

    #[test]
    fn a_failed_attempt_starts_the_next_at_once() {
        let failed = |address: SocketAddr, _| (address == v4(1)).then_some(address);
        let start = Instant::now();
        let won = race(&[v6(1), v6(2), v6(3), v4(1)], Duration::from_secs(10), start + Duration::from_secs(20), failed);
        assert_eq!(won, Some(v4(1)));
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
        let none = |_: SocketAddr, _| None::<()>;
        assert_eq!(
            race(&[v6(1), v4(1)], Duration::from_secs(10), Instant::now() + Duration::from_secs(20), none),
            None
        );
        assert_eq!(race(&[], DELAY, Instant::now() + Duration::from_secs(20), none), None);
    }

    #[test]
    fn a_failed_handshake_falls_back_to_the_next_address() {
        let tried = Arc::new(std::sync::Mutex::new(Vec::new()));
        let seen = Arc::clone(&tried);
        // The IPv6 connections open, and their handshakes fail after 20 ms; IPv4 completes with a classical group.
        let attempt = move |address: SocketAddr, _| {
            seen.lock().map(|mut t| t.push(address)).ok()?;
            thread::sleep(Duration::from_millis(20));
            address.is_ipv4().then_some(Tls::Chose(Some(NamedGroup::X25519)))
        };
        let start = Instant::now();
        let won = race(&[v6(1), v6(2), v4(1)], Duration::from_secs(10), start + Duration::from_secs(20), attempt);
        assert_eq!(won, Some(Tls::Chose(Some(NamedGroup::X25519))), "a classical group is an answer");
        assert_eq!(*tried.lock().unwrap(), [v6(1), v4(1)], "the next family after the failed handshake");
        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
    }

    #[test]
    fn the_deadline_ends_the_race() {
        let start = Instant::now();
        let deadline = start + Duration::from_millis(300);
        assert_eq!(race(&[v6(1), v4(1), v6(2)], DELAY, deadline, fake(vec![])), None);
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(300) && took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn dates() {
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(http_date("Thu, 29 Feb 2024 12:00:00 GMT"), Some(1_709_208_000));
        assert_eq!(http_date("nonsense"), None);
    }
}
