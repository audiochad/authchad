//! Checks a deployment from the outside: the page, the account API below `/auth`, HTTPS, headers and the clock.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde_json::json;

pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    /// What to do, if it is not.
    pub fix: &'static str,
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

fn get(url: &str) -> Option<Page> {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(tls_provider())
        .build();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(Duration::from_secs(10)))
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
        Check { name: "page answers", ok: page.is_some(), fix: "start the application, or correct the address" },
        Check {
            name: "https",
            ok: local || (site.starts_with("https://") && api.starts_with("https://")),
            fix: "passkeys and __Host- cookies need HTTPS",
        },
        Check {
            name: "api refuses anonymous callers",
            ok: on_api(&|p| p.status == 401),
            fix: "mount Auth::router below /auth; GET /auth/session must answer 401",
        },
        Check {
            name: "api sends a DPoP nonce",
            ok: on_api(&|p| p.header("dpop-nonce").is_some()),
            fix: "use the router as it is: a proxy must not remove the dpop-nonce header",
        },
        Check {
            name: "api answers are not cached",
            ok: on_api(&|p| p.has("cache-control", "no-store")),
            fix: "a proxy must not change cache-control",
        },
        Check {
            name: "api allows no other site",
            ok: on_api(&|p| !p.has("access-control-allow-origin", "*")),
            fix: "remove the CORS layer from /auth",
        },
        Check {
            name: "clock",
            ok: on_api(&|p| clock_ok(p, now)),
            fix: "the server's clock and this computer differ by more than 30 seconds: use NTP",
        },
        Check {
            name: "page has a content security policy without inline scripts",
            ok: on_page(&|p| {
                let text = csp(p);
                !text.is_empty() && !text.contains("'unsafe-inline'") && !text.contains("'unsafe-eval'")
            }),
            fix: "send Content-Security-Policy: default-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        },
        Check {
            name: "page cannot be framed",
            ok: on_page(&|p| csp(p).contains("frame-ancestors 'none'") || p.has("x-frame-options", "DENY")),
            fix: "add frame-ancestors 'none' to the policy",
        },
        Check {
            name: "strict transport security",
            ok: local || on_page(&|p| p.has("strict-transport-security", "max-age=")),
            fix: "send Strict-Transport-Security: max-age=31536000",
        },
    ]
}

pub fn text(checks: &[Check]) -> String {
    let line = |c: &Check| {
        if c.ok { format!("ok    {}\n", c.name) } else { format!("FAIL  {}\n      fix: {}\n", c.name, c.fix) }
    };
    checks.iter().map(line).collect()
}

pub fn json(checks: &[Check]) -> String {
    let rows: Vec<_> = checks.iter().map(|c| json!({ "name": c.name, "ok": c.ok, "fix": c.fix })).collect();
    json!({ "ok": checks.iter().all(|c| c.ok), "checks": rows }).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tls_offers_the_hybrid_key_exchange_first() {
        use rustls::NamedGroup;
        let names: Vec<NamedGroup> = tls_provider().kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names[..2], [NamedGroup::X25519MLKEM768, NamedGroup::X25519]);
    }

    #[test]
    fn dates() {
        assert_eq!(http_date("Sun, 06 Nov 1994 08:49:37 GMT"), Some(784_111_777));
        assert_eq!(http_date("Thu, 01 Jan 1970 00:00:00 GMT"), Some(0));
        assert_eq!(http_date("Thu, 29 Feb 2024 12:00:00 GMT"), Some(1_709_208_000));
        assert_eq!(http_date("nonsense"), None);
    }
}
