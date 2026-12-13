//! The requests to other providers, for `Hooks::tokens`, `Hooks::provider_keys` and `Hooks::revoke_token` (spec 20).
//!
//! Each request goes to an address of the configuration, has a time limit and a size limit, and follows no redirect.

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use auth_chad_core::UnixTime;
use auth_chad_jose::KeySet;
use auth_chad_keys::{KeyError, SigningKey};
use auth_chad_oidc::{Tokens, apple};
use zeroize::Zeroizing;

const TIMEOUT: Duration = Duration::from_secs(5);
/// The largest answer. The key sets and the token answers of Apple and Google have a few kilobytes.
const MAX_ANSWER: u64 = 64 * 1024;

/// How this application proves itself to a provider.
enum Secret {
    /// A text that the provider gave (Google).
    Text(Zeroizing<String>),
    /// A key that signs a new secret for each request (Apple).
    Apple { key: Box<SigningKey>, key_id: String, team_id: String },
}

/// The key of Apple is not a PKCS #8 key for ES256.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("the key is not a PKCS #8 key for ES256")]
pub struct BadKey;

impl From<KeyError> for BadKey {
    fn from(_: KeyError) -> Self {
        Self
    }
}

/// Talks to the providers. Keep one for the whole application. It shows no secret in `Debug`, and writes no log.
#[derive(Clone)]
pub struct ProviderHttp {
    agent: ureq::Agent,
    secrets: Vec<(String, Arc<Secret>)>,
}

impl core::fmt::Debug for ProviderHttp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("ProviderHttp(..)")
    }
}

impl Default for ProviderHttp {
    fn default() -> Self {
        Self::new()
    }
}

struct Answer {
    status: u16,
    body: Zeroizing<Vec<u8>>,
}

impl ProviderHttp {
    pub fn new() -> Self {
        Self { agent: agent(TIMEOUT), secrets: Vec::new() }
    }

    /// The limit for a whole request. The default is 5 seconds.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.agent = agent(timeout);
        self
    }

    /// The client secret that the provider `issuer` gave.
    #[must_use]
    pub fn with_secret(mut self, issuer: &str, secret: &str) -> Self {
        self.set(issuer, Secret::Text(Zeroizing::new(secret.into())));
        self
    }

    /// The key of the developer account at Apple: the text of the `.p8` file, its key ID and the team ID. Each request gets
    /// its own secret, which works for five minutes. The key stays in memory only.
    pub fn with_apple(mut self, team_id: &str, key_id: &str, p8: &str) -> Result<Self, BadKey> {
        let key = Box::new(SigningKey::es256_pem(p8)?);
        self.set(apple::ISSUER, Secret::Apple { key, key_id: key_id.into(), team_id: team_id.into() });
        Ok(self)
    }

    fn set(&mut self, issuer: &str, secret: Secret) {
        self.secrets.retain(|(known, _)| known != issuer);
        self.secrets.push((issuer.into(), Arc::new(secret)));
    }

    /// Posts the form of the library to the token endpoint of `issuer`.
    pub async fn tokens(&self, issuer: &str, endpoint: &str, form: &[(&'static str, String)]) -> Option<Tokens> {
        let form = form.iter().map(|(k, v)| (*k, Zeroizing::new(v.clone()))).collect();
        let answer = self.post(issuer, endpoint, form).await?;
        if answer.status == 200 { Tokens::from_json(&answer.body) } else { None }
    }

    /// Posts the form of the library to the revocation endpoint of `issuer`. `false`: try again later.
    pub async fn revoke(&self, issuer: &str, endpoint: &str, form: &[(&'static str, Zeroizing<String>)]) -> bool {
        let Some(answer) = self.post(issuer, endpoint, form.to_vec()).await else { return false };
        // RFC 7009 answers 200 for a token that is invalid already. Google answers 400 with this error.
        answer.status == 200
            || answer.status == 400
                && serde_json::from_slice::<serde_json::Value>(&answer.body)
                    .is_ok_and(|v| v.get("error").and_then(|e| e.as_str()) == Some("invalid_token"))
    }

    /// The keys at `jwks_uri`. The caller keeps them: the axum adapter does.
    pub async fn keys(&self, jwks_uri: &str) -> Option<KeySet> {
        let (agent, url) = (self.agent.clone(), allowed(jwks_uri)?.to_owned());
        let answer = blocking(move || read(agent.get(&url).call())).await?;
        if answer.status == 200 { serde_json::from_slice(&answer.body).ok() } else { None }
    }

    async fn post(
        &self,
        issuer: &str,
        endpoint: &str,
        mut form: Vec<(&'static str, Zeroizing<String>)>,
    ) -> Option<Answer> {
        let (agent, url) = (self.agent.clone(), allowed(endpoint)?.to_owned());
        if let Some((_, secret)) = self.secrets.iter().find(|(known, _)| known == issuer) {
            form.push(("client_secret", secret.text(&form)?));
        }
        blocking(move || read(agent.post(&url).send_form(form.iter().map(|(k, v)| (*k, v.as_str()))))).await
    }
}

impl Secret {
    fn text(&self, form: &[(&'static str, Zeroizing<String>)]) -> Option<Zeroizing<String>> {
        match self {
            Self::Text(text) => Some(text.clone()),
            Self::Apple { key, key_id, team_id } => {
                let client_id = form.iter().find(|(k, _)| *k == "client_id").map(|(_, v)| v.as_str())?;
                let now = UnixTime(SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs());
                apple::client_secret(key, key_id, team_id, client_id, now).ok().map(Zeroizing::new)
            }
        }
    }
}

fn agent(timeout: Duration) -> ureq::Agent {
    let tls = ureq::tls::TlsConfig::builder()
        .provider(ureq::tls::TlsProvider::Rustls)
        .unversioned_rustls_crypto_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .build();
    ureq::Agent::config_builder()
        .tls_config(tls)
        .timeout_global(Some(timeout))
        .http_status_as_error(false)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .build()
        .into()
}

/// `https://`, or a fake provider on this computer.
fn allowed(url: &str) -> Option<&str> {
    let local = |rest: &str| {
        let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
        let (name, port) = host.split_once(':').unwrap_or((host, "0"));
        matches!(name, "localhost" | "127.0.0.1") && port.parse::<u16>().is_ok()
    };
    let ok = url.starts_with("https://") || url.strip_prefix("http://").is_some_and(local);
    ok.then_some(url)
}

fn read(result: Result<ureq::http::Response<ureq::Body>, ureq::Error>) -> Option<Answer> {
    let mut res = result.ok()?;
    let status = res.status().as_u16();
    let body = res.body_mut().with_config().limit(MAX_ANSWER).read_to_vec().ok()?;
    Some(Answer { status, body: Zeroizing::new(body) })
}

async fn blocking<T: Send + 'static>(work: impl FnOnce() -> Option<T> + Send + 'static) -> Option<T> {
    tokio::task::spawn_blocking(work).await.ok().flatten()
}

#[cfg(test)]
mod tests;
