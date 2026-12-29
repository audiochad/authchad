mod fake;

use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use auth_chad::axum::{About, Auth, External, FirstParty, FreshLogin, Hooks, Mail, Tokens};
use auth_chad::core::config::SignupMode;
use auth_chad::core::{EmailLinks, ProviderSignIn};
use auth_chad::oidc::KeySet;
use auth_chad::oidc_http::ProviderHttp;
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Config, Prefix, UnixTime};
use axum::extract::Path as UrlPath;
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};
use tokio::io::AsyncWriteExt as _;
use zeroize::Zeroizing;

/// Prints each mail, for a test of the page on this computer. A real application sends it, and logs no secret.
struct Terminal {
    url: String,
    providers: ProviderHttp,
}

impl Hooks<SqliteStore> for Terminal {
    async fn tokens(&self, p: &External, form: &[(&'static str, String)]) -> Option<Tokens> {
        self.providers.tokens(&p.issuer, &p.token_endpoint, form).await
    }

    async fn provider_keys(&self, p: &External) -> Option<KeySet> {
        self.providers.keys(&p.jwks_uri).await
    }

    async fn revoke_token(&self, p: &External, form: &[(&'static str, Zeroizing<String>)]) -> bool {
        match &p.revocation_endpoint {
            Some(endpoint) => self.providers.revoke(&p.issuer, endpoint, form).await,
            None => true,
        }
    }

    async fn send(&self, mail: Mail<'_>) -> bool {
        let text = match mail {
            _ if let Some(m) = mail.machine_code() => format!("mail to {}: {}", m.to, m.text()),
            Mail::SignIn { to, token, code, minutes } => {
                format!("mail to {to}: open {}/sign-in#token={token} or type {code}, {minutes} minutes\n", self.url)
            }
            Mail::Confirm { to, action, about, code, minutes } => {
                let what = match about {
                    Some(About::ApiKey { name, scopes, .. }) => format!("the API key {name:?} with {scopes}"),
                    Some(About::TenantKey { tenant, name, scopes, .. }) => {
                        format!("the API key {name:?} of {tenant} with {scopes}")
                    }
                    Some(About::OwnerKey { owner, name, scopes, .. }) => {
                        format!("the API key {name:?} of {owner} with {scopes}")
                    }
                    Some(About::RotateKey { name, .. }) => format!("a new secret for the API key {name:?}"),
                    Some(About::RenewKey { name, .. }) => format!("a new end for the API key {name:?}"),
                    Some(About::ConnectApp { app, scopes }) => format!("the app {app:?} with {scopes}"),
                    None => action.into(),
                };
                format!("mail to {to}: type {code} to confirm {what}, {minutes} minutes\n")
            }
            Mail::Known { to, .. } => format!("mail to {to}: log in with your passkey\n"),
            Mail::Passkey { to, .. } => format!("mail to {to}: your passkeys changed\n"),
            _ => return false,
        };
        let mut terminal = tokio::io::stdout();
        terminal.write_all(text.as_bytes()).await.is_ok() && terminal.flush().await.is_ok()
    }
}

async fn home() -> Html<&'static str> {
    Html(include_str!("index.html"))
}

async fn secret(who: FirstParty) -> String {
    who.user().map_or_else(|_| "a device".into(), |u| format!("hello {u}"))
}

async fn danger(fresh: FreshLogin<60>) -> String {
    format!("{} proved it a moment ago", fresh.0.user())
}

/// A file below `MINIMAL_JS`, for the page of the TypeScript client (`js/examples/minimal`).
async fn file(root: &Path, path: &str) -> Response {
    let relative = Path::new(path);
    let plain =
        relative.components().all(|c| matches!(c, Component::Normal(n) if !n.to_string_lossy().starts_with('.')));
    let kind = match relative.extension().and_then(|e| e.to_str()) {
        Some("js") => "text/javascript; charset=utf-8",
        Some("html") => "text/html; charset=utf-8",
        Some("wasm") => "application/wasm",
        Some("map" | "json") => "application/json",
        _ => "",
    };
    if !plain || kind.is_empty() {
        return StatusCode::NOT_FOUND.into_response();
    }
    match tokio::fs::read(root.join(relative)).await {
        Ok(bytes) => ([(header::CONTENT_TYPE, kind)], bytes).into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // `MINIMAL_PORT=<port>`: another port than 3000, for tests that run at the same time.
    let port: u16 = match std::env::var("MINIMAL_PORT") {
        Ok(port) => port.parse()?,
        Err(_) => 3000,
    };
    let url = format!("http://localhost:{port}");
    // Both clients send the composite recovery key verifier, so the example refuses one of Ed25519 only.
    let mut config =
        Config::new("minimal/v1", &url, "localhost", "Minimal", &[&url])?.with_ed25519_verifier_until(UnixTime(1));
    // `MINIMAL_LINKS=1`: people can sign in with a mail, at `/sign-in`. The mails are in the terminal.
    let links = std::env::var_os("MINIMAL_LINKS").is_some();
    if links {
        config.policy.signup.push(SignupMode::App);
        config =
            config.with_email_links(EmailLinks { new_accounts: true, delete_account: true, ..EmailLinks::default() });
    }
    // `MINIMAL_PROVIDERS=<port>`: people can sign in with two fake providers, at `/providers`. They run in this process,
    // on that port of 127.0.0.1, which is another site than `localhost` for a browser.
    let mut external = Vec::new();
    let mut providers = ProviderHttp::new();
    if let Ok(port) = std::env::var("MINIMAL_PROVIDERS") {
        external = fake::serve(port.parse()?).await?;
        let on = ProviderSignIn { new_accounts: true, delete_account: true, ..ProviderSignIn::default() };
        for provider in &external {
            config = config.with_provider_sign_in(&provider.issuer, on);
            providers = providers.with_secret(&provider.issuer, fake::CLIENT_SECRET);
        }
    }
    let store = SqliteStore::create(Path::new("minimal.db"), &Prefix::default(), 4, &[])?;
    let mut master = [0; 32];
    getrandom::fill(&mut master).map_err(|e| e.to_string())?;
    let auth = Auth::new(config, &master, store)?.with_hooks(Terminal { url, providers });
    let auth = if links { auth.with_email_identity().with_account_deletion() } else { auth };
    let with_providers = !external.is_empty();
    let auth = if with_providers { auth.with_external(external, "/providers").with_account_deletion() } else { auth };
    // `MINIMAL_E2EE=1`: end-to-end encryption, for the page of the TypeScript client.
    let auth = Arc::new(if std::env::var_os("MINIMAL_E2EE").is_some() { auth.with_e2ee() } else { auth });
    auth.check_tables().await?;
    let worker = Arc::clone(&auth);
    tokio::spawn(async move {
        loop {
            auth_chad::axum::work(worker.as_ref()).await.ok();
            tokio::time::sleep(std::time::Duration::from_secs(1)).await;
        }
    });
    let mut app =
        axum::Router::new().route("/", get(home)).route("/secret", get(secret)).route("/danger", post(danger));
    if links {
        app = app.route("/sign-in", get(async || Html(include_str!("sign-in.html"))));
    }
    if with_providers {
        app = app.route("/providers", get(async || Html(include_str!("providers.html"))));
    }
    // `MINIMAL_JS=../js`: the TypeScript client and its example page, at `/js/examples/minimal/index.html`.
    if let Some(dir) = std::env::var_os("MINIMAL_JS") {
        let root = Arc::new(PathBuf::from(dir));
        app = app
            .route("/js/{*path}", get(move |UrlPath(path): UrlPath<String>| async move { file(&root, &path).await }));
    }
    let app = auth.layer(app).merge(auth.router()).merge(auth.oauth_router());
    axum::serve(tokio::net::TcpListener::bind(("127.0.0.1", port)).await?, app).await?;
    Ok(())
}
