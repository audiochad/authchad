use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use auth_chad::axum::{Auth, FirstParty, FreshLogin};
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Config, Prefix, UnixTime};
use axum::extract::Path as UrlPath;
use axum::http::{StatusCode, header};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{get, post};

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
    let config =
        Config::new("minimal/v1", &url, "localhost", "Minimal", &[&url])?.with_ed25519_verifier_until(UnixTime(1));
    let store = SqliteStore::create(Path::new("minimal.db"), &Prefix::default(), 4, &[])?;
    let mut master = [0; 32];
    getrandom::fill(&mut master).map_err(|e| e.to_string())?;
    let auth = Auth::new(config, &master, store)?;
    // `MINIMAL_E2EE=1`: end-to-end encryption, for the page of the TypeScript client.
    let auth = Arc::new(if std::env::var_os("MINIMAL_E2EE").is_some() { auth.with_e2ee() } else { auth });
    auth.check_tables().await?;
    let worker = Arc::clone(&auth);
    tokio::spawn(async move {
        loop {
            auth_chad::axum::work(worker.as_ref()).await.ok();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
    let mut app =
        axum::Router::new().route("/", get(home)).route("/secret", get(secret)).route("/danger", post(danger));
    // `MINIMAL_JS=../js`: the TypeScript client and its example page, at `/js/examples/minimal/index.html`.
    if let Some(dir) = std::env::var_os("MINIMAL_JS") {
        let root = Arc::new(PathBuf::from(dir));
        app = app
            .route("/js/{*path}", get(move |UrlPath(path): UrlPath<String>| async move { file(&root, &path).await }));
    }
    let app = auth.layer(app).merge(auth.router());
    axum::serve(tokio::net::TcpListener::bind(("127.0.0.1", port)).await?, app).await?;
    Ok(())
}
