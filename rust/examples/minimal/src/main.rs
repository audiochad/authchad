use std::path::Path;
use std::sync::Arc;

use auth_chad_axum::{Auth, FirstParty, FreshLogin};
use auth_chad_core::{Config, Prefix};
use auth_chad_sqlite::SqliteStore;
use axum::response::Html;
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

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let url = "http://localhost:3000";
    let config = Config::new("minimal/v1", url, "localhost", "Minimal", &[url])?;
    let store = SqliteStore::create(Path::new("minimal.db"), &Prefix::default(), 4)?;
    let mut master = [0; 32];
    getrandom::fill(&mut master).map_err(|e| e.to_string())?;
    let auth = Arc::new(Auth::new(config, &master, store)?);
    let app = axum::Router::new()
        .route("/", get(home))
        .route("/secret", get(secret))
        .route("/danger", post(danger))
        .with_state(Arc::clone(&auth))
        .merge(auth.router());
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await?;
    Ok(())
}
