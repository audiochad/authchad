use std::sync::Arc;

use auth_chad::axum::{Auth, FirstParty, FreshLogin};
use auth_chad::core::encoding::unb64_array;
use auth_chad::postgres::tokio_postgres::{self, Client, NoTls};
use auth_chad::postgres::{PostgresStore, migrate, sql};
use auth_chad::{Config, Prefix};
use axum::response::Html;
use axum::routing::{get, post};

const SITE: &str = "http://localhost:3000";
const RP_ID: &str = "localhost";
const NAMESPACE: &str = "@@NAME@@/v1";
const SCHEMA: &str = "public";

async fn home() -> Html<&'static str> {
    Html(include_str!("index.html"))
}

async fn me(who: FirstParty) -> String {
    who.user().map_or_else(|_| "a device".into(), |u| format!("hello {u}"))
}

async fn danger(fresh: FreshLogin<60>) -> String {
    format!("{} used a passkey a moment ago", fresh.0.user())
}

fn master() -> Result<[u8; 32], String> {
    let text = std::env::var("AUTH_CHAD_MASTER").unwrap_or_default();
    unb64_array(text.trim()).map_err(|_| "AUTH_CHAD_MASTER must be 32 random bytes, base64url without padding".into())
}

/// Without TLS: use a TLS connector when the database is on another host.
async fn connect(url: &str) -> Result<Client, tokio_postgres::Error> {
    let (client, connection) = tokio_postgres::connect(url, NoTls).await?;
    tokio::spawn(connection);
    Ok(client)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let prefix = Prefix::default();
    let url = std::env::var("DATABASE_URL").map_err(|_| "set DATABASE_URL")?;
    if std::env::args().nth(1).as_deref() == Some("migrate") {
        migrate(&mut connect(&url).await?, &sql(SCHEMA, &prefix)?, &[]).await?;
        return Ok(());
    }
    let config = Config::new(NAMESPACE, SITE, RP_ID, "@@NAME@@", &[SITE])?;
    let mut clients = Vec::new();
    for _ in 0..4 {
        clients.push(connect(&url).await?);
    }
    let store = PostgresStore::new(clients, SCHEMA, &prefix).await?;
    let auth = Arc::new(Auth::new(config, &master()?, store)?);
    auth.check_tables().await?;
    let worker = Arc::clone(&auth);
    tokio::spawn(async move {
        loop {
            auth_chad::axum::work(worker.as_ref()).await.ok();
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        }
    });
    let app = axum::Router::new().route("/", get(home)).route("/me", get(me)).route("/danger", post(danger));
    let app = auth.layer(app).merge(auth.router());
    axum::serve(tokio::net::TcpListener::bind("127.0.0.1:3000").await?, app).await?;
    Ok(())
}
