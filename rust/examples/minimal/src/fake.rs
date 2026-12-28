//! Two fake providers for a test on this computer. `form` answers with a form post and sends the name once, as Apple does.
//! `redirect` answers with a redirect, as Google does. Anybody can log in there as anybody.

use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::sync::{Arc, Mutex, PoisonError};

use auth_chad::axum::External;
use auth_chad::core::crypto::sha256;
use auth_chad::core::encoding::b64;
use auth_chad::keys::SigningKey;
use auth_chad_jose::{Header, KeySet, sign};
use axum::extract::{Form, Path, Query, State};
use axum::http::StatusCode;
use axum::response::{Html, IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};
use tokio::io::AsyncWriteExt as _;

pub const CLIENT_SECRET: &str = "not a secret";
const CLIENT_ID: &str = "minimal";
/// The client of the page that gets its ID token in the address (`js/examples/minimal/redirect.html`).
const PAGE_CLIENT_ID: &str = "minimal-page";
/// The last part of the issuer, and the ID of the provider.
const KINDS: [&str; 2] = ["form", "redirect"];

type Fields = BTreeMap<String, String>;

struct Fake {
    url: String,
    key: SigningKey,
    /// The requests that wait, by code.
    codes: Mutex<BTreeMap<String, Fields>>,
    known: Mutex<HashSet<String>>,
}

impl Fake {
    fn id_token(&self, kind: &str, client: &str, asked: &Fields) -> Option<String> {
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let who = asked.get("who").map_or("", String::as_str);
        let claims = json!({
            "iss": format!("{}/{kind}", self.url), "sub": format!("id-of-{who}"), "aud": client, "iat": now,
            "exp": now + 300, "nonce": asked.get("nonce"), "email": format!("{who}@example.com"), "email_verified": true,
        });
        sign(&self.key, &Header::new(&self.key, "JWT").with_kid("fake"), &claims).ok()
    }
}

fn random() -> String {
    let mut bytes = [0; 24];
    getrandom::fill(&mut bytes).map_or_else(|_| String::new(), |()| b64(&bytes))
}

/// Starts them, and answers their configuration.
pub async fn serve(port: u16) -> Result<Vec<External>, Box<dyn std::error::Error>> {
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
    let url = format!("http://127.0.0.1:{port}");
    let mut seed = [0; 32];
    getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
    let key = SigningKey::es256(&seed)?;
    let fake = Fake { url: url.clone(), key, codes: Mutex::default(), known: Mutex::default() };
    let routes = Router::new()
        .route("/{kind}/authorize", get(authorize))
        .route("/{kind}/login", post(login))
        .route("/{kind}/token", post(token))
        .route("/{kind}/revoke", post(revoke))
        .route("/{kind}/keys", get(keys))
        .with_state(Arc::new(fake));
    tokio::spawn(async move { axum::serve(listener, routes).await });
    let external = |kind: &str| External {
        id: kind.into(),
        issuer: format!("{url}/{kind}"),
        client_id: CLIENT_ID.into(),
        authorization_endpoint: format!("{url}/{kind}/authorize"),
        token_endpoint: format!("{url}/{kind}/token"),
        jwks_uri: format!("{url}/{kind}/keys"),
        revocation_endpoint: Some(format!("{url}/{kind}/revoke")),
        sends_iss: kind == "redirect",
        form_post: kind == "form",
        scope: "openid email name".into(),
        native_client_ids: if kind == "redirect" { vec![PAGE_CLIENT_ID.into()] } else { Vec::new() },
        ..External::default()
    };
    Ok(KINDS.map(external).into())
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;")
}

fn hidden(fields: &[(&str, &str)]) -> String {
    fields.iter().fold(String::new(), |mut out, (name, value)| {
        let _ = write!(out, r#"<input type="hidden" name="{}" value="{}">"#, escape(name), escape(value));
        out
    })
}

async fn authorize(Path(kind): Path<String>, Query(asked): Query<Fields>) -> Html<String> {
    let fields: Vec<(&str, &str)> = asked.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    Html(format!(
        r#"<!doctype html><title>Fake provider</title><p id="kind">Fake provider {}</p>
        <form id="login" method="post" action="login">{}<label>Your name there <input id="who" name="who" required></label>
        <button>Continue</button></form>"#,
        escape(&kind),
        hidden(&fields)
    ))
}

async fn login(State(fake): State<Arc<Fake>>, Path(kind): Path<String>, Form(asked): Form<Fields>) -> Response {
    let field = |name: &str| asked.get(name).map_or("", String::as_str);
    let (to, state, who) = (field("redirect_uri").to_owned(), field("state").to_owned(), field("who").to_owned());
    // A real provider compares the whole address with the registered one.
    let to_page = field("response_type") == "id_token" && field("response_mode") == "fragment";
    let client = if to_page { PAGE_CLIENT_ID } else { CLIENT_ID };
    if !to.starts_with("http://localhost:") || field("client_id") != client {
        return StatusCode::BAD_REQUEST.into_response();
    }
    if to_page {
        return match fake.id_token(&kind, client, &asked) {
            Some(token) => Redirect::to(&format!("{to}#state={state}&id_token={token}")).into_response(),
            None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
        };
    }
    let form_post = field("response_mode") == "form_post";
    let code = random();
    fake.codes.lock().unwrap_or_else(PoisonError::into_inner).insert(code.clone(), asked);
    if !form_post {
        let iss = format!("{}/{kind}", fake.url).replace(':', "%3A").replace('/', "%2F");
        return Redirect::to(&format!("{to}?code={code}&state={state}&iss={iss}")).into_response();
    }
    let mut fields = vec![("code", code.as_str()), ("state", state.as_str())];
    let user = json!({ "name": { "firstName": who, "lastName": "Doe" } }).to_string();
    if fake.known.lock().unwrap_or_else(PoisonError::into_inner).insert(who) {
        fields.push(("user", &user));
    }
    Html(format!(
        r#"<!doctype html><form method="post" action="{}">{}</form><script>document.forms[0].submit()</script>"#,
        escape(&to),
        hidden(&fields)
    ))
    .into_response()
}

async fn token(State(fake): State<Arc<Fake>>, Path(kind): Path<String>, Form(form): Form<Fields>) -> Response {
    let field = |name: &str| form.get(name).map_or("", String::as_str);
    let asked = fake.codes.lock().unwrap_or_else(PoisonError::into_inner).remove(field("code"));
    let right = |asked: &Fields| {
        let same = |name: &str| asked.get(name).is_some_and(|v| v == field(name));
        let challenge = b64(&sha256(field("code_verifier").as_bytes()));
        same("client_id") && same("redirect_uri") && asked.get("code_challenge") == Some(&challenge)
    };
    let Some(asked) = asked.filter(right).filter(|_| field("client_secret") == CLIENT_SECRET) else {
        return (StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid_grant" }))).into_response();
    };
    match fake.id_token(&kind, CLIENT_ID, &asked) {
        Some(id_token) => Json(json!({ "id_token": id_token, "refresh_token": random() })).into_response(),
        None => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

async fn revoke(Path(kind): Path<String>, Form(form): Form<Fields>) -> StatusCode {
    let field = |name: &str| form.get(name).map_or("", String::as_str);
    if field("client_secret") != CLIENT_SECRET || field("token").is_empty() {
        return StatusCode::BAD_REQUEST;
    }
    let mut terminal = tokio::io::stdout();
    terminal.write_all(format!("provider {kind}: a token was revoked\n").as_bytes()).await.ok();
    terminal.flush().await.ok();
    StatusCode::OK
}

async fn keys(State(fake): State<Arc<Fake>>) -> Json<Value> {
    let keys = KeySet { keys: vec![fake.key.public().jwk().named("fake")] };
    Json(serde_json::to_value(keys).unwrap_or_default())
}
