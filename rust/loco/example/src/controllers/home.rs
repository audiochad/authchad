use auth_chad::axum::{FirstParty, FreshLogin};
use axum::response::Html;
use axum::routing::{get, post};
use loco_rs::controller::Routes;

use crate::extractors::CurrentUser;

async fn page() -> Html<&'static str> {
    Html(include_str!("../index.html"))
}

/// For users and for visitors.
async fn greeting(who: Option<FirstParty>) -> &'static str {
    if who.is_some() { "welcome back" } else { "hello, visitor" }
}

async fn secret(CurrentUser(user): CurrentUser) -> String {
    format!("hello {}", user.name)
}

/// Needs a passkey that was used in the last minute.
async fn danger(fresh: FreshLogin<60>) -> String {
    format!("{} proved it a moment ago", fresh.0.user())
}

pub fn routes() -> Routes {
    Routes::new()
        .add("/", get(page))
        .add("/signup", get(page))
        .add("/greeting", get(greeting))
        .add("/secret", get(secret))
        .add("/danger", post(danger))
}
