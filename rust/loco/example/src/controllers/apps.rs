//! An endpoint for connected apps, for example an MCP client. A cookie never works here.

use auth_chad::Code;
use auth_chad::axum::{ConnectedApp, Refused};
use auth_chad::core::Subject;
use axum::routing::post;
use loco_rs::controller::Routes;

async fn mcp(ConnectedApp(app): ConnectedApp) -> Result<String, Refused> {
    if !app.has_scope("notes:read") {
        return Err(Refused(Code::Forbidden));
    }
    // `app.user()` is for the clients of this application, and refuses a connected app.
    let Subject::User(user) = app.subject() else { return Err(Refused(Code::Forbidden)) };
    Ok(format!("notes of {user}"))
}

pub fn routes() -> Routes {
    Routes::new().add("/mcp", post(mcp))
}
