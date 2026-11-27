use auth_chad::axum::Caller;
use axum::Router;
use axum::extract::{MatchedPath, Request, State};
use axum::middleware::{Next, from_fn_with_state};
use axum::response::Response;
use loco_rs::Result;
use loco_rs::app::AppContext;
use loco_rs::controller::middleware::MiddlewareLayer;
use sea_orm::{ActiveModelTrait, DatabaseConnection, Set};

use crate::accounts::pid;
use crate::models::audit;

/// Records every change: who, what, and the answer. It is inside of auth-chad's layer, so the caller is known.
pub struct Audit {
    pub db: DatabaseConnection,
}

impl MiddlewareLayer for Audit {
    fn name(&self) -> &'static str {
        "audit"
    }

    fn config(&self) -> serde_json::Result<serde_json::Value> {
        Ok(serde_json::Value::Null)
    }

    fn apply(&self, app: Router<AppContext>) -> Result<Router<AppContext>> {
        Ok(app.layer(from_fn_with_state(self.db.clone(), record)))
    }
}

async fn record(State(db): State<DatabaseConnection>, req: Request, next: Next) -> Response {
    if req.method().is_safe() {
        return next.run(req).await;
    }
    let caller = req.extensions().get::<Caller>().and_then(|c| c.who().ok());
    let who = caller.and_then(|w| w.user().ok());
    let viewer = caller.and_then(|w| w.view()).map(|v| v.by);
    let path = req.extensions().get::<MatchedPath>().map_or("-", MatchedPath::as_str);
    let action = format!("{} {path}", req.method());
    let res = next.run(req).await;
    let row = audit::ActiveModel {
        actor: Set(who.map(pid)),
        viewer: Set(viewer.map(pid)),
        action: Set(action),
        status: Set(res.status().as_u16().into()),
        ..Default::default()
    };
    row.insert(&db).await.ok();
    res
}
