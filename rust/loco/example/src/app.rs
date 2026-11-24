use std::path::Path;

use async_trait::async_trait;
use auth_chad_loco as auth;
use axum::Router;
use loco_rs::Result;
use loco_rs::app::{AppContext, Hooks, Initializer};
use loco_rs::bgworker::Queue;
use loco_rs::boot::{BootResult, StartMode, create_app};
use loco_rs::config::Config;
use loco_rs::controller::AppRoutes;
use loco_rs::controller::middleware::MiddlewareLayer;
use loco_rs::environment::Environment;
use loco_rs::task::Tasks;

use crate::accounts::{self, AppAuth};
use crate::controllers;
use crate::middleware::Audit;
use crate::migration::Migrator;

pub struct App;

#[async_trait]
impl Hooks for App {
    fn app_name() -> &'static str {
        env!("CARGO_CRATE_NAME")
    }

    async fn boot(mode: StartMode, environment: &Environment, config: Config) -> Result<BootResult> {
        create_app::<Self, Migrator>(mode, environment, config).await
    }

    async fn after_context(ctx: AppContext) -> Result<AppContext> {
        auth::install(&ctx, accounts::build(&ctx)?);
        Ok(ctx)
    }

    async fn initializers(_: &AppContext) -> Result<Vec<Box<dyn Initializer>>> {
        Ok(vec![Box::new(auth::Tables::<AppAuth>::default())])
    }

    async fn before_routes(ctx: &AppContext) -> Result<Router<AppContext>> {
        auth::routes::<AppAuth>(ctx)
    }

    fn middlewares(ctx: &AppContext) -> Vec<Box<dyn MiddlewareLayer>> {
        let mut stack = auth::middlewares::<AppAuth>(ctx);
        stack.insert(0, Box::new(Audit { db: ctx.db.clone() }));
        stack
    }

    fn routes(_: &AppContext) -> AppRoutes {
        AppRoutes::with_default_routes()
            .add_route(controllers::home::routes())
            .add_route(controllers::notes::routes())
            .add_route(controllers::orgs::routes())
            .add_route(controllers::apps::routes())
            .add_route(controllers::legacy::routes())
    }

    async fn connect_workers(_: &AppContext, _: &Queue) -> Result<()> {
        Ok(())
    }

    fn register_tasks(tasks: &mut Tasks) {
        tasks.register(auth::Prune::<AppAuth>::default());
        tasks.register(auth::SendMail::<AppAuth>::default());
    }

    async fn truncate(_: &AppContext) -> Result<()> {
        Ok(())
    }

    async fn seed(_: &AppContext, _: &Path) -> Result<()> {
        Ok(())
    }
}
