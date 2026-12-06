//! Operator tasks: `cargo loco task auth_chad:<name> key:value …`. Each one touches only authchad's rows, in the root
//! tenant; `auth_chad:after_restore` touches every tenant, and `auth_chad:suites` reads every tenant. Register them
//! with [`register`].

use std::fmt::Write as _;
use std::io::Write as _;
use std::marker::PhantomData;

use async_trait::async_trait;
use auth_chad_account::{Access, leftovers, set_access};
use auth_chad_axum::Service;
use auth_chad_core::email::{self, Address};
use auth_chad_core::row::Field;
use auth_chad_core::rows::User;
use auth_chad_core::store::Query;
use auth_chad_core::{Reader, Row, Store, Stored, Tenant, UserId};
use loco_rs::app::AppContext;
use loco_rs::task::{Task, TaskInfo, Tasks, Vars};
use loco_rs::{Error, Result};

use crate::{Settings, get, message};

/// The kind of the outbox entry of `auth_chad:invite mail:true`. `Hooks::send` gets it as
/// `Mail::App { kind: "invite", to, data }`, with the invite token in `data`.
pub const INVITE_MAIL: &str = "invite";

const PAGE: u32 = 500;

fn flag(vars: &Vars, name: &str) -> Result<bool> {
    match vars.cli.get(name).map(String::as_str) {
        None | Some("false") => Ok(false),
        Some("true") => Ok(true),
        Some(_) => Err(message(format!("{name} is true or false"))),
    }
}

fn address(vars: &Vars) -> Result<Address> {
    email::parse(vars.cli_arg("email")?).ok_or_else(|| message("email: not an address"))
}

/// The page of the invite link: the first origin, then `signup_page`.
pub fn invite_link(settings: &Settings, token: &str) -> String {
    let origin = settings.origins.first().map_or("", String::as_str).trim_end_matches('/');
    format!("{origin}{}?invite={token}", settings.signup_page)
}

/// `auth_chad:invite email:<address> [mail:true]`: an invite for one account with that address as its identifier. It
/// answers the link, or with `mail:true` queues it for `Hooks::send` (kind [`INVITE_MAIL`]), which the task
/// `auth_work` runs.
pub async fn invite<A: Service>(ctx: &AppContext, vars: &Vars) -> Result<String> {
    let to = address(vars)?;
    let mail = flag(vars, "mail")?;
    let settings = Settings::load(ctx)?;
    let auth = get::<A>(ctx)?;
    let p = auth.auth();
    let ctx = p.ctx(Tenant::ROOT, None);
    let mut draws = p.draws();
    let made = auth_chad_signup::create_invite(&ctx, &mut draws, None, Some(&to.key), "");
    let days = ctx.config.limits.invite / 86_400;
    let mut writes = made.writes;
    if mail {
        writes.push(auth_chad_recovery::queue(&ctx, &mut draws, INVITE_MAIL, &to.display, made.out.token));
        p.store.commit(writes).await.map_err(message)?;
        return Ok(format!("queued an invite to {} for {days} days: auth_work sends it", to.display));
    }
    p.store.commit(writes).await.map_err(message)?;
    Ok(format!("invite for {}, {days} days, one account:\n{}", to.display, invite_link(&settings, &made.out.token)))
}

async fn every_user(reader: &impl Reader) -> Result<Vec<Stored<User>>> {
    let mut all = Vec::new();
    for disabled in [false, true] {
        let mut after = None;
        loop {
            let query = Query {
                table: User::TABLE,
                column: "disabled",
                value: disabled.store(),
                descending: false,
                after,
                limit: PAGE,
            };
            let page = reader.find::<User>(query).await.map_err(message)?;
            after = page.last().map(|u| u.row.id.store());
            let full = page.len() == PAGE as usize;
            all.extend(page);
            if !full {
                break;
            }
        }
    }
    all.sort_by_key(|u| u.row.created);
    Ok(all)
}

/// One line for each account: ID, identifier, creation time (Unix seconds), and `disabled`.
pub fn user_lines(users: &[Stored<User>]) -> String {
    let mut out = String::new();
    for u in users {
        let state = if u.row.disabled { "disabled" } else { "active" };
        let identifier = u.row.identifier.as_deref().unwrap_or("-");
        writeln!(out, "{}  {identifier}  {}  {state}", u.row.id, u.row.created.0).ok();
    }
    out
}

/// `auth_chad:users`: every account, without credentials.
pub async fn users<A: Service>(ctx: &AppContext, _: &Vars) -> Result<String> {
    let auth = get::<A>(ctx)?;
    let found = every_user(auth.auth().store).await?;
    Ok(if found.is_empty() { "no accounts".into() } else { user_lines(&found) })
}

async fn find_user(reader: &impl Reader, to: &Address) -> Result<UserId> {
    let found = reader.find_by::<User>("identifier", to.key.clone().store()).await.map_err(message)?;
    found.first().map(|u| u.row.id).ok_or_else(|| message(format!("no account has the identifier {}", to.display)))
}

/// What a disable or an enable does, or did.
pub fn access_text(to: &Address, disable: bool, dry_run: bool, access: &Access) -> String {
    let verb = if disable { "disable" } else { "enable" };
    if !access.changed {
        return format!("{} is already {verb}d", to.display);
    }
    let mut out = format!("{}{verb} {}", if dry_run { "would " } else { "" }, to.display);
    if disable {
        let machines = if access.revoke_machines { access.machines.len() } else { 0 };
        let (devices, invites) = (access.devices.len(), access.invites);
        write!(out, ": end every session, revoke {devices} devices and {machines} machines, delete {invites} invites")
            .ok();
    }
    out
}

/// `auth_chad:disable email:<address> [dry_run:true] [machines:true]` and `auth_chad:enable email:<address>`.
pub async fn access<A: Service>(ctx: &AppContext, vars: &Vars, disable: bool) -> Result<String> {
    let to = address(vars)?;
    let (dry_run, machines) = (flag(vars, "dry_run")?, flag(vars, "machines")?);
    let auth = get::<A>(ctx)?;
    let p = auth.auth();
    let user = find_user(p.store, &to).await?;
    let ctx = p.ctx(Tenant::ROOT, None);
    let mut draws = p.draws();
    let made = set_access(&ctx, p.store, &mut draws, user, disable, machines).await.map_err(message)?;
    let text = access_text(&to, disable, dry_run, &made.out);
    if dry_run || made.writes.is_empty() {
        return Ok(text);
    }
    p.store.commit(made.writes).await.map_err(message)?;
    let late = leftovers(&ctx, p.store, &mut draws, user, machines).await.map_err(message)?;
    if !late.writes.is_empty() {
        p.store.commit(late.writes).await.map_err(message)?;
    }
    Ok(text)
}

/// `auth_chad:doctor [site:<url>] [api:<url>]`: the checks of `auth-chad doctor`. The site is the first origin, and the
/// API the issuer, unless given. Fails when a check fails.
pub fn doctor(ctx: &AppContext, vars: &Vars) -> Result<(String, bool)> {
    let settings = Settings::load(ctx)?;
    let first = settings.origins.first().map(String::as_str);
    let site = vars.cli.get("site").map(String::as_str).or(first).ok_or_else(|| message("site: an address"))?;
    let api = vars.cli.get("api").map_or(settings.issuer.as_str(), String::as_str);
    let checks = auth_chad_doctor::run(site.trim_end_matches('/'), api.trim_end_matches('/'));
    Ok((auth_chad_doctor::text(&checks), auth_chad_doctor::passed(&checks)))
}

/// What an after-restore does, or did: the rows of each table.
pub fn restore_text(rows: &[(&str, u64)], dry_run: bool) -> String {
    let mut out = String::from(if dry_run { "would delete" } else { "deleted" });
    for (i, (table, n)) in rows.iter().enumerate() {
        write!(out, "{} {n} {table}", if i == 0 { ":" } else { "," }).ok();
    }
    out
}

/// `auth_chad:after_restore [dry_run:true]`: the SQL of `auth-chad after-restore`, on the application's database. It
/// ends every session, token, code and API key of every tenant, for a database that was restored from a copy. Users
/// log in again. It does not need the master key.
pub async fn after_restore(ctx: &AppContext, vars: &Vars) -> Result<String> {
    let dry_run = flag(vars, "dry_run")?;
    let prefix = Settings::load(ctx)?.prefix()?;
    let sql = auth_chad_sea_orm::sql(ctx.db.get_database_backend(), &prefix).map_err(message)?;
    auth_chad_sea_orm::check(&ctx.db, &sql).await.map_err(message)?;
    let rows = auth_chad_sea_orm::after_restore(&ctx.db, &sql, dry_run).await.map_err(message)?;
    Ok(restore_text(&rows, dry_run))
}

/// One line for each count: its name, a tab, the number.
pub fn suites_text(counts: &[(&str, u64)]) -> String {
    let mut out = String::new();
    for (name, n) in counts {
        writeln!(out, "{name}\t{n}").ok();
    }
    out
}

/// `auth_chad:suites`: the counts of `auth-chad suites`, on the application's database. Device envelopes and device
/// requests of the suite `x25519`, and recovery keys without an ML-DSA-65 verifier, in every tenant. Counts only, no
/// rows. It does not need the master key.
pub async fn suites(ctx: &AppContext, _: &Vars) -> Result<String> {
    let prefix = Settings::load(ctx)?.prefix()?;
    let sql = auth_chad_sea_orm::sql(ctx.db.get_database_backend(), &prefix).map_err(message)?;
    auth_chad_sea_orm::check(&ctx.db, &sql).await.map_err(message)?;
    let counts = auth_chad_sea_orm::classical(&ctx.db, &sql).await.map_err(message)?;
    Ok(suites_text(&counts))
}

fn print(text: &str) {
    writeln!(std::io::stdout(), "{}", text.trim_end()).ok();
}

#[derive(Clone, Copy)]
enum Kind {
    Invite,
    Users,
    Disable,
    Enable,
    Doctor,
    AfterRestore,
    Suites,
}

/// One operator task. [`register`] adds all of them.
pub struct Operator<A> {
    kind: Kind,
    marker: PhantomData<fn() -> A>,
}

#[async_trait]
impl<A: Service> Task for Operator<A> {
    fn task(&self) -> TaskInfo {
        let (name, detail) = match self.kind {
            Kind::Invite => ("invite", "An invite for email:<address>; mail:true queues it for the mailer"),
            Kind::Users => ("users", "Every account: ID, identifier, created, state"),
            Kind::Disable => ("disable", "Disables email:<address>: ends sessions, revokes devices; dry_run:true"),
            Kind::Enable => ("enable", "Enables email:<address> again"),
            Kind::Doctor => ("doctor", "Checks the deployment at site:<url> (default: the first origin)"),
            Kind::AfterRestore => {
                ("after_restore", "After a database restore: ends every session and key; dry_run:true")
            }
            Kind::Suites => ("suites", "Counts the rows without post-quantum protection yet; no rows"),
        };
        TaskInfo { name: format!("auth_chad:{name}"), detail: detail.into() }
    }

    async fn run(&self, ctx: &AppContext, vars: &Vars) -> Result<()> {
        let text = match self.kind {
            Kind::Invite => invite::<A>(ctx, vars).await?,
            Kind::Users => users::<A>(ctx, vars).await?,
            Kind::Disable => access::<A>(ctx, vars, true).await?,
            Kind::Enable => access::<A>(ctx, vars, false).await?,
            Kind::AfterRestore => after_restore(ctx, vars).await?,
            Kind::Suites => suites(ctx, vars).await?,
            Kind::Doctor => {
                let (text, ok) = doctor(ctx, vars)?;
                print(&text);
                return if ok { Ok(()) } else { Err(Error::Message("authchad: a check failed".into())) };
            }
        };
        print(&text);
        Ok(())
    }
}

/// Registers `auth_work` and the operator tasks: `auth_chad:invite`, `auth_chad:users`, `auth_chad:disable`,
/// `auth_chad:enable`, `auth_chad:doctor`, `auth_chad:after_restore` and `auth_chad:suites`. For
/// `Hooks::register_tasks`.
pub fn register<A: Service>(tasks: &mut Tasks) {
    tasks.register(crate::Work::<A>::default());
    for kind in [Kind::Invite, Kind::Users, Kind::Disable, Kind::Enable, Kind::Doctor, Kind::AfterRestore, Kind::Suites]
    {
        tasks.register(Operator::<A> { kind, marker: PhantomData });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vars(pairs: &[(&str, &str)]) -> Vars {
        Vars::from_cli_args(pairs.iter().map(|(k, v)| ((*k).into(), (*v).into())).collect())
    }

    #[test]
    fn flags_are_true_or_false() {
        assert!(!flag(&vars(&[]), "mail").unwrap());
        assert!(flag(&vars(&[("mail", "true")]), "mail").unwrap());
        assert!(!flag(&vars(&[("mail", "false")]), "mail").unwrap());
        assert!(flag(&vars(&[("mail", "yes")]), "mail").is_err());
    }

    #[test]
    fn the_address_is_checked() {
        assert_eq!(address(&vars(&[("email", " Jane@Example.org ")])).unwrap().key, "jane@example.org");
        assert!(address(&vars(&[("email", "jane")])).is_err());
        assert!(address(&vars(&[])).is_err());
    }

    #[test]
    fn the_restore_text_names_each_table() {
        let rows = [("tokens", 2), ("sessions", 1)];
        assert_eq!(restore_text(&rows, true), "would delete: 2 tokens, 1 sessions");
        assert_eq!(restore_text(&rows, false), "deleted: 2 tokens, 1 sessions");
    }

    #[test]
    fn the_suites_text_has_a_line_for_each_count() {
        assert_eq!(
            suites_text(&[("envelopes_x25519", 2), ("recovery_keys_ed25519_only", 0)]),
            "envelopes_x25519\t2\nrecovery_keys_ed25519_only\t0\n"
        );
    }

    #[test]
    fn the_link_opens_the_signup_page_of_the_first_origin() {
        let settings: Settings = serde_json::from_value(serde_json::json!({
            "namespace": "app/v1", "issuer": "https://api.example.com", "rp_id": "example.com", "rp_name": "App",
            "origins": ["https://example.com/", "https://other.example.com"]
        }))
        .unwrap();
        assert_eq!(invite_link(&settings, "abc"), "https://example.com/signup?invite=abc");
    }
}
