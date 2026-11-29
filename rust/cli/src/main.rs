mod docs;
mod members;
mod new;

use std::io::Write as _;
use std::process::ExitCode;

use auth_chad_core::Prefix;
use auth_chad_core::schema::Feature;
use auth_chad_doctor as doctor;

const USAGE: &str = "usage:
  auth-chad new <dir> [--postgres]
  auth-chad schema sqlite [--prefix auth_] [--with tenants,places]
  auth-chad schema postgres [--prefix auth_] [--schema public] [--with tenants,places]
  auth-chad feature sqlite|postgres tenants|places [--prefix auth_] [--schema public]
  auth-chad memberships sqlite|postgres [--prefix auth_] [--schema public] role:text=member seat:int? …
  auth-chad after-restore sqlite|postgres [--prefix auth_] [--schema public]
  auth-chad doctor https://app.example.com [--api https://api.example.com] [--json]
  auth-chad docs [page | --open]";

fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let at = args.iter().position(|a| a == name)?;
    args.get(at + 1).map(String::as_str)
}

fn sql(dialect: &str, rest: &[String]) -> Result<auth_chad_core::sql::Sql, String> {
    let prefix = Prefix::new(option(rest, "--prefix").unwrap_or("auth_")).map_err(|e| e.to_string())?;
    match dialect {
        "sqlite" => Ok(auth_chad_sqlite::sql(&prefix)),
        "postgres" => {
            let schema = option(rest, "--schema").unwrap_or("public");
            auth_chad_postgres::sql(schema, &prefix).map_err(|e| e.to_string())
        }
        _ => Err(USAGE.into()),
    }
}

fn features(list: &str) -> Result<Vec<Feature>, String> {
    list.split(',')
        .filter(|n| !n.is_empty())
        .map(|n| Feature::parse(n).ok_or_else(|| format!("no feature {n}")))
        .collect()
}

/// The words after the command that are not options.
fn plain(args: &[String]) -> Vec<&str> {
    let mut out = Vec::new();
    let mut skip = false;
    for a in args.iter().skip(2) {
        if skip {
            skip = false;
        } else if a.starts_with("--") {
            skip = true;
        } else {
            out.push(a.as_str());
        }
    }
    out
}

fn run(args: &[String]) -> Result<(String, bool), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["schema", dialect, ..] => {
            Ok((sql(dialect, args)?.create(&features(option(args, "--with").unwrap_or(""))?), true))
        }
        ["feature", dialect, name, ..] => {
            let feature = Feature::parse(name).ok_or_else(|| format!("no feature {name}"))?;
            Ok((sql(dialect, args)?.add_feature(feature), true))
        }
        ["memberships", dialect, ..] => Ok((members::scaffold(&sql(dialect, args)?, &plain(args))?, true)),
        ["after-restore", dialect, ..] => Ok((sql(dialect, args)?.after_restore(), true)),
        ["doctor", site, ..] => {
            let site = site.trim_end_matches('/');
            let api = option(args, "--api").unwrap_or(site).trim_end_matches('/');
            let checks = doctor::run(site, api);
            let ok = checks.iter().all(|c| c.ok);
            let json = args.iter().any(|a| a == "--json");
            Ok((if json { doctor::json(&checks) } else { doctor::text(&checks) }, ok))
        }
        ["new", ..] => {
            let mut dirs = words.iter().skip(1).filter(|w| !w.starts_with("--"));
            let (Some(dir), None) = (dirs.next(), dirs.next()) else { return Err(USAGE.into()) };
            let postgres = words.contains(&"--postgres");
            Ok((new::write(std::path::Path::new(dir), postgres)?, true))
        }
        ["docs"] => Ok((docs::list(), true)),
        ["docs", "--open"] => Ok((docs::open()?, true)),
        ["docs", name] => Ok((docs::page(name)?, true)),
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok((text, ok)) => {
            writeln!(std::io::stdout(), "{}", text.trim_end()).ok();
            if ok { ExitCode::SUCCESS } else { ExitCode::FAILURE }
        }
        Err(message) => {
            writeln!(std::io::stderr(), "{message}").ok();
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(text: &str) -> Vec<String> {
        text.split(' ').map(Into::into).collect()
    }

    #[test]
    fn schemas() {
        let sqlite = run(&args("schema sqlite --prefix my_")).unwrap().0;
        assert!(sqlite.contains("CREATE TABLE \"my_users\"") && sqlite.contains("STRICT"));
        let pg = run(&args("schema postgres --schema app")).unwrap().0;
        assert!(pg.contains("CREATE TABLE \"app\".\"auth_users\"") && !pg.contains("auth_tenants"));
        let all = run(&args("schema sqlite --with tenants,places")).unwrap().0;
        assert!(all.contains("CREATE TABLE \"auth_memberships\"") && all.contains("CREATE TABLE \"auth_places\""));
        let one = run(&args("feature postgres places --schema app")).unwrap().0;
        assert!(one.contains("\"app\".\"auth_places\"") && !one.contains("auth_users"));
        assert!(run(&args("schema sqlite --with roles")).is_err() && run(&args("feature sqlite roles")).is_err());
        for bad in ["", "schema", "schema mysql", "schema sqlite --prefix X", "schema postgres --schema A"] {
            assert!(run(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn membership_columns() {
        let out = run(&args("memberships sqlite --prefix my_ role:text=member seat:int? level:int=0")).unwrap().0;
        assert!(out.contains("ALTER TABLE \"my_memberships\" ADD COLUMN \"role\" TEXT NOT NULL DEFAULT 'member';"));
        assert!(out.contains("ADD COLUMN \"seat\" INTEGER;") && out.contains("\"level\" INTEGER NOT NULL DEFAULT 0;"));
        assert!(out.contains("role: String,") && out.contains("seat: Option<u32>,") && out.contains("level: u32,"));
        let pg = run(&args("memberships postgres --schema app role:text=x")).unwrap().0;
        assert!(pg.contains("ALTER TABLE \"app\".\"auth_memberships\""));
        for bad in [
            "memberships sqlite",
            "memberships sqlite role",
            "memberships sqlite role:text",
            "memberships sqlite state:text=a",
            "memberships sqlite Role:text=a",
            "memberships sqlite role:text=it's",
            "memberships sqlite n:int=one",
            "memberships sqlite n:float=1",
            "memberships sqlite n:int=-1",
        ] {
            assert!(run(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn after_a_restore_every_session_ends() {
        let out = run(&args("after-restore sqlite")).unwrap().0;
        for table in ["tokens", "sessions", "codes", "api_keys"] {
            assert!(out.contains(&format!("DELETE FROM \"auth_{table}\";")), "{table}");
        }
        assert!(!out.contains("users") && !out.contains("passkeys"));
    }
}
