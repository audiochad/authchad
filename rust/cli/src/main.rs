mod docs;
mod members;
mod new;

use std::fmt::Write as _;
use std::io::Write as _;
use std::process::ExitCode;

use auth_chad_core::Prefix;
use auth_chad_core::schema::{Feature, VERSION};
use auth_chad_doctor as doctor;

const USAGE: &str = "usage:
  auth-chad new <dir> [--postgres]
  auth-chad schema sqlite [--prefix auth_] [--with tenants,places]
  auth-chad schema postgres [--prefix auth_] [--schema public] [--with tenants,places]
  auth-chad schema sqlite|postgres --from <version> [--prefix auth_] [--schema public]
  auth-chad feature sqlite|postgres tenants|places [--prefix auth_] [--schema public]
  auth-chad feature sqlite|postgres <feature> --from <level> [--prefix auth_] [--schema public]
  auth-chad memberships sqlite|postgres [--prefix auth_] [--schema public] role:text=member seat:int? …
  auth-chad after-restore sqlite|postgres [--with tenant_keys,owner_keys] [--prefix auth_] [--schema public]
  auth-chad suites sqlite|postgres [--prefix auth_] [--schema public]
  auth-chad suites sqlite --db <file> [--prefix auth_]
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

/// The SQL from schema version `from` to the current one. A feature is added with `auth-chad feature`.
fn upgrade(sql: &auth_chad_core::sql::Sql, from: &str, with: bool) -> Result<String, String> {
    if with {
        return Err("--from upgrades the core tables; add a feature with `auth-chad feature`".into());
    }
    let from: i64 = from.parse().map_err(|_| format!("--from {from}: not a schema version"))?;
    if from == i64::from(VERSION) {
        return Ok(format!("-- the schema is version {VERSION} already: nothing to do\n"));
    }
    sql.upgrade(from).ok_or_else(|| format!("no upgrade from schema version {from} to {VERSION}"))
}

/// The rows without post-quantum protection yet in a SQLite file, opened read-only. Counts only.
fn suites(sql: &auth_chad_core::sql::Sql, file: &std::path::Path) -> Result<String, String> {
    use auth_chad_sqlite::rusqlite::{Connection, OpenFlags};
    let conn = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_ONLY).map_err(|e| e.to_string())?;
    let counts = auth_chad_sqlite::classical(&conn, sql).map_err(|e| e.to_string())?;
    let mut out = String::new();
    for (name, n) in counts {
        writeln!(out, "{name}\t{n}").ok();
    }
    Ok(out)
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
        ["schema", dialect, ..] => match option(args, "--from") {
            Some(from) => Ok((upgrade(&sql(dialect, args)?, from, option(args, "--with").is_some())?, true)),
            None => Ok((sql(dialect, args)?.create(&features(option(args, "--with").unwrap_or(""))?), true)),
        },
        ["feature", dialect, name, ..] => {
            let feature = Feature::parse(name).ok_or_else(|| format!("no feature {name}"))?;
            if let Some(from) = option(args, "--from") {
                let level = from.parse().map_err(|_| format!("no level {from}"))?;
                let up = sql(dialect, args)?.upgrade_feature(feature, level);
                return Ok((up.unwrap_or_else(|| format!("-- {name} has nothing to do from level {from}\n")), true));
            }
            Ok((sql(dialect, args)?.add_feature(feature), true))
        }
        ["memberships", dialect, ..] => Ok((members::scaffold(&sql(dialect, args)?, &plain(args))?, true)),
        ["after-restore", dialect, ..] => {
            let with = features(option(args, "--with").unwrap_or(""))?;
            let mut out = sql(dialect, args)?.after_restore(&with);
            if !with.contains(&Feature::TenantKeys) {
                out.push_str(
                    "-- API keys of tenants stay valid: with the feature tenant_keys, add --with tenant_keys\n",
                );
            }
            if !with.contains(&Feature::OwnerKeys) {
                out.push_str("-- API keys of owners stay valid: to end them too, add owner_keys to --with\n");
            }
            Ok((out, true))
        }
        ["suites", dialect, ..] => match (*dialect, option(args, "--db")) {
            ("sqlite", Some(file)) => Ok((suites(&sql(dialect, args)?, std::path::Path::new(file))?, true)),
            (_, Some(_)) => Err(USAGE.into()),
            (_, None) => Ok((sql(dialect, args)?.classical(), true)),
        },
        ["doctor", site, ..] => {
            let site = site.trim_end_matches('/');
            let api = option(args, "--api").unwrap_or(site).trim_end_matches('/');
            let checks = doctor::run(site, api);
            let ok = doctor::passed(&checks);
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
    fn upgrades_from_an_older_schema() {
        let up = run(&args("schema sqlite --from 7 --prefix my_")).unwrap().0;
        assert!(up.contains("ALTER TABLE \"my_device_requests\" ADD COLUMN \"enc_suite\" TEXT;"), "{up}");
        assert!(up.contains("ALTER TABLE \"my_recovery_keys\" ADD COLUMN \"mldsa\" BLOB;"), "{up}");
        assert!(up.contains("UPDATE \"my_meta\" SET \"version\" = 11;") && !up.contains("CREATE TABLE \"my_users\""));
        let pg = run(&args("schema postgres --from 8 --schema app")).unwrap().0;
        assert!(pg.contains("ALTER TABLE \"app\".\"auth_recovery_keys\" ADD COLUMN \"mldsa\" BYTEA;"), "{pg}");
        assert!(!pg.contains("enc_suite"));
        let nine = run(&args("schema postgres --from 9")).unwrap().0;
        assert!(nine.contains("\"auth_sessions\" ADD COLUMN \"method\" TEXT NOT NULL DEFAULT 'passkey';"), "{nine}");
        let ten = run(&args("schema sqlite --from 10")).unwrap().0;
        assert!(ten.starts_with("ALTER TABLE \"auth_api_keys\" ADD COLUMN \"replaced\" INTEGER;"), "{ten}");
        assert!(run(&args("schema sqlite --from 11")).unwrap().0.contains("nothing to do"));
        let keys = run(&args("feature postgres tenant_keys --from 1")).unwrap().0;
        assert!(keys.starts_with("ALTER TABLE") && keys.contains("SET \"level\" = 2"), "{keys}");
        assert!(run(&args("feature sqlite tenant_keys --from 2")).unwrap().0.contains("nothing to do"));
        assert!(run(&args("feature sqlite tenant_keys --from x")).is_err());
        for bad in [
            "schema sqlite --from 5",
            "schema sqlite --from 99",
            "schema sqlite --from x",
            "schema sqlite --from 7 --with tenants",
        ] {
            assert!(run(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn suites_count_without_rows() {
        let q = run(&args("suites postgres --schema app")).unwrap().0;
        assert!(
            q.contains("FROM \"app\".\"auth_envelopes\" WHERE \"method\" = 'device'")
                && q.contains("AS \"envelopes_x25519\"")
        );
        assert!(q.contains("\"enc_suite\" IS NULL OR \"enc_suite\" = 'x25519'") && q.contains("\"mldsa\" IS NULL"));
        assert!(q.starts_with("SELECT") && !q.contains("SELECT \"") && q.matches("COUNT(*)").count() == 3);

        let dir = std::env::temp_dir().join(format!("auth-chad-cli-suites-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("app.db");
        std::fs::remove_file(&file).ok();
        auth_chad_sqlite::SqliteStore::create(&file, &Prefix::default(), 1, &[]).unwrap();
        let conn = auth_chad_sqlite::rusqlite::Connection::open(&file).unwrap();
        conn.execute_batch(
            "INSERT INTO auth_envelopes (user, kid, method, envelope, created, suite, version) VALUES \
             (x'01', 'device:a', 'device', x'00', 0, NULL, 1), (x'01', 'device:b', 'device', x'00', 0, 'xwing', 1); \
             INSERT INTO auth_recovery_keys (user, verifier, created, mldsa, mldsa_added, version) VALUES \
             (x'01', x'00', 0, NULL, NULL, 1);",
        )
        .unwrap();
        drop(conn);
        let path = file.to_str().unwrap();
        let out = run(&args(&format!("suites sqlite --db {path}"))).unwrap().0;
        assert_eq!(out, "envelopes_x25519\t1\ndevice_requests_x25519\t0\nrecovery_keys_ed25519_only\t1\n");
        assert!(run(&args(&format!("suites postgres --db {path}"))).is_err());
        assert!(run(&args(&format!("suites sqlite --db {path} --prefix my_"))).is_err());
        std::fs::remove_dir_all(&dir).ok();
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
        let table = "DELETE FROM \"auth_tenant_api_keys\";";
        assert!(!out.contains(table) && out.contains("--with tenant_keys"), "a script without the table still runs");
        let some = run(&args("after-restore sqlite --with tenant_keys")).unwrap().0;
        assert!(some.contains(table) && some.contains("-- API keys of owners stay valid"), "{some}");
        let all = run(&args("after-restore sqlite --with tenant_keys,owner_keys")).unwrap().0;
        assert!(all.contains("DELETE FROM \"auth_owner_api_keys\";") && !all.contains("--"), "{all}");
    }
}
