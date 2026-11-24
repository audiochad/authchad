mod doctor;

use std::io::Write as _;
use std::process::ExitCode;

use auth_chad_core::Prefix;

const USAGE: &str = "usage:
  auth-chad schema sqlite [--prefix auth_]
  auth-chad schema postgres [--prefix auth_] [--schema public]
  auth-chad doctor https://app.example.com [--api https://api.example.com] [--json]";

fn option<'a>(args: &'a [String], name: &str) -> Option<&'a str> {
    let at = args.iter().position(|a| a == name)?;
    args.get(at + 1).map(String::as_str)
}

fn schema(dialect: &str, rest: &[String]) -> Result<String, String> {
    let prefix = Prefix::new(option(rest, "--prefix").unwrap_or("auth_")).map_err(|e| e.to_string())?;
    match dialect {
        "sqlite" => Ok(auth_chad_sqlite::sql(&prefix).create()),
        "postgres" => {
            let schema = option(rest, "--schema").unwrap_or("public");
            Ok(auth_chad_postgres::sql(schema, &prefix).map_err(|e| e.to_string())?.create())
        }
        _ => Err(USAGE.into()),
    }
}

fn run(args: &[String]) -> Result<(String, bool), String> {
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        ["schema", dialect, ..] => Ok((schema(dialect, args)?, true)),
        ["doctor", site, ..] => {
            let site = site.trim_end_matches('/');
            let api = option(args, "--api").unwrap_or(site).trim_end_matches('/');
            let checks = doctor::run(site, api);
            let ok = checks.iter().all(|c| c.ok);
            let json = args.iter().any(|a| a == "--json");
            Ok((if json { doctor::json(&checks) } else { doctor::text(&checks) }, ok))
        }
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
        assert!(pg.contains("CREATE TABLE \"app\".\"auth_users\""));
        for bad in ["", "schema", "schema mysql", "schema sqlite --prefix X", "schema postgres --schema A"] {
            assert!(run(&args(bad)).is_err(), "{bad}");
        }
    }
}
