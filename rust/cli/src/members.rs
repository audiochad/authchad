use std::fmt::Write as _;

use auth_chad_core::row::Kind;
use auth_chad_core::sql::Sql;

struct Column<'a> {
    name: &'a str,
    kind: Kind,
    rust: &'static str,
    default: Option<String>,
}

const LIBRARY: [&str; 4] = ["tenant", "user", "state", "version"];

fn name_ok(name: &str) -> bool {
    let b = name.as_bytes();
    b.first().is_some_and(u8::is_ascii_lowercase)
        && b.len() <= 40
        && b.iter().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'_')
        && !LIBRARY.contains(&name)
}

/// `role:text=member`, `seat:int?`, `level:int=0`.
fn parse(spec: &str) -> Result<Column<'_>, String> {
    let bad = || format!("{spec}: write NAME:text=DEFAULT, NAME:int=DEFAULT, or NAME:text? / NAME:int? for no value");
    let (name, rest) = spec.split_once(':').ok_or_else(bad)?;
    if !name_ok(name) {
        return Err(format!("{name}: a lower-case name of at most 40 characters, not tenant, user, state or version"));
    }
    let (kind, default) = match rest.split_once('=') {
        Some((kind, value)) => (kind, Some(value)),
        None => (rest, None),
    };
    let (kind, rust, default) = match (kind, default) {
        ("text", Some(v)) if !v.contains(['\'', '\\']) && !v.chars().any(char::is_control) => {
            (Kind::Text, "String", Some(format!("'{v}'")))
        }
        ("int", Some(v)) if v.parse::<u32>().is_ok() => (Kind::Int, "u32", Some(v.to_owned())),
        ("text?", None) => (Kind::Text, "Option<String>", None),
        ("int?", None) => (Kind::Int, "Option<u32>", None),
        _ => return Err(bad()),
    };
    Ok(Column { name, kind, rust, default })
}

/// The migration for the application's own columns of the memberships table, and the Rust declaration that reads them.
pub fn scaffold(sql: &Sql, specs: &[&str]) -> Result<String, String> {
    if specs.is_empty() {
        return Err("name at least one column, for example role:text=member".into());
    }
    let columns: Vec<Column<'_>> = specs.iter().map(|s| parse(s)).collect::<Result<_, _>>()?;
    let mut out = String::from(
        "-- Your migration. The library writes only its own columns, so each one here has a default or allows no value.\n",
    );
    for c in &columns {
        out += &sql.add_member_column(c.name, c.kind, c.default.as_deref());
    }
    out += "\n// Your code: Auth::new(…).with_members::<Membership>(), and Member<Membership> in a handler.\n";
    out += "auth_chad::core::member_columns! {\n    pub struct Membership {\n";
    for c in &columns {
        writeln!(out, "        {}: {},", c.name, c.rust).ok();
    }
    out += "    }\n}\n";
    Ok(out)
}
