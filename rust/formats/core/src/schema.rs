use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use crate::row::Row as _;
use crate::row::{Kind, Table};
use crate::rows::{Lease, Limit, Membership, Place, TABLES, TenantRow};

/// Version of the reference schema.
pub const VERSION: u32 = 6;

/// The tables that each version added. Migrations only add.
const ADDED: &[(u32, &[&Table])] =
    &[(5, &[TenantRow::TABLE, Membership::TABLE, Place::TABLE]), (6, &[Limit::TABLE, Lease::TABLE])];

/// Start of every table and index name.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Prefix(String);

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("a prefix is empty, or a lower-case word of at most 16 characters that ends with '_'")]
pub struct PrefixError;

impl Default for Prefix {
    fn default() -> Self {
        Self("auth_".into())
    }
}

impl Prefix {
    pub fn new(text: &str) -> Result<Self, PrefixError> {
        let bytes = text.as_bytes();
        let shape = match bytes {
            [] => true,
            [first, .., b'_'] => {
                first.is_ascii_lowercase()
                    && bytes.len() <= 16
                    && bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'_')
            }
            _ => false,
        };
        let reserved = text.starts_with("sqlite_") || text.starts_with("pg_");
        if shape && !reserved { Ok(Self(text.into())) } else { Err(PrefixError) }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    pub fn name(&self, table: &str) -> String {
        format!("{}{table}", self.0)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Dialect {
    Sqlite,
    Postgres,
}

impl Dialect {
    pub(crate) const fn kind(self, kind: Kind) -> &'static str {
        match (self, kind) {
            (Self::Sqlite, Kind::Int) => "INTEGER",
            (Self::Postgres, Kind::Int) => "BIGINT",
            (_, Kind::Text) => "TEXT",
            (Self::Sqlite, Kind::Blob) => "BLOB",
            (Self::Postgres, Kind::Blob) => "BYTEA",
        }
    }

    const fn end(self) -> &'static str {
        match self {
            Self::Sqlite => ") STRICT, WITHOUT ROWID;\n",
            Self::Postgres => ");\n",
        }
    }
}

/// Every name is quoted: some columns (`user`, `grant`, `to`) are SQL words.
pub fn create_table(dialect: Dialect, place: &str, prefix: &Prefix, table: &Table) -> String {
    let mut out = format!("CREATE TABLE {place}\"{}\" (\n", prefix.name(table.name));
    for c in table.columns {
        let null = if c.null { "" } else { " NOT NULL" };
        writeln!(out, "    \"{}\" {}{null},", c.name, dialect.kind(c.kind)).ok();
    }
    write!(out, "    \"version\" {} NOT NULL,\n    PRIMARY KEY (", dialect.kind(Kind::Int)).ok();
    for (i, c) in table.columns.iter().take(table.key).enumerate() {
        write!(out, "{}\"{}\"", if i == 0 { "" } else { ", " }, c.name).ok();
    }
    out += ")\n";
    out += dialect.end();
    for i in table.indexes {
        let unique = if i.unique { "UNIQUE " } else { "" };
        writeln!(
            out,
            "CREATE {unique}INDEX \"{}{}_{}\" ON {place}\"{}\" (\"{}\");",
            prefix.as_str(),
            table.name,
            i.column,
            prefix.name(table.name),
            i.column
        )
        .ok();
    }
    out
}

/// The whole schema. `place` is empty, or a quoted PostgreSQL schema with a dot.
pub fn create(dialect: Dialect, place: &str, prefix: &Prefix) -> String {
    let mut out = format!(
        "CREATE TABLE {place}\"{}\" (\"version\" {} NOT NULL);\nINSERT INTO {place}\"{}\" VALUES ({VERSION});\n",
        prefix.name("meta"),
        dialect.kind(Kind::Int),
        prefix.name("meta")
    );
    for table in TABLES {
        out.push('\n');
        out += &create_table(dialect, place, prefix, table);
    }
    out
}

/// The SQL that brings a database from version `from` to [`VERSION`]. `None` if no migration exists from there.
pub fn upgrade(dialect: Dialect, place: &str, prefix: &Prefix, from: u32) -> Option<String> {
    let first = ADDED.first().map_or(VERSION, |(v, _)| *v);
    if from >= VERSION || from + 1 < first {
        return None;
    }
    let mut out = String::new();
    for (_, tables) in ADDED.iter().filter(|(v, _)| *v > from) {
        for table in *tables {
            out += &create_table(dialect, place, prefix, table);
        }
    }
    writeln!(out, "UPDATE {place}\"{}\" SET \"version\" = {VERSION};", prefix.name("meta")).ok();
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefixes() {
        for ok in ["", "a_", "auth_", "my2_auth_", "abcdefghijklmno_"] {
            assert!(Prefix::new(ok).is_ok(), "{ok}");
        }
        for bad in ["_", "auth", "Auth_", "1a_", "a\"; DROP TABLE x;_", "abcdefghijklmnop_", "sqlite_x_", "pg_", "a b_"]
        {
            assert!(Prefix::new(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn upgrades_add_the_new_tables_only() {
        let up = upgrade(Dialect::Sqlite, "", &Prefix::default(), 4).unwrap_or_default();
        assert!(up.contains("CREATE TABLE \"auth_tenants\"") && up.contains("\"auth_memberships\""));
        assert!(up.contains("\"auth_places\"") && up.contains("\"auth_leases\"") && !up.contains("\"auth_users\""));
        assert!(up.ends_with("= 6;\n"));
        let up = upgrade(Dialect::Sqlite, "", &Prefix::default(), 5).unwrap_or_default();
        assert!(up.contains("CREATE TABLE \"auth_limits\"") && up.contains("\"auth_leases\""));
        assert!(!up.contains("\"auth_places\"") && up.ends_with("= 6;\n"));
        for none in [0, 3, 6, 7] {
            assert_eq!(upgrade(Dialect::Postgres, "", &Prefix::default(), none), None, "{none}");
        }
    }

    #[test]
    fn names_fit_and_indexes_exist() {
        for t in TABLES {
            assert!(t.key >= 1 && t.key <= t.columns.len());
            for i in t.indexes {
                assert!(t.position(i.column).is_some());
                assert!(16 + t.name.len() + 1 + i.column.len() <= 63, "{} {}", t.name, i.column);
            }
            assert!(t.columns.iter().all(|c| c.name != "version"));
        }
    }
}
