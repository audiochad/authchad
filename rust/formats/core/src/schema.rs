use alloc::format;
use alloc::string::String;
use core::fmt::Write as _;

use crate::row::Row as _;
use crate::row::{Kind, Table};
use crate::rows::{
    ApiKey, CORE, DeviceRequest, Envelope, ExternalIdentity, FeatureRow, Lease, Limit, Membership, OwnerKey, Password,
    Place, RecoveryKey, Session, TenantKey, TenantRow, Token, Totp,
};

/// Version of the core schema.
pub const VERSION: u32 = 11;

/// A migration of the core: from a version to [`VERSION`], the tables and the nullable columns that it adds, then the
/// values that it sets in existing rows. Each one from before version 10 also adds [`OPTIONAL`] and [`REQUIRED`], the columns
/// of version 10. Each one then gives API keys the column and the index of version 11 ([`rotation`]).
struct Migration {
    from: u32,
    tables: &'static [&'static Table],
    columns: &'static [(&'static Table, &'static str)],
    marks: &'static [Mark],
}

/// `UPDATE table SET column = 'value' WHERE filter`. `filter` is fixed SQL text with quoted column names.
struct Mark {
    table: &'static Table,
    column: &'static str,
    value: &'static str,
    filter: &'static str,
}

/// Indexes of version 10 that replace older ones: the table, the suffixes of the old names, and the suffix of the new one.
const REPLACED: &[(&Table, &[&str], &str)] = &[(Token::TABLE, &["session", "expires"], "session_expires")];

/// Before version 10, the cleanup deleted a session before its tokens, so tokens could stay without their session. Such a
/// token works for nobody, and the cleanup of version 10 finds an old one only by chance. The migration deletes them once.
fn orphans(place: &str, prefix: &Prefix) -> String {
    let (tokens, sessions) = (prefix.name("tokens"), prefix.name("sessions"));
    format!(
        "DELETE FROM {place}\"{tokens}\" AS t WHERE t.\"session\" IS NOT NULL \
         AND NOT EXISTS (SELECT 1 FROM {place}\"{sessions}\" s WHERE s.\"id\" = t.\"session\");\n"
    )
}

/// How much longer than its refresh tokens a registered client lives. `auth_chad_provider` keeps a client in use so.
const CLIENT_SPARE_SECS: u64 = 30 * 24 * 60 * 60;

/// Before version 10, a registered client could expire before the refresh tokens of its grants. Every migration to version 10
/// makes it live as long as the last of them, and 30 days more.
fn keep_clients(place: &str, prefix: &Prefix) -> String {
    let (clients, grants, tokens) = (prefix.name("clients"), prefix.name("grants"), prefix.name("tokens"));
    let last = format!(
        "(SELECT MAX(t.\"expires\") FROM {place}\"{tokens}\" t JOIN {place}\"{grants}\" g ON g.\"id\" = t.\"grant\" \
         WHERE g.\"client\" = \"{clients}\".\"id\" AND t.\"kind\" = 'refresh')"
    );
    format!(
        "UPDATE {place}\"{clients}\" SET \"expires\" = {last} + {CLIENT_SPARE_SECS} \
         WHERE \"kind\" = 'registered' AND \"expires\" < {last} + {CLIENT_SPARE_SECS};\n"
    )
}

/// Nullable columns that every migration from before version 10 adds.
const OPTIONAL: &[(&Table, &str)] = &[(ExternalIdentity::TABLE, "revoked")];

/// Columns that cannot be null, with the value of the rows from before. The value stays the column's default in an upgraded
/// database, so that a server of the version before can still insert rows during a deploy.
const REQUIRED: &[(&Table, &str, &str)] = &[(Session::TABLE, "method", "passkey")];

const ENC_KEY: (&Table, &str) = (DeviceRequest::TABLE, "enc_key");
const ENC_SUITE: (&Table, &str) = (DeviceRequest::TABLE, "enc_suite");
const SUITE: (&Table, &str) = (Envelope::TABLE, "suite");
const MLDSA: (&Table, &str) = (RecoveryKey::TABLE, "mldsa");
const MLDSA_ADDED: (&Table, &str) = (RecoveryKey::TABLE, "mldsa_added");

/// The device keys and envelopes from before version 8 are X25519.
const OLD_SUITES: &[Mark] = &[
    Mark { table: DeviceRequest::TABLE, column: "enc_suite", value: "x25519", filter: "\"enc_key\" IS NOT NULL" },
    Mark { table: Envelope::TABLE, column: "suite", value: "x25519", filter: "\"method\" = 'device'" },
];

/// Migrations add, except that version 10 replaces two indexes ([`REPLACED`]) and deletes tokens without a session, and that
/// version 11 replaces the unique index of the IDs of API keys. Version 5 existed only before a release, and has no migration.
const MIGRATIONS: &[Migration] = &[
    Migration {
        from: 4,
        tables: &[Limit::TABLE, Lease::TABLE, FeatureRow::TABLE],
        columns: &[ENC_KEY, ENC_SUITE, SUITE, MLDSA, MLDSA_ADDED],
        marks: OLD_SUITES,
    },
    Migration { from: 6, tables: &[], columns: &[ENC_KEY, ENC_SUITE, SUITE, MLDSA, MLDSA_ADDED], marks: OLD_SUITES },
    Migration { from: 7, tables: &[], columns: &[ENC_SUITE, SUITE, MLDSA, MLDSA_ADDED], marks: OLD_SUITES },
    Migration { from: 8, tables: &[], columns: &[MLDSA, MLDSA_ADDED], marks: &[] },
    Migration { from: 9, tables: &[], columns: &[], marks: &[] },
    Migration { from: 10, tables: &[], columns: &[], marks: &[] },
];

/// An optional group of tables. An application adds it when it uses it, and never removes it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Feature {
    /// `tenants` and `memberships`.
    Tenants,
    /// `places`, for a separate directory.
    Places,
    /// `passwords`, for sign-in with a password (spec 22).
    Passwords,
    /// `totp`, for a second factor after a password (spec 23).
    Totp,
    /// `tenant_api_keys`, for API keys of a tenant (spec 13). It also needs `tenants`.
    TenantKeys,
    /// `owner_api_keys`, for API keys of the application's own accounts (spec 13).
    OwnerKeys,
}

impl Feature {
    pub const ALL: [Self; 6] =
        [Self::Tenants, Self::Places, Self::Passwords, Self::Totp, Self::TenantKeys, Self::OwnerKeys];

    pub const fn name(self) -> &'static str {
        match self {
            Self::Tenants => "tenants",
            Self::Places => "places",
            Self::Passwords => "passwords",
            Self::Totp => "totp",
            Self::TenantKeys => "tenant_keys",
            Self::OwnerKeys => "owner_keys",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|f| f.name() == name)
    }

    /// The level of its tables. Grows with a migration of the feature.
    pub const fn level(self) -> u32 {
        match self {
            Self::TenantKeys => 2,
            _ => 1,
        }
    }

    pub const fn tables(self) -> &'static [&'static Table] {
        match self {
            Self::Tenants => &[TenantRow::TABLE, Membership::TABLE],
            Self::Places => &[Place::TABLE],
            Self::Passwords => &[Password::TABLE],
            Self::Totp => &[Totp::TABLE],
            Self::TenantKeys => &[TenantKey::TABLE],
            Self::OwnerKeys => &[OwnerKey::TABLE],
        }
    }
}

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
        let columns = i.columns.iter().map(|c| format!("\"{c}\"")).collect::<alloc::vec::Vec<_>>().join(", ");
        writeln!(
            out,
            "CREATE {unique}INDEX \"{}{}_{}\" ON {place}\"{}\" ({columns});",
            prefix.as_str(),
            table.name,
            i.suffix(),
            prefix.name(table.name),
        )
        .ok();
    }
    out
}

/// The core schema and the tables of `features`. `place` is empty, or a quoted PostgreSQL schema with a dot.
pub fn create(dialect: Dialect, place: &str, prefix: &Prefix, features: &[Feature]) -> String {
    let mut out = format!(
        "CREATE TABLE {place}\"{}\" (\"version\" {} NOT NULL);\nINSERT INTO {place}\"{}\" VALUES ({VERSION});\n",
        prefix.name("meta"),
        dialect.kind(Kind::Int),
        prefix.name("meta")
    );
    for table in CORE {
        out.push('\n');
        out += &create_table(dialect, place, prefix, table);
    }
    for feature in features {
        out.push('\n');
        out += &add_feature(dialect, place, prefix, *feature);
    }
    out
}

/// The SQL that brings the core from version `from` to [`VERSION`]. `None` if no migration exists from there.
pub fn upgrade(dialect: Dialect, place: &str, prefix: &Prefix, from: u32) -> Option<String> {
    let step = MIGRATIONS.iter().find(|m| m.from == from)?;
    let mut out = String::new();
    if from < 10 {
        out += &to_version_10(dialect, place, prefix, step)?;
    }
    out += &rotation(dialect, place, prefix, ApiKey::TABLE)?;
    writeln!(out, "UPDATE {place}\"{}\" SET \"version\" = {VERSION};", prefix.name("meta")).ok();
    Some(out)
}

/// The column `replaced` of a table of API keys, and an index of their IDs that is not unique: a rotated key has a row for
/// each secret. The table keeps its other indexes, and gets the ones that it lacks.
fn rotation(dialect: Dialect, place: &str, prefix: &Prefix, table: &Table) -> Option<String> {
    let (full, name, p) = (prefix.name(table.name), table.name, prefix.as_str());
    let kind = dialect.kind(table.columns.iter().find(|c| c.name == "replaced")?.kind);
    let mut out = format!("ALTER TABLE {place}\"{full}\" ADD COLUMN \"replaced\" {kind};\n");
    writeln!(out, "DROP INDEX IF EXISTS {place}\"{p}{name}_id\";").ok();
    for index in table.indexes {
        let suffix = index.suffix();
        writeln!(out, "CREATE INDEX IF NOT EXISTS \"{p}{name}_{suffix}\" ON {place}\"{full}\" (\"{suffix}\");").ok();
    }
    Some(out)
}

/// The SQL that brings the tables of a feature from `level` to [`Feature::level`]. `None` if they are there.
pub fn upgrade_feature(dialect: Dialect, place: &str, prefix: &Prefix, feature: Feature, level: u32) -> Option<String> {
    let mut out = match (feature, level) {
        (Feature::TenantKeys, 1) => rotation(dialect, place, prefix, TenantKey::TABLE)?,
        _ => return None,
    };
    let (features, name, level) = (prefix.name(FeatureRow::TABLE.name), feature.name(), feature.level());
    writeln!(out, "UPDATE {place}\"{features}\" SET \"level\" = {level} WHERE \"name\" = '{name}';").ok();
    Some(out)
}

fn to_version_10(dialect: Dialect, place: &str, prefix: &Prefix, step: &Migration) -> Option<String> {
    let mut out = String::new();
    for table in step.tables {
        out += &create_table(dialect, place, prefix, table);
    }
    for (table, name) in step.columns.iter().chain(OPTIONAL) {
        let column = table.columns.iter().find(|c| c.name == *name && c.null)?;
        let kind = dialect.kind(column.kind);
        writeln!(out, "ALTER TABLE {place}\"{}\" ADD COLUMN \"{name}\" {kind};", prefix.name(table.name)).ok();
    }
    for (table, name, value) in REQUIRED {
        let column = table.columns.iter().find(|c| c.name == *name && !c.null)?;
        let (kind, table) = (dialect.kind(column.kind), prefix.name(table.name));
        writeln!(out, "ALTER TABLE {place}\"{table}\" ADD COLUMN \"{name}\" {kind} NOT NULL DEFAULT '{value}';").ok();
    }
    for (table, old, new) in REPLACED {
        let index = table.indexes.iter().find(|i| i.suffix() == *new)?;
        let columns = index.columns.iter().map(|c| format!("\"{c}\"")).collect::<alloc::vec::Vec<_>>().join(", ");
        let (p, name) = (prefix.as_str(), table.name);
        for o in *old {
            writeln!(out, "DROP INDEX IF EXISTS {place}\"{p}{name}_{o}\";").ok();
        }
        let full = prefix.name(name);
        writeln!(out, "CREATE INDEX IF NOT EXISTS \"{p}{name}_{new}\" ON {place}\"{full}\" ({columns});").ok();
    }
    out += &orphans(place, prefix);
    for m in step.marks {
        let (table, column, value, filter) = (prefix.name(m.table.name), m.column, m.value, m.filter);
        writeln!(out, "UPDATE {place}\"{table}\" SET \"{column}\" = '{value}' WHERE {filter};").ok();
    }
    out += &keep_clients(place, prefix);
    Some(out)
}

/// The SQL that adds the tables of a feature to a database of the current core version.
pub fn add_feature(dialect: Dialect, place: &str, prefix: &Prefix, feature: Feature) -> String {
    let mut out = String::new();
    for table in feature.tables() {
        out += &create_table(dialect, place, prefix, table);
    }
    writeln!(
        out,
        "INSERT INTO {place}\"{}\" (\"name\", \"level\", \"version\") VALUES ('{}', {}, 1);",
        prefix.name(FeatureRow::TABLE.name),
        feature.name(),
        feature.level()
    )
    .ok();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rows::TABLES;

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
    fn upgrades_add_the_new_core_tables_only() {
        let up = upgrade(Dialect::Sqlite, "", &Prefix::default(), 4).unwrap_or_default();
        assert!(
            up.contains("CREATE TABLE \"auth_limits\"")
                && up.contains("\"auth_leases\"")
                && up.contains("\"auth_features\"")
        );
        assert!(!up.contains("\"auth_tenants\"") && !up.contains("\"auth_users\"") && up.ends_with("= 11;\n"));
        let column = "ALTER TABLE \"auth_device_requests\" ADD COLUMN \"enc_key\" BLOB;";
        assert!(up.contains(column));
        let six = upgrade(Dialect::Postgres, "\"s\".", &Prefix::default(), 6).unwrap_or_default();
        assert!(six.contains("ALTER TABLE \"s\".\"auth_device_requests\" ADD COLUMN \"enc_key\" BYTEA;"));
        assert!(!six.contains("CREATE TABLE") && six.ends_with("= 11;\n"));
        let seven = upgrade(Dialect::Sqlite, "", &Prefix::default(), 7).unwrap_or_default();
        assert!(!seven.contains("\"enc_key\" BLOB") && seven.contains("ADD COLUMN \"enc_suite\" TEXT;"));
        assert!(seven.contains("ALTER TABLE \"auth_envelopes\" ADD COLUMN \"suite\" TEXT;"));
        let mark = "UPDATE \"auth_envelopes\" SET \"suite\" = 'x25519' WHERE \"method\" = 'device';";
        assert!(seven.contains(mark) && up.contains(mark) && six.contains("\"enc_key\" IS NOT NULL;"));
        for from in [&up, &six, &seven] {
            assert!(from.contains("ADD COLUMN \"mldsa\"") && from.contains("ADD COLUMN \"mldsa_added\""));
        }
        let eight = upgrade(Dialect::Sqlite, "", &Prefix::default(), 8).unwrap_or_default();
        assert!(eight.contains("ALTER TABLE \"auth_recovery_keys\" ADD COLUMN \"mldsa\" BLOB;"));
        assert!(eight.contains("ADD COLUMN \"mldsa_added\" INTEGER;") && eight.ends_with("= 11;\n"));
        assert!(!eight.contains("suite") && !eight.contains("enc_key"), "only the columns of version 9");
        let nine = upgrade(Dialect::Postgres, "\"s\".", &Prefix::default(), 9).unwrap_or_default();
        let method = "ALTER TABLE \"s\".\"auth_sessions\" ADD COLUMN \"method\" TEXT NOT NULL DEFAULT 'passkey';\n";
        let revoked = "ALTER TABLE \"s\".\"auth_identities\" ADD COLUMN \"revoked\" BIGINT;\n";
        let index = "DROP INDEX IF EXISTS \"s\".\"auth_tokens_session\";\nDROP INDEX IF EXISTS \"s\".\"auth_tokens_expires\";\n\
            CREATE INDEX IF NOT EXISTS \"auth_tokens_session_expires\" ON \"s\".\"auth_tokens\" (\"session\", \"expires\");\n";
        let orphans = orphans("\"s\".", &Prefix::default());
        let clients = keep_clients("\"s\".", &Prefix::default());
        let keys = "ALTER TABLE \"s\".\"auth_api_keys\" ADD COLUMN \"replaced\" BIGINT;\n\
            DROP INDEX IF EXISTS \"s\".\"auth_api_keys_id\";\n\
            CREATE INDEX IF NOT EXISTS \"auth_api_keys_id\" ON \"s\".\"auth_api_keys\" (\"id\");\n\
            CREATE INDEX IF NOT EXISTS \"auth_api_keys_user\" ON \"s\".\"auth_api_keys\" (\"user\");\n\
            CREATE INDEX IF NOT EXISTS \"auth_api_keys_expires\" ON \"s\".\"auth_api_keys\" (\"expires\");\n";
        assert_eq!(
            nine,
            format!(
                "{revoked}{method}{index}{orphans}{clients}{keys}UPDATE \"s\".\"auth_meta\" SET \"version\" = 11;\n"
            )
        );
        let ten = upgrade(Dialect::Postgres, "\"s\".", &Prefix::default(), 10).unwrap_or_default();
        assert_eq!(ten, format!("{keys}UPDATE \"s\".\"auth_meta\" SET \"version\" = 11;\n"));
        assert!(
            [&up, &six, &seven, &eight]
                .iter()
                .all(|from| from.contains("INDEX IF NOT EXISTS \"auth_tokens_session_expires\""))
        );
        assert!([&up, &six, &seven, &eight].iter().all(|from| from.contains("\"auth_clients\" SET \"expires\"")));
        assert!([&up, &six, &seven, &eight].iter().all(|from| from.matches("\"method\" TEXT NOT NULL").count() == 1));
        assert!([&up, &six, &seven, &eight].iter().all(|from| from.matches("\"revoked\" ").count() == 1));
        for none in [0, 3, 5, 11, 12] {
            assert_eq!(upgrade(Dialect::Postgres, "", &Prefix::default(), none), None, "{none}");
        }
    }

    #[test]
    fn a_feature_gets_its_next_level_once() {
        let up = |feature, level| upgrade_feature(Dialect::Sqlite, "", &Prefix::default(), feature, level);
        let keys = up(Feature::TenantKeys, 1).unwrap_or_default();
        assert!(keys.starts_with("ALTER TABLE \"auth_tenant_api_keys\" ADD COLUMN \"replaced\" INTEGER;\n"));
        assert!(keys.contains("INDEX IF NOT EXISTS \"auth_tenant_api_keys_expires\"") && !keys.contains("UNIQUE"));
        assert!(keys.ends_with("SET \"level\" = 2 WHERE \"name\" = 'tenant_keys';\n"));
        for feature in Feature::ALL {
            assert_eq!(up(feature, feature.level()), None, "{}", feature.name());
        }
    }

    #[test]
    fn names_fit_and_indexes_exist() {
        for t in TABLES {
            assert!(t.key >= 1 && t.key <= t.columns.len());
            for i in t.indexes {
                assert!(!i.columns.is_empty() && i.columns.iter().all(|c| t.position(c).is_some()));
                assert!(!i.unique || i.columns.len() == 1, "the memory store checks one column");
                assert!(16 + t.name.len() + 1 + i.suffix().len() <= 63, "{} {}", t.name, i.suffix());
            }
            assert!(t.columns.iter().all(|c| c.name != "version"));
        }
    }
}
