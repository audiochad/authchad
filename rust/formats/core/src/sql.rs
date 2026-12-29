use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::row::{Row as _, Table};
use crate::rows::{CORE, Session, TABLES, Token};
use crate::schema::{Dialect, Feature, Prefix};
use crate::store::{Between, Query, Write};

struct Statements {
    get: String,
    insert: String,
    replace: String,
    delete: String,
    require: String,
}

/// One table that [`Sql::after_restore`] empties.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Ending {
    pub table: &'static str,
    /// Answers one integer: the number of rows.
    pub count: String,
    pub delete: String,
}

/// One count of [`Sql::classical_steps`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Count {
    pub name: &'static str,
    /// Answers one integer.
    pub count: String,
}

/// The SQL of every table, built once.
pub struct Sql {
    dialect: Dialect,
    place: String,
    prefix: Prefix,
    tables: Vec<(&'static Table, Statements)>,
    prune: Vec<String>,
}

impl core::fmt::Debug for Sql {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Sql({:?}, {}{})", self.dialect, self.place, self.prefix.as_str())
    }
}

fn joined(items: impl Iterator<Item = String>, by: &str) -> String {
    let mut out = String::new();
    for (i, item) in items.enumerate() {
        if i > 0 {
            out.push_str(by);
        }
        out.push_str(&item);
    }
    out
}

impl Sql {
    /// `place` is empty, or a quoted PostgreSQL schema with a dot.
    pub fn new(dialect: Dialect, place: &str, prefix: &Prefix) -> Self {
        let mut sql =
            Self { dialect, place: place.into(), prefix: prefix.clone(), tables: Vec::new(), prune: Vec::new() };
        sql.tables = TABLES.iter().map(|t| (*t, sql.statements(t))).collect();
        sql.prune = sql.prune_statements();
        sql
    }

    const fn mark(&self) -> char {
        match self.dialect {
            Dialect::Sqlite => '?',
            Dialect::Postgres => '$',
        }
    }

    fn name(&self, table: &Table) -> String {
        format!("{}\"{}\"", self.place, self.prefix.name(table.name))
    }

    fn equal(&self, columns: &[crate::row::Column], from: usize) -> String {
        let mark = self.mark();
        joined(columns.iter().enumerate().map(|(i, c)| format!("\"{}\" = {mark}{}", c.name, i + from)), " AND ")
    }

    fn statements(&self, table: &Table) -> Statements {
        let (name, mark) = (self.name(table), self.mark());
        let (key, rest) = table.columns.split_at(table.key);
        let all = joined(table.columns.iter().map(|c| format!("\"{}\"", c.name)), ", ");
        let marks = joined((1..=table.columns.len()).map(|i| format!("{mark}{i}")), ", ");
        let sets =
            joined(rest.iter().enumerate().map(|(i, c)| format!("\"{}\" = {mark}{}", c.name, i + key.len() + 1)), ", ");
        let comma = if rest.is_empty() { "" } else { ", " };
        let last = table.columns.len() + 1;
        let lock = if self.dialect == Dialect::Postgres { " FOR UPDATE" } else { "" };
        let by_key = self.equal(key, 1);
        Statements {
            get: format!("SELECT {all}, \"version\" FROM {name} WHERE {by_key}"),
            insert: format!("INSERT INTO {name} ({all}, \"version\") VALUES ({marks}, 1)"),
            replace: format!(
                "UPDATE {name} SET {sets}{comma}\"version\" = \"version\" + 1 WHERE {by_key} AND \"version\" = {mark}{last}"
            ),
            delete: format!("DELETE FROM {name} WHERE {by_key} AND \"version\" = {mark}{}", key.len() + 1),
            require: format!("SELECT 1 FROM {name} WHERE {by_key} AND \"version\" = {mark}{}{lock}", key.len() + 1),
        }
    }

    fn of(&self, table: &'static Table) -> Option<&Statements> {
        self.tables.iter().find(|(t, _)| core::ptr::eq(*t, table) || t.name == table.name).map(|(_, s)| s)
    }

    pub fn get(&self, table: &'static Table) -> &str {
        self.of(table).map_or("", |s| &s.get)
    }

    /// The statement of a write. Its parameters are [`parameters`].
    pub fn write(&self, write: &Write) -> String {
        let name = || self.name(write.table());
        let mark = self.mark();
        match write {
            Write::Insert { table, .. } => self.of(table).map_or_else(String::new, |s| s.insert.clone()),
            Write::Replace { table, .. } => self.of(table).map_or_else(String::new, |s| s.replace.clone()),
            Write::Delete { table, .. } => self.of(table).map_or_else(String::new, |s| s.delete.clone()),
            Write::Require { table, .. } => self.of(table).map_or_else(String::new, |s| s.require.clone()),
            Write::DeleteWhere { table, column, except, .. } => {
                let but = match (except, table.columns.first()) {
                    (Some(_), Some(key)) => format!(" AND \"{}\" <> {mark}2", key.name),
                    _ => String::new(),
                };
                format!("DELETE FROM {} WHERE \"{column}\" = {mark}1{but}", name())
            }
        }
    }

    pub fn find(&self, q: &Query) -> String {
        let mark = self.mark();
        let all = joined(q.table.columns.iter().map(|c| format!("\"{}\"", c.name)), ", ");
        let order = if q.descending { " DESC" } else { "" };
        let keys = joined(q.table.columns.iter().take(q.table.key).map(|c| format!("\"{}\"{order}", c.name)), ", ");
        let after = match (&q.after, q.table.columns.first()) {
            (Some(_), Some(key)) => format!(" AND \"{}\" {} {mark}2", key.name, if q.descending { '<' } else { '>' }),
            _ => String::new(),
        };
        format!(
            "SELECT {all}, \"version\" FROM {} WHERE \"{}\" = {mark}1{after} ORDER BY {keys} LIMIT {}",
            self.name(q.table),
            q.column,
            q.limit
        )
    }

    /// The statement of a [`Between`]. Its parameters are the two times.
    pub fn between(&self, b: &Between) -> String {
        let (mark, column) = (self.mark(), b.column);
        let all = joined(b.table.columns.iter().map(|c| format!("\"{}\"", c.name)), ", ");
        format!(
            "SELECT {all}, \"version\" FROM {} WHERE \"{column}\" > {mark}1 AND \"{column}\" <= {mark}2 ORDER BY \"{column}\"",
            self.name(b.table)
        )
    }

    /// The statements of one pass of the cleanup, in order. The `ORDER BY` of each batch is that of an index, so that the
    /// PostgreSQL planner reads the index, also in a generic plan. Each has the time as its one parameter, deletes a batch of at
    /// most 500 rows, and answers the number. With nothing to delete, each reads a fixed number of index entries.
    ///
    /// - A session that expired goes with all its tokens: first the tokens, then the session without tokens.
    /// - An expired token without a session goes.
    /// - An expired token whose session is gone (an orphan) goes when a window of 500 tokens finds it: the first 250 by
    ///   session, and 250 from a random session ID on. A flow deletes the tokens of a session that it ends, so orphans are rare.
    /// - An expired token of a living session stays: it still renews the session.
    pub fn prune(&self) -> &[String] {
        &self.prune
    }

    fn prune_statements(&self) -> Vec<String> {
        let mark = self.mark();
        let (sessions, tokens) = (self.name(Session::TABLE), self.name(Token::TABLE));
        let random = match self.dialect {
            Dialect::Sqlite => "randomblob(16)",
            Dialect::Postgres => "uuid_send(gen_random_uuid())",
        };
        let window = |filter: &str| {
            format!(
                "SELECT * FROM (SELECT \"hash\", \"session\", \"expires\" FROM {tokens} WHERE {filter} ORDER BY \"session\" LIMIT 250) w"
            )
        };
        let mut out = Vec::from([
            format!(
                "DELETE FROM {tokens} WHERE \"hash\" IN (SELECT t.\"hash\" FROM {sessions} s JOIN {tokens} t ON t.\"session\" = s.\"id\" \
                 WHERE s.\"expires\" <= {mark}1 ORDER BY s.\"expires\" LIMIT 500)"
            ),
            format!(
                "DELETE FROM {sessions} WHERE \"id\" IN (SELECT s.\"id\" FROM {sessions} s WHERE s.\"expires\" <= {mark}1 \
                 AND NOT EXISTS (SELECT 1 FROM {tokens} t WHERE t.\"session\" = s.\"id\") ORDER BY s.\"expires\" LIMIT 500)"
            ),
            format!(
                "DELETE FROM {tokens} WHERE \"hash\" IN (SELECT \"hash\" FROM {tokens} WHERE \"session\" IS NULL \
                 AND \"expires\" <= {mark}1 ORDER BY \"session\", \"expires\" LIMIT 500)"
            ),
            format!(
                "DELETE FROM {tokens} WHERE \"hash\" IN (SELECT o.\"hash\" FROM ({} UNION ALL {}) o WHERE o.\"expires\" <= {mark}1 \
                 AND NOT EXISTS (SELECT 1 FROM {sessions} s WHERE s.\"id\" = o.\"session\"))",
                window("\"session\" IS NOT NULL"),
                window(&format!("\"session\" >= (SELECT {random})")),
            ),
        ]);
        // A database can be without the optional tables: the flow of such a table deletes its expired rows.
        for table in CORE.iter().filter(|t| t.name != Session::TABLE.name && t.name != Token::TABLE.name) {
            if table.position("expires").is_none() {
                continue;
            }
            let name = self.name(table);
            let key = joined(table.columns.iter().take(table.key).map(|c| format!("\"{}\"", c.name)), ", ");
            out.push(format!(
                "DELETE FROM {name} WHERE ({key}) IN (SELECT {key} FROM {name} WHERE \"expires\" <= {mark}1 LIMIT 500)"
            ));
        }
        out
    }

    /// Deletes account events before a time, and addresses before another time.
    pub fn prune_events(&self) -> [String; 2] {
        let (name, mark) = (self.name(crate::rows::Event::TABLE), self.mark());
        [
            format!("DELETE FROM {name} WHERE \"time\" < {mark}1"),
            format!("UPDATE {name} SET \"ip\" = NULL WHERE \"ip\" IS NOT NULL AND \"time\" < {mark}1"),
        ]
    }

    /// The tables that [`Sql::after_restore`] empties, each with a statement that counts its rows and one that deletes
    /// them. `features` are the ones that the database has: without `tenant_keys` in it, the keys of tenants stay valid, and
    /// without `owner_keys` the keys of owners. An application that restores a copy of a minute ago can want the second.
    pub fn after_restore_steps(&self, features: &[Feature]) -> Vec<Ending> {
        use crate::rows::{ApiKey, AuthCode, OwnerKey, TenantKey};
        let tenant_keys = features.contains(&Feature::TenantKeys).then_some(TenantKey::TABLE);
        let owner_keys = features.contains(&Feature::OwnerKeys).then_some(OwnerKey::TABLE);
        [Token::TABLE, Session::TABLE, AuthCode::TABLE, ApiKey::TABLE]
            .into_iter()
            .chain(tenant_keys)
            .chain(owner_keys)
            .map(|t| self.ending(t))
            .collect()
    }

    /// The count and the end of every key of an owner, for a restore that keeps them.
    pub fn owner_keys(&self) -> Ending {
        self.ending(crate::rows::OwnerKey::TABLE)
    }

    fn ending(&self, table: &Table) -> Ending {
        Ending {
            table: table.name,
            count: format!("SELECT COUNT(*) FROM {}", self.name(table)),
            delete: format!("DELETE FROM {}", self.name(table)),
        }
    }

    /// Ends every session, token, code and API key, for a database that was restored from a copy: the copy has
    /// sessions that were ended since. `features` as in [`Sql::after_restore_steps`].
    pub fn after_restore(&self, features: &[Feature]) -> String {
        joined(self.after_restore_steps(features).into_iter().map(|s| format!("{};\n", s.delete)), "")
    }

    /// The rows that have no post-quantum protection yet, each with a statement that counts them: device envelopes and
    /// device requests of the suite `x25519` (`NULL` is `x25519` too), and recovery keys without an ML-DSA-65 verifier.
    /// Counts only, no rows.
    pub fn classical_steps(&self) -> Vec<Count> {
        use crate::row::Row as _;
        use crate::rows::{DeviceRequest, Envelope, RecoveryKey};
        let x25519 = |column: &str| format!("(\"{column}\" IS NULL OR \"{column}\" = 'x25519')");
        [
            ("envelopes_x25519", Envelope::TABLE, format!("\"method\" = 'device' AND {}", x25519("suite"))),
            (
                "device_requests_x25519",
                DeviceRequest::TABLE,
                format!("\"enc_key\" IS NOT NULL AND {}", x25519("enc_suite")),
            ),
            ("recovery_keys_ed25519_only", RecoveryKey::TABLE, "\"mldsa\" IS NULL".into()),
        ]
        .into_iter()
        .map(|(name, table, filter)| Count {
            name,
            count: format!("SELECT COUNT(*) FROM {} WHERE {filter}", self.name(table)),
        })
        .collect()
    }

    /// One statement that answers the counts of [`Sql::classical_steps`] as one row, a column for each.
    pub fn classical(&self) -> String {
        let columns =
            joined(self.classical_steps().into_iter().map(|c| format!("({}) AS \"{}\"", c.count, c.name)), ",\n  ");
        format!("SELECT\n  {columns};\n")
    }

    /// Adds the application's own columns to the memberships table.
    pub fn add_member_column(&self, column: &str, kind: crate::row::Kind, default: Option<&str>) -> String {
        let name = self.name(crate::rows::Membership::TABLE);
        let kind = self.dialect.kind(kind);
        let tail = default.map_or_else(String::new, |d| format!(" NOT NULL DEFAULT {d}"));
        format!("ALTER TABLE {name} ADD COLUMN \"{column}\" {kind}{tail};\n")
    }

    pub fn version(&self) -> String {
        format!("SELECT \"version\" FROM {}\"{}\"", self.place, self.prefix.name("meta"))
    }

    /// The SQL from schema version `from` to the current one, if a migration exists.
    pub fn upgrade(&self, from: i64) -> Option<String> {
        crate::schema::upgrade(self.dialect, &self.place, &self.prefix, u32::try_from(from).ok()?)
    }

    pub fn create(&self, features: &[crate::schema::Feature]) -> String {
        crate::schema::create(self.dialect, &self.place, &self.prefix, features)
    }

    /// The SQL that adds the tables of a feature.
    pub fn add_feature(&self, feature: crate::schema::Feature) -> String {
        crate::schema::add_feature(self.dialect, &self.place, &self.prefix, feature)
    }

    /// The SQL that brings the tables of a feature from `level` to the current one. `None` if there is nothing to do.
    pub fn upgrade_feature(&self, feature: Feature, level: u32) -> Option<String> {
        crate::schema::upgrade_feature(self.dialect, &self.place, &self.prefix, feature, level)
    }

    /// The names of the features that the database has, and the level of each.
    pub fn features(&self) -> String {
        format!("SELECT \"name\", \"level\" FROM {}", self.name(crate::rows::FeatureRow::TABLE))
    }

    /// The SQL that a migration runs after the core is current, for the features that the database `has` ([`Sql::features`])
    /// and the ones that the application `needs`: the newer level of each, then the missing tables.
    pub fn migrate_features(&self, has: &[(String, i64)], needs: &[Feature]) -> Vec<String> {
        let newer = has
            .iter()
            .filter_map(|(name, level)| self.upgrade_feature(Feature::parse(name)?, u32::try_from(*level).ok()?));
        let missing = needs.iter().filter(|f| !has.iter().any(|(name, _)| name == f.name()));
        newer.chain(missing.map(|f| self.add_feature(*f))).collect()
    }

    pub const fn prefix(&self) -> &Prefix {
        &self.prefix
    }
}

/// The parameters of [`Sql::write`], in order.
pub fn parameters(write: Write) -> Vec<crate::Value> {
    let version = |n: u64| crate::Value::Int(i64::try_from(n).unwrap_or(-1));
    match write {
        Write::Insert { values, .. } => values,
        Write::Replace { mut values, expect, .. } => {
            values.push(version(expect));
            values
        }
        Write::Delete { mut key, expect, .. } | Write::Require { mut key, expect, .. } => {
            key.push(version(expect));
            key
        }
        Write::DeleteWhere { value, except, .. } => core::iter::once(value).chain(except).collect(),
    }
}
