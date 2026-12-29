#![allow(clippy::unwrap_used)]

use super::*;
use auth_chad_core::rows::{Used, User};
use auth_chad_core::schema::Feature;
use auth_chad_core::{Row, UserId};
use auth_chad_testing::conformance;

conformance!(async { super::SqliteStore::in_memory(&Prefix::default()).unwrap() });

mod other_prefix {
    use super::*;
    conformance!(async { super::SqliteStore::in_memory(&Prefix::new("").unwrap()).unwrap() });
}

fn user(n: u8) -> User {
    User {
        id: UserId([n; 16]),
        identifier: None,
        created: UnixTime(1),
        disabled: false,
        hold_until: None,
        recovered_at: None,
    }
}

struct Dir(std::path::PathBuf);

impl Drop for Dir {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).ok();
    }
}

fn dir(name: &str) -> Dir {
    let dir = std::env::temp_dir().join(format!("auth-chad-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    Dir(dir)
}

#[tokio::test]
async fn a_wrong_prefix_does_not_open() {
    let dir = dir("prefix");
    let path = dir.0.join("a.db");
    let a = Prefix::default();
    assert!(SqliteStore::open(&path, &a, 1).is_err(), "no file");
    SqliteStore::create(&path, &a, 1, &[]).unwrap().commit(vec![Write::insert(user(1))]).await.unwrap();
    let b = Prefix::new("auht_").unwrap();
    assert!(matches!(SqliteStore::open(&path, &b, 1), Err(OpenError::SchemaMissing(p)) if p == "auht_"));
    let again = SqliteStore::open(&path, &a, 1).unwrap();
    assert!(again.get::<User>(&user(1).key()).await.unwrap().is_some());
    SqliteStore::create(&path, &b, 1, &[]).unwrap();
    let other = SqliteStore::open(&path, &b, 1).unwrap();
    assert!(other.get::<User>(&user(1).key()).await.unwrap().is_none(), "two installations share nothing");
}

#[tokio::test]
async fn the_application_shares_the_transaction() {
    let store = SqliteStore::in_memory(&Prefix::default()).unwrap();
    let setup = "CREATE TABLE notes (owner BLOB NOT NULL REFERENCES auth_users (id), text TEXT NOT NULL) STRICT";
    store.commit_with(vec![], move |tx| tx.execute_batch(setup).map_err(|_| CommitError::Backend)).await.unwrap();
    let note = |tx: &Transaction<'_>, owner: [u8; 16]| {
        tx.execute("INSERT INTO notes VALUES (?1, 'hello')", [owner]).map(|_| ()).map_err(|_| CommitError::Backend)
    };
    store.commit_with(vec![Write::insert(user(1))], move |tx| note(tx, [1; 16])).await.unwrap();

    let failed = store.commit_with(vec![Write::insert(user(2))], move |tx| note(tx, [9; 16])).await;
    assert_eq!(failed, Err(CommitError::Backend), "no such user");
    assert!(store.get::<User>(&user(2).key()).await.unwrap().is_none(), "the auth write rolled back");

    let refused = store.commit_with(vec![Write::insert(user(1))], move |tx| note(tx, [1; 16])).await;
    assert_eq!(refused, Err(CommitError::Duplicate("users")));
    let count = |tx: &Transaction<'_>| {
        tx.query_row("SELECT COUNT(*) FROM notes", [], |r| r.get::<_, i64>(0)).map_err(|_| CommitError::Backend)
    };
    assert_eq!(store.commit_with(vec![], count).await, Ok(1), "the application write rolled back");
}

#[tokio::test]
async fn concurrent_commits_use_a_row_once() {
    let store = SqliteStore::in_memory(&Prefix::default()).unwrap();
    let mark = Used { hash: [1; 32], expires: UnixTime(9) };
    store.commit(vec![Write::insert(mark.clone())]).await.unwrap();
    let stored = store.get::<Used>(&mark.key()).await.unwrap().unwrap();
    let tries: Vec<_> = (0..16)
        .map(|_| {
            let (store, delete) = (store.clone(), stored.delete());
            tokio::spawn(async move { store.commit(vec![delete]).await })
        })
        .collect();
    let mut won = 0;
    for t in tries {
        won += usize::from(t.await.unwrap().is_ok());
    }
    assert_eq!(won, 1);
}

#[test]
fn the_reference_schema_is_current() {
    let sql = sql(&Prefix::default());
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../schema/");
    let files = [
        ("sqlite.sql", sql.create(&[])),
        ("sqlite.tenants.sql", sql.add_feature(Feature::Tenants)),
        ("sqlite.places.sql", sql.add_feature(Feature::Places)),
        ("sqlite.passwords.sql", sql.add_feature(Feature::Passwords)),
        ("sqlite.totp.sql", sql.add_feature(Feature::Totp)),
        ("sqlite.tenant_keys.sql", sql.add_feature(Feature::TenantKeys)),
        ("sqlite.owner_keys.sql", sql.add_feature(Feature::OwnerKeys)),
    ];
    for (name, want) in files {
        let path = format!("{dir}{name}");
        if std::env::var_os("AUTH_CHAD_BLESS").is_some() {
            std::fs::write(&path, &want).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap_or_default(), want, "{name}: run with AUTH_CHAD_BLESS=1");
    }
}

#[tokio::test]
async fn version_4_gets_the_core_tables_then_features_and_keeps_its_rows() {
    let dir = dir("upgrade");
    let path = dir.0.join("a.db");
    let prefix = Prefix::default();
    SqliteStore::create(&path, &prefix, 1, &[]).unwrap().commit(vec![Write::insert(user(1))]).await.unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "DROP TABLE auth_limits; DROP TABLE auth_leases; DROP TABLE auth_features;
         ALTER TABLE auth_device_requests DROP COLUMN enc_key; ALTER TABLE auth_device_requests DROP COLUMN enc_suite;
         ALTER TABLE auth_envelopes DROP COLUMN suite; ALTER TABLE auth_recovery_keys DROP COLUMN mldsa; ALTER TABLE auth_recovery_keys DROP COLUMN mldsa_added;
         ALTER TABLE auth_sessions DROP COLUMN method; ALTER TABLE auth_identities DROP COLUMN revoked; ALTER TABLE auth_api_keys DROP COLUMN replaced; UPDATE auth_meta SET version = 4;",
    )
    .unwrap();
    drop(conn);
    assert!(matches!(SqliteStore::open(&path, &prefix, 1), Err(OpenError::Version(4))), "opening never migrates");
    let store = SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    assert!(store.get::<User>(&[UserId([1; 16]).store()]).await.unwrap().is_some());
    let tables = |path: &std::path::Path| {
        let conn = Connection::open(path).unwrap();
        let mut q = conn.prepare("SELECT name FROM sqlite_master WHERE type = 'table' ORDER BY name").unwrap();
        q.query_map([], |r| r.get::<_, String>(0)).unwrap().collect::<Result<Vec<_>, _>>().unwrap()
    };
    let have = tables(&path);
    assert!(have.contains(&"auth_leases".to_owned()) && !have.contains(&"auth_tenants".to_owned()));
    assert_eq!(auth_chad_core::store::missing(&store, &Feature::ALL).await, Ok(Some(Feature::Tenants)));
    SqliteStore::create(&path, &prefix, 1, &[Feature::Places]).unwrap();
    SqliteStore::create(&path, &prefix, 1, &[Feature::Places]).unwrap();
    let have = tables(&path);
    assert!(have.contains(&"auth_places".to_owned()) && !have.contains(&"auth_memberships".to_owned()));
    assert_eq!(auth_chad_core::store::missing(&store, &[Feature::Places]).await, Ok(None));
    assert!(SqliteStore::open(&path, &prefix, 1).is_ok());
    let conn = Connection::open(&path).unwrap();
    conn.execute("UPDATE auth_meta SET version = 3", []).unwrap();
    drop(conn);
    assert!(matches!(SqliteStore::create(&path, &prefix, 1, &[]), Err(OpenError::Version(3))), "no migration from 3");
}

#[tokio::test]
async fn version_6_gets_the_encryption_key_of_device_requests() {
    use auth_chad_core::rows::{DeviceRequest, RequestState};
    use auth_chad_core::{DeviceId, Tenant};
    let dir = dir("upgrade6");
    let path = dir.0.join("a.db");
    let prefix = Prefix::default();
    SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "ALTER TABLE auth_device_requests DROP COLUMN enc_key; ALTER TABLE auth_device_requests DROP COLUMN enc_suite;
         ALTER TABLE auth_envelopes DROP COLUMN suite; ALTER TABLE auth_recovery_keys DROP COLUMN mldsa; ALTER TABLE auth_recovery_keys DROP COLUMN mldsa_added;
         ALTER TABLE auth_sessions DROP COLUMN method; ALTER TABLE auth_identities DROP COLUMN revoked; ALTER TABLE auth_api_keys DROP COLUMN replaced; UPDATE auth_meta SET version = 6;",
    )
    .unwrap();
    drop(conn);
    assert!(matches!(SqliteStore::open(&path, &prefix, 1), Err(OpenError::Version(6))));
    let store = SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    let request = DeviceRequest {
        hash: [1; 32],
        user_code: [2; 32],
        tenant: Tenant::ROOT,
        device: DeviceId([3; 16]),
        name: "laptop".into(),
        public_key: "{}".into(),
        jkt: [4; 32],
        scope: String::new(),
        data: String::new(),
        ip: None,
        created: UnixTime(1),
        expires: UnixTime(2),
        state: RequestState::Pending,
        last_poll: None,
        enc_key: Some(vec![5; 32]),
        enc_suite: Some(auth_chad_core::rows::DeviceSuite::X25519),
    };
    store.commit(vec![Write::insert(request.clone())]).await.unwrap();
    let got = store.get::<DeviceRequest>(&[[1u8; 32].store()]).await.unwrap().unwrap();
    assert_eq!(got.row, request);
}

#[tokio::test]
async fn version_7_marks_the_device_keys_and_envelopes_x25519() {
    use auth_chad_core::rows::{DeviceSuite, Envelope};
    let dir = dir("upgrade7");
    let path = dir.0.join("a.db");
    let prefix = Prefix::default();
    SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "ALTER TABLE auth_device_requests DROP COLUMN enc_suite; ALTER TABLE auth_envelopes DROP COLUMN suite;
         ALTER TABLE auth_recovery_keys DROP COLUMN mldsa; ALTER TABLE auth_recovery_keys DROP COLUMN mldsa_added;
         INSERT INTO auth_device_requests VALUES (x'01', x'02', x'00000000000000000000000000000000', x'03', 'laptop',
           '{}', x'04', '', '', NULL, 1, 2, 'pending', NULL, x'05', 1);
         INSERT INTO auth_device_requests VALUES (x'11', x'12', x'00000000000000000000000000000000', x'13', 'ci',
           '{}', x'14', '', '', NULL, 1, 2, 'pending', NULL, NULL, 1);
         INSERT INTO auth_envelopes VALUES (x'01010101010101010101010101010101', 'device:x', 'device', x'00', 1, 1);
         INSERT INTO auth_envelopes VALUES (x'01010101010101010101010101010101', 'abc', 'prf', x'00', 1, 1);
         ALTER TABLE auth_sessions DROP COLUMN method; ALTER TABLE auth_identities DROP COLUMN revoked; ALTER TABLE auth_api_keys DROP COLUMN replaced; UPDATE auth_meta SET version = 7;",
    )
    .unwrap();
    drop(conn);
    assert!(matches!(SqliteStore::open(&path, &prefix, 1), Err(OpenError::Version(7))));
    let store = SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    let request = |hash: &[u8]| {
        let conn = Connection::open(&path).unwrap();
        conn.query_row("SELECT enc_suite FROM auth_device_requests WHERE hash = ?1", [hash], |r| {
            r.get::<_, Option<String>>(0)
        })
        .unwrap()
    };
    assert_eq!(request(&[1]).as_deref(), Some("x25519"));
    assert_eq!(request(&[0x11]), None, "no key, no suite");
    let key = |kid: &str| [UserId([1; 16]).store(), String::from(kid).store()];
    let device = store.get::<Envelope>(&key("device:x")).await.unwrap().unwrap();
    assert_eq!(device.row.suite, Some(DeviceSuite::X25519));
    let passkey = store.get::<Envelope>(&key("abc")).await.unwrap().unwrap();
    assert_eq!(passkey.row.suite, None, "a passkey's envelope has no suite");
}

#[tokio::test]
async fn version_8_gets_the_ml_dsa_key_of_recovery_keys() {
    use auth_chad_core::rows::RecoveryKey;
    let dir = dir("upgrade8");
    let path = dir.0.join("a.db");
    let prefix = Prefix::default();
    let old =
        RecoveryKey { user: UserId([1; 16]), verifier: [2; 32], created: UnixTime(1), mldsa: None, mldsa_added: None };
    let store = SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    store.commit(vec![Write::insert(old.clone())]).await.unwrap();
    drop(store);
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "ALTER TABLE auth_recovery_keys DROP COLUMN mldsa; ALTER TABLE auth_recovery_keys DROP COLUMN mldsa_added;
         ALTER TABLE auth_sessions DROP COLUMN method; ALTER TABLE auth_identities DROP COLUMN revoked; ALTER TABLE auth_api_keys DROP COLUMN replaced; UPDATE auth_meta SET version = 8;",
    )
    .unwrap();
    drop(conn);
    assert!(matches!(SqliteStore::open(&path, &prefix, 1), Err(OpenError::Version(8))));
    let store = SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    let got = store.get::<RecoveryKey>(&[UserId([1; 16]).store()]).await.unwrap().unwrap();
    assert_eq!(got.row, old, "a verifier of Ed25519 only");
    let composite = RecoveryKey { mldsa: Some(vec![3; 1952]), mldsa_added: Some(UnixTime(2)), ..old };
    store.commit(vec![got.replace(composite.clone())]).await.unwrap();
    assert_eq!(store.get::<RecoveryKey>(&[UserId([1; 16]).store()]).await.unwrap().unwrap().row, composite);
}

/// A release before version 10 could let a registered client expire before its refresh tokens.
#[tokio::test]
async fn version_9_keeps_registered_clients_as_long_as_their_refresh_tokens() {
    use auth_chad_core::rows::{Client, ClientKind, Grant, Token, TokenKind};
    use auth_chad_core::{GrantId, Tenant};
    let dir = dir("upgrade9clients");
    let path = dir.0.join("a.db");
    let prefix = Prefix::default();
    let client = |id: &str, kind| Client {
        id: id.into(),
        kind,
        name: String::new(),
        redirect_uris: "[]".into(),
        jwks: None,
        created: UnixTime(1),
        expires: UnixTime(100),
    };
    let grant = Grant {
        id: GrantId([1; 16]),
        tenant: Tenant::ROOT,
        user: UserId([1; 16]),
        client: "used".into(),
        scope: "read".into(),
        audience: "https://api.example.com".into(),
        jkt: None,
        created: UnixTime(1),
        last_used: UnixTime(1),
    };
    let refresh = |n: u8, expires| Token {
        hash: [n; 32],
        kind: TokenKind::Refresh,
        tenant: Tenant::ROOT,
        user: Some(UserId([1; 16])),
        device: None,
        session: None,
        grant: Some(grant.id),
        jkt: None,
        used: false,
        expires: UnixTime(expires),
    };
    let store = SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    let rows = vec![
        Write::insert(client("used", ClientKind::Registered)),
        Write::insert(client("unused", ClientKind::Registered)),
        Write::insert(grant.clone()),
        Write::insert(refresh(1, 5000)),
        Write::insert(refresh(2, 4000)),
    ];
    store.commit(rows).await.unwrap();
    drop(store);
    let conn = Connection::open(&path).unwrap();
    let back = "ALTER TABLE auth_sessions DROP COLUMN method; ALTER TABLE auth_identities DROP COLUMN revoked; ALTER TABLE auth_api_keys DROP COLUMN replaced; UPDATE auth_meta SET version = 9;";
    conn.execute_batch(back).unwrap();
    let store = SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    let expires = async |id: &str| store.get::<Client>(&[Value::Text(id.into())]).await.unwrap().unwrap().row.expires;
    assert_eq!(expires("used").await, UnixTime(5000 + 30 * 24 * 60 * 60));
    assert_eq!(expires("unused").await, UnixTime(100));
}

#[tokio::test]
async fn version_9_gets_the_method_of_sessions_and_the_revocation_of_identities() {
    use auth_chad_core::rows::{Session, SessionKind};
    use auth_chad_core::{Method, SessionId, Tenant};
    let dir = dir("upgrade9");
    let path = dir.0.join("a.db");
    let prefix = Prefix::default();
    let old = Session {
        id: SessionId([2; 16]),
        user: UserId([1; 16]),
        tenant: Tenant::ROOT,
        kind: SessionKind::Cookie,
        jkt: None,
        method: Method::Passkey,
        credential: vec![7],
        created: UnixTime(1),
        renewed: UnixTime(1),
        proved_at: UnixTime(1),
        parent: None,
        actor: None,
        read_only: false,
        expires: UnixTime(9),
    };
    let store = SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    let token = |n: u8, session| auth_chad_core::rows::Token {
        hash: [n; 32],
        kind: auth_chad_core::rows::TokenKind::Cookie,
        tenant: Tenant::ROOT,
        user: Some(UserId([1; 16])),
        device: None,
        session: Some(SessionId(session)),
        grant: None,
        jkt: None,
        used: false,
        expires: UnixTime(9),
    };
    let rows = [Write::insert(old.clone()), Write::insert(token(1, [2; 16])), Write::insert(token(2, [3; 16]))];
    store.commit(rows.into()).await.unwrap();
    drop(store);
    let conn = Connection::open(&path).unwrap();
    let back = "ALTER TABLE auth_sessions DROP COLUMN method; ALTER TABLE auth_identities DROP COLUMN revoked; \
        DROP INDEX auth_tokens_session_expires; CREATE INDEX auth_tokens_session ON auth_tokens (session); \
        CREATE INDEX auth_tokens_expires ON auth_tokens (expires); ALTER TABLE auth_api_keys DROP COLUMN replaced; UPDATE auth_meta SET version = 9;";
    conn.execute_batch(back).unwrap();
    assert!(matches!(SqliteStore::open(&path, &prefix, 1), Err(OpenError::Version(9))));
    let store = SqliteStore::create(&path, &prefix, 1, &[]).unwrap();
    let identity = auth_chad_core::rows::ExternalIdentity {
        issuer: "https://id.example.org".into(),
        subject: "1".into(),
        user: UserId([1; 16]),
        email: None,
        linked: UnixTime(1),
        checked: UnixTime(1),
        revoked: Some(UnixTime(2)),
    };
    store.commit(vec![Write::insert(identity)]).await.unwrap();
    let key = [old.id.store()];
    assert_eq!(store.get::<Session>(&key).await.unwrap().unwrap().row, old, "a row from before is a passkey session");
    let indexes = "SELECT group_concat(name) FROM (SELECT name FROM sqlite_master WHERE tbl_name = 'auth_tokens' \
        AND type = 'index' AND sql IS NOT NULL ORDER BY name)";
    let names: String = conn.query_row(indexes, [], |r| r.get(0)).unwrap();
    assert_eq!(names, "auth_tokens_device,auth_tokens_grant,auth_tokens_session_expires,auth_tokens_user");
    let kept: String =
        conn.query_row("SELECT group_concat(hex(substr(hash, 1, 1))) FROM auth_tokens", [], |r| r.get(0)).unwrap();
    assert_eq!(kept, "01", "the token without its session is gone");
    conn.execute("UPDATE auth_sessions SET method = 'later'", []).unwrap();
    assert!(store.get::<Session>(&key).await.is_err(), "an unknown method is refused");
}

#[tokio::test]
async fn keys_of_version_10_can_have_more_than_one_secret() {
    use auth_chad_core::rows::{ApiKey, TenantKey};
    use auth_chad_core::store::outdated;
    use auth_chad_core::{KeyId, Tenant};
    let dir = dir("upgrade10");
    let path = dir.0.join("a.db");
    let prefix = Prefix::default();
    drop(SqliteStore::create(&path, &prefix, 1, &[Feature::TenantKeys]).unwrap());
    let old = |table: &str| {
        format!(
            "DROP INDEX auth_{table}_id; ALTER TABLE auth_{table} DROP COLUMN replaced;
             CREATE UNIQUE INDEX auth_{table}_id ON auth_{table} (id);"
        )
    };
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(&format!(
        "{}{} DROP INDEX auth_tenant_api_keys_expires;
         INSERT INTO auth_tenant_api_keys VALUES (zeroblob(32), zeroblob(16), zeroblob(16), zeroblob(16), 'sync', 'read', 0, 9, NULL, NULL, 1);
         UPDATE auth_features SET level = 1;",
        old("api_keys"),
        old("tenant_api_keys"),
    ))
    .unwrap();
    let store = SqliteStore::open(&path, &prefix, 1).unwrap();
    assert_eq!(outdated(&store, &[Feature::TenantKeys]).await, Ok(Some(Feature::TenantKeys)), "an older level");
    conn.execute_batch("UPDATE auth_meta SET version = 10").unwrap();
    for _ in 0..2 {
        drop(SqliteStore::create(&path, &prefix, 1, &[]).unwrap());
    }
    let store = SqliteStore::open(&path, &prefix, 1).unwrap();
    assert_eq!(outdated(&store, &[Feature::TenantKeys]).await, Ok(None), "also when the application does not name it");
    let key = store.get::<TenantKey>(&[[0_u8; 32].store()]).await.unwrap().unwrap().row;
    assert_eq!(key.replaced, None);
    let own = ApiKey {
        hash: [1; 32],
        id: KeyId([1; 16]),
        tenant: Tenant::ROOT,
        user: UserId([1; 16]),
        name: "own".into(),
        scope: "read".into(),
        created: UnixTime(0),
        expires: UnixTime(9),
        last_used: None,
        last_ip: None,
        replaced: Some(UnixTime(1)),
    };
    let next = [
        Write::insert(TenantKey { hash: [1; 32], ..key }),
        Write::insert(own.clone()),
        Write::insert(ApiKey { hash: [2; 32], replaced: None, ..own }),
    ];
    store.commit(next.into()).await.unwrap();
}

#[test]
fn a_range_of_ends_searches_an_index() {
    use auth_chad_core::row::Row as _;
    use auth_chad_core::rows::{ApiKey, OwnerKey, TenantKey};
    use auth_chad_core::store::Between;
    let conn = Connection::open_in_memory().unwrap();
    let sql = Sql::new(Dialect::Sqlite, "", &Prefix::default());
    conn.execute_batch(&sql.create(&[Feature::TenantKeys, Feature::OwnerKeys])).unwrap();
    for table in [ApiKey::TABLE, TenantKey::TABLE, OwnerKey::TABLE] {
        let text = sql.between(&Between { table, column: "expires", after: UnixTime(1), until: UnixTime(2) });
        let mut plan = conn.prepare(&format!("EXPLAIN QUERY PLAN {text}")).unwrap();
        let steps: Vec<String> = plan.query_map([1, 2], |r| r.get(3)).unwrap().map(Result::unwrap).collect();
        assert!(steps.len() == 1 && steps[0].starts_with("SEARCH "), "{steps:?}");
    }
}

/// The cost of a pass must not grow with the rows that stay. Each statement reads an index, a key or a window of rows.
#[test]
fn every_prune_statement_searches_an_index() {
    let conn = Connection::open_in_memory().unwrap();
    let sql = Sql::new(Dialect::Sqlite, "", &Prefix::default());
    conn.execute_batch(&sql.create(&[])).unwrap();
    for text in sql.prune() {
        let mut plan = conn.prepare(&format!("EXPLAIN QUERY PLAN {text}")).unwrap();
        let steps: Vec<String> = plan.query_map([0], |r| r.get(3)).unwrap().map(Result::unwrap).collect();
        let scans =
            steps.iter().filter(|s| s.starts_with("SCAN ") && !["SCAN w", "SCAN CONSTANT ROW"].contains(&s.as_str()));
        assert_eq!(scans.count(), 0, "{text}\n{steps:?}");
    }
}

#[tokio::test]
async fn expired_rows_with_a_key_of_two_columns_are_pruned() {
    use auth_chad_core::rows::Limit;
    let store = SqliteStore::in_memory(&Prefix::default()).unwrap();
    let row = |id: u8, expires: u64| Write::insert(Limit { hash: [1; 32], id: [id; 16], expires: UnixTime(expires) });
    store.commit(vec![row(1, 60), row(2, 60), row(3, 120)]).await.unwrap();
    assert_eq!(store.prune(UnixTime(60)).await.unwrap(), 2);
    assert_eq!(store.prune(UnixTime(120)).await.unwrap(), 1);
}

auth_chad_core::member_columns! {
    struct Role { role: String, seat: Option<u32> }
}

#[tokio::test]
async fn memberships_have_the_applications_columns() {
    use auth_chad_core::Tenant;
    use auth_chad_core::member::{self, Member};
    use auth_chad_core::rows::{MemberState, Membership};
    let dir = dir("member");
    let path = dir.0.join("a.db");
    let store = SqliteStore::create(&path, &Prefix::default(), 1, &[Feature::Tenants]).unwrap();
    let conn = Connection::open(&path).unwrap();
    conn.execute_batch(
        "ALTER TABLE auth_memberships ADD COLUMN role TEXT NOT NULL DEFAULT 'member';
         ALTER TABLE auth_memberships ADD COLUMN seat INTEGER;",
    )
    .unwrap();
    drop(conn);
    let (t, u) = (Tenant([5; 16]), UserId([1; 16]));
    let row = Membership { tenant: t, user: u, state: MemberState::Active };
    store
        .commit_with(vec![Write::insert(user(1)), Write::insert(row)], move |tx| {
            tx.execute("UPDATE auth_memberships SET seat = 3", []).map(|_| ()).map_err(|_| CommitError::Backend)
        })
        .await
        .unwrap();
    let got: Option<Member<Role>> = member::read(&store, t, u).await.unwrap();
    assert_eq!(
        got.map(|m| (m.state, m.columns)),
        Some((MemberState::Active, Role { role: "member".into(), seat: Some(3) }))
    );
    assert!(member::read::<Role>(&store, Tenant([6; 16]), u).await.unwrap().is_none());
    let plain = store.get::<Membership>(&[t.store(), u.store()]).await.unwrap().unwrap();
    store.commit(vec![plain.replace(Membership { state: MemberState::Suspended, ..plain.row.clone() })]).await.unwrap();
    let got = member::read::<Role>(&store, t, u).await.unwrap().unwrap();
    assert_eq!((got.state, got.columns.role.as_str()), (MemberState::Suspended, "member"), "library writes keep them");
}
