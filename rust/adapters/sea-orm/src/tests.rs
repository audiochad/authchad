#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::atomic::{AtomicUsize, Ordering};

use super::*;
use auth_chad_core::rows::Used;
use auth_chad_core::schema::Feature;
use auth_chad_testing::conformance;
use sea_orm::{ConnectOptions, Database};

static NEXT: AtomicUsize = AtomicUsize::new(0);

async fn migrated(db: DatabaseConnection) -> SeaOrmStore {
    let prefix = Prefix::default();
    let store = SeaOrmStore::new(db, &prefix).unwrap();
    assert!(matches!(store.check().await, Err(OpenError::SchemaMissing(_))));
    create(store.db(), &prefix, &Feature::ALL).await.unwrap();
    store.check().await.unwrap();
    store
}

async fn sqlite() -> Option<SeaOrmStore> {
    let mut options = ConnectOptions::new("sqlite::memory:");
    options.max_connections(1).sqlx_logging(false);
    Some(migrated(Database::connect(options).await.unwrap()).await)
}

/// A disposable database, or nothing: the tests then pass without a check.
async fn postgres() -> Option<SeaOrmStore> {
    let url = std::env::var("AUTH_CHAD_TEST_PG").ok().filter(|u| !u.is_empty())?;
    let schema = format!("so{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let first = Database::connect(&url).await.unwrap();
    first.execute_unprepared(&format!("CREATE SCHEMA {schema}")).await.unwrap();
    let mut options = ConnectOptions::new(url);
    options.max_connections(4).sqlx_logging(false).set_schema_search_path(schema);
    Some(migrated(Database::connect(options).await.unwrap()).await)
}

mod on_sqlite {
    use super::*;
    conformance!(optional sqlite());
}

mod on_postgres {
    use super::*;
    conformance!(optional postgres());
}

async fn one_wins(store: SeaOrmStore) {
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
        match t.await.unwrap() {
            Ok(()) => won += 1,
            Err(e) => assert_eq!(e, CommitError::Stale("used")),
        }
    }
    assert_eq!(won, 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_commits_use_a_row_once_on_postgres() {
    let Some(store) = postgres().await else { return };
    one_wins(store).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_commits_use_a_row_once_on_sqlite() {
    let path = std::env::temp_dir().join(format!("auth-chad-sea-orm-{}.db", std::process::id()));
    std::fs::remove_file(&path).ok();
    let mut options = ConnectOptions::new(format!("sqlite://{}?mode=rwc", path.display()));
    options.max_connections(4).sqlx_logging(false);
    let store = migrated(Database::connect(options).await.unwrap()).await;
    one_wins(store).await;
    for end in ["", "-wal", "-shm"] {
        std::fs::remove_file(format!("{}{end}", path.display())).ok();
    }
}

#[tokio::test]
async fn the_application_shares_the_transaction() {
    let store = sqlite().await.unwrap();
    store.db().execute_unprepared("CREATE TABLE mine (id INTEGER PRIMARY KEY)").await.unwrap();
    let mark = |n| Used { hash: [n; 32], expires: UnixTime(9) };
    for (n, keep) in [(1, true), (2, false)] {
        let tx = store.begin().await.unwrap();
        apply(&tx, store.sql(), vec![Write::insert(mark(n))]).await.unwrap();
        tx.execute_unprepared(&format!("INSERT INTO mine VALUES ({n})")).await.unwrap();
        if keep {
            tx.commit().await.unwrap();
        } else {
            tx.rollback().await.unwrap();
        }
        assert_eq!(store.get::<Used>(&mark(n).key()).await.unwrap().is_some(), keep);
    }
    let rows = Statement::from_string(DbBackend::Sqlite, "SELECT id FROM mine");
    assert_eq!(store.db().query_all_raw(rows).await.unwrap().len(), 1);
}

#[tokio::test]
async fn after_restore_counts_or_deletes_every_secret() {
    let store = sqlite().await.unwrap();
    let key = "INSERT INTO auth_tenant_api_keys (hash, id, tenant, created_by, name, scope, created, expires, version) \
               VALUES (x'01', x'01', x'01', x'01', 'sync', 'read', 0, 9, 1)";
    store.db().execute_unprepared(key).await.unwrap();
    let key = "INSERT INTO auth_owner_api_keys (hash, id, owner, label, name, scope, created, expires, version) \
               VALUES (x'01', x'01', 'acct_1', 'live', 'sync', 'read', 0, 9, 1)";
    store.db().execute_unprepared(key).await.unwrap();
    let core = [("tokens", 0), ("sessions", 0), ("codes", 0), ("api_keys", 0)];
    for (dry_run, keep_owner_keys, tenant, owner) in
        [(true, true, 1, 1), (true, false, 1, 1), (false, true, 1, 1), (false, false, 0, 1), (false, false, 0, 0)]
    {
        let found = after_restore(store.db(), store.sql(), Restore { dry_run, keep_owner_keys }).await.unwrap();
        let mut ended = [&core[..], &[("tenant_api_keys", tenant)]].concat();
        let mut kept = Vec::new();
        if keep_owner_keys { &mut kept } else { &mut ended }.push(("owner_api_keys", owner));
        assert_eq!(found, Restored { ended, kept }, "dry_run: {dry_run}, keep_owner_keys: {keep_owner_keys}");
    }

    let mut options = ConnectOptions::new("sqlite::memory:");
    options.max_connections(1).sqlx_logging(false);
    let db = Database::connect(options).await.unwrap();
    let prefix = Prefix::default();
    create(&db, &prefix, &[]).await.unwrap();
    let store = SeaOrmStore::new(db, &prefix).unwrap();
    let keep = Restore { keep_owner_keys: true, ..Restore::default() };
    let none = Restored { ended: core.into(), kept: vec![] };
    assert_eq!(after_restore(store.db(), store.sql(), keep).await.unwrap(), none, "a database without the tables");
    assert_eq!(prune(store.db(), store.sql(), UnixTime(1)).await, Ok(0), "and its cleanup");
}

#[tokio::test]
async fn classical_counts_x25519_rows_and_ed25519_only_verifiers() {
    let store = sqlite().await.unwrap();
    let db = store.db();
    let zero = [("envelopes_x25519", 0), ("device_requests_x25519", 0), ("recovery_keys_ed25519_only", 0)];
    assert_eq!(classical(db, store.sql()).await.unwrap(), zero);
    db.execute_unprepared(
        "INSERT INTO auth_envelopes (user, kid, method, envelope, created, suite, version) VALUES \
         (x'01', 'device:a', 'device', x'00', 0, 'x25519', 1), (x'01', 'device:b', 'device', x'00', 0, NULL, 1), \
         (x'01', 'device:c', 'device', x'00', 0, 'xwing', 1), (x'01', 'passkey:d', 'passkey', x'00', 0, NULL, 1); \
         INSERT INTO auth_recovery_keys (user, verifier, created, mldsa, mldsa_added, version) VALUES \
         (x'01', x'00', 0, NULL, NULL, 1), (x'02', x'00', 0, x'00', NULL, 1);",
    )
    .await
    .unwrap();
    let counts = classical(db, store.sql()).await.unwrap();
    assert_eq!(counts, [("envelopes_x25519", 2), ("device_requests_x25519", 0), ("recovery_keys_ed25519_only", 1)]);
}

#[test]
fn other_databases_are_refused() {
    assert!(matches!(sql(DbBackend::MySql, &Prefix::default()), Err(OpenError::Backend)));
}

#[tokio::test]
async fn version_9_becomes_the_current_version_in_one_step() {
    let store = sqlite().await.unwrap();
    let db = store.db();
    let back = "ALTER TABLE auth_sessions DROP COLUMN method; ALTER TABLE auth_identities DROP COLUMN revoked; ALTER TABLE auth_api_keys DROP COLUMN replaced; UPDATE auth_meta SET version = 9;";
    db.execute_unprepared(back).await.unwrap();
    assert!(matches!(store.check().await, Err(OpenError::Version(9))));
    upgrade(db, &Prefix::default(), &[]).await.unwrap();
    store.check().await.unwrap();
    db.execute_unprepared("SELECT method FROM auth_sessions; SELECT revoked FROM auth_identities").await.unwrap();
}

#[tokio::test]
async fn upgrade_adds_the_core_tables_since_version_4_and_features_on_demand() {
    let store = sqlite().await.unwrap();
    let db = store.db();
    db.execute_unprepared(
        "DROP TABLE auth_tenants; DROP TABLE auth_memberships; DROP TABLE auth_places; DROP TABLE auth_limits; DROP TABLE auth_leases; DROP TABLE auth_features; ALTER TABLE auth_device_requests DROP COLUMN enc_key; ALTER TABLE auth_device_requests DROP COLUMN enc_suite; ALTER TABLE auth_envelopes DROP COLUMN suite; ALTER TABLE auth_recovery_keys DROP COLUMN mldsa; ALTER TABLE auth_recovery_keys DROP COLUMN mldsa_added; ALTER TABLE auth_sessions DROP COLUMN method; ALTER TABLE auth_identities DROP COLUMN revoked; ALTER TABLE auth_api_keys DROP COLUMN replaced; UPDATE auth_meta SET version = 4;",
    )
    .await
    .unwrap();
    assert!(matches!(store.check().await, Err(OpenError::Version(4))));
    upgrade(db, &Prefix::default(), &[]).await.unwrap();
    store.check().await.unwrap();
    assert_eq!(auth_chad_core::store::missing(&store, &[Feature::Tenants]).await, Ok(Some(Feature::Tenants)));
    upgrade(db, &Prefix::default(), &[Feature::Tenants]).await.unwrap();
    upgrade(db, &Prefix::default(), &[Feature::Tenants]).await.unwrap();
    assert_eq!(auth_chad_core::store::missing(&store, &[Feature::Tenants]).await, Ok(None));
    assert_eq!(auth_chad_core::store::missing(&store, &[Feature::Places]).await, Ok(Some(Feature::Places)));
    db.execute_unprepared("UPDATE auth_meta SET version = 3").await.unwrap();
    assert!(matches!(upgrade(db, &Prefix::default(), &[]).await, Err(OpenError::Version(3))));
}
