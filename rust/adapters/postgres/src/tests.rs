#![allow(clippy::unwrap_used)]

use super::*;
use auth_chad_core::Row as _;
use auth_chad_core::rows::Used;
use auth_chad_core::schema::Feature;
use auth_chad_testing::conformance;

/// A disposable database, or nothing: the tests then pass without a check.
fn url() -> Option<String> {
    std::env::var("AUTH_CHAD_TEST_PG").ok().filter(|u| !u.is_empty())
}

async fn connect(url: &str) -> Client {
    let (client, connection) = tokio_postgres::connect(url, tokio_postgres::NoTls).await.unwrap();
    tokio::spawn(async move { connection.await.is_ok() });
    client
}

static NEXT: AtomicUsize = AtomicUsize::new(0);

async fn store() -> Option<PostgresStore> {
    let url = url()?;
    let schema = format!("t{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let mut first = connect(&url).await;
    first.batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}")).await.unwrap();
    let prefix = Prefix::default();
    assert!(matches!(
        PostgresStore::new(vec![connect(&url).await], &schema, &prefix).await,
        Err(OpenError::SchemaMissing(_))
    ));
    migrate(&mut first, &sql(&schema, &prefix).unwrap(), &Feature::ALL).await.unwrap();
    migrate(&mut first, &sql(&schema, &prefix).unwrap(), &Feature::ALL).await.unwrap();
    Some(PostgresStore::new(vec![first, connect(&url).await, connect(&url).await], &schema, &prefix).await.unwrap())
}

conformance!(optional store());

#[tokio::test(flavor = "multi_thread")]
async fn concurrent_commits_use_a_row_once() {
    let Some(store) = store().await else { return };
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
fn schema_names() {
    for bad in ["", "Public", "a b", "a\"", "pg_x", "1a"] {
        assert!(sql(bad, &Prefix::default()).is_err(), "{bad}");
    }
}

#[test]
fn the_reference_schema_is_current() {
    let sql = sql("public", &Prefix::default()).unwrap();
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../schema/");
    let files = [
        ("postgres.sql".to_owned(), sql.create(&[])),
        ("postgres.tenants.sql".to_owned(), sql.add_feature(Feature::Tenants)),
        ("postgres.places.sql".to_owned(), sql.add_feature(Feature::Places)),
        ("postgres.passwords.sql".to_owned(), sql.add_feature(Feature::Passwords)),
        ("postgres.totp.sql".to_owned(), sql.add_feature(Feature::Totp)),
        ("postgres.tenant_keys.sql".to_owned(), sql.add_feature(Feature::TenantKeys)),
    ];
    for (name, want) in files {
        let path = format!("{dir}{name}");
        if std::env::var_os("AUTH_CHAD_BLESS").is_some() {
            std::fs::write(&path, &want).unwrap();
        }
        assert_eq!(std::fs::read_to_string(&path).unwrap_or_default(), want, "{name}: run with AUTH_CHAD_BLESS=1");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn version_9_becomes_version_10_in_one_step() {
    let Some(url) = url() else { return };
    let schema = format!("u{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let mut first = connect(&url).await;
    first.batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}")).await.unwrap();
    let prefix = Prefix::default();
    let sql = sql(&schema, &prefix).unwrap();
    migrate(&mut first, &sql, &[]).await.unwrap();
    let back = format!(
        "ALTER TABLE {schema}.auth_sessions DROP COLUMN method; ALTER TABLE {schema}.auth_identities DROP COLUMN revoked;
         INSERT INTO {schema}.auth_identities VALUES ('https://id.example.org', '1', '\\x01', NULL, 1, 1, 1);
         INSERT INTO {schema}.auth_clients VALUES ('used', 'registered', '', '[]', NULL, 1, 100, 1), ('unused', 'registered', '', '[]', NULL, 1, 100, 1);
         INSERT INTO {schema}.auth_grants VALUES ('\\x01', '\\x00', '\\x01', 'used', 'read', 'https://api.example.com', NULL, 1, 1, 1);
         INSERT INTO {schema}.auth_tokens VALUES ('\\x02', 'refresh', '\\x00', '\\x01', NULL, NULL, '\\x01', NULL, 0, 5000, 1);
         INSERT INTO {schema}.auth_tokens VALUES ('\\x01', 'refresh', '\\x00', '\\x01', NULL, NULL, NULL, NULL, 0, 9, 1),
           ('\\x03', 'cookie', '\\x00', '\\x01', NULL, '\\x03', NULL, NULL, 0, 9, 1);
         UPDATE {schema}.auth_meta SET version = 9;"
    );
    first.batch_execute(&back).await.unwrap();
    migrate(&mut first, &sql, &[]).await.unwrap();
    let tokens = format!("SELECT string_agg(encode(\"hash\", 'hex'), ',' ORDER BY \"hash\") FROM {schema}.auth_tokens");
    assert_eq!(
        first.query_one(&tokens, &[]).await.unwrap().get::<_, String>(0),
        "01,02",
        "the token without its session is gone"
    );
    let kept = format!("SELECT \"revoked\" IS NULL AND \"linked\" = 1 FROM {schema}.auth_identities");
    assert!(first.query_one(&kept, &[]).await.unwrap().get::<_, bool>(0));
    let clients =
        format!("SELECT string_agg(\"id\" || '=' || \"expires\", ',' ORDER BY \"id\") FROM {schema}.auth_clients");
    assert_eq!(first.query_one(&clients, &[]).await.unwrap().get::<_, String>(0), "unused=100,used=2597000");
    assert!(PostgresStore::new(vec![connect(&url).await], &schema, &prefix).await.is_ok());
    first.batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn version_4_gets_the_core_tables_then_a_feature_and_memberships_keep_the_applications_columns() {
    use auth_chad_core::member::{self, Member};
    use auth_chad_core::row::Field as _;
    use auth_chad_core::rows::{MemberState, Membership, User};
    use auth_chad_core::{Tenant, UserId};
    let Some(url) = url() else { return };
    let schema = format!("u{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let mut first = connect(&url).await;
    first.batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}")).await.unwrap();
    let prefix = Prefix::default();
    let sql = sql(&schema, &prefix).unwrap();
    migrate(&mut first, &sql, &[]).await.unwrap();
    first
        .batch_execute(&format!(
            "DROP TABLE {schema}.auth_limits; DROP TABLE {schema}.auth_leases; DROP TABLE {schema}.auth_features;
             ALTER TABLE {schema}.auth_device_requests DROP COLUMN enc_key;
             ALTER TABLE {schema}.auth_device_requests DROP COLUMN enc_suite;
             ALTER TABLE {schema}.auth_envelopes DROP COLUMN suite;
             ALTER TABLE {schema}.auth_recovery_keys DROP COLUMN mldsa;
             ALTER TABLE {schema}.auth_recovery_keys DROP COLUMN mldsa_added;
             ALTER TABLE {schema}.auth_sessions DROP COLUMN method;
             ALTER TABLE {schema}.auth_identities DROP COLUMN revoked;
             INSERT INTO {schema}.auth_sessions (\"id\", \"user\", \"tenant\", \"kind\", \"credential\", \"created\", \"renewed\",
               \"proved_at\", \"read_only\", \"expires\", \"version\")
               VALUES ('\\x01', '\\x01', '\\x00', 'cookie', '\\x07', 1, 1, 1, 0, 9, 1);
             UPDATE {schema}.auth_meta SET version = 4;"
        ))
        .await
        .unwrap();
    assert!(matches!(
        PostgresStore::new(vec![connect(&url).await], &schema, &prefix).await,
        Err(OpenError::Version(4))
    ));
    migrate(&mut first, &sql, &[]).await.unwrap();
    let exists = |table: &str| format!("SELECT to_regclass('{schema}.{table}') IS NOT NULL");
    let has = |row: tokio_postgres::Row| row.get::<_, bool>(0);
    assert!(has(first.query_one(&exists("auth_leases"), &[]).await.unwrap()));
    let column = format!(
        "SELECT EXISTS (SELECT 1 FROM information_schema.columns WHERE table_schema = '{schema}' AND table_name = 'auth_device_requests' AND column_name = 'enc_key')"
    );
    assert!(has(first.query_one(&column, &[]).await.unwrap()), "the column of version 7");
    let mldsa = column.replace("auth_device_requests", "auth_recovery_keys").replace("'enc_key'", "'mldsa'");
    assert!(has(first.query_one(&mldsa, &[]).await.unwrap()), "the column of version 9");
    let method = format!("SELECT \"method\" = 'passkey' FROM {schema}.auth_sessions");
    assert!(has(first.query_one(&method, &[]).await.unwrap()), "version 10: a row from before is a passkey session");
    assert!(!has(first.query_one(&exists("auth_memberships"), &[]).await.unwrap()), "no feature, no tables");
    let store = PostgresStore::new(vec![connect(&url).await], &schema, &prefix).await.unwrap();
    assert_eq!(auth_chad_core::store::missing(&store, &[Feature::Tenants]).await, Ok(Some(Feature::Tenants)));
    migrate(&mut first, &sql, &[Feature::Tenants]).await.unwrap();
    migrate(&mut first, &sql, &[Feature::Tenants]).await.unwrap();
    assert!(!has(first.query_one(&exists("auth_places"), &[]).await.unwrap()));
    first
        .batch_execute(&format!(
            "ALTER TABLE {schema}.auth_memberships ADD COLUMN role TEXT NOT NULL DEFAULT 'member';
             ALTER TABLE {schema}.auth_memberships ADD COLUMN seat BIGINT;"
        ))
        .await
        .unwrap();
    let store = PostgresStore::new(vec![first], &schema, &prefix).await.unwrap();
    let (t, u) = (Tenant([5; 16]), UserId([1; 16]));
    let user =
        User { id: u, identifier: None, created: UnixTime(1), disabled: false, hold_until: None, recovered_at: None };
    let row = Membership { tenant: t, user: u, state: MemberState::Active };
    store.commit(vec![Write::insert(user), Write::insert(row)]).await.unwrap();
    auth_chad_core::member_columns! {
        struct Role { role: String, seat: Option<u32> }
    }
    let got: Option<Member<Role>> = member::read(&store, t, u).await.unwrap();
    assert_eq!(got.map(|m| m.columns), Some(Role { role: "member".into(), seat: None }));
    let plain = store.get::<Membership>(&[t.store(), u.store()]).await.unwrap().unwrap();
    assert_eq!(plain.row.state, MemberState::Active);
    assert_eq!(auth_chad_core::store::missing(&store, &[Feature::Tenants]).await, Ok(None));
}
