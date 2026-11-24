#![allow(clippy::unwrap_used)]

use super::*;
use auth_chad_core::Row as _;
use auth_chad_core::rows::Used;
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
    migrate(&mut first, &sql(&schema, &prefix).unwrap()).await.unwrap();
    migrate(&mut first, &sql(&schema, &prefix).unwrap()).await.unwrap();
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
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../schema/postgres.sql");
    let want = sql("public", &Prefix::default()).unwrap().create();
    if std::env::var_os("AUTH_CHAD_BLESS").is_some() {
        std::fs::write(path, &want).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap_or_default(), want, "run with AUTH_CHAD_BLESS=1");
}
