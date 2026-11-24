#![allow(clippy::unwrap_used)]

use super::*;
use auth_chad_core::rows::{Used, User};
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

fn dir(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("auth-chad-{name}-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[tokio::test]
async fn a_wrong_prefix_does_not_open() {
    let dir = dir("prefix");
    let path = dir.join("a.db");
    let a = Prefix::default();
    assert!(SqliteStore::open(&path, &a, 1).is_err(), "no file");
    SqliteStore::create(&path, &a, 1).unwrap().commit(vec![Write::insert(user(1))]).await.unwrap();
    let b = Prefix::new("auht_").unwrap();
    assert!(matches!(SqliteStore::open(&path, &b, 1), Err(OpenError::SchemaMissing(p)) if p == "auht_"));
    let again = SqliteStore::open(&path, &a, 1).unwrap();
    assert!(again.get::<User>(&user(1).key()).await.unwrap().is_some());
    SqliteStore::create(&path, &b, 1).unwrap();
    let other = SqliteStore::open(&path, &b, 1).unwrap();
    assert!(other.get::<User>(&user(1).key()).await.unwrap().is_none(), "two installations share nothing");
    std::fs::remove_dir_all(dir).unwrap();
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
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../schema/sqlite.sql");
    let want = sql(&Prefix::default()).create();
    if std::env::var_os("AUTH_CHAD_BLESS").is_some() {
        std::fs::write(path, &want).unwrap();
    }
    assert_eq!(std::fs::read_to_string(path).unwrap_or_default(), want, "run with AUTH_CHAD_BLESS=1");
}
