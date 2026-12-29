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
        ("postgres.owner_keys.sql".to_owned(), sql.add_feature(Feature::OwnerKeys)),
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
async fn keys_of_version_10_can_have_more_than_one_secret() {
    let Some(url) = url() else { return };
    let schema = format!("k{}_{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
    let mut first = connect(&url).await;
    first.batch_execute(&format!("DROP SCHEMA IF EXISTS {schema} CASCADE; CREATE SCHEMA {schema}")).await.unwrap();
    let sql = sql(&schema, &Prefix::default()).unwrap();
    migrate(&mut first, &sql, &[Feature::TenantKeys]).await.unwrap();
    let old = |table: &str| {
        format!(
            "ALTER TABLE {schema}.auth_{table} DROP COLUMN replaced; DROP INDEX {schema}.auth_{table}_id;
             CREATE UNIQUE INDEX auth_{table}_id ON {schema}.auth_{table} (id);"
        )
    };
    let back = format!(
        "{}{} DROP INDEX {schema}.auth_tenant_api_keys_expires;
         UPDATE {schema}.auth_features SET level = 1; UPDATE {schema}.auth_meta SET version = 10;",
        old("api_keys"),
        old("tenant_api_keys"),
    );
    first.batch_execute(&back).await.unwrap();
    for _ in 0..2 {
        migrate(&mut first, &sql, &[]).await.unwrap();
    }
    let twice = format!(
        "INSERT INTO {schema}.auth_tenant_api_keys (hash, id, tenant, created_by, name, scope, created, expires, version) SELECT decode(n, 'hex'), '\\x01', '\\x01', '\\x01', 'sync', 'read', 0, 9, 1
         FROM unnest(ARRAY['01', '02']) n;
         INSERT INTO {schema}.auth_api_keys (hash, id, tenant, \"user\", name, scope, created, expires, version) SELECT decode(n, 'hex'), '\\x01', '\\x00', '\\x01', 'own', 'read', 0, 9, 1
         FROM unnest(ARRAY['01', '02']) n;"
    );
    first.batch_execute(&twice).await.unwrap();
    let index = format!("SELECT to_regclass('{schema}.auth_tenant_api_keys_expires') IS NOT NULL");
    assert!(first.query_one(&index, &[]).await.unwrap().get::<_, bool>(0));
    first.batch_execute(&format!("DROP SCHEMA {schema} CASCADE")).await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn version_9_becomes_the_current_version_in_one_step() {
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
         ALTER TABLE {schema}.auth_api_keys DROP COLUMN replaced; UPDATE {schema}.auth_meta SET version = 9;"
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
             ALTER TABLE {schema}.auth_api_keys DROP COLUMN replaced; UPDATE {schema}.auth_meta SET version = 4;"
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

/// Commits `end` while the transaction of `rotation` is open, and then commits the rotation. Answers how `end` ended.
async fn during(store: &PostgresStore, rotation: Writes, end: Writes) -> Result<(), CommitError> {
    let mut client = store.client().await.unwrap();
    let tx = client.transaction().await.unwrap();
    apply(&tx, store.sql(), rotation).await.unwrap();
    let pid: i32 = tx.query_one("SELECT pg_backend_pid()", &[]).await.unwrap().get(0);
    let other = store.clone();
    let end = tokio::spawn(async move { other.commit(end).await });
    let waits = "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY (pg_blocking_pids(pid)))";
    while !tx.query_one(waits, &[&pid]).await.unwrap().get::<_, bool>(0) {
        assert!(!end.is_finished(), "it did not wait for the rotation");
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    tx.commit().await.unwrap();
    end.await.unwrap()
}

/// A delete by a column that waits for a rotation does not see the row that the rotation inserts (READ COMMITTED).
#[tokio::test(flavor = "multi_thread")]
async fn no_secret_of_a_rotation_outlives_the_end_of_its_key() {
    use auth_chad_api_key::owner::{self as keys, Add, OwnerKeys};
    use auth_chad_api_key::{self as own, ApiKeys};
    use auth_chad_core::rows::{ApiKey, OwnerKey, User};
    use auth_chad_core::{KeyId, OwnerId, Tenant, UserId};
    let Some(store) = store().await else { return };
    let w = auth_chad_testing::World::default();
    let (ctx, mut draws) = (w.ctx(), w.draws());
    let offer = OwnerKeys::new(&[("live", "a_")], &["read", "rotate"]).unwrap().with_rotation("rotate").unwrap();
    let owner = OwnerId::parse("acct_1").unwrap();
    let expires = ctx.now.plus(3600);
    let add = async |draws: &mut _, scopes: &[&str]| {
        let drawn = offer.draw("live", draws).unwrap();
        let new = Add { hash: drawn.hash, owner, label: "live", name: "x", scopes, created_by: None, expires };
        let made = keys::add(&ctx, &store, draws, &offer, new).await.unwrap();
        store.commit(made.writes).await.unwrap();
        (made.out, drawn.secret)
    };
    let (_, rotator) = add(&mut draws, &["rotate"]).await;
    let (id, _) = add(&mut draws, &["read"]).await;
    let who = keys::authenticate(&ctx, &store, &mut draws, &offer, &rotator).await.unwrap().out;

    for overlap in [0, 60] {
        let (id, _) = add(&mut draws, &["read"]).await;
        let end = keys::revoke(&ctx, &store, &mut draws, None, owner, id).await.unwrap();
        let rotation = keys::rotate_by_key(&ctx, &store, &mut draws, &offer, &who, id, overlap).await.unwrap();
        during(&store, rotation.writes, end.writes).await.unwrap();
        let left = store.find_by::<OwnerKey>("id", id.store()).await.unwrap();
        assert_eq!(left.len(), 0, "one key, overlap {overlap}");
    }
    let rotation = keys::rotate_by_key(&ctx, &store, &mut draws, &offer, &who, id, 60).await.unwrap();
    during(&store, rotation.writes, keys::end_all(&ctx, &mut draws, None, owner)).await.unwrap();
    assert_eq!(store.find_by::<OwnerKey>("owner", owner.store()).await.unwrap().len(), 0, "every key");

    let user = UserId([1; 16]);
    let person =
        User { id: user, identifier: None, created: ctx.now, disabled: false, hold_until: None, recovered_at: None };
    let offer = ApiKeys::new("b_", &["read", "rotate"]).unwrap().with_rotation("rotate").unwrap();
    let secret = |n: u8| format!("b_{}", n.to_string().repeat(43));
    let key = |n: u8, scope: &str| ApiKey {
        hash: auth_chad_core::token_hash(&secret(n)),
        id: KeyId([n; 16]),
        tenant: Tenant::ROOT,
        user,
        name: "x".into(),
        scope: scope.into(),
        created: ctx.now,
        expires,
        last_used: Some(ctx.now),
        last_ip: None,
        replaced: None,
    };
    let rows = [Write::insert(person), Write::insert(key(1, "rotate")), Write::insert(key(2, "read"))];
    store.commit(rows.into()).await.unwrap();
    let who = own::authenticate(&ctx, &store, &mut draws, &offer, &secret(1)).await.unwrap().out;
    // The start of "log out everywhere".
    let person = store.get::<User>(&[user.store()]).await.unwrap().unwrap();
    let logout = vec![person.touch(), Write::delete_where::<ApiKey>("user", user.store())];
    let rotation = own::rotate_by_key(&ctx, &store, &mut draws, &offer, &who, KeyId([2; 16]), 0).await.unwrap();
    assert_eq!(during(&store, rotation.writes, logout).await, Err(CommitError::Stale("users")));
}
