//! What every store must do.

use auth_chad_core::row::Value;
use auth_chad_core::rows::{Event, ExternalIdentity, Invite, Session, SessionKind, Token, TokenKind, Used, User};
use auth_chad_core::store::Query;
use auth_chad_core::{CommitError, Method, Row, SessionId, Store, Stored, Tenant, UnixTime, UserId, Write};

/// Makes one test for each rule. `conformance!(async { store })`, or `conformance!(optional async { Option<store> })`.
#[macro_export]
macro_rules! conformance {
    (optional $make:expr) => {
        $crate::conformance!(@tests $make; |store| store);
    };
    ($make:expr) => {
        $crate::conformance!(@tests $make; |store| Some(store));
    };
    (@tests $make:expr; $wrap:expr) => {
        $crate::conformance!(@each $make; $wrap;
            rows_round_trip, inserts_are_unique, replaces_need_the_version, deletes_need_the_version,
            commits_are_atomic, requires_hold, queries_are_ordered, bulk_deletes, composite_keys, pruning,
            pruning_keeps_what_renews_a_session, pruning_finds_orphans_among_many_tokens,
            unique_columns, order_inside_a_commit, ranges_are_ordered);
    };
    (@each $make:expr; $wrap:expr; $($name:ident),* $(,)?) => {$(
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn $name() {
            let made = $make.await;
            if let Some(store) = ($wrap)(made) {
                $crate::conformance::$name(store).await;
            }
        }
    )*};
}

fn user(n: u8, identifier: Option<&str>) -> User {
    User {
        id: UserId([n; 16]),
        identifier: identifier.map(Into::into),
        created: UnixTime(5),
        disabled: false,
        hold_until: None,
        recovered_at: Some(UnixTime(8)),
    }
}

fn token(n: u8, user: u8, expires: u64) -> Token {
    Token {
        hash: [n; 32],
        kind: TokenKind::Access,
        tenant: Tenant::ROOT,
        user: Some(UserId([user; 16])),
        device: None,
        session: None,
        grant: None,
        jkt: Some([3; 32]),
        used: true,
        expires: UnixTime(expires),
    }
}

async fn load<T: Row + Send>(store: &impl Store, row: &T) -> Option<Stored<T>> {
    store.get(&row.key()).await.unwrap()
}

pub async fn rows_round_trip(store: impl Store) {
    let u = user(1, Some("jane"));
    let s = Session {
        id: SessionId([2; 16]),
        user: u.id,
        tenant: Tenant([9; 16]),
        kind: SessionKind::Cookie,
        jkt: None,
        method: Method::EmailLink,
        credential: vec![1, 2, 3],
        created: UnixTime(1),
        renewed: UnixTime(2),
        proved_at: UnixTime(3),
        parent: Some(SessionId([3; 16])),
        actor: None,
        read_only: true,
        expires: UnixTime(4),
    };
    let i = Invite {
        hash: [4; 32],
        tenant: Tenant::ROOT,
        creator: None,
        identifier: Some("\u{1f511} 'quoted' \"too\"; --".into()),
        data: String::new(),
        created: UnixTime(1),
        expires: UnixTime(u64::from(u32::MAX) * 4),
    };
    assert!(load(&store, &u).await.is_none());
    let writes = vec![Write::insert(u.clone()), Write::insert(s.clone()), Write::insert(i.clone())];
    store.commit(writes).await.unwrap();
    assert_eq!(load(&store, &u).await, Some(Stored { row: u, version: 1 }));
    assert_eq!(load(&store, &s).await.unwrap().row, s);
    assert_eq!(load(&store, &i).await.unwrap().row, i);
}

pub async fn inserts_are_unique(store: impl Store) {
    store.commit(vec![Write::insert(user(1, None))]).await.unwrap();
    let again = store.commit(vec![Write::insert(user(1, Some("x")))]).await;
    assert_eq!(again, Err(CommitError::Duplicate("users")));
    assert_eq!(load(&store, &user(1, None)).await.unwrap().row, user(1, None));
}

pub async fn unique_columns(store: impl Store) {
    store.commit(vec![Write::insert(user(1, Some("jane"))), Write::insert(user(2, None))]).await.unwrap();
    store.commit(vec![Write::insert(user(3, None))]).await.unwrap();
    let taken = store.commit(vec![Write::insert(user(4, Some("jane")))]).await;
    assert_eq!(taken, Err(CommitError::Duplicate("users")));
    let two = load(&store, &user(2, None)).await.unwrap();
    let taken = store.commit(vec![two.replace(user(2, Some("jane")))]).await;
    assert_eq!(taken, Err(CommitError::Duplicate("users")));
    let one = load(&store, &user(1, None)).await.unwrap();
    store.commit(vec![one.replace(user(1, Some("jane")))]).await.unwrap();
    store.commit(vec![two.replace(user(2, Some("Jane")))]).await.unwrap();
}

pub async fn replaces_need_the_version(store: impl Store) {
    store.commit(vec![Write::insert(user(1, None))]).await.unwrap();
    let old = load(&store, &user(1, None)).await.unwrap();
    let new = User { disabled: true, ..user(1, Some("a")) };
    store.commit(vec![old.replace(new.clone())]).await.unwrap();
    assert_eq!(load(&store, &new).await, Some(Stored { row: new.clone(), version: 2 }));
    let stale = store.commit(vec![old.replace(user(1, None))]).await;
    assert_eq!(stale, Err(CommitError::Stale("users")));
    let missing = Stored { row: user(9, None), version: 1 };
    assert_eq!(store.commit(vec![missing.replace(user(9, None))]).await, Err(CommitError::Stale("users")));
    assert_eq!(load(&store, &new).await.unwrap().row, new);
}

pub async fn deletes_need_the_version(store: impl Store) {
    let t = token(1, 1, 9);
    store.commit(vec![Write::insert(t.clone())]).await.unwrap();
    let old = load(&store, &t).await.unwrap();
    store.commit(vec![old.replace(Token { used: false, ..t.clone() })]).await.unwrap();
    assert_eq!(store.commit(vec![old.delete()]).await, Err(CommitError::Stale("tokens")));
    let now = load(&store, &t).await.unwrap();
    store.commit(vec![now.delete()]).await.unwrap();
    assert!(load(&store, &t).await.is_none());
    assert_eq!(store.commit(vec![now.delete()]).await, Err(CommitError::Stale("tokens")));
}

pub async fn commits_are_atomic(store: impl Store) {
    store.commit(vec![Write::insert(user(1, None))]).await.unwrap();
    let one = load(&store, &user(1, None)).await.unwrap();
    let writes = vec![
        Write::insert(user(2, None)),
        one.delete(),
        Write::delete_where::<Token>("user", Value::Blob(vec![1; 16])),
        Write::insert(user(2, None)),
    ];
    assert_eq!(store.commit(writes).await, Err(CommitError::Duplicate("users")));
    assert!(load(&store, &user(1, None)).await.is_some() && load(&store, &user(2, None)).await.is_none());
    store.commit(vec![]).await.unwrap();
}

pub async fn order_inside_a_commit(store: impl Store) {
    store.commit(vec![Write::insert(user(1, Some("jane")))]).await.unwrap();
    let one = load(&store, &user(1, None)).await.unwrap();
    store.commit(vec![one.delete(), Write::insert(user(2, Some("jane")))]).await.unwrap();
    assert!(load(&store, &user(2, None)).await.is_some());
}

pub async fn requires_hold(store: impl Store) {
    store.commit(vec![Write::insert(user(1, None))]).await.unwrap();
    let one = load(&store, &user(1, None)).await.unwrap();
    store.commit(vec![one.require(), Write::insert(token(1, 1, 9))]).await.unwrap();
    assert_eq!(load(&store, &user(1, None)).await.unwrap().version, 1, "unchanged");
    store.commit(vec![one.replace(User { disabled: true, ..user(1, None) })]).await.unwrap();
    let refused = store.commit(vec![one.require(), Write::insert(token(2, 1, 9))]).await;
    assert_eq!(refused, Err(CommitError::Stale("users")));
    assert!(load(&store, &token(2, 1, 9)).await.is_none());
}

fn event(n: u8, who: u8) -> Event {
    Event {
        id: [n; 16],
        tenant: Tenant::ROOT,
        time: UnixTime(n.into()),
        user: Some(UserId([who; 16])),
        device: None,
        action: "login".into(),
        target: None,
        ip: None,
    }
}

pub async fn queries_are_ordered(store: impl Store) {
    let writes = [4, 1, 3, 2, 5].map(|n| Write::insert(event(n, 1))).into_iter();
    store.commit(writes.chain([Write::insert(event(9, 2))]).collect()).await.unwrap();
    let query = |descending, after: Option<u8>, limit| Query {
        table: Event::TABLE,
        column: "user",
        value: Value::Blob(vec![1; 16]),
        descending,
        after: after.map(|n| Value::Blob(vec![n; 16])),
        limit,
    };
    let ids = async |q| store.find::<Event>(q).await.unwrap().into_iter().map(|e| e.row.id[0]).collect::<Vec<_>>();
    assert_eq!(ids(query(false, None, 100)).await, [1, 2, 3, 4, 5]);
    assert_eq!(ids(query(true, None, 2)).await, [5, 4]);
    assert_eq!(ids(query(true, Some(4), 2)).await, [3, 2]);
    assert_eq!(ids(query(false, Some(4), 2)).await, [5]);
}

pub async fn bulk_deletes(store: impl Store) {
    let writes = [(1, 1), (2, 1), (3, 1), (4, 2)].map(|(n, u)| Write::insert(token(n, u, 9)));
    store.commit(writes.to_vec()).await.unwrap();
    let keep = Write::DeleteWhere {
        table: Token::TABLE,
        column: "user",
        value: Value::Blob(vec![1; 16]),
        except: Some(Value::Blob(vec![2; 32])),
    };
    store.commit(vec![keep]).await.unwrap();
    let mut left = Vec::new();
    for n in 1..=4 {
        left.push(load(&store, &token(n, 0, 0)).await.is_some());
    }
    assert_eq!(left, [false, true, false, true]);
    store.commit(vec![Write::delete_where::<Token>("user", Value::Blob(vec![7; 16]))]).await.unwrap();
}

pub async fn composite_keys(store: impl Store) {
    let identity = |issuer: &str, subject: &str, n| ExternalIdentity {
        revoked: None,
        issuer: issuer.into(),
        subject: subject.into(),
        user: UserId([n; 16]),
        email: None,
        linked: UnixTime(1),
        checked: UnixTime(1),
    };
    let writes = [identity("a", "1", 1), identity("a", "2", 1), identity("b", "1", 2)].map(Write::insert);
    store.commit(writes.to_vec()).await.unwrap();
    let dup = store.commit(vec![Write::insert(identity("a", "1", 3))]).await;
    assert_eq!(dup, Err(CommitError::Duplicate("identities")));
    let found = store.find_by::<ExternalIdentity>("user", Value::Blob(vec![1; 16])).await.unwrap();
    assert_eq!(found.iter().map(|f| f.row.subject.as_str()).collect::<Vec<_>>(), ["1", "2"]);
    store.commit(vec![found[0].delete(), found[1].replace(identity("a", "2", 5))]).await.unwrap();
    assert!(load(&store, &identity("a", "1", 1)).await.is_none());
    assert_eq!(load(&store, &identity("a", "2", 1)).await.unwrap().row.user, UserId([5; 16]));
    assert_eq!(load(&store, &identity("b", "1", 1)).await.unwrap().row.user, UserId([2; 16]));
}

pub async fn pruning(store: impl Store) {
    let used = |n: u8, expires| Used { hash: [n; 32], expires: UnixTime(expires) };
    let writes = vec![
        Write::insert(used(1, 9)),
        Write::insert(used(2, 10)),
        Write::insert(used(3, 11)),
        Write::insert(user(1, None)),
    ];
    store.commit(writes).await.unwrap();
    assert_eq!(store.prune(UnixTime(10)).await, Ok(2));
    assert!(load(&store, &used(2, 0)).await.is_none() && load(&store, &used(3, 0)).await.is_some());
    assert!(load(&store, &user(1, None)).await.is_some());
    assert_eq!(store.prune(UnixTime(10)).await, Ok(0));
}

fn session(n: u8, expires: u64) -> Session {
    Session {
        id: SessionId([n; 16]),
        user: UserId([1; 16]),
        tenant: Tenant::ROOT,
        kind: SessionKind::Native,
        jkt: Some([3; 32]),
        method: Method::Passkey,
        credential: vec![1],
        created: UnixTime(1),
        renewed: UnixTime(1),
        proved_at: UnixTime(1),
        parent: None,
        actor: None,
        read_only: false,
        expires: UnixTime(expires),
    }
}

fn of_session(n: u8, session: Option<u8>) -> Token {
    Token { session: session.map(|s| SessionId([s; 16])), ..token(n, 1, 9) }
}

pub async fn pruning_keeps_what_renews_a_session(store: impl Store) {
    let of = of_session;
    let (alive, over, ended, device) = (of(1, Some(1)), of(2, Some(2)), of(3, Some(3)), of(4, None));
    let connected = Token { kind: TokenKind::Connected, ..of(5, None) };
    let unexpired = Token { expires: UnixTime(20), ..of(6, Some(2)) };
    let mut writes = vec![Write::insert(session(1, 11)), Write::insert(session(2, 10))];
    writes.extend([&alive, &over, &ended, &device, &connected, &unexpired].map(|t| Write::insert(t.clone())));
    store.commit(writes).await.unwrap();
    while store.prune(UnixTime(10)).await.unwrap() > 0 {}
    assert!(load(&store, &alive).await.is_some());
    assert!(load(&store, &session(2, 10)).await.is_none());
    for gone in [over, ended, device, connected, unexpired] {
        assert!(load(&store, &gone).await.is_none(), "{gone:?}");
    }
    while store.prune(UnixTime(11)).await.unwrap() > 0 {}
    assert!(load(&store, &alive).await.is_none(), "it goes with its session");
}

/// The tokens of living sessions are more than one batch. Orphans before, among and after them still go.
pub async fn pruning_finds_orphans_among_many_tokens(store: impl Store) {
    let id = |n: u16, mark: u8| {
        let mut id = [0; 16];
        id[0] = u8::try_from(u32::from(n) * 255 / 299).unwrap();
        id[1..3].copy_from_slice(&n.to_be_bytes());
        id[3] = mark;
        SessionId(id)
    };
    let token = |n: u16, i: u8, session: SessionId| {
        let mut hash = [i; 32];
        hash[..2].copy_from_slice(&n.to_be_bytes());
        Token { hash, session: Some(session), ..of_session(0, None) }
    };
    let mut writes = Vec::new();
    for n in 0..300 {
        writes.push(Write::insert(Session { id: id(n, 0), ..session(0, 11) }));
        writes.extend([1, 2].map(|i| Write::insert(token(n, i, id(n, 0)))));
    }
    let orphans = [0, 150, 299].map(|n| token(n, 3, id(n, 1)));
    writes.extend(orphans.iter().map(|t| Write::insert(t.clone())));
    store.commit(writes).await.unwrap();
    for _ in 0..200 {
        store.prune(UnixTime(10)).await.unwrap();
        if all_gone(&store, &orphans).await {
            break;
        }
    }
    assert!(all_gone(&store, &orphans).await);
    for n in [0, 150, 299] {
        let left = store.find_by::<Token>("session", Value::Blob(id(n, 0).0.to_vec())).await.unwrap();
        assert_eq!(left.len(), 2, "{n}");
    }
}

async fn all_gone(store: &impl Store, tokens: &[Token]) -> bool {
    for t in tokens {
        if load(store, t).await.is_some() {
            return false;
        }
    }
    true
}

pub async fn ranges_are_ordered(store: impl Store) {
    let mark = |n: u8, expires| Used { hash: [n; 32], expires: UnixTime(expires) };
    let rows = [mark(1, 30), mark(2, 10), mark(3, 20), mark(4, 31), mark(5, 11)];
    store.commit(rows.into_iter().map(Write::insert).collect()).await.unwrap();
    let found = store.between::<Used>("expires", UnixTime(10), UnixTime(30)).await.unwrap();
    let ends: Vec<u64> = found.iter().map(|r| r.row.expires.0).collect();
    assert_eq!(ends, [11, 20, 30], "after the first time, and at most the second");
    let none = store.between::<Used>("expires", UnixTime(31), UnixTime(99)).await.unwrap();
    assert_eq!(none.len(), 0);
}
