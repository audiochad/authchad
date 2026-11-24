# Your own tables in the same transaction

```rust
use auth_chad::core::CommitError;
use auth_chad::signup::Created;
use auth_chad::sqlite::SqliteStore;
use auth_chad::axum::Hooks;
use auth_chad::Write;

#[derive(Clone)]
struct App;

impl Hooks<SqliteStore> for App {
    async fn commit_signup(
        &self,
        store: &SqliteStore,
        created: &Created,
        writes: Vec<Write>,
    ) -> Result<(), CommitError> {
        let user = created.user.id.0;
        store
            .commit_with(writes, move |tx| {
                tx.execute("INSERT INTO profiles (owner) VALUES (?1)", [user])
                    .map(|_| ())
                    .map_err(|_| CommitError::Backend)
            })
            .await
    }
}
```

`profiles.owner` can be `BLOB REFERENCES auth_users (id)`. If your insert fails, the user is not created.

An application with its own connections calls `auth_chad::sqlite::apply(&tx, &sql, writes)` or
`auth_chad::postgres::apply(&tx, &sql, writes).await` inside its own transaction. `get` and `find` read with any
connection.
