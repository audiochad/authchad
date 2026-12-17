# Save your own rows in the same transaction

When a user signs up, you usually want to create a profile or workspace row at the same time. Implement the `commit_signup` hook on `Hooks` to include your own SQL inside authchad's transaction.

Here's an example with SQLite that saves a user's chosen color alongside their new account:

```rust
use auth_chad::core::CommitError;
use auth_chad::signup::Created;
use auth_chad::sqlite::SqliteStore;
use auth_chad::axum::{Hooks, Refusal};
use auth_chad::{Code, Write};

#[derive(Clone)]
struct App;

impl Hooks<SqliteStore> for App {
    async fn commit_signup(
        &self,
        store: &SqliteStore,
        created: &Created,
        app: &serde_json::Value,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        let user = created.user.id.0;
        let color = app["color"].as_str().unwrap_or("blue").to_owned();   // the signup's own "app" field
        if color.len() > 20 {
            return Err(Code::InvalidRequest.into());
        }
        store
            .commit_with(writes, move |tx| {
                tx.execute("INSERT INTO profiles (owner, color) VALUES (?1, ?2)", (user, color))
                    .map(|_| ())
                    .map_err(|_| CommitError::Backend)
            })
            .await?;
        Ok(())
    }
}
```

If your validation fails or the `INSERT` errors out, the entire signup rolls back — no half-created accounts left behind.

- `profiles.owner` can use a real foreign key: `BLOB REFERENCES auth_users (id)`.
- Pass custom signup fields from the client inside the JSON `"app"` object.
- To reject signup with your own error code, return `Refusal::App(StatusCode::CONFLICT, "name_taken")`. The client receives that status and `{"error": "name_taken"}`.
- If your app manages its own database transactions directly, call `auth_chad::sqlite::apply(&tx, &sql, writes)` or `auth_chad::postgres::apply(&tx, &sql, writes).await` inside your transaction. `get` and `find` work with any connection.
