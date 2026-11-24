# Protect a route

Add an extractor to the handler. The state must be `Arc<Auth<…>>`, or implement `HasAuth`.

```rust
use auth_chad::axum::{FirstParty, Refused};

async fn notes(who: FirstParty) -> Result<String, Refused> {
    let user = who.user()?;   // a UserId; a machine gives `forbidden`
    Ok(format!("notes of {user}"))
}
```

The application's own state:

```rust
use std::sync::Arc;
use auth_chad::axum::{Auth, HasAuth};
use auth_chad::sqlite::SqliteStore;

#[derive(Clone)]
struct AppState {
    auth: Arc<Auth<SqliteStore>>,
}

impl HasAuth for AppState {
    type Auth = Auth<SqliteStore>;

    fn shared(&self) -> Arc<Self::Auth> {
        self.auth.clone()
    }
}
```

- Cookies and DPoP both work. A `POST` with a cookie must come from a page in `Config.origins`.
- **May this user do this?** That is the application's decision. The library says who it is.
