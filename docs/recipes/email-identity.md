# Email addresses as identifiers

Turn on email identity when the identifier of an account is an email address. A person can then change it with a
mailed code. Without it, the identifier is whatever your application chooses, and the routes below answer `not_found`.

```rust
use std::sync::Arc;

use auth_chad::axum::{Auth, Hooks, Mail, Refusal};
use auth_chad::core::email::Address;
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Store as _, UserId, Write};

struct App;

impl Hooks<SqliteStore> for App {
    async fn commit_identifier(
        &self,
        store: &SqliteStore,
        _user: UserId,
        address: &Address,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        let _shown = &address.display; // keep the address as written in your profile, in the same transaction
        Ok(store.commit(writes).await?)
    }

    async fn send(&self, mail: Mail<'_>) -> bool {
        match mail {
            // "Your code for …: 123456". `purpose` is `identifier` or `signup`. The code is a secret.
            Mail::Code { to, purpose, code, minutes } => false,
            // The address has an account: no code. Say how to log in, or that the address is taken.
            Mail::Known { to, purpose } => false,
            _ => false,
        }
    }
}

fn routes(auth: Auth<SqliteStore, App>) -> Arc<Auth<SqliteStore, App>> {
    Arc::new(auth.with_email_identity())
}
```

| Route below `/auth` | Body | Answer |
|---|---|---|
| `POST me/identifier/start` | `{"address": "jane@example.com"}` | `{"state", "minutes"}`, the same for a taken address |
| `POST me/identifier` | `{"state", "code"}` | `{"identifier"}`, or `wrong_code`: ask for a new code |

- Addresses are ASCII only; the identifier is the address in lower case. Keep the address as written for mail.
- Limits answer `rate_limited` (two codes a minute) or `too_many_codes` (daily caps, or five wrong codes).
- Without the axum adapter, call `auth_chad::email::change_start` and `change_finish` and commit their writes, also
  for a wrong code.
