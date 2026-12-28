# Deleting and exporting an account

The account routes let a user download their data or delete their account. Your app supplies the rules for its own records through hooks.

Suppose Alice is the last administrator of a team. Before deleting her account, you want her to appoint someone else. The `commit_delete` hook is where you can check that rule.

```rust
use std::sync::Arc;

use auth_chad::axum::{Auth, By, Hooks, Refusal};
use auth_chad::account::Deleted;
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Store as _, UserId, Write};
use axum::http::StatusCode;

struct App;

impl Hooks<SqliteStore> for App {
    async fn commit_delete(
        &self,
        store: &SqliteStore,
        _by: By<'_>,
        deleted: &Deleted,
        app: &serde_json::Value,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        let last_admin = false; // ask your tables: is `deleted.user` the last enabled admin?
        if last_admin {
            return Err(Refusal::App(StatusCode::CONFLICT, "last_admin"));
        }
        Ok(store.commit(writes).await?) // or commit_with: delete your rows of the user in the same transaction
    }

    async fn export_data(&self, _store: &SqliteStore, _user: UserId) -> serde_json::Value {
        serde_json::json!({ "projects": [] }) // your part of the download
    }
}

fn routes(auth: Auth<SqliteStore, App>) -> Arc<Auth<SqliteStore, App>> {
    Arc::new(auth.with_account_deletion().with_account_export())
}
```

Replace the sample’s `last_admin = false` with a check against your membership records. If Alice is the last administrator, the hook can return `last_admin` before it commits the deletion. Otherwise, use `commit_with` to delete your own rows in the same transaction.

| Route below `/auth` | Body | Answer |
|---|---|---|
| `POST me/delete` | `{"confirm": "<the identifier>", "app": …}` | `204`, the cookie cleared; `step_up_required`, `unconfirmed`, or your refusal |
| `GET me/export` | — | The identifier, devices, passkeys (no keys), own events, and `app` |

- Ask for the passkey again (`step-up`) right before the deletion: it needs a use in the last 15 minutes.
- People without a passkey ([email links](email-links.md)) can delete the account with the code of a mail if
  `EmailLinks::delete_account` is on. The action is `delete_account`. With
  [Apple or Google](provider-sign-in.md#deleting-the-account), a new login there confirms it and revokes the permission.
- Both routes are off by default: `with_account_deletion` and `with_account_export` turn them on.
- The user's own place goes to `removing`, and the worker removes its data.
- Machines that the user approved stay. Revoke them in `commit_delete` if they must go.
- Without the axum adapter, call `auth_chad::account::delete` and `export`.
