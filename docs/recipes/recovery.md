# A way back into an account

Offer a second passkey first. Then choose:

| Method | Call | Strength |
|---|---|---|
| Recovery key | `recovery::set_key`, `key_start`, `key_finish` | Strong |
| Approval by an owner | `recovery::owner_start`, then the link | Strong, if people check each other |
| Email | `Config::with_email_recovery`, `email_start`, then the link | Weak: 24 hours of waiting, notices, 72 hours of hold |

```rust,no_run
use auth_chad::{Ctx, Error, Reader, Store};
use auth_chad::core::{Draws, store::settle};
use auth_chad::recovery::{self, Account};

async fn start<S: Store>(
    ctx: &Ctx<'_>,
    store: &S,
    draws: &mut impl Draws,
    account: Option<Account<'_>>,   // None if there is no such address: the answer is the same
) -> Result<(), Error> {
    let decision = recovery::email_start(ctx, store, draws, account).await?;
    settle(store, decision).await
}
```

Send what is in the `outbox` table: `recovery_link` (its `data` is a secret: delete the row when the mail is sent) and
`recovery_notice`. A link opens a page with a button: mail scanners open links.

Never use email recovery with `e2ee`: it cannot restore a key.
