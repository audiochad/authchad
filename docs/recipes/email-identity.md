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
            // The account of `to` now has the address `new` (shortened). No link: "Not you? Use your recovery key."
            Mail::Changed { to, new } => false,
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

- Both routes need a passkey use in the last 15 minutes: ask for `step-up` first, or the answer is `step_up_required`.
- The old address gets `Mail::Changed`, so the owner learns of a change they did not make.
- With email identity, a signup takes its identifier only from an invite that names it; one of its own is refused.
- An invite for `Jane@Example.com` stores `jane@example.com`, and so does the account that it makes.
- Addresses are ASCII only; the identifier is the address in lower case. Keep the address as written for mail.
- Limits answer `rate_limited` (two codes a minute) or `too_many_codes` (daily caps, or five wrong codes).
- `with_open_signup(OpenSignup { .. })` turns on open signup: `POST signup/code/start` with `{"address"}`, then
  `POST signup/code` with `{"state", "code"}` answers `{"invite", "minutes"}`. Sign up with that invite and a passkey.
  `domain_refused` answers an address of a blocked domain, or one outside the allowed list. A few clients can use up
  the hourly limits of a domain or of the server, or the daily cap of one address: raise the limits for a busy domain,
  and send an invite to a person who is blocked.
- Without the axum adapter, call `auth_chad::email::change_start` and `change_finish` (or `signup_start` and
  `signup_finish`) and commit their writes, also for a wrong code.

## Identifiers from before

Accounts that exist before you turn this on can have an address with capital letters. A lookup by address does not find
them, and a person could then get a second account. Check the stored identifiers first, with your table prefix:

```sql
-- Identifiers that are not a lookup key. 0: nothing to do.
SELECT COUNT(*) FROM auth_users WHERE identifier LIKE '%@%' AND identifier <> lower(trim(identifier));
-- Addresses with more than one account. Decide which account stays before the next step.
SELECT COUNT(*) FROM (
    SELECT 1 FROM auth_users WHERE identifier LIKE '%@%' GROUP BY lower(trim(identifier)) HAVING COUNT(*) > 1
) AS twice;
-- Change the rest. The unique index refuses it while an address has two accounts.
UPDATE auth_users SET identifier = lower(trim(identifier)), version = version + 1
WHERE identifier LIKE '%@%' AND identifier <> lower(trim(identifier));
```

On PostgreSQL, write `lower(trim(identifier) COLLATE "C")`, so that the language of the database does not matter. Change
your own copies of the identifier in the same transaction. Open invites need no change: they are read as the lookup key.
