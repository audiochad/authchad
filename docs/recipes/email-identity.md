# Email addresses as identifiers

Email identity uses a verified address to identify an account. Without this feature, your app chooses its identifier and these routes return `not_found`.

Suppose Alice changes her address. She enters the code sent to the new mailbox. Your app also keeps a profile, so it needs to save the address there when the change succeeds.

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

The hook receives the verified address as `address.display`. The sample reads it into `_shown`. To update Alice’s profile, save that value in the same transaction as the identifier change and connect the mail hook to your sender.

| Route below `/auth` | Body | Answer |
|---|---|---|
| `POST me/identifier/start` | `{"address": "jane@example.com"}` | `{"state", "minutes"}`, the same for a taken address |
| `POST me/identifier` | `{"state", "code"}` | `{"identifier"}`, or `wrong_code`: ask for a new code |

- Both routes need a passkey use in the last 15 minutes: ask for `step-up` first, or the answer is `step_up_required`.
- The old address gets `Mail::Changed`, so the owner learns of a change they did not make.
- With email identity, a signup takes its identifier only from an invite that names it; one of its own is refused.
- An invite for `Jane@Example.com` makes the account `jane@example.com`.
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

Accounts from before email identity, or from an invite of release 0.8.2 or older, can have an address with capital
letters. A lookup by address does not find them, and a person could then get a second account. Check this once, before you
turn email identity on and when you [upgrade to schema version 10](start.md#upgrading-to-schema-version-10).

Run this function with your store. It uses the rules of the library for addresses: a name such as `@Jane` is no address
and stays. Do not use the `lower` of a database for this, because it can turn one address into that of another person.

```rust
use std::collections::HashMap;

use auth_chad::core::row::Field as _;
use auth_chad::core::rows::User;
use auth_chad::core::store::Query;
use auth_chad::core::{Row as _, email};
use auth_chad::{Error, Reader as _, Store, Write};

#[derive(Debug, Default, PartialEq)]
struct Report {
    /// Accounts whose identifier is an address, and is not its lookup key.
    to_change: usize,
    /// Lookup keys that more than one account would have.
    twice: usize,
}

/// Reports, and changes the identifiers only with `apply` and when every account has a key of its own.
async fn lookup_keys(store: &impl Store, apply: bool) -> Result<Report, Error> {
    let (mut writes, mut accounts) = (Vec::new(), HashMap::<String, usize>::new());
    for disabled in [false, true] {
        let mut after = None;
        loop {
            let (table, value) = (User::TABLE, disabled.store());
            let query = Query { table, column: "disabled", value, descending: false, after, limit: 500 };
            let page = store.find::<User>(query).await?;
            for user in &page {
                let Some(key) = user.row.identifier.as_deref().and_then(email::key) else { continue };
                if user.row.identifier.as_ref() != Some(&key) {
                    writes.push(user.replace(User { identifier: Some(key.clone()), ..user.row.clone() }));
                }
                *accounts.entry(key).or_default() += 1;
            }
            let Some(last) = page.last() else { break };
            after = Some(last.row.id.store());
        }
    }
    let report = Report { to_change: writes.len(), twice: accounts.values().filter(|n| **n > 1).count() };
    if apply && report.twice == 0 {
        store.commit(writes).await?; // add your own copies of the identifier to this transaction
    }
    Ok(report)
}

// What it does, with made-up accounts.
fn main() {
    auth_chad_testing::block_on(async {
        let store = auth_chad_testing::MemStore::default();
        let user = |n: u8, name: &str| User {
            id: auth_chad::UserId([n; 16]),
            identifier: Some(name.into()),
            created: auth_chad::UnixTime(0),
            disabled: n == 2,
            hold_until: None,
            recovered_at: None,
        };
        let names = async |n: u8| store.get::<User>(&[[n; 16].store()]).await.unwrap().unwrap().row.identifier.unwrap();
        // The third one has a Kelvin sign for the `K`: no address, and not `kim@example.com`.
        for (n, name) in [(1, "Jane@Example.com"), (2, "Bob@example.com"), (3, "\u{212a}im@example.com"), (4, "@Jane")] {
            store.commit(vec![Write::insert(user(n, name))]).await.unwrap();
        }
        assert_eq!(lookup_keys(&store, false).await.unwrap(), Report { to_change: 2, twice: 0 });
        assert_eq!(names(1).await, "Jane@Example.com", "a report changes nothing");

        store.commit(vec![Write::insert(user(5, "jane@example.com"))]).await.unwrap();
        assert_eq!(lookup_keys(&store, true).await.unwrap(), Report { to_change: 2, twice: 1 });
        assert_eq!(names(2).await, "Bob@example.com", "two accounts for one address: nothing changes");

        let five = store.get::<User>(&[[5; 16].store()]).await.unwrap().unwrap();
        store.commit(vec![five.replace(user(5, "jane@example.org"))]).await.unwrap();
        lookup_keys(&store, true).await.unwrap();
        assert_eq!((names(1).await, names(2).await), ("jane@example.com".into(), "bob@example.com".into()));
        assert_eq!((names(3).await, names(4).await), ("\u{212a}im@example.com".into(), "@Jane".into()));
        assert_eq!(lookup_keys(&store, false).await.unwrap(), Report::default());
    });
}
```

1. Run it with `apply` false. With `to_change: 0` and `twice: 0` you are done.
2. If `twice` is not 0, decide for each of these addresses which account keeps it, and change the identifier of the other
   one. The function changes nothing until then, and it never deletes an account.
3. Make a backup. Run it with `apply` true. A change at the same moment refuses the commit: run it again.

Open invites need no change: they are read as the lookup key.
