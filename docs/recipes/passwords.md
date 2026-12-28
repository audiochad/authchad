# Sign in with a password

Passwords are an opt-in sign-in method for an application that must keep them. **We do not recommend them:** a password
can be phished, guessed and reused, and passkeys stay the default. Read [decision 012](../decisions/012-passwords.md)
and [the threats](../../THREATS.md#passwords) before you turn them on. They are incompatible with end-to-end encryption.

Passwords need two switches. The crate feature `password` compiles the code and brings in `argon2` and
`unicode-normalization`; the bundle `axum` does not include it. The setting in `Config` turns the routes on:

```toml
auth-chad = { git = "https://github.com/audiochad/authchad", tag = "v0.17.0", features = ["axum", "sqlite", "password"] }
```

```rust
use std::sync::Arc;

use auth_chad::axum::{Auth, Hooks};
use auth_chad::core::PasswordSignIn;
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Config, Error};

struct App;

impl Hooks<SqliteStore> for App {
    // A new password: refuse one that is known from breaches, for example with a local list of hashes. The library ships
    // no list. `false` answers `weak_password`. Never store or log the password.
    async fn password_allowed(&self, _identifier: Option<&str>, password: &str) -> bool {
        password != "correct horse battery staple"
    }
}

fn auth(config: Config, master: &[u8; 32], store: SqliteStore) -> Result<Arc<Auth<SqliteStore, App>>, Error> {
    let config = config.with_password_sign_in(PasswordSignIn { new_accounts: true, ..PasswordSignIn::default() });
    let auth = Auth::new(config, master, store)?.with_hooks(App).with_password_hashes(4);
    Ok(Arc::new(auth))
}
```

`Auth::new` makes the dummy hash: one Argon2id at start. Passwords are an optional table feature. Migrate with it
(`SqliteStore::create(…, &[auth_chad::Feature::Passwords])`, `auth_chad::postgres::migrate` with it, or
`auth-chad feature sqlite passwords`), and call `check_tables` at start: it fails while the table is missing.

| Route below `/auth` | Body | Answer |
|---|---|---|
| `POST sign-in/password` | `{"identifier", "password"}`, and `device_token` from a client with a key | A session, as after a login, and a [device token](#device-tokens). Every refusal is `wrong_credentials`; too many tries `rate_limited` |
| `POST signup/password` | `{"identifier", "display_name", "password"}`, and `invite`, `tenant`, `app` | A session, as after a signup |
| `POST confirm/password` | `{"action", "password"}` | `{"proof"}` for the header `password-proof` |
| `GET me/password` | | `{"created", "changed"}`, or `not_found` without a password |
| `PUT me/password` | `{"password"}`, with a fresh login or a proof of `set_password` | `204` |
| `DELETE me/password` | With a fresh login or a proof of `remove_password` | `{"session_ended"}`: `true` if the caller's session was a password session, which ends too |

The routes are there only while the setting is on when you build the router. A busy hasher answers `rate_limited` with
`Retry-After: 5`.

The [TypeScript client](../guide/js-client.md) has `signInWithPassword`, `signUpWithPassword`, `confirmWithPassword`,
`passwordStatus`, `setPassword` and `removePassword`.

## The settings

- `new_accounts`: people can sign up with a password. The policy must allow the mode: `Open`, `App` or an invite. With
  email identity only an invite for the address works, because nobody proved the address otherwise.
- `with_passkey`: an account with a passkey can sign in with its password too. Off, the first passkey deletes the
  password and ends the other sessions.
- `delete_account` and `approve_access`: a password proof is enough to delete the account, or to approve a new API key
  and a consent with write scopes ([connected apps](connected-apps.md#people-without-a-passkey)). With
  `Config::with_machine_proofs()` also a [machine](devices.md#people-without-a-passkey).
- `min_length`: 15 code points after NFKC by default, only higher. There are no rules of composition and no expiry
  (NIST SP 800-63B-4).
- `memory_kib` and `passes`: 19,456 KiB and 2, only higher. Each hash takes this memory.
- `Auth::with_password_hashes(n)`: the hashes at once, by default the processors, at most 8. A request waits 5 seconds
  for a turn, then gets `rate_limited`. With the defaults, 8 hashes take 152 MiB.

## The client address

Every count of passwords needs the address of the client. Serve the app with `into_make_service_with_connect_info`, and
behind a proxy set `with_proxies(n)` or `with_client_ip_header` ([load balancer](load-balancer.md)). Without an address
the password routes answer `503` with `unavailable`, for every identifier alike: the server is set up wrong, and it does
not guess.

## What the server does for you

- Every sign-in counts the try before the hash: 30 an hour for a client address, 10 an hour for an identifier. A
  password proof counts 10 an hour for its account, so a full count of the identifier does not block it.
- A signup checks the policy, the tenant, the invite and the new password, then counts 30 an hour for a client address,
  before the hash. A refused signup costs no hash, and a weak password no place of the count.
- An unknown identifier, an account without a password, a disabled account and an account with a passkey (while
  `with_passkey` is off) verify a dummy hash and answer `wrong_credentials`, as a wrong password does. The reads and the
  writes are the same too. Your page cannot say "no such account", and must not.
- The hash is Argon2id with a pepper from the master key. A database copy alone cracks nothing.
- A password session lasts 30 days without use and a year in all, and is never a fresh login.

## Device tokens

The count of an identifier lets anyone who knows the identifier use up its hour, and then nobody signs in with that
password for the rest of the hour. A **device token** keeps the devices that signed in before out of that:

- After a right password, a page gets the token in an `HttpOnly`, `Secure`, `SameSite=Strict` cookie for the path of
  the API. A client with a key gets `device_token` in the answer, and sends it in the body of its next sign-ins. The
  TypeScript client does both for you.
- A sign-in with a valid token of the same identifier counts 10 an hour for that device, not for the identifier.
- The token lasts 180 days, and each good sign-in gives a new one. A change of the password, a deletion or a disable
  of the account, and an identifier that another account has now, end the tokens.
- A page has one cookie: a sign-in with another identifier in the same browser replaces it. The TypeScript client with
  the binding `dpop` keeps up to 8 tokens, under a hash of the identifier, and `forgetDevice` drops them.

For example: somebody types ten wrong passwords for `jane@example.com` from another country. Jane's laptop, where she
signed in last week, still signs in. A new phone of Jane gets `rate_limited` until the hour is over, and a passkey or an
email link still works there. So tell people who get `rate_limited` to wait an hour or to use another way in.

## Raising the costs

A higher `memory_kib` or `passes` makes new hashes stronger, and the next good sign-in rehashes each old one. Until then,
an old hash takes less time to verify, so the time would show who did not sign in since. Declare the old costs:

```rust
use auth_chad::axum::Auth;
use auth_chad::sqlite::SqliteStore;
use auth_chad::Error;

/// The costs went from the profile (19,456 KiB, 2 passes) to 3 passes.
fn raised(auth: Auth<SqliteStore>) -> Result<Auth<SqliteStore>, Error> {
    auth.with_previous_password_costs(19_456, 2)
}
```

Every sign-in then runs one Argon2id more. Keep each older set until `password::import::older_costs_remaining` is 0. An
older set that you do not declare still verifies, but its rows take another time.

## A new master key

The pepper comes from the master key. Give the old key to the server as a previous one: its hashes still verify, and the
next good sign-in rehashes each with the new pepper.

```rust
use auth_chad::axum::Auth;
use auth_chad::sqlite::SqliteStore;
use auth_chad::Error;

fn rotated(auth: Auth<SqliteStore>, old_master: &[u8; 32]) -> Result<Auth<SqliteStore>, Error> {
    auth.with_previous_masters(&[*old_master])
}
```

Keep the old key until every account that matters has signed in once. A person whose hash still has an unknown pepper
gets `wrong_credentials`, and resets the password.

## A forgotten password

With email identity and [email links](email-links.md), the person asks for an emailed proof of `set_password`
(`confirmByEmail("set_password")`) and sends it with the new password to `PUT me/password`. Without email identity, the
person uses [recovery](recovery.md). A recovery deletes the password.

## Moving users with passwords

Hashes of another system can move in, so that their people need no reset. Only Argon2 PHC strings import (`argon2id`,
`argon2i`, `argon2d`, from 8 MiB and 1 pass). **Other schemes, such as bcrypt or PBKDF2, are not supported:** those people
reset with an emailed proof, as for a forgotten password.

For people who have no account in authchad yet, use [`import::person`](carry-over.md#1-accounts): it makes the account and
stores the hash in one commit. The function here adds a hash to an account that exists.

An import is server code: there is no route. Run it once for each account, for example in a task. It commits one account
at a time, and a second run changes nothing:

```rust
use auth_chad::core::{Ctx, Draws, Error, Store, UserId};
use auth_chad::password::import::{import, imported_remaining};

async fn move_in(ctx: &Ctx<'_>, store: &impl Store, draws: &mut impl Draws, rows: &[(UserId, String)]) -> Result<u64, Error> {
    for (user, hash) in rows {
        // For example "$argon2id$v=19$m=65536,t=3,p=4$…", the default of argon2-cffi.
        let made = import(ctx, store, draws, *user, hash).await?;
        store.commit(made.writes).await?;
    }
    imported_remaining(store).await
}
```

The next good sign-in rehashes each imported hash to the profile with the pepper, in the commit of the session.

**Declare the parameters that remain.** An imported hash with 64 MiB takes longer to verify than one of the profile, so
the time would show which accounts were imported. Give the server one sample hash for each distinct set of parameters
in the table, with any salt and output; every sign-in then runs one Argon2 of each:

```rust
use auth_chad::axum::Auth;
use auth_chad::sqlite::SqliteStore;
use auth_chad::Error;

/// argon2-cffi's defaults. A zero salt and output: the sample keeps no secret.
const CFFI: &str = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

fn with_imports(auth: Auth<SqliteStore>) -> Result<Auth<SqliteStore>, Error> {
    auth.with_password_imports(&[CFFI])
}
```

The cost: each sign-in is slower while imports remain, several times with the sample above. When
`imported_remaining` is 0, remove the samples. A row whose parameters match no sample still shows itself by its time:
list the distinct parameter parts of your old hashes first (the text up to the fourth `$`), and declare one sample for
each.

## Checking an old password once

An application that moves its own old login to passkeys can check an old Argon2 hash once, and give an invite for a
passkey: the [Loco example](../loco.md) does this in `src/controllers/legacy.rs`. `legacy::Legacy::new(sample)` copies the
shape of the old hashes; `verify(Option<&str>, password)` runs exactly one Argon2 also for an unknown person and a row
without a hash, so the time shows nothing. Check the length with `legacy::check_length` before you read the row, count
the tries with `legacy::tries` and commit them before the hash, and run the hash on a blocking thread with a bound of
hashes at once.
