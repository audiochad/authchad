# Data

> **Summary:** the tables that authchad keeps, the types that carry a request through the code, and how a row becomes a write.\
> **Key terms:** row, table, version, Stored, Write, Decision, Authenticated, Ctx, hash at rest, prefix, feature.\
> **Related:** [Flows](flows.md) · [Interfaces](interfaces.md) · [spec 10](../../spec/10-storage.md)

authchad stores accounts, credentials and sessions in tables in your database. The default table prefix is `auth_`. Each row has a version that increases on every change. A write names the version it expects so it can detect a conflicting update.

Suppose Alice signs in on a laptop and a phone. Look at the lines from `users` to `sessions` below. Both sessions belong to the same account.

```mermaid
erDiagram
    users ||--o{ passkeys : has
    users ||--o{ sessions : has
    users ||--o{ devices : approved
    users ||--o| recovery_keys : has
    users ||--o{ envelopes : "e2ee only"
    sessions ||--o{ tokens : issues
    devices ||--o{ tokens : issues
    tenants ||--o{ memberships : has
    users ||--o{ memberships : has
    users ||--o{ events : "audit"
```

Signing out on the laptop can end that session while the phone stays signed in. The account and its passkeys still exist.

The database stores public keys and hashes of tokens, invitations and codes. A copy of those records alone can’t sign someone in.

## The tables

### People and their credentials

| Table | One row is | Notes |
|---|---|---|
| `users` | A user | ID (16 bytes), optional handle or address, `disabled`, recovery hold. Names and profiles belong in your tables |
| `passkeys` | A passkey | Public key (COSE), sign counter, last use |
| `recovery_keys` | A recovery key | Only the public verifier derived from the key: the Ed25519 key, and the ML-DSA-65 key (`mldsa`, with `mldsa_added` when a recovery or an upgrade added it) |
| `identities` | An account at another provider | Issuer and subject, the user, the last check, the last revocation by the provider. It is a proof of identity; it logs in only with `with_provider_sign_in` |
| `envelopes` | An encrypted copy of the e2ee secret | One per passkey (PRF), one for the recovery key, one per approved user device (HPKE, key ID `device:<id>`, with its `suite`: `xwing` or `x25519`) |

### Lasting logins

| Table | One row is | Notes |
|---|---|---|
| `sessions` | A login | Tenant, kind (`browser`, `cookie`, `native`), key thumbprint, `method` (`passkey`, `email_link`, `external`, `password`, `password_totp` or `carried_over`), the ID of the passkey, the hash of the external identity or the end of the old session (empty for an email link), last passkey use (0: none), expiry |
| `tokens` | An access, cookie, refresh or connected-app token | Stored as a hash. A used refresh token stays, so reuse is detected. An expired access token stays while its session lives: it only renews the session. Indexed by session and expiry, so the cleanup finds the tokens without a session at once |
| `devices` | An approved CLI, app or machine | Public key, kind (`user` or `machine`), scope, your `data` |
| `device_requests` | A device waiting for approval, or an approved device that asks to be approved again | User code (hash), address, state, with e2ee the device's encryption key (`enc_key`) and its suite (`enc_suite`: `xwing` or `x25519`) |
| `api_keys` | A secret of an API key of a person | Hash, ID of the key, scopes, expiry (at most 90 days), and when a rotation replaced it. A key that was rotated has one row for each secret that still works, all with its ID |

### Other companies' apps

| Table | One row is | Notes |
|---|---|---|
| `clients` | A connected app | Redirect URIs, keys |
| `grants` | A user's consent to an app | Scope, audience, the key it is bound to |
| `codes` | An authorization code, a pushed request, a code to enter a tenant, an emailed sign-in link, or the device code and the user code of a connected app | Hash, single use |

### Account recovery

| Table | One row is | Notes |
|---|---|---|
| `recoveries` | A pending recovery (email or owners) | Hash, ready time, expiry |
| `invites` | An invite | Hash, optional identifier, your `data` |

### Bookkeeping

| Table | One row is | Notes |
|---|---|---|
| `events` | An audit event | Time, user, device, action, target, address. No secrets or names |
| `outbox` | Work after a commit, such as a mail | Retried until it succeeds, at most five times |
| `used` | A single-use mark | The hash of a used challenge or proof |
| `limits` | One counted call for a rate limit | Expires after one minute |
| `leases` | The process that currently owns a piece of work | Prevents two processes from sending the same mail |
| `features` | An optional group of tables that this database has | `tenants`, `places`, `passwords`, `totp`, `tenant_keys`, `owner_keys` |

### Optional features

| Table | Feature | One row is |
|---|---|---|
| `tenants` | `tenants` | An organization or customer, with its tag for a host or path |
| `memberships` | `tenants` | A user who may enter a tenant, plus your own columns |
| `places` | `places` | The location of a tenant's or user's data |
| `passwords` | `passwords` | The password of an account: scheme (`argon2id`, or `imported-argon2` until its first sign-in), the PHC string, the name of the pepper, created and changed. See [Passwords](../recipes/passwords.md) |
| `totp` | `totp` | The TOTP of an account with a password: the secret, encrypted with a key from the master key, its nonce and the name of the key, the last accepted step, and the times of the enrolment and the confirmation (none while pending). See [TOTP](../recipes/totp.md) |
| `tenant_api_keys` | `tenant_keys` | A secret of an API key of a tenant: hash, ID of the key, tenant, name, scopes, expiry (at most 366 days), last use, when a rotation replaced it, and who made the key, for the log only. Expired rows go when the tenant gets its next key. See [Keys of a tenant](../recipes/api-keys.md#keys-of-a-tenant) |
| `owner_api_keys` | `owner_keys` | A secret of an API key of an account that only your application knows: as above, with your ID of the account and the label of the key. See [Keys of your own accounts](../recipes/api-keys.md#keys-of-your-own-accounts) |

Run `auth-chad schema sqlite --with tenants` to print the SQL.

## The types that carry a request

| Type | Holds | Created by |
|---|---|---|
| `Ctx` | The current time, the tenant, the config and keys, the caller's address and device | The adapter, once per request |
| `Stored<T>` | A row and its version | The store, on a read |
| `Write` | A change with its condition | A flow, or your code |
| `Decision<T>` | `out` and `writes` | A flow |
| `Authenticated` | Who, tenant, level, binding, session, its method, device, last passkey use, scopes | The library only |
| `EmailProof` | User, session, action | The library only |
| `Refused` | A refusal code, sent as `{"error": "<code>"}` | Extractors and routes |

```rust
use auth_chad::core::rows::Session;
use auth_chad::core::row::Field;
use auth_chad::core::StoreError;
use auth_chad::{Reader, UserId};

async fn count_sessions<R: Reader>(db: &R, user: UserId) -> Result<usize, StoreError> {
    let rows = db.find_by::<Session>("user", user.store()).await?;
    Ok(rows.len()) // each item is a Stored<Session>: the row and its version
}
```

## From a row to a write

A read returns `Stored<T>`. Each write that depends on that read names its version.

| Write | Condition | Use |
|---|---|---|
| `Write::insert(row)` | No row with this key or unique value exists | New rows |
| `stored.replace(row)` | The row is still at this version | Changes |
| `stored.delete()` | The row is still at this version | Removals |
| `stored.require()` | The row is still at this version; nothing changes | A decision depends on the row |
| `stored.touch()` | Like `replace` with the same row | Two commits that depend on the row cannot both succeed |
| `Write::delete_where::<T>(column, value)` | None | Clean-up, such as ending all sessions of a user |

## Rules for rows

- Each table is declared once, with the `table!` macro in `rust/formats/core/src/rows.rs`. The SQL for SQLite and
  PostgreSQL is generated from that declaration.
- User, tenant, session and device IDs are 16 bytes. Your application maps its own IDs to them.
- Every tenant-scoped read takes the tenant as an argument. There is no form without it.
- The prefix (`auth_` by default) is set when the store opens. The SQL text is built once.
- Optional tables exist only when the database was migrated with their feature. `check_tables` refuses to start a
  server that needs a feature that the database lacks or has at an older level (`store::outdated`; `store::missing` checks only that it is there).
- A migration brings each feature of the database to its newest level, also one that you do not name. If you run the SQL by
  hand, `auth-chad feature sqlite tenant_keys --from 1` prints that step.
- Your own data about people (name, picture, role names) lives in your tables, with the user ID as a plain value.

## Where the details are

- Exact columns and indexes: [spec 10](../../spec/10-storage.md) and `schema/`.
- Shared state (marks, limits, leases): [spec 10, shared state](../../spec/10-storage.md#shared-state).
- Your own tables in the same commit: [own-tables recipe](../recipes/own-tables.md).
