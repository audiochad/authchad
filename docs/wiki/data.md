# Data

> **Summary:** the tables that auth-chad keeps, the few types that carry a request through the code, and how a row becomes a write.\
> **Key terms:** row, table, version, Stored, Write, Decision, Authenticated, Ctx, hash at rest, prefix, feature.\
> **Related:** [Flows](flows.md) · [Interfaces](interfaces.md) · [spec 10](../../spec/10-storage.md)

## In plain words

auth-chad keeps its data in ordinary tables in your database, with names that start with `auth_`. Each row has a
**version** number that goes up with every change, so two requests cannot both change the same row by accident.
Secrets that could log someone in are never stored as they are: tokens, invites and codes are stored as **hashes**,
and keys are stored as **public keys** only. A stolen copy of the database does not let a thief log in.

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

## The tables

### People and their credentials

| Table | One row is | Notes |
|---|---|---|
| `users` | A user | ID (16 bytes), optional handle or address, `disabled`, recovery hold. Names and profiles are yours |
| `passkeys` | A passkey | Public key (COSE), sign counter, last use |
| `recovery_keys` | A recovery key | Only the public verifier that the key derives |
| `identities` | An account at another provider | Proof of who, never a login |
| `envelopes` | A sealed copy of the e2ee secret | One for each passkey (PRF) and one for the recovery key |

### Logins that last

| Table | One row is | Notes |
|---|---|---|
| `sessions` | A login | Tenant, kind (`browser`, `cookie`, `native`), the key thumbprint, last passkey use, end |
| `tokens` | An access, cookie, refresh or connected-app token | Stored as a hash. A used refresh token stays, so reuse is noticed |
| `devices` | An approved CLI, app or machine | Public key, kind (`user` or `machine`), scope, your `data` |
| `device_requests` | A device that waits for approval | User code (hash), address, state |
| `api_keys` | An API key | Hash, scopes, end (at most 90 days) |

### Others' apps

| Table | One row is | Notes |
|---|---|---|
| `clients` | A connected app | Redirect URIs, keys |
| `grants` | A user's consent to an app | Scope, audience, the key it is bound to |
| `codes` | An authorization code, a pushed request, or a code to enter a tenant | Hash, single use |

### Getting back in

| Table | One row is | Notes |
|---|---|---|
| `recoveries` | A recovery that waits (email or owners) | Hash, ready time, end |
| `invites` | An invite | Hash, optional identifier, your `data` |

### Bookkeeping

| Table | One row is | Notes |
|---|---|---|
| `events` | An audit event | Time, user, device, action, target, address. No secrets, no names |
| `outbox` | Work after a commit, such as a mail | Tried again until it works, at most five times |
| `used` | A single-use mark | The hash of a used challenge or proof |
| `limits` | One counted call for a rate limit | Lives one minute |
| `leases` | Who does a piece of work now | So two processes do not send the same mail |
| `features` | An optional group of tables that this database has | `tenants`, `places` |

### Optional features

| Table | Feature | One row is |
|---|---|---|
| `tenants` | `tenants` | An organization or customer, with its tag for a host or path |
| `memberships` | `tenants` | A user who may enter a tenant, plus your own columns |
| `places` | `places` | Where the data of a tenant or user lives |

Run `auth-chad schema sqlite --with tenants` to see the SQL.

## The types that carry a request

| Type | What it holds | Who makes it |
|---|---|---|
| `Ctx` | Now, the tenant, the config and keys, the caller's address and device | The adapter, once per request |
| `Stored<T>` | A row and its version | The store, on a read |
| `Write` | A change with its condition | A flow, or your code |
| `Decision<T>` | `out` and `writes` | A flow |
| `Authenticated` | Who, tenant, level, binding, session, device, last passkey use, scopes | Only the library |
| `Refused` | A refusal code, answered as `{"error": "<code>"}` | Extractors and routes |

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

## For developers

### From a row to a write

A read gives `Stored<T>`. Each write that depends on it names its version.

| Write | Condition | Use |
|---|---|---|
| `Write::insert(row)` | No row with this key or unique value | New things |
| `stored.replace(row)` | The row still has this version | Changes |
| `stored.delete()` | The row still has this version | Removals |
| `stored.require()` | The row still has this version; nothing changes | A decision depends on it |
| `stored.touch()` | Like `replace` with the same row | Two commits that depend on it cannot both win |
| `Write::delete_where::<T>(column, value)` | None | Clean-up, such as "end all sessions of this user" |

### Rules for rows

- Tables are declared once, with the `table!` macro in `rust/formats/core/src/rows.rs`. The SQL for SQLite and
  PostgreSQL comes from that declaration.
- IDs of users, tenants, sessions and devices are 16 bytes. Your application maps its own IDs to them.
- Every tenant-scoped read takes the tenant. A form without it does not exist.
- The prefix (`auth_` by default) is set when the store opens. SQL text is built once.
- Optional tables exist only when the database was migrated with their feature. `check_tables` refuses to start a
  server that needs a feature that the database lacks.
- Your own rows about people (name, picture, role names) live in your tables, with the user ID as a plain value.

### Where the details are

- Exact columns and indexes: [spec 10](../../spec/10-storage.md) and `schema/`.
- Shared state (marks, limits, leases): [spec 10, shared state](../../spec/10-storage.md#shared-state).
- Your own tables in the same commit: [own-tables recipe](../recipes/own-tables.md).
