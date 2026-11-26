# Interfaces

> **Summary:** the traits and types where your code meets auth-chad: what you implement, what you call, and what you put in a handler's signature.\
> **Key terms:** trait, generic, Store, Reader, Clock, Draws, Hooks, Refusal, By, extractor, Placement, Mailer, Http, Passkeys.\
> **Related:** [Map](map.md) · [Data](data.md) · [Recipes](recipes.md)

## In plain words

auth-chad never reaches out on its own. Everything it needs from the world comes in through a small number of
**interfaces** (Rust traits): a place to store rows, a clock, a source of random bytes, and your application's
decisions. Most applications implement only one of them, **`Hooks`**, and only the parts they need: every method has a
safe default. Handlers ask for proof by naming an **extractor** in their signature.

```mermaid
flowchart LR
    subgraph you [Your application]
        H[Hooks: your rules and rows]
        R[Handlers: name an extractor]
        P[Placement: where data lives]
    end
    subgraph lib [auth-chad]
        A[Auth]
    end
    S[(Store: SQLite, PostgreSQL, SeaORM)]
    C[Clock + Draws]
    A --> H
    R --> A
    A --> P
    A --> S
    A --> C
```

## What you implement, what you call

| Interface | You | Default |
|---|---|---|
| `Hooks` | Implement the methods you need | Every method has a safe default |
| Extractors (`FirstParty`, `FreshLogin`, …) | Name them in handlers | — |
| `Store`, `Reader` | Pick a store; call `Reader` to read rows | `SqliteStore`, `PostgresStore`, `SeaOrmStore` |
| `Clock`, `Draws` | Nothing, except in tests | System time and system random bytes |
| `Placement` | Implement it only with the `places` feature | `NoPlaces` |
| `Mailer` | Implement it only without the `axum` adapter | `Hooks::send` in axum |
| `Columns` | Declare with `member_columns!` for your membership columns | `()` |
| `Http`, `Passkeys` | Implement them only in a client on a new platform | `browser::Fetch`, `browser::Passkey` |
| `Service` | Nothing: `Auth` implements it | — |
| `Row`, `Field`, `Worker` | Nothing: internal plumbing | — |

## Hooks

Your rules, in one type. Every method is optional.

```rust
use auth_chad::axum::{Hooks, Refusal};
use auth_chad::core::Store as _;
use auth_chad::signup::Created;
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Authenticated, Code, Tenant, Write};

struct Rules;

impl Hooks<SqliteStore> for Rules {
    async fn may_invite(&self, _: &SqliteStore, who: &Authenticated, tenant: Tenant) -> bool {
        tenant == Tenant::ROOT && who.is_first_party() // ask your own tables: is this an admin?
    }

    async fn commit_signup(
        &self,
        store: &SqliteStore,
        _created: &Created,
        app: &serde_json::Value,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        if app["terms"] != true {
            return Err(Code::InvalidRequest.into());
        }
        Ok(store.commit(writes).await?) // or commit_with: your rows in the same transaction
    }
}
```

| Group | Methods | You decide |
|---|---|---|
| Signup | `commit_signup`, `valid_names`, `invite_data`, `may_invite` | Who may join, your first rows |
| Devices | `may_request_device`, `may_approve`, `device_kind`, `commit_approve`, `commit_revoke` | Which devices, who approves, your rows |
| Recovery | `commit_recovery`, `commit_undo`, `may_recover`, `verified_address`, `find_account` | Notices, your clean-up |
| Tenants | `may_create_tenant`, `may_manage` | Who runs a tenant |
| Others | `may_view`, `may_create_key`, `send`, `exchange`, `provider_keys` | Support access, API keys, mail, external login |

- A commit hook gets the writes of the decision. It must commit them, with your own writes if you have some.
- A commit hook refuses with a `Refusal`: a library code (`Code::Forbidden.into()`) or your own status and code
  (`Refusal::App(StatusCode::CONFLICT, "name_taken")`).
- `commit_approve`, `commit_revoke` and `commit_undo` get `By { who, ip }`: who acts, and from which address (none with
  `without_addresses`).

## Extractors: proof in a handler's signature

| Extractor | The request has | Refused with |
|---|---|---|
| `FirstParty` | A session of your own client, or a user device | `unauthenticated` |
| `InPerson` | The user in person: not a machine, not someone who views as the user | `forbidden` |
| `FreshLogin<SECS>` | A passkey use in the last `SECS` seconds | `step_up_required` |
| `ConnectedApp` | A token of an app that the user allowed, for this API. Check its scopes | `unauthenticated`, `forbidden` |
| `ApiKey` | An API key (only if turned on) | `unauthenticated` |
| `Here` | The tenant of the request (the root tenant outside one) | — |
| `Member<C>` | A membership in the request's tenant, with your columns | `not_found` |
| `At<P>` | The place of the request's tenant or user | `503` `not_ready` or `moving` |
| `Caller` | Whatever the layer found: for your own extractors and middleware | — |

```rust
use auth_chad::axum::{Caller, Refused};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;

struct Admin(auth_chad::UserId);

impl<S: Sync> FromRequestParts<S> for Admin {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Refused> {
        let user = Caller::of(parts)?.first_party()?.user()?;
        Ok(Self(user)) // then ask your tables: is this user an admin?
    }
}
```

## Store and Reader

A store reads rows and commits writes, all or nothing. Use it through generics, never `dyn`.

```rust
use auth_chad::core::rows::Passkey;
use auth_chad::core::row::Field;
use auth_chad::{Reader, UserId};

async fn has_two_passkeys<R: Reader>(db: &R, user: UserId) -> bool {
    db.find_by::<Passkey>("user", user.store()).await.is_ok_and(|rows| rows.len() >= 2)
}
```

| Method | Does |
|---|---|
| `Reader::get::<T>(key)` | One row and its version |
| `Reader::find_by::<T>(column, value)` | Rows by an indexed column |
| `Store::commit(writes)` | All or nothing, in order |
| `Store::prune(now)` | Removes expired rows (the worker calls it) |
| `commit_with(writes, f)` (SQLite, PostgreSQL) | Your SQL in the same transaction |

## Clock and Draws

Time and random bytes come in from outside, so tests are exact. You never need them in production code.

```rust
use auth_chad::UnixTime;
use auth_chad::core::{Clock, Draws};

struct Fixed;

impl Clock for Fixed {
    fn now(&self) -> UnixTime {
        UnixTime(1_800_000_000)
    }
}

struct Counting(u8);

impl Draws for Counting {
    fn fill(&mut self, _name: &'static str, out: &mut [u8]) {
        self.0 = self.0.wrapping_add(1);
        out.fill(self.0); // for tests only: auth-chad-testing has FakeClock and SeqDraws
    }
}
```

`Auth::new(...).with_sources(clock, draws)` puts them in.

## Placement, Mailer, Columns

| Trait | Methods | Recipe |
|---|---|---|
| `Placement` | `choose` a place for a new tenant or user; `provision` and `remove` its data (safe to repeat) | [directory](../recipes/directory.md) |
| `Mailer` | `send(mail) -> bool`; `false` tries again later | [recovery](../recipes/recovery.md) |
| `Columns` | Your columns of the memberships table, declared with `member_columns!` | [tenants](../recipes/tenants.md) |

## The client: Http and Passkeys

`auth-chad-client` calls the account API from a CLI, or from wasm in a browser.

| Trait | You give | In a browser |
|---|---|---|
| `Http` | `send(request) -> response`, with your HTTP library | `browser::Fetch` |
| `Passkeys` | `create`, `get`, `prf` | `browser::Passkey` |

See the [client recipe](../recipes/client.md).

## For developers

- Generic bounds, not `dyn`: `Auth<S, H, C, D, M, P>` carries the store, hooks, clock, draws, membership columns and
  placement as type parameters. `Service` names those types for handlers.
- `Row` and `Field` map a struct to a table and a Rust value to a database value. The `table!` macro writes them.
- `Worker` is the flow-level form of `Placement`, for code without the axum adapter.
- The full list of hooks with their documentation: `rust/adapters/axum/src/lib.rs`, or `cargo doc -p auth-chad-axum --open`.
