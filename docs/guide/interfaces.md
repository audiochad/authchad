# Interfaces

> **Summary:** the traits and types where your code meets authchad: what you implement, what you call, and what you put in a handler's signature.\
> **Key terms:** trait, generic, Store, Reader, Clock, Draws, Hooks, Refusal, By, extractor, Placement, Mailer, Transport, Http, Passkeys.\
> **Related:** [Map](map.md) · [Data](data.md) · [Recipes](recipes.md)

Rust **traits** describe the operations authchad needs from your app, such as reading a database or checking who may send an invitation. An **extractor** tells a request handler what proof it needs from the caller.

For example, a handler can require a signed-in user. Your `Hooks` implementation can then check whether that user manages the team they want to invite someone into.

```mermaid
flowchart LR
    subgraph you [Your application]
        H[Hooks: your rules and rows]
        R[Handlers: name an extractor]
        P[Placement: where data lives]
    end
    subgraph lib [authchad]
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

The handler specifies who can reach it. The hook supplies the team’s invitation policy. Most apps implement only the `Hooks` methods they need and use the defaults for the rest.

## What you implement, what you call

| Interface | You | Default |
|---|---|---|
| `Hooks` | Implement the methods you need | Every method has a safe default |
| Extractors (`FirstParty`, `FreshLogin`, …) | Name them in handlers | — |
| `Store`, `Reader` | Pick a store; call `Reader` to read rows | `SqliteStore`, `PostgresStore`, `SeaOrmStore` |
| `Clock`, `Draws` | Nothing, except in tests | System time and system random bytes |
| `Placement` | Implement it only with the `places` feature | `NoPlaces` |
| `Mailer` | Implement it only without the `axum` adapter | `Hooks::send` in axum |
| `Mails` | Nothing with the axum adapter; implement it to queue code mails of your own kinds | `email::Outbox` |
| `Transport` | Nothing with SMTP; implement it for another mail service | `smtp::Smtp` (feature `smtp`) |
| `Columns` | Declare with `member_columns!` for your membership columns | `()` |
| `Http`, `Passkeys` | Implement them only in a client on a new platform | `browser::Fetch`, `browser::Passkey` |
| `Hasher` | Nothing, except in tests, with the `password` feature: it runs Argon2 on a blocking thread | `Argon2id` |
| `Service` | Nothing: `Auth` implements it | — |
| `Row`, `Field`, `Worker` | Nothing: used inside the library | — |

## Hooks

`Hooks` holds your application's rules in one type. Every method is optional.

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
| Devices | `may_request_device`, `may_approve`, `device_kind`, `commit_approve`, `commit_revoke`, `commit_rename` | Which devices, who approves, your rows |
| Email identity | `commit_identifier`, `open_invite_data` | Your rows for a new address |
| Email links | `may_join`, `commit_sign_in` | Which new addresses get a mail, your row of a person who signed in |
| Passwords | `password_allowed` | Refuse a new password, for example a breached one |
| Account | `commit_delete`, `export_data` | Your rows of a deleted account, refusals (last admin, only owner), your part of an export |
| First passkey | `commit_first_passkey` | Your clean-up, for example your rows of the machines that it revokes |
| Recovery | `commit_recovery`, `commit_undo`, `may_recover`, `verified_address`, `find_account` | Notices, your clean-up |
| Notices | `notice_address` | The address of a user for notices such as a passkey change, or none. The default is the identifier with email identity |
| Tenants | `may_create_tenant`, `may_manage`, `may_manage_keys` | Who runs a tenant, and who manages its API keys |
| Abuse | `captcha` | Whether a person is behind a signup, a sign-in link or a recovery mail. See [CAPTCHA](../recipes/captcha.md) |
| Connected apps, API keys | `commit_consent`, `commit_grant`, `commit_api_key`, `commit_tenant_key`, `commit_owner_key`, `commit_key_change` | Your activity log, and your own terms of a consent or a key, in the same commit |
| API keys of your own accounts | `may_manage_owner_keys` | Who manages the keys of an account that only you know. See [API keys](../recipes/api-keys.md#keys-of-your-own-accounts) |
| Limit of an API key | `key_rate` | The calls in a minute of one key, one owner or one scope. It runs for each request with a key |
| Others | `may_view`, `may_create_key`, `send`, `exchange`, `provider_keys` | Support access, API keys, mail, external login |
| Sign-in with another provider | `tokens`, `revoke_token`, `commit_external_sign_in`, `commit_external_event` | The requests to the provider, your row of a person who signed in, notifications of the provider |

- A commit hook receives the writes of the decision and must commit them, together with any writes of your own.
- A commit hook refuses with a `Refusal`: a library code (`Code::Forbidden.into()`) or your own status and code
  (`Refusal::App(StatusCode::CONFLICT, "name_taken")`).
- `commit_approve`, `commit_revoke`, `commit_rename`, `commit_undo`, `commit_consent`, `commit_api_key`, `commit_tenant_key`, `commit_owner_key` and `commit_key_change` receive `By { who, ip }`: the caller and their
  address (`None` with `without_addresses`). For `commit_key_change` the caller can be another API key, which has no user.
- `commit_grant` receives no `By`: the app exchanges its code, and no person is there. An application's own refusal reaches the
  app as `invalid_grant`.
- `commit_approve` also receives an approval again: `request.device` names an approved device. It is no new device.

## Extractors: proof in a handler's signature

| Extractor | The request has | Refused with |
|---|---|---|
| `FirstParty` | A session of your own client, or a user device | `unauthenticated` |
| `InPerson` | The user in person: not a machine, not someone who views as the user | `forbidden` |
| `FreshLogin<SECS>` | A passkey use in the last `SECS` seconds | `step_up_required` |
| `Confirmed<A, SECS>` | The same, or the code of a mail, a password proof or a new login at a provider for the action `A`, from a person without a passkey. `A` implements `Action`, which has the action's `NAME`. It commits the proof's single-use mark before the handler runs | `step_up_required`, `wrong_code` |
| `SecondFactor` | A session of a passkey, or of a password with a TOTP code (method `password_totp`) | `second_factor_required` |
| `ConnectedApp` | A token of an app that the user allowed, for this API. Check its scopes | `unauthenticated`, `forbidden` |
| `ApiKey` | An API key of a person (only if turned on) | `unauthenticated` |
| `TenantKey` | An API key of a tenant (only if turned on). It has `tenant()` and no user | `unauthenticated` |
| `OwnerKey` | An API key of an account that only your application knows (only if turned on). It has `owner()`, `id()`, `label()`, `created_by()`, and no user | `unauthenticated` |
| `Here` | The tenant of the request (the root tenant outside one) | — |
| `Member<C>` | A membership in the request's tenant, with your columns | `not_found` |
| `At<P>` | The place of the request's tenant or user | `503` `not_ready` or `moving` |
| `Caller` | The result of the layer's check, for your own extractors and middleware. Also an extractor. `action_proof().await` gives a proof without a passkey of the request, for a flow that checks its action, and uses it up, as `confirmed::<SECS>(action).await` does | — |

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

A store reads rows and commits writes, all or nothing. Use it through generics instead of `dyn`.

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
| `Store::prune(now)` | Removes expired rows (the worker calls it). A session goes with its tokens. An expired token whose session has not expired stays. With nothing to delete, its time does not grow with the number of rows |
| `commit_with(writes, f)` (SQLite, PostgreSQL) | Your SQL in the same transaction |

## Clock and Draws

Time and random bytes are injected, so tests are deterministic. Production code uses the defaults.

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

`Auth::new(...).with_sources(clock, draws)` puts them in. `Clock::now_millis` gives the time with its milliseconds, for the
order of events and of the outbox. Without an own one, a clock gives 0 milliseconds. `FakeClock` counts its readings there.

## Placement, Mailer, Columns, Transport

| Trait | Methods | Recipe |
|---|---|---|
| `Placement` | `choose` a place for a new tenant or user; `provision` and `remove` its data (safe to repeat) | [directory](../recipes/directory.md) |
| `Mailer` | `send(mail) -> bool`; `false` tries again later. `Mail::App` is an entry that the application queued (`queue`), or the code that approves a machine: ask `mail.machine_code()` first | [recovery](../recipes/recovery.md) |
| `Columns` | Your columns of the memberships table, declared with `member_columns!` | [tenants](../recipes/tenants.md) |
| `Mails` | `queue(ctx, draws, purpose, to, mail)`: the outbox entry of a code mail (`Mailing::Code`, `Mailing::Link`, `Mailing::Confirm` or `Mailing::Known`) | [email-identity](../recipes/email-identity.md) |
| `Transport` | `send(message)` of a rendered `Message` with its extra header fields (`Message::headers`); `smtp::Smtp` sends over SMTP, `smtp::Bounded` ends a send before the outbox lease | [mail](../recipes/mail.md) |

## The client: Http and Passkeys

`auth-chad-client` calls the account API from a CLI, or from wasm in a browser. Its binding is `Binding::Dpop`
(`Client::new`, with a key) or `Binding::Cookie` (`Client::with_cookie`, for a page on the server's origin).

| Trait | You give | In a browser |
|---|---|---|
| `Http` | `send(request) -> response`, with your HTTP library | `browser::Fetch`: cookies of the page's origin for a request without a `dpop` header, else none |
| `Passkeys` | `create`, `get`, `prf` | `browser::Passkey` |

See the [client recipe](../recipes/client.md).

## Type parameters

- `Auth<S, H, C, D, M, P>` carries the store, hooks, clock, draws, membership columns and
  placement as type parameters. `Service` names those types for handlers.
- `Row` and `Field` map a struct to a table and a Rust value to a database value. The `table!` macro writes them.
- `Worker` is the flow-level form of `Placement`, for code without the axum adapter.
- The full list of hooks with their documentation: `rust/adapters/axum/src/lib.rs`, or `cargo doc -p auth-chad-axum --open`.
