# Layout

One repository for all languages: a rule, its traces and its code change together.

```
auth-chad/
├── spec/                   normative text
├── traces/                 JSON traces that every language replays
├── schema/                 reference database schema (SQLite, PostgreSQL)
├── conformance/            black-box runner against a live server
├── rust/
│   ├── formats/            pure parsing and checking
│   │   ├── core            types, encodings, time, errors, proof types, policies
│   │   ├── webauthn        registration and assertion checks
│   │   ├── jose            JWS, JWK, JWT (strict subset)
│   │   └── dpop            proofs, nonces, replay rules
│   ├── flows/              decisions, no I/O
│   │   ├── signup          open or invite only, external proof
│   │   ├── passkey         register, log in, add, remove
│   │   ├── session         cookie or DPoP, renew, fresh login, logout
│   │   ├── recovery        email, recovery key, tenant owners
│   │   ├── device          RFC 8628, machine keys
│   │   ├── oidc            identity proof from another provider
│   │   ├── provider        first-party and connected apps
│   │   └── e2ee            identity keys, PRF envelopes (optional)
│   ├── adapters/           all I/O
│   │   ├── sqlite
│   │   ├── postgres
│   │   ├── axum
│   │   ├── fetch           HTTP client
│   │   ├── mail            SMTP
│   │   └── web             WASM: passkey calls, key storage, screens
│   ├── auth-chad           re-exports by feature
│   ├── client              login for CLIs and native apps
│   ├── doctor              deployment check
│   └── testing             soft authenticator, storage tests, trace runner
├── zig/  go/  swift/       later
└── examples/
    ├── minimal
    └── multi-tenant
```

A port moves to its own repository only if its package manager needs that.

## Dependency rules

1. `formats` depends on `formats` only. `flows` depends on `formats`. `adapters` depend on both.
2. A flow does not depend on another flow. Shared types are in `core`.
3. `formats` and `flows` are `no_std` with `alloc`. No async, no clock, no randomness, no environment.
4. Only adapters name a database, a web framework or an async runtime.
5. Nothing here knows an application's domain.

## How a flow runs

A flow decides. It does not read or write ([spec 02](spec/02-flows.md)).

```rust
let reads = passkey::finish_signup_reads(&input);
let loaded = store.load(reads).await?;
let step = passkey::finish_signup(&ctx, loaded, input, draws)?;
store.commit(step.writes, |tx| create_first_project(tx, user)).await?;
```

`commit` checks the preconditions, stores the writes and the application's own writes, all or nothing.

A handler asks for the proof it needs. Only the library can create one.

```rust
async fn read(who: Authenticated<App>) { /* … */ }
async fn delete_account(who: Authenticated<App, Fresh<300>>) { /* … */ }
```

`App` is the application's set of types: user ID, tenant ID, scopes. An application without tenants uses `()`.

## Table prefix

The prefix of auth tables is configurable ([spec 10](spec/10-storage.md)). Default `auth_`. SQL text is built once, when
the store opens, so a prefix costs nothing per query.

## Code rules

- Pure functions. Side effects behind traits, with generics and not `dyn`.
- Borrow before own: `&str` before `String`. No allocation on a path where a borrow works.
- No logging. No comments that repeat the code.
- Tests run in parallel and need no network.

## Budgets

CI measures each crate and fails on an increase above its budget: number of dependencies, code size, allocations and
instructions per operation. The first release sets the numbers from measurements.

## Testing

| Test | Applies to |
|---|---|
| Traces | Every flow, every language |
| Official vectors, Wycheproof | `formats` |
| Fuzzing | Every parser |
| Random operation sequences against a model, with a fake clock | Every flow |
| Storage conformance, with crash and race cases | Every storage adapter |
| Mutation testing | `formats`, `flows` |
| Black-box conformance, OpenID Foundation suite | `provider`, `oidc` |
| Browser tests with a virtual authenticator | `web` |

## Versions

All Rust crates have one version and release together. Before 1.0 a consumer pins a commit.

## Order of work

1. Thesis, threat model, spec drafts, trace format.
2. **Transaction prototype**: one flow, SQLite and PostgreSQL, application writes in the same transaction. The rest
   depends on it.
3. `core`, `webauthn`, `jose`, `dpop`.
4. `signup`, `passkey`, `session`, `recovery`, with tenants from the first day.
5. `device`, `provider`.
6. `oidc`, `e2ee`.
7. The first consumer moves over, then a second one with other needs (cookies, connected apps, email recovery).
8. A second language, from the traces of step 3 on.
