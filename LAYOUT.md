# Layout

One repository for all languages: a rule, its traces and its code change together.

```
auth-chad/
├── spec/                   normative text
├── traces/                 JSON traces that every language replays (later)
├── schema/                 reference database schema (SQLite, PostgreSQL): core, and each optional feature
├── conformance/            black-box runner against a live server (later)
├── skills/                 for coding agents
├── rust/
│   ├── formats/            pure parsing and checking
│   │   ├── core            types, rows, schema, policies, proof types, shared state (marks, limits, leases)
│   │   ├── keys            ES256, Ed25519, RS256, JWK
│   │   ├── webauthn        registration and assertion checks
│   │   ├── jose            JWS, JWK, JWT (strict subset)
│   │   └── dpop            proofs, nonces; the caller records first use
│   ├── flows/              decisions, no I/O
│   │   ├── signup          open or invite only, external proof
│   │   ├── passkey         register, log in, add, remove
│   │   ├── session         cookie or DPoP, renew, fresh login, logout, entering a tenant
│   │   ├── tenant          tenants and memberships
│   │   ├── place           where the data of a tenant or user is (a separate directory)
│   │   ├── recovery        email, recovery key, tenant owners
│   │   ├── device          RFC 8628, machine keys
│   │   ├── api-key         secrets for programs that cannot hold a key (optional)
│   │   ├── oidc            identity proof from another provider
│   │   ├── provider        first-party and connected apps
│   │   └── e2ee            identity keys, PRF envelopes (optional)
│   ├── adapters/           all I/O
│   │   ├── sqlite
│   │   ├── postgres
│   │   ├── sea-orm         SQLite or PostgreSQL, on the application's connection
│   │   └── axum            HTTP API, extractors, browser code
│   ├── auth-chad           re-exports by feature
│   ├── cli                 schema and doctor
│   ├── client              the account API from a CLI or from wasm in a browser (feature `browser`)
│   ├── testing             soft authenticator, memory store, storage tests
│   ├── flow-tests          every flow together
│   ├── examples
│   └── loco                own workspace: adapter for Loco, and an example
├── zig/  go/  swift/       later
└── docs/recipes/          one page for each task
```

A port moves to its own repository only if its package manager needs that.

## Dependency rules

1. `formats` depends on `formats` only. `flows` depends on `formats`. `adapters` depend on both.
2. A flow depends on no other flow, with these exceptions: `signup` and `recovery` use `passkey`, and `recovery` and
   `tenant` use `session` to end sessions. Shared types are in `core`.
3. `formats` and `flows` are `no_std` with `alloc`. No async, no clock, no randomness, no environment.
4. Only adapters name a database, a web framework or an async runtime.
5. Nothing here knows an application's domain.

## How a flow runs

A flow decides. It does not read or write ([spec 02](spec/02-flows.md)).

```rust
let made = signup::finish(&ctx, &store, &mut draws, &ceremony, &credential).await?;
let session = session::open(&ctx, &store, &mut draws, &made.out.proved, Bind::Cookie).await?.and(made.writes);
store.commit_with(session.writes, |tx| create_first_project(tx, user)).await?;
```

Writes are plain data with preconditions. `commit_with` checks them, stores them and the application's own writes, all or
nothing. An application with its own connections calls `apply(tx, &sql, writes)` in its own transaction.

A handler asks for the proof it needs. Only the library can create one.

```rust
async fn read(who: FirstParty) { /* … */ }
async fn delete_account(fresh: FreshLogin<300>) { /* … */ }
```

User and tenant IDs are 16 bytes. An application maps its own IDs to them.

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
