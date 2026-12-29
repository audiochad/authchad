# Map

> **Summary:** how the repository and the Rust crates are laid out, which crate may depend on which, and where to make a change.\
> **Key terms:** formats, flows, adapters, crate, feature, no_std, dependency rule.\
> **Related:** [Interfaces](interfaces.md) · [Data](data.md) · [AGENTS.md](../../AGENTS.md)

The Rust code has three layers. **Formats** parse and verify signatures, keys and tokens. **Flows** apply the
authentication rules to the rows they read and return decisions without performing I/O. **Adapters** connect the flows to a
database, a web framework and the system clock. For example, when Alice signs in, the Axum adapter receives the request, the passkey flow decides whether to accept it, and the WebAuthn code checks the signed data.

```mermaid
flowchart TB
    subgraph adapters [Adapters: all I/O]
        axum[axum: HTTP API]
        sqlite[sqlite]
        postgres[postgres]
        seaorm[sea-orm]
    end
    subgraph flows [Flows: decisions, no I/O]
        signup
        passkey
        session
        device
        recovery
        more[tenant, place, provider, oidc, e2ee, api-key]
    end
    subgraph formats [Formats: parse and check]
        core
        webauthn
        dpop
        jose
        keys
    end
    adapters --> flows --> formats
    adapters --> formats
```

Dependencies run from the adapters down to the flows and formats. You can test a sign-in rule with sample data before connecting a database or starting a web server.

## The repository

| Folder | Contents |
|---|---|
| `spec/` | The exact rules. Change it in the same commit as the behavior |
| `schema/` | Reference SQL for SQLite and PostgreSQL: the core tables and each optional feature |
| `docs/guide/` | Learning material and reference pages |
| `docs/` | Documentation sources, Starlight site, navigation, theme and agent exports |
| `docs/recipes/` | One page per task. Their Rust code compiles |
| `docs/decisions/` | Decisions and their reasons |
| `skills/` | Instructions for coding agents that add authchad to an application, and set it up |
| `rust/` | The Rust workspace |
| `rust/loco/` | A separate workspace: the Loco adapter and an example |
| `js/client/` | The TypeScript client `@auth-chad/client` for browsers ([JavaScript client](js-client.md)) |
| `python/client/` | The Python client `auth-chad-client` for devices and machines ([CLIs and machines](../recipes/devices.md#a-machine-in-python)) |
| `js/examples/minimal/` | The page of `example-minimal`, on the TypeScript client |

## The crates

| Crate | Layer | Job |
|---|---|---|
| `auth-chad-core` | format | Shared types: IDs, rows and tables, writes and decisions, `Authenticated`, policies, errors, shared state (single-use marks, limits, leases), SQL text |
| `auth-chad-keys` | format | ES256, Ed25519 and RS256 keys, JWK, thumbprints; ML-DSA-44 for device keys (JWK `AKP`) and ML-DSA-65 for the recovery key |
| `auth-chad-webauthn` | format | Verifies passkey registrations and assertions |
| `auth-chad-jose` | format | A strict subset of JWS, JWK and JWT |
| `auth-chad-dpop` | format | DPoP proofs and nonces |
| `auth-chad-signup` | flow | Open, invite-only and external signup; the first passkey of an account that has none |
| `auth-chad-passkey` | flow | Register, log in, add and remove passkeys |
| `auth-chad-password` | flow | Opt-in sign-in with a password (feature `password`): Argon2id with a pepper and a dummy hash, the password proof, adding and removing, imported hashes, and the `legacy` check of an old hash. Tests in `flow-tests/tests/all/password.rs` and `adapters/axum/tests/password.rs` |
| `auth-chad-totp` | flow | Opt-in TOTP after a password (feature `totp`): the RFC 6238 profile, the encrypted secret, the second step of sign-in, enrolling and removing, and imported secrets. Tests in `flow-tests/tests/all/totp.rs` and `adapters/axum/tests/password.rs` |
| `auth-chad-import` | flow | Opt-in move of a person of an old login into a new account, in one commit (feature `import`): the identifier, the password hash, the TOTP secret and the linked providers. Tests in `flow-tests/tests/all/import.rs` |
| `auth-chad-session` | flow | Cookie or key-bound sessions, renewal, fresh login, logout, entering a tenant |
| `auth-chad-tenant` | flow | Tenants and memberships |
| `auth-chad-place` | flow | The location of a tenant's or user's data |
| `auth-chad-recovery` | flow | Recovery key, tenant owners, email |
| `auth-chad-device` | flow | Device login (RFC 8628) and machine keys |
| `auth-chad-api-key` | flow | API keys of people, of tenants and of the application's own accounts: creation, rotation, renewal, end (optional, discouraged) |
| `auth-chad-oidc` | flow | Identity proof from another provider, sign-in with it, its keys and its notifications; the special rules of Apple (`apple`) |
| `auth-chad-provider` | flow | OAuth for first-party and connected apps |
| `auth-chad-account` | flow | The account as a whole: deletion, export, disable and enable |
| `auth-chad-email` | flow | Email identity: a new identifier with an emailed code, open signup with an emailed code, sign-in by email link, an emailed proof for one action |
| `auth-chad-e2ee` | flow | End-to-end encryption: identity secrets, envelopes, recovery |
| `auth-chad-sqlite` | adapter | Store on SQLite |
| `auth-chad-postgres` | adapter | Store on PostgreSQL |
| `auth-chad-sea-orm` | adapter | Store on the application's SeaORM connection |
| `auth-chad-axum` | adapter | The HTTP API, extractors, hooks, the worker, the browser script |
| `auth-chad-mail` | adapter | Branded mail from templates (plain text and HTML) with checked extra header fields; an SMTP sender with TLS (feature `smtp`), which offers the hybrid key exchange first |
| `auth-chad-oidc-http` | adapter | The requests to other providers: tokens, keys and revocation, with limits for time and size; Apple's client secret |
| `auth-chad` | facade | Re-exports the crates by feature. Applications depend on this crate |
| `auth-chad-client` | client | The account API from a CLI, or from wasm in a browser (feature `browser`) |
| `auth-chad-wasm` | client | The end-to-end encryption of `auth-chad-e2ee`, compiled with `wasm-bindgen` for the TypeScript client's `e2ee` entry point |
| `auth-chad-cli` | tool | The `auth-chad` command: new application, schema and its upgrade, features, memberships, after-restore, suites, doctor, docs |
| `auth-chad-doctor` | tool | The checks of `auth-chad doctor`, also for the Loco task `auth_chad:doctor`. Its TLS offers the hybrid key exchange first, and it warns when the API does not choose it. It connects with Happy Eyeballs |
| `auth-chad-testing` | test | A memory store, a fake clock, fake random bytes, a software authenticator, storage tests |
| `auth-chad-flow-tests` | test | All flows together |
| `auth-chad-recipes` | test | Compiles the Rust code in the recipes and in this guide |
| `example-minimal` | example | A whole application with passkeys |
| `auth-chad-loco` | adapter | Loco integration (in `rust/loco/`) |
| `example-loco` | example | A Loco application with authchad (in `rust/loco/`) |

## Dependency rules

1. `formats` depend on `formats` only. `flows` depend on `formats`. Adapters depend on both.
2. A flow depends on no other flow, with these exceptions: `signup` and `recovery` use `passkey`; `recovery` and
   `tenant` use `session` to end sessions; `signup` uses `session` and `recovery` for the first passkey of an account; `email` uses `recovery` to queue mail; `account` uses `session` and `device` to disable an account. Shared types are in `core`.
3. `formats` and `flows` are `no_std` with `alloc`: no async runtime, clock, randomness or environment.
4. Only adapters name a database, a web framework or an async runtime.
5. No crate knows an application's domain.

## Features of the `auth-chad` crate

```toml
auth-chad = { git = "https://github.com/audiochad/authchad", tag = "v0.18.0", features = ["axum", "postgres"] }
```

| Feature | Adds |
|---|---|
| `passkey`, `session`, `signup` | The default |
| `tenant`, `place`, `recovery`, `device`, `provider`, `oidc`, `api-key`, `e2ee`, `email` | One flow each |
| `oidc-http` | The requests to other providers, for the hooks `tokens`, `provider_keys` and `revoke_token` |
| `sqlite`, `postgres`, `sea-orm` | A store |
| `axum` | The HTTP API, with every flow it needs. End-to-end encryption (`Auth::with_e2ee`) needs `e2ee` too |
| `client` | The Rust client. With `e2ee`: the identity key flows and sealing it to a user device (HPKE) |
| `mail`, `smtp` | Mail from templates; with `smtp`, a sender for the outbox |
| `rs256-sign` | RS256 ID tokens for the provider |

## Where to make a change

| Change | Place |
|---|---|
| A table or column | `rust/formats/core/src/rows.rs`, then `AUTH_CHAD_BLESS=1 cargo test -p auth-chad-sqlite -p auth-chad-postgres` |
| A limit or a policy | `rust/formats/core/src/{config,policy}.rs` |
| A login, session or OAuth rule | `rust/flows/*` |
| An HTTP route, extractor or hook | `rust/adapters/axum/src` |
| A refusal code | `rust/formats/core/src/error.rs` and `rust/adapters/axum/src/error.rs` |
| A task page | `docs/recipes/`, and add it to `rust/recipes/src/lib.rs` |

## Code rules

- Pure functions. Side effects go behind traits, used through generics instead of `dyn`.
- Borrow before owning: `&str` before `String`.
- No logging, no `unsafe`, no `unwrap` outside tests, no comments that repeat the code.
- Tests run in parallel and need no network.
- A new dependency needs a reason in the pull request. Never write cryptography.

## Tests

`scripts/test.sh` runs all of them.

| Test | Covers |
|---|---|
| Official vectors, Wycheproof | `formats` |
| Unit and property tests with a fake clock | Every flow |
| Storage conformance (`auth-chad-testing::conformance`) | Every store |
| HTTP tests (`rust/adapters/axum/tests`) | Every route |
| Browser tests with a virtual authenticator | `example-minimal`, the Loco example, the TypeScript client (`run.mjs js`) |
| Node tests (`js/client`) | The TypeScript client against a fake server and the Rust vectors |
| pytest (`python/client`) | The Python client against a fake server, the Rust vectors and `example-minimal` |
| Compiled recipes and guide | `auth-chad-recipes` |

All crates share one version and release together. Before 1.0, an application pins a commit.
