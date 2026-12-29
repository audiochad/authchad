---
name: auth-chad-setup
description: Add the authchad library to a new or existing Rust application (axum or Loco) - the dependency, the configuration that never changes, the master key, the tables, the routes, the extractors that protect handlers, and the check of the deployment. Use when an application does not have authchad yet, when its setup is incomplete or wrong, or when it moves to a new authchad release.
---

# Set up authchad

This skill adds authchad to a Rust application, step by step. For a single feature in an application that already has
it (invites, devices, recovery, tenants), use the `auth-chad` skill and its recipes. Do every step in order. Ask the
person before you choose the values that never change (step 2).

## A new application

`auth-chad new <dir>` writes a minimal axum application that already follows steps 1 to 7: `Cargo.toml`,
`src/main.rs`, a page with signup and login, a `migrate` step, a `.gitignore` and a README with the next steps.
`--postgres` uses PostgreSQL instead of SQLite. It refuses a directory that is not empty.

```sh
cargo install --git https://github.com/audiochad/authchad --tag v0.18.0 auth-chad-cli
auth-chad new shop            # or: auth-chad new shop --postgres
```

Then continue at step 8. For an existing application, follow all the steps.

## 1. Add the dependency, pinned to a tag

```toml
[dependencies]
auth-chad = { git = "https://github.com/audiochad/authchad", tag = "v0.18.0", features = ["axum", "sqlite"] }
```

Use `postgres` instead of `sqlite` for PostgreSQL, and `sea-orm` for an application with SeaORM. Never depend on a
branch. Read the docs of the same version: `auth-chad docs <page>`.

## 2. Make the configuration

```rust,ignore
let config = Config::new(
    "shop/v1",                    // namespace: never change it
    "https://app.example.com",    // issuer: where the API is
    "app.example.com",            // RP ID: the domain of the passkeys; never change it
    "Shop",                       // the name that passkey dialogs show
    &["https://app.example.com"], // origins: the pages that may call the API
)?;
```

- A new RP ID ends every passkey. A new namespace ends stored end-to-end keys. Ask the person for both.
- The RP ID is the domain of the origins or a parent domain of them. In development, use `localhost` and
  `http://localhost:<port>`.

## 3. Give it the master key

The master key is 32 random bytes, base64url without padding. Read it from a secret store or from an environment
variable (by convention `AUTH_CHAD_MASTER`), and decode it with `auth_chad::core::encoding::unb64_array::<32>`.

```sh
openssl rand -base64 32 | tr '+/' '-_' | tr -d '='
```

- Never put the key in the repository, in a configuration file that a tool prints, or in a log.
- Keep the same key across restarts and deploys when the application uses email recovery
  (`Config::with_email_recovery`), email identity, or any emailed code or link that lives longer than one run. A new
  key ends open ceremonies, emailed-code states, signed links and waiting device requests.
- A fresh random key at each start is acceptable only without them, for example in a demo. Sessions survive a new key.

## 4. Open the store, and migrate as a deploy step

The server opens the tables. It never creates them. A separate step creates and upgrades them, before the new version
starts:

| Store | Deploy step | At start |
|---|---|---|
| SQLite | `SqliteStore::create(path, &prefix, 1, &[])` | `SqliteStore::open(path, &prefix, 4)` |
| PostgreSQL | `auth_chad::postgres::migrate(&mut client, &sql(schema, &prefix)?, &[])` | `PostgresStore::new(clients, schema, &prefix)` |
| SeaORM | `auth_chad::sea_orm::create(conn, &prefix, &[])` in a migration; `auth_chad::sea_orm::upgrade(conn, &prefix, &[])` in each later one | `SeaOrmStore::new(db, &prefix)` |

`auth-chad schema sqlite|postgres` prints the SQL for a migration tool, and `--from <version>` the SQL that upgrades
an older schema. The SQLite and PostgreSQL deploy steps upgrade an older schema themselves. Optional tables (`Feature::Tenants`,
`Feature::Places`) go in the feature list when the application uses them. Call `auth.check_tables().await?` at start:
it refuses to run when a table is missing.

## 5. Build `Auth`, mount the routes, run the worker

```rust,ignore
let auth = Arc::new(Auth::new(config, &master, store)?);
auth.check_tables().await?;
let app = Router::new().route("/me", get(me));
let app = auth.layer(app).merge(auth.router());   // the account API is below /auth
```

- `auth.layer(app)` lets the handlers of `app` use the extractors. Add your routes before you call it.
- Call `auth_chad::axum::work(&auth)` every few seconds in a task: it prunes, sends the mails that wait, and runs the
  work of places.
- The page imports `/auth/auth-chad.js` and calls `signup`, `login`, `logout`, `session` and `stepUp` from a click.
  `signup()` answers a `recovery_key` while the policy needs one (the default): show it once.
- A page built with a bundler or a framework (SolidJS, React, plain TypeScript) uses the TypeScript client
  `@auth-chad/client` instead: see [the JavaScript client](../../docs/guide/js-client.md). A page on another origin
  needs `Auth::with_web_origins` and gets a key-bound (DPoP) session; end-to-end encryption uses its `e2ee` entry point.

## 6. Turn on optional features with the builder

| You want | Call |
|---|---|
| Invite-only signup | `config.with_policy(Policy::invite_only())`, and `Hooks::may_invite` |
| Email addresses as identifiers | `auth.with_email_identity()` (feature `email`) |
| Sign-in with an email link, without a passkey | `config.with_email_links(..)` and email identity; read decision 007 first |
| Sign-in with Apple or Google, without a passkey | `config.with_provider_sign_in(..)` and `auth.with_external(..)` (feature `oidc-http`); read decision 008 first |
| A provider login that finds no account linked by one email link | `ProviderSignIn { link_by_email: true, .. }` with email links; read decision 011 first |
| Sign-in with a password (not recommended) | Feature `password`, `config.with_password_sign_in(..)` and the table feature `passwords`; read decision 012 first |
| A TOTP code after a password | Feature `totp`, `config.with_totp(..)` with password sign-in, and the table feature `totp`; read decision 013 first |
| Recovery by email | `config.with_email_recovery()`, and `Hooks::send` for the mails |
| Account deletion, data export | `auth.with_account_deletion()`, `auth.with_account_export()` |
| Other apps as clients (OAuth, MCP) | `auth.with_provider(provider)`, and merge `auth.oauth_router()` at the root |
| A load balancer or proxy in front | `auth.with_proxies(n)` or `auth.with_client_ip_header(name)?` |
| A web app on another origin | Its origin in `Config` origins and in `auth.with_web_origins(&[…])` |
| End-to-end encryption | `auth.with_e2ee()` (feature `e2ee`) |

Each row has a recipe: `auth-chad docs` lists them.

## 7. Keep your own tables in the same transaction

The application owns its users table, profiles and other data. Write them in the hooks, in the same transaction as
authchad's writes: `Hooks::commit_signup` for the user's row, `commit_identifier` for an address, `commit_delete` for
a deletion, `export_data` for an export. Recipe: `own-tables`. A hook that fails rolls back authchad's writes too.
Never add password, session or token columns: authchad has what replaces them. If the application must have passwords,
use the opt-in feature `password`, not a column of your own.

## 8. Protect the routes with extractors

| Extractor | Gives | Refuses with |
|---|---|---|
| `FirstParty` | A request from your own application: a user or a device | 401 `unauthenticated` |
| `FreshLogin<SECS>` | A user who used a passkey in the last `SECS` seconds | 401 `step_up_required` |
| `Confirmed<A, SECS>` | The same, or without a passkey the mailed code or a new login at a provider for the action `A` | 401 `step_up_required` |
| `Option<FirstParty>` | The caller, or nobody, for pages that visitors also see | Nothing |
| `ConnectedApp`, `Member<C>` | Another app with a scope; a member of a tenant | See `interfaces` |

```rust,ignore
async fn me(who: FirstParty) -> String { /* who.user() */ }
async fn delete_project(fresh: FreshLogin<300>) -> String { /* fresh.0.user() */ }
```

The page repeats a request that answers `step_up_required` after `stepUp("name")`. authchad decides who made the
request. The application decides what that user may do, with its own data.

## 9. Verify

```sh
auth-chad doctor https://app.example.com
```

It checks HTTPS, the account API below `/auth`, the headers that a proxy must keep, the clock, and the page's content
security policy, and says what to fix. A `warn` line is advice: for example a TLS terminator without the hybrid key
exchange X25519MLKEM768, or a TLS handshake that the doctor could not make. It does not fail the run. With
`--json`, each check has `level` (`ok`, `warn` or `fail`), and its `ok` is false only for `fail`. Run the tests with `auth-chad-testing` (recipe: `testing`).

## Loco

The crate `auth-chad-loco` does steps 4, 5 and 8 through Loco's hooks. A whole application with tests is in
`rust/loco/example`; the page is `auth-chad docs loco`.

1. Depend on `auth-chad-loco` (features `sqlite` and/or `postgres`) and on `auth-chad` with `axum` and `sea-orm`.
2. Put the values of step 2 in `settings.auth_chad` of the Loco configuration: `namespace`, `issuer`, `rp_id`,
   `rp_name`, `origins`. Optional: `prefix`, `master_env` (default `AUTH_CHAD_MASTER`), `signup_page` (default
   `/signup`, for invite links).
3. Put the master key in the environment variable, never in the YAML file: `cargo loco doctor --config` prints the
   configuration.
4. Create the tables in a migration: `auth_chad::sea_orm::create(conn, &prefix, &[])`. A new release of authchad
   with a new schema version needs a new migration that calls `auth_chad::sea_orm::upgrade(conn, &prefix, &[])`.
5. Wire the hooks:

   | Loco hook | Call |
   |---|---|
   | `after_context` | `auth_chad_loco::install(&ctx, build)`, where `build` calls `auth_chad_loco::build` |
   | `initializers` | `auth_chad_loco::Tables::<AppAuth>::default()`: refuses to start without the key or the tables |
   | `before_routes` | `auth_chad_loco::routes::<AppAuth>(ctx)` |
   | `middlewares` | `auth_chad_loco::middlewares::<AppAuth>(ctx)` |
   | `register_tasks` | `auth_chad_loco::tasks::register::<AppAuth>(tasks)` |

6. Run `auth_work` from Loco's scheduler every few seconds.
7. Use the operator tasks:

   | Task | Does |
   |---|---|
   | `cargo loco task auth_chad:invite email:<address> [mail:true]` | An invite for one account: prints the link, or queues it for `Hooks::send` |
   | `cargo loco task auth_chad:users` | Every account: ID, identifier, creation time, state. No credentials |
   | `cargo loco task auth_chad:disable email:<address> [dry_run:true]` | Ends every session, revokes the devices, deletes the user's invites |
   | `cargo loco task auth_chad:enable email:<address>` | Lets the account log in again |
   | `cargo loco task auth_chad:doctor [site:<url>]` | The checks of `auth-chad doctor` |
   | `cargo loco task auth_chad:after_restore [dry_run:true] [keep_owner_keys:true]` | After a restore of the database: ends every session, token, code and API key, like `auth-chad after-restore`. Keep the keys of owners only for a copy of a moment ago |
   | `cargo loco task auth_chad:suites` | Counts the rows without post-quantum protection yet, like `auth-chad suites`. No rows |

8. In an application from `loco new`, do not enable Loco's JWT authentication. authchad replaces the JWT recipe of the
   generated Loco skill (`.claude/skills/loco/recipes/auth.md`): say so in the generated `AGENTS.md`.

## Upgrade an application to a new release

The page `auth-chad docs start` has the steps for each release ("Upgrading"). For 0.4.0 to 0.6.0 (schema 7 to 9):

1. Change the tag of every authchad dependency, and read the CHANGELOG for the API changes.
2. Upgrade the tables as a deploy step: the SQLite or PostgreSQL deploy step, `auth-chad schema sqlite|postgres --from
   7` for a migration tool, or a new SeaORM or Loco migration that calls `auth_chad::sea_orm::upgrade`.
3. Deploy the server before the clients.
4. Let the clients move: `Client::request_device_again` for devices, `upgradeRecoveryKey(text)` for recovery keys.
5. Count what did not move with `auth-chad suites` or `cargo loco task auth_chad:suites`. Then set the end dates:
   `Policy::x25519_requests_until`, `Policy::x25519_envelopes_until` and `Config::with_ed25519_verifier_until`. Ask
   the person for the dates.
