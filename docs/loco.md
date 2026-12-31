# authchad in a Loco application

The Loco adapter connects authchad to a Loco 1.3 app that uses SeaORM 2 with SQLite or PostgreSQL.

For example, when Alice signs up for the notes app, you want her profile and account to appear together. You can follow that transaction in [`src/accounts.rs`](../rust/loco/example/src/accounts.rs). The [example project](../rust/loco/example) includes tests.

| You want to see | File |
|---|---|
| The wiring | [`src/app.rs`](../rust/loco/example/src/app.rs) |
| Users rows in the signup transaction | [`src/accounts.rs`](../rust/loco/example/src/accounts.rs) |
| Email identity: the mailed code goes through Loco's mailer, and `commit_identifier` writes `users.email` | [`src/accounts.rs`](../rust/loco/example/src/accounts.rs), [email-identity](recipes/email-identity.md) |
| Account deletion: `commit_delete` removes the user's rows in the same transaction | [`src/accounts.rs`](../rust/loco/example/src/accounts.rs), [delete-account](recipes/delete-account.md) |
| Account export: `export_data` adds the user's notes | [`src/accounts.rs`](../rust/loco/example/src/accounts.rs) |
| The migrations | [`src/migration.rs`](../rust/loco/example/src/migration.rs): `auth_chad::sea_orm::create(conn, &prefix, &[])`, with features such as `Feature::Tenants` if you use them; a later migration calls `auth_chad::sea_orm::upgrade` for a new release or a new feature ([upgrading](#upgrading)) |
| Extractors for the user's row and the organization | [`src/extractors/mod.rs`](../rust/loco/example/src/extractors/mod.rs) |
| Middleware that knows the caller, and who views (audit) | [`src/middleware/mod.rs`](../rust/loco/example/src/middleware/mod.rs) |
| Routes with a user, a visitor, a recent passkey, and an action that a mailed code may confirm (`Confirmed<A>`) | [`src/controllers/home.rs`](../rust/loco/example/src/controllers/home.rs) |
| Data of an organization, with Loco's tenant scope | [`src/controllers/notes.rs`](../rust/loco/example/src/controllers/notes.rs) |
| A role and a recent passkey together | [`src/controllers/orgs.rs`](../rust/loco/example/src/controllers/orgs.rs) |
| Connected apps (MCP) | [`src/controllers/apps.rs`](../rust/loco/example/src/controllers/apps.rs) |
| Passwords as a sign-in method: the feature, the table migration and the client address | [`src/accounts.rs`](../rust/loco/example/src/accounts.rs), [`src/migration.rs`](../rust/loco/example/src/migration.rs), [passwords](#passwords-as-a-sign-in-method) |
| Moving accounts with passwords: one check of the old hash with `password::legacy`, then a passkey | [`src/controllers/legacy.rs`](../rust/loco/example/src/controllers/legacy.rs), [moving old accounts](#moving-old-accounts-with-passwords) |
| Operator tasks: invite, users, disable, enable, doctor, after-restore, suites | [`src/app.rs`](../rust/loco/example/src/app.rs), [operator tasks](#operator-tasks) |
| Tests with Loco's test server | [`tests/requests.rs`](../rust/loco/example/tests/requests.rs) |

```sh
cd rust/loco
cargo run -p example-loco -- start   # in example/: http://localhost:5150
cargo test
```

The example keeps account changes and profile updates in one transaction. Follow the setup below to give your own Loco controllers access to that same account data.

## Wiring

This code needs a Loco application (`AppContext`, `Initializer`, `Tasks` and the types of the example), so the recipe
tests do not compile it (`ignore`). The example in `rust/loco/example/src/app.rs` compiles and runs it.

```rust,ignore
async fn after_context(ctx: AppContext) -> Result<AppContext> {
    auth::install(&ctx, accounts::build);
    Ok(ctx)
}
async fn initializers(_: &AppContext) -> Result<Vec<Box<dyn Initializer>>> {
    Ok(vec![Box::new(auth::Tables::<AppAuth>::default())])      // refuses to start without the key or the tables
}
async fn before_routes(ctx: &AppContext) -> Result<Router<AppContext>> {
    auth::routes::<AppAuth>(ctx)                                // /auth, /oauth, /.well-known
}
fn middlewares(ctx: &AppContext) -> Vec<Box<dyn MiddlewareLayer>> {
    auth::middlewares::<AppAuth>(ctx)                           // Loco's, and the caller
}
fn register_tasks(tasks: &mut Tasks) {
    auth::tasks::register::<AppAuth>(tasks);                    // auth_work and the operator tasks
}
```

```yaml
settings:
  auth_chad:
    namespace: example/v1
    issuer: https://api.example.com
    rp_id: example.com
    rp_name: Example
    origins: ["https://example.com"]
    signup_page: /signup                                         # optional: the page of invite links
```

**Outbound TLS:** prefer `auth-chad-mail` (feature `smtp`) for mail, and use the `aws-lc-rs` provider of rustls, so
that connections offer X25519MLKEM768 first. Use the same provider in every TLS client of the application: turn on no feature
of a crate that brings in rustls with its `ring` provider.

The environment variable `AUTH_CHAD_MASTER` has the master key: 32 random bytes, base64url without padding. It is not in the
YAML file, because `cargo loco doctor --config` prints the configuration. The server does not start without it. Tasks of
authchad need it too; `db migrate` and other commands do not.

## Why it is like this

- **`before_routes`, not `after_routes`.** Routes that are added in `after_routes` are outside of Loco's middleware: no
  request ID, no panic handler, no remote IP.
- **`install` takes a function.** Loco calls `after_context` for each command, and before it runs migrations. The function
  runs once, when the server starts (`Tables`) or when a task needs it.
- **The middleware is innermost.** It runs after Loco knows the remote IP, and not for static files. Your middleware that
  reads the caller goes to index 0.
- **The middleware wraps the whole app, also paths without a route.** So it checks the proofs of a request
  (`email-proof`, `password-proof`, `external-proof`) but writes nothing for them. The extractor that takes a proof,
  such as `Confirmed<A>`, commits its single-use mark before the handler runs. A request to an unknown path answers `404`
  and the proof still works.
- **Extractors read the request, not the state.** Loco's state is always `AppContext`, a type of Loco.
- **`users.pid` is the authchad user ID.** Both are 16 bytes. Your integer keys stay.
- **An organization is data of the application.** Use one authchad tenant (the root) and memberships in your tables, as
  `OrgContext` does. A separate tenant is for separate logins.
- **Reject with a response, not with a Loco error**, in extractors. A Loco error loses `WWW-Authenticate` and is logged as
  an error for each visitor. `auth_chad_loco::refused` is for handlers.

## What it replaces

Remove `auth:` from the configuration, the `auth` feature of `loco-rs` if you need no password hashes, the `auth::JWT` and
`JWTWithUser` extractors, `Authenticable`, and the password, magic link and reset columns. Generated controllers use
`auth::JWT`: replace it with `CurrentUser` or your own extractor.

### An application from `loco new`

`loco new` (1.3) makes a starter with Loco's JWT authentication: `auth:` in the configuration, `controllers/auth.rs`
below `/api/auth`, the auth mailer, the tasks `user_create` and `user_delete`, and the password columns of `users`. It
also writes an agent guide (`AGENTS.md`) and a Loco skill in `.claude/skills/loco/`, whose `recipes/auth.md` protects
handlers with `auth::JWT`. An authchad application replaces that recipe: it does not enable Loco's JWT authentication,
and its handlers take authchad's extractors. Add a line to the generated `AGENTS.md` that says so, and remove the
starter's auth controller, mailer and tasks when you remove the columns.

Depend on `auth-chad-loco` and `auth-chad` from the same git tag. Path dependencies on both crates from a checkout do
not build: the crates are in two nested workspaces, and Cargo reads the workspace dependencies of the outer one for
both.

Exclude the tables from `cargo loco db entities`: add them to `ignore-tables` in `[package.metadata.db.entity]`.

## Email identity, deletion and export

The example turns on `with_email_identity`, `with_account_deletion` and `with_account_export` in `accounts::build`.

- **Email identity.** `me/identifier/start` queues a code mail in authchad's outbox. The task `auth_work` gives it to
  `Hooks::send`, which sends it with Loco's mailer. `me/identifier` calls `commit_identifier`: it applies authchad's
  writes and sets `users.email` to the lookup key of the address, in one transaction. `verified_address` reads that
  column, so a recovery by email finds the account.
- **Deletion.** `me/delete` needs a passkey use in the last 15 minutes and the typed identifier (`delete` without one).
  `commit_delete` applies authchad's writes with `auth_chad::sea_orm::apply`, then deletes the user's memberships and
  `users` row. An organization with no other member goes with its notes. An error in the hook rolls back all of it.
- **Export.** `me/export` answers authchad's data of the account and, as `app`, the name, the address and the titles of
  the user's notes from `export_data`.

The tests read the code from Loco's stub mailer after they run `auth_work`. They make a session stale with an update
of `auth_sessions.proved_at`.

Open signup with a mailed code (`with_open_signup`) is off: the example keeps open signup with a passkey only.

## Moving old accounts with passwords

The example has rows of Loco's own login: `users.password_hash`, made by `loco_rs::hash::hash_password` (Argon2id,
m=19456, t=2, p=1). `POST /api/legacy/start` checks the old password once and answers an invite; the browser signs up
with a passkey and that invite, and `commit_signup` links the old row. It needs the feature `password` of `auth-chad`.

- `legacy::check_length` refuses a password of more than 256 code points with `400`, before the database read.
- `legacy::tries` counts the try before the hash: 30 an hour for the client address, 10 an hour for the typed address,
  the same for every address. The writes commit first. Without the client address it answers `503`.
- The hashes at once are bounded as in the adapter (the processors, at most 8). A request that waits 5 seconds for its
  turn gets `429`.
- `Legacy::new(SAMPLE)` copies the shape of Loco's hashes. `verify(hash, password)` runs exactly one Argon2 on a blocking
  thread: against the stored hash, or a dummy for an unknown address and for a row whose `password_hash` is `NULL`. So
  the time does not show which addresses have an old account.
- Every refusal is the same `401`.

Only Argon2 hashes are supported. Remove the endpoint when the move is done. To keep passwords as a sign-in method
instead, read [Passwords](recipes/passwords.md).

## Passwords as a sign-in method

The example also turns on authchad's own passwords ([recipe](recipes/passwords.md), not recommended): a person without
a passkey can add a password and then sign in with the address and the password.

- **The feature.** `auth-chad` has the feature `password`.
- **The table.** The migration `m20261223_000005_auth_chad_passwords` calls `upgrade` with `Feature::Passwords`, which
  adds the missing table. The check of the tables at start fails without it.
- **The setting.** `config.with_password_sign_in(PasswordSignIn::default())` in `accounts::build`. New accounts with a
  password stay off: with email identity, only an invite for the address could make one.
- **The first password.** A person who signed in by email asks `confirm/email` for `set_password` and sends the code
  in `email-proof` to `PUT /auth/me/password`. The mail text of `set_password` and `remove_password` is in
  `accounts.rs`.
- **The client address.** Every password count needs it. Loco serves the app with `into_make_service_with_connect_info`,
  and authchad's middleware takes Loco's `RemoteIP`, or the socket address while the `remote_ip` middleware is off.
  Behind a proxy, turn on `remote_ip` with the proxy's header. Otherwise every client has the proxy's address and shares
  its counts.

The test `a_password_signs_in_and_its_proof_is_used_up_only_at_a_route` signs in with a password. It then sends a
password proof to unknown paths, which answer `404`, and uses it once at `POST /approve`.

### TOTP after the password

The example turns on TOTP too ([recipe](recipes/totp.md)): `auth-chad` has the feature `totp`, the migration
`m20261223_000006_auth_chad_totp` adds the table `totp`, and `accounts::build` adds `.with_totp(Totp::default())`. The
mail text of `set_totp` and `remove_totp`, and of `Mail::Totp` and `Mail::TotpFailed`, is in `accounts.rs`. The test
`totp_after_a_password_signs_in_in_two_steps` enrols with an emailed proof, confirms with a code, and signs in with the
password and then a code. The session has the method `password_totp`. To need it on a route, take the extractor
`SecondFactor` of `auth_chad_loco::axum_adapter`.

## Worker

Run the task `auth_work` from Loco's scheduler every few seconds. It removes expired rows, sends the mails that wait and
runs the work of places. Any number of processes can run it at once.

```yaml
scheduler:
  jobs:
    auth_work:
      run: auth_work
      cron: "*/10 * * * * *"
```

Start the scheduler in the process that should do the work: `cargo loco start --scheduler`, or a worker process. Behind
a load balancer, set Loco's trusted proxies (`remote_ip` middleware): authchad uses the address that Loco gives.

## Operator tasks

`auth_chad_loco::tasks::register` adds these tasks to the application's own CLI. They need the master key, as the
server does, except `auth_chad:after_restore`. They change only authchad's rows, in the root tenant, and find an account
by its identifier: the lookup key of the address. `auth_chad:after_restore` changes the rows of every tenant.

| Task | Does |
|---|---|
| `cargo loco task auth_chad:invite email:<address>` | Makes an invite for one account, with the address as its identifier, and prints the link: the first origin, `signup_page`, then `?invite=<token>`. The link works for 7 days |
| `cargo loco task auth_chad:invite email:<address> mail:true` | Queues the invite in authchad's outbox instead. `auth_work` gives it to `Hooks::send` as `Mail::App` with the kind `invite` (`tasks::INVITE_MAIL`) and the token in `data` |
| `cargo loco task auth_chad:users` | Prints every account: ID, identifier, creation time (Unix seconds), `active` or `disabled`. No credentials |
| `cargo loco task auth_chad:disable email:<address>` | Disables the account with `account::set_access`: ends every session, token, grant and API key, revokes the user devices, and deletes the user's open invites. Then runs `account::leftovers` for a device approved in between |
| `cargo loco task auth_chad:disable email:<address> dry_run:true` | Prints what a disable would do, and changes nothing |
| `cargo loco task auth_chad:disable email:<address> machines:true` | Revokes the machines that the user approved, too |
| `cargo loco task auth_chad:enable email:<address>` | Lets the account log in again. It gives back nothing that the disable revoked |
| `cargo loco task auth_chad:doctor [site:<url>] [api:<url>]` | Runs the checks of `auth-chad doctor`. The site is the first origin and the API is the issuer, unless given. Fails when a check fails |
| `cargo loco task auth_chad:after_restore` | After a restore of the database from a backup: runs the SQL of `auth-chad after-restore` on the application's database connection, in one transaction. It deletes every session, token, code and API key, also the keys of tenants and of your own accounts if the database has them, because the copy has sessions that were ended since. Every user logs in again. Accounts, passkeys and devices stay |
| `cargo loco task auth_chad:after_restore dry_run:true` | Prints the number of rows that it would delete in each table, and changes nothing |
| `cargo loco task auth_chad:after_restore keep_owner_keys:true` | Leaves the [API keys of your own accounts](recipes/api-keys.md#keys-of-your-own-accounts), and ends with `kept: <n> owner_api_keys`. Only for a copy of a moment ago, such as a replica: a key that was revoked or rotated after the copy works again with its old secret, so do these again. Works with `dry_run:true` too |
| `cargo loco task auth_chad:suites` | Prints the counts of `auth-chad suites`, in every tenant: device envelopes and device requests of the suite `x25519`, and recovery keys without an ML-DSA-65 verifier. Counts only, no rows. It does not need the master key |

The application decides who may be an administrator: the generic tasks know no roles. An invite that gives rights
carries the application's own data, from its own code (see [invites](recipes/invites.md)). The example renders the
invite mail in `Accounts::send`, and its page reads `?invite=` at `/signup`.

## Upgrading

0.18.0 has schema version 11: add one more migration that calls `upgrade`, as in step 1 below, and run it before
the new version starts ([start](recipes/start.md#upgrading-to-schema-version-11)). It also brings `tenant_keys` to level 2, if the
database has it.

0.8.2 has schema version 9, and the release after it has schema version 10: add one more migration that calls `upgrade`, as in step 1 below, and run
it before the new version starts ([start](recipes/start.md#upgrading-to-schema-version-10)). The example has it as
`m20261209_000004_auth_chad_upgrade`.

From 0.4.0 to 0.6.0 the schema goes from version 7 to version 9. The steps and their reasons are in
[start](recipes/start.md#upgrading-from-040-to-060). In a Loco application:

1. **Add a migration** after the one that calls `create`. Never change a migration that ran. `upgrade` brings the
   tables of an older release to the current version, and adds the tables of the features in its list that are
   missing. On a new database it changes nothing. The example has it as `m20261205_000003_auth_chad_upgrade`.

   ```rust
   use auth_chad::Prefix;
   use auth_chad::sea_orm::sea_orm::{ConnectionTrait, DbErr};

   // In `MigrationTrait::up`: `upgrade(m.get_connection()).await`
   async fn upgrade(conn: &impl ConnectionTrait) -> Result<(), DbErr> {
       let prefix = Prefix::new("auth_").map_err(|e| DbErr::Custom(e.to_string()))?;
       auth_chad::sea_orm::upgrade(conn, &prefix, &[]).await.map_err(|e| DbErr::Custom(e.to_string()))
   }
   ```

2. **Deploy the server first**: run `cargo loco db migrate`, then start the new version. Update the clients after.
3. **Let the clients move**: devices call `Client::request_device_again`, and the page asks a person with an older
   recovery key to type it once (`upgradeRecoveryKey(text)`).
4. **Set the end dates** when `cargo loco task auth_chad:suites` shows low enough counts, in the function that
   `auth_chad_loco::build` takes:

   ```rust
   use auth_chad::{Config, UnixTime};

   // auth_chad_loco::build(ctx, accounts, edit)
   fn edit(mut config: Config) -> Config {
       let end = UnixTime(1_798_761_600);                // 2027-01-01
       config.policy.x25519_requests_until = Some(end);
       config.policy.x25519_envelopes_until = Some(end);
       config.with_ed25519_verifier_until(end)
   }
   ```

## Gaps

| Gap | Effect | Plan |
|---|---|---|
| The router serves one tenant (the root) | Separate logins need own routes. The extractors already use a `Tenant` in the request | Tenant from the request in `adapters/axum` |
| A read of the database for each request with a credential | Slower than a JWT; a logout works at once | Accepted |
| `cargo loco routes` does not list `/auth` and `/oauth` | Only the list | Loco lists its own routes only |
| API keys are off | Machines use a device with its own key, and need DPoP | [api-keys](recipes/api-keys.md), if a program can send only a header |
| No typed audit details | The example records method, path, status and user | Needs a decision |
| `rusqlite` (`auth-chad-sqlite`) and SQLx share one `libsqlite3-sys` | SQLx needs a version below 0.41 and `rusqlite` 0.43 has 0.40, so both build together today. A newer `rusqlite` can break that | Use one of them in an application |
| The SeaORM adapter has more dependencies than the others | 183 crates with both drivers, and 84 for `auth-chad-postgres` | An application with SeaORM has them already |

## Ideas from a Loco application with several organizations

Taken:

- One middleware finds the caller. Extractors and other middleware read it. It was one check in each extractor.
- An optional caller, for pages that visitors also see.
- An extractor for the organization that is the only place that decides membership.
- An audit middleware inside the authentication layer.
- View as, for support. It is a property of `Authenticated`, so `Fresh` refuses it, and there is no list of paths that
  someone must keep complete. See [view-as](recipes/view-as.md).
- `resource_metadata` in the challenge of an API for MCP clients. The adapter did not send it, and MCP clients need it.

Worth a decision:

- **Audit details from the handler.** A handle in the request that a handler fills, and the middleware stores.

Not taken: stateless JWT sessions, bearer tokens for first-party apps, and API keys that act as the user.
