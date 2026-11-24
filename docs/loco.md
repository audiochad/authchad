# auth-chad in a Loco application

It works with Loco 1.1 to 1.3 and SeaORM 2, on SQLite and PostgreSQL. A whole application, with tests, is in
[`rust/loco/example`](../rust/loco/example).

| You want to see | File |
|---|---|
| The wiring | [`src/app.rs`](../rust/loco/example/src/app.rs) |
| Users rows in the signup transaction | [`src/accounts.rs`](../rust/loco/example/src/accounts.rs) |
| The migration | [`src/migration.rs`](../rust/loco/example/src/migration.rs) |
| Extractors for the user's row and the organization | [`src/extractors/mod.rs`](../rust/loco/example/src/extractors/mod.rs) |
| Middleware that knows the caller (audit) | [`src/middleware/mod.rs`](../rust/loco/example/src/middleware/mod.rs) |
| Routes with a user, a visitor, a recent passkey | [`src/controllers/home.rs`](../rust/loco/example/src/controllers/home.rs) |
| Data of an organization, with Loco's tenant scope | [`src/controllers/notes.rs`](../rust/loco/example/src/controllers/notes.rs) |
| A role and a recent passkey together | [`src/controllers/orgs.rs`](../rust/loco/example/src/controllers/orgs.rs) |
| Connected apps (MCP) | [`src/controllers/apps.rs`](../rust/loco/example/src/controllers/apps.rs) |
| Moving accounts with passwords | [`src/controllers/legacy.rs`](../rust/loco/example/src/controllers/legacy.rs) |
| Tests with Loco's test server | [`tests/requests.rs`](../rust/loco/example/tests/requests.rs) |

```sh
cd rust/loco
cargo run -p example-loco -- start   # in example/: http://localhost:5150
cargo test
```

## Wiring

```rust
async fn after_context(ctx: AppContext) -> Result<AppContext> {
    auth::install(&ctx, accounts::build(&ctx)?);
    Ok(ctx)
}
async fn initializers(_: &AppContext) -> Result<Vec<Box<dyn Initializer>>> {
    Ok(vec![Box::new(auth::Tables::<AppAuth>::default())])      // refuses to start without the tables
}
async fn before_routes(ctx: &AppContext) -> Result<Router<AppContext>> {
    auth::routes::<AppAuth>(ctx)                                // /auth, /oauth, /.well-known
}
fn middlewares(ctx: &AppContext) -> Vec<Box<dyn MiddlewareLayer>> {
    auth::middlewares::<AppAuth>(ctx)                           // Loco's, and the caller
}
fn register_tasks(tasks: &mut Tasks) {
    tasks.register(auth::Prune::<AppAuth>::default());          // schedule it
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
```

The environment variable `AUTH_CHAD_MASTER` has the master key: 32 random bytes, base64url without padding. It is not in the
YAML file, because `cargo loco doctor --config` prints the configuration.

## Why it is like this

- **`before_routes`, not `after_routes`.** Routes that are added in `after_routes` are outside of Loco's middleware: no
  request ID, no panic handler, no remote IP.
- **The store does not use the database when it is made.** Loco calls `after_context` before it runs migrations.
- **The middleware is innermost.** It runs after Loco knows the remote IP, and not for static files. Your middleware that
  reads the caller goes to index 0.
- **Extractors read the request, not the state.** Loco's state is always `AppContext`, a type of Loco.
- **`users.pid` is the auth-chad user ID.** Both are 16 bytes. Your integer keys stay.
- **An organization is data of the application.** Use one auth-chad tenant (the root) and memberships in your tables, as
  `OrgContext` does. A separate tenant is for separate logins.
- **Reject with a response, not with a Loco error**, in extractors. A Loco error loses `WWW-Authenticate` and is logged as
  an error for each visitor. `auth_chad_loco::refused` is for handlers.

## What it replaces

Remove `auth:` from the configuration, the `auth` feature of `loco-rs` if you need no password hashes, the `auth::JWT` and
`JWTWithUser` extractors, `Authenticable`, and the password, magic link and reset columns. Generated controllers use
`auth::JWT`: replace it with `CurrentUser` or your own extractor.

Exclude the tables from `cargo loco db entities`: add them to `ignore-tables` in `[package.metadata.db.entity]`.

## Gaps

| Gap | Effect | Plan |
|---|---|---|
| No HTTP routes for recovery and for login with another provider | The application writes these routes with the flows | Add to `adapters/axum`, and an outbox task for Loco's mailer |
| The router serves one tenant (the root) | Separate logins need own routes. The extractors already use a `Tenant` in the request | Tenant from the request in `adapters/axum` |
| Replay guard and rate limits are in memory, and `Replay` is not async | With several servers, limits count per server, and a stolen proof can be used once on each other server while its nonce is valid | An async `Replay`, then Redis or the database |
| A read of the database for each request with a credential | Slower than a JWT; a logout works at once | Accepted |
| `cargo loco routes` does not list `/auth` and `/oauth` | Only the list | Loco lists its own routes only |
| Each command, also `db migrate`, needs the master key | CI needs a value | Accepted: a missing key must not be found later |
| No bearer API keys | Machines use a device with its own key, and need DPoP | Deliberate |
| No "view as" for support | See below | Needs a decision |
| No typed audit details | The example records method, path, status and user | Needs a decision |
| `rusqlite` (`auth-chad-sqlite`) and SQLx share one `libsqlite3-sys` | SQLx needs a version below 0.41 and `rusqlite` 0.43 has 0.40, so both build together today. A newer `rusqlite` can break that | Use one of them in an application |
| The SeaORM adapter has more dependencies than the others | 183 crates with both drivers, and 84 for `auth-chad-postgres` | An application with SeaORM has them already |

## Ideas from a Loco application with several organizations

Taken:

- One middleware finds the caller. Extractors and other middleware read it. It was one check in each extractor.
- An optional caller, for pages that visitors also see.
- An extractor for the organization that is the only place that decides membership.
- An audit middleware inside the authentication layer.
- `resource_metadata` in the challenge of an API for MCP clients. The adapter did not send it, and MCP clients need it.

Worth a decision:

- **View as.** A support session has two people: who acts and who is shown, ends after an hour, and can be read-only. Here
  it can be a property of `Authenticated`. Then `Fresh` refuses it, so no sensitive action accepts it, without a list of
  paths that someone must keep complete.
- **Audit details from the handler.** A handle in the request that a handler fills, and the middleware stores.

Not taken: stateless JWT sessions, bearer tokens for first-party apps, and API keys that work for whoever has them.
