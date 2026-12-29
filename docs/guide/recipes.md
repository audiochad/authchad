# Build an app

This section has short, focused recipes for wiring the Rust reference implementation (`auth-chad`) and TypeScript browser client (`@auth-chad/client`) into your app.

Each recipe tackles one job, shows working code, and tells you which Cargo features to turn on. Every Rust code block in these pages is compiled and checked in CI via `rust/recipes/src/lib.rs`, so the examples stay in sync with the library.

:::tip[Using a coding agent?]
You can hand any recipe URL with `.md` appended straight to your coding agent (for example, `recipes/start.md` or `recipes/protect-a-route.md`), or use the agent skills in `skills/auth-chad/` and `skills/auth-chad-setup/`.
:::

## Start with the basics

If you're integrating authchad for the first time, these four pages get you up and running:

1. **[Axum and SQLite](../recipes/start.md)** (or **[Loco and SeaORM](../loco.md)**): Add the crate, apply the schema, mount `/auth`, and run the housekeeping loop.
2. **[Browser client](js-client.md)** (or **[Rust client](../recipes/client.md)**): Call your auth routes from TypeScript, a CLI, or WebAssembly.
3. **[Protect a route](../recipes/protect-a-route.md):** Require a signed-in user in your Axum handlers using `FirstParty` or `Authenticated`.
4. **[Test a login](../recipes/testing.md):** Write fast tests using an in-memory store and a clock you control.

## Full recipe index

| What you need | Recipe | Cargo feature |
|---|---|---|
| Passkey accounts in a new Axum app | [Axum and SQLite](../recipes/start.md) | `axum`, `sqlite` or `postgres` |
| Auth in a Loco or SeaORM app | [Loco and SeaORM](../loco.md) | `auth-chad-loco` or `sea-orm` |
| Browser pages in TypeScript or JS | [Browser client](js-client.md) | `@auth-chad/client` |
| A CLI or Rust/Wasm client | [Rust client](../recipes/client.md) | `client` |
| A machine in Python | [CLIs and machines](../recipes/devices.md#a-machine-in-python) | `auth-chad-client` (Python) |
| Require a signed-in user on a handler | [Protect a route](../recipes/protect-a-route.md) | `axum` |
| Re-check a passkey before a risky action | [Sensitive actions](../recipes/sensitive-action.md) | `axum` |
| Commit your own tables with auth changes | [Save your own rows](../recipes/own-tables.md) | `sqlite`, `postgres` |
| Fast unit and integration tests | [Test a login](../recipes/testing.md) | `auth-chad-testing` (dev) |
| Invite-only signup and admin bootstrap | [Invitations](../recipes/invites.md) | `axum` |
| Email addresses as identifiers | [Verify an email address](../recipes/email-identity.md) | `axum`, `email` |
| Email sign-in links (opt-in) | [Email sign-in](../recipes/email-links.md) | `axum`, `email` |
| Outbound branded mail over SMTP | [Send account email](../recipes/mail.md) | `axum`, `smtp` |
| Apple or Google sign-in (opt-in) | [Apple and Google sign-in](../recipes/provider-sign-in.md) | `axum`, `oidc-http` |
| Password sign-in (opt-in, not recommended) | [Passwords](../recipes/passwords.md) | `axum`, `password` |
| Check a corporate login alongside a passkey | [External identity check](../recipes/external-login.md) | `axum` |
| A CAPTCHA before signup and account mail | [CAPTCHA](../recipes/captcha.md) | `axum` |
| Configure recovery keys, owners or email | [Configure recovery](../recipes/recovery.md) | `axum` |
| Account export and deletion | [Export or delete an account](../recipes/delete-account.md) | `axum` |
| Keep old sessions during a migration | [Migrate existing logins](../recipes/carry-over.md) | `axum` |
| Support staff viewing an account | [Support access](../recipes/view-as.md) | `axum` |
| CLIs, native apps and machine keys | [Devices and CLIs](../recipes/devices.md) | `axum` |
| OAuth and MCP connected apps | [OAuth and MCP](../recipes/connected-apps.md) | `axum` |
| Static API keys, of a person, a tenant or an account of yours; rotation, renewal, limits (opt-in, discouraged) | [API keys](../recipes/api-keys.md) | `axum` |
| End-to-end encryption for user data | [End-to-end encryption](../recipes/e2ee.md) | `e2ee` |
| Multi-tenant organizations | [Organizations](../recipes/tenants.md) | `axum` |
| Multiple processes behind a load balancer | [Load balancing](../recipes/load-balancer.md) | `axum` |
| Separate database per tenant or user | [Database directory](../recipes/directory.md) | `axum`, `postgres` |

## Other languages

The Rust crates are the first reference implementation. More languages are planned. If you want to implement the design in another stack, start with the [Architecture](architecture.md) overview and the [Specification](../../spec/README.md).
