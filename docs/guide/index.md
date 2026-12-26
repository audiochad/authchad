# What is authchad?

authchad is a set of design principles for building secure authentication directly into your own app. It gives you the primitives, recipes, specification, and a Rust reference implementation so you can own your auth stack instead of renting it from a vendor.

When you hand authentication to a managed service, you get a quick start, right up until your app needs something the vendor doesn't support, their pricing jumps, or you want to move hosts without begging for a user export. authchad takes the opposite approach: keep accounts, sessions and security rules right next to your app data, in your own database, under your own control.

## What's in the box

- **Design principles and a specification:** Clear rules for passkeys, sessions, recovery, devices, OAuth, organizations and end-to-end encryption. The [specification](../../spec/README.md) defines the contract so you can audit it or implement it in any language.
- **Composable primitives:** Small building blocks ([passkeys](passkeys.md), [sessions](sessions.md), [recovery](recovery.md), [delegation](delegation.md), [organizations](organizations.md)) that fit together cleanly without forcing a rigid user model.
- **A Rust reference implementation:** Ready-to-use crates (`auth-chad`) that plug directly into Axum, Loco, SQLite, PostgreSQL and SeaORM, plus a TypeScript browser client (`@auth-chad/client`) and a Python client for machines (`auth-chad-client`). More languages are coming soon.
- **Working recipes:** Copy-and-adapt guides for common tasks, backed by Rust code that compiles in CI.

:::tip[Built for humans and coding agents]
With frontier coding agents in the loop, owning your own auth is practical from day one. You don't have to memorize every WebAuthn flag or write boilerplate by hand.

Every page on this site is agent-friendly: **append `.md` to any URL** to get clean Markdown (for example, `index.md` or `passkeys.md`), or point your agent at `/llms.txt` and `/llms-full.txt`. If you use an agent to set up a project, there are also ready-made skills in `skills/auth-chad/` and `skills/auth-chad-setup/`.
:::

## How it fits into your app

Imagine you're building a notes app. Alice signs in and shares a notebook with Sam so he can read it, while only Alice can edit it.

authchad handles the first half: proving who made each request, managing passkeys and sessions, handling recovery, and writing audit events. Your app handles the second half: storing notebooks, checking whether Sam has read or edit access, and deciding your own roles.

Because authchad runs inside your app and shares your database, you can save an account change and your own app rows in a single database transaction. No webhook lag, no split-brain user tables, and no third-party outage locking out your users.

## Tradeoffs to know upfront

Owning your auth means you operate the database, protect the server's master key, and choose how users recover lost devices.

:::warning[Security review status]
The Rust crates have extensive automated tests, including database and end-to-end browser tests, but the project has **not** yet had an external security audit. Values marked `†` in the specification are proposals that still need review. Read the [threat model](../../THREATS.md) before shipping to production.
:::

A few deliberate boundaries in the design:

- **Authentication, not authorization.** Your app owns its roles and sharing rules.
- **Live database checks.** Session checks hit your users' database directly instead of trusting cached or stateless JWTs. That means logout and revocation take effect immediately across every process. Keep that in mind if you're planning a multi-region setup ([Scaling](scaling.md)).
- **Opinionated cryptography.** authchad uses one fixed set of modern algorithms and skips SAML, older OAuth flows, SMS codes and TOTP as a login because they can be phished. Passkeys are the default login. Passwords exist only as an opt-in crate feature, and we do not recommend them ([Passwords](../recipes/passwords.md)). TOTP exists only as an opt-in second factor after a password ([TOTP](../recipes/totp.md)): it stops a thief who has only the password, not a phisher. During a migration, you can also check an old password once to help a user register a passkey.
- **Opt-in convenience.** Email sign-in links, Apple/Google sign-in and passwords are supported, but off by default. Turning one on means trusting a mailbox, an external provider or a password to open an account.

## Where to go next

1. Read the [Core principles](principles.md) to see the problem authchad solves and the rules it follows.
2. [Try the example](quickstart.md) to run a working passkey app locally in two minutes.
3. Browse the [Primitives](primitives.md) to see how passkeys, sessions, recovery, delegation and organizations compose.
4. Jump into [Build an app](recipes.md) when you're ready to wire authchad into Axum, Loco or a browser client.

The [specification](../../spec/README.md) holds the exact rules, [Design decisions](../decisions/README.md) explain the "why" behind them, and the [Architecture](architecture.md) section maps out the Rust crates. Released under the [MIT license](../../LICENSE).
