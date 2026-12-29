---
name: auth-chad
description: Add authentication to a Rust application with the authchad library - passkey signup and login, sessions, invites, sensitive actions, CLI or device login, API access for other apps (OAuth, MCP), account recovery, sign-in with another provider, multi-tenant login, or end-to-end encryption keys. Use when an application that has authchad, or that should get it, needs any of these.
---

# authchad

## Before you write code

An application without authchad: follow the [setup skill](../auth-chad-setup/SKILL.md) first.

1. Find the recipe in the table. Read only that page: `docs/recipes/<page>.md` in the `auth-chad` repository, or
   `auth-chad docs <page>` (for example `auth-chad docs start`) from the CLI of the pinned version.
2. For the mental model, read `concepts`, `glossary`, and `interfaces` (hooks, extractors, traits) the same way.
   `auth-chad docs` lists every page.
3. Never write your own password hashing, JWT sessions, CSRF tokens or login tables next to this library. It has what
   replaces them. Passwords exist only as the opt-in feature `password`, which we do not recommend: passkeys stay the
   default. Use it only when the application must have passwords. Never write your own TOTP either: the opt-in feature
   `totp` adds a code after a password.
4. Never print or log the master key, tokens, invite links, recovery keys or the database. Tests use fake ones.

| You need | Recipe | Feature |
|---|---|---|
| Passkey accounts in a new application | `start.md` | `axum`, `sqlite` or `postgres` |
| A handler that needs a user | `protect-a-route.md` | `axum` |
| A sensitive action | `sensitive-action.md` | `axum` |
| Invite only, admins | `invites.md` | `axum` |
| Your own tables in the same transaction | `own-tables.md` | `sqlite`, `postgres` |
| A CLI, device or machine | `devices.md` | `axum` |
| Claude, ChatGPT or other apps as clients (MCP) | `connected-apps.md` | `axum` |
| An API key for a program that can send only a header (not recommended; offer a device first) | `api-keys.md` | `axum` |
| An API key of an organization, which outlives the person who made it | `api-keys.md` | `axum` |
| An API key of an account of the application that is no tenant; a new secret or a new end for a key; a limit of calls for each key | `api-keys.md` | `axum` |
| A CAPTCHA before signup, sign-in links and recovery mail | `captcha.md` | `axum` |
| A way back into an account | `recovery.md` | `axum` |
| Sign in with Apple or Google, without a passkey | `provider-sign-in.md` | `axum`, `oidc-http` |
| Sign in with a password, or move old password hashes in (not recommended; passkeys stay the default) | `passwords.md` | `axum`, `password` |
| A TOTP code after a password, or move TOTP secrets in (adds little against phishing; passkeys stay the default) | `totp.md` | `axum`, `totp` |
| A company login in addition to a passkey | `external-login.md` | `axum` |
| Organizations or customers with members (tenants) | `tenants.md` | `axum` |
| Data of each tenant or user in its own database (a separate directory) | `directory.md` | `axum`, `postgres` |
| Many processes, a load balancer, the worker | `load-balancer.md` | `axum` |
| A CLI or a Rust/wasm web app as a client | `client.md` | `client` (and `browser` in its crate for wasm) |
| End-to-end encryption | `e2ee.md` | `e2ee` |
| Support staff that see the application as a user | `view-as.md` | `axum` |
| Tests | `testing.md` | dev-dependency `auth-chad-testing` |
| A Loco or SeaORM application | `../loco.md` | crate `auth-chad-loco`, or `sea-orm` |

## The model in five lines

- A **flow** (`signup::finish`, `passkey::login_finish`, …) returns a `Decision { out, writes }`. Nothing happened yet.
- **Commit** the writes, then use `out`. Join decisions with `.and(writes)`.
- `Authenticated` proves a request; `Fresh<SECS>` proves a passkey use a moment ago. Only the library makes them.
- Two levels: **first-party** (your app) and **connected** (others' apps). Connected apps and API keys never change an account.
- Policies and limits only get stricter. There is no switch that weakens a check.

## Choices that are fixed forever

`Config::new(namespace, issuer, rp_id, …)`: a new `rp_id` ends every passkey. A new `namespace` ends stored
end-to-end keys. Ask the person before you choose them for production.

## When something fails

| Code | Meaning | Do |
|---|---|---|
| `step_up_required` | The passkey was used too long ago | Call `stepUp("name")` from a click, repeat the request |
| `unauthenticated` | No session, ended, or another tenant | Log in |
| `forbidden` on a POST with a cookie | `Origin` is not in `Config.origins` | Add the exact origin |
| `not_while_viewing`, `view_ended` | Someone views as the user | Call `endView()`, see `view-as.md` |
| `conflict` | Someone changed the same thing | Run the flow again |
| `rate_limited` for everybody behind a load balancer | All clients count as the load balancer | Set `with_proxies(n)` |
| `rate_limited` for one API key | It made more than 120 calls in a minute | Wait for `Retry-After`, or set `with_key_rates` or the hook `key_rate` |
| The database grows | The worker does not run | Call `work(&auth)` every few seconds |
| `ceremony_invalid` | Older than 5 minutes, used, or a restart with a new master key | Start again |
| `passkey_refused` | Deliberately not precise | Check `rp_id` and `origins` |
| `SchemaMissing` at start | Tables are not there, or the prefix is wrong | Run the migration; never `create` at start in production |
| `TablesMissing("tenants")` at start | The configuration uses a feature that the database does not have, or has at an older level | Migrate with that feature |

`auth-chad doctor https://app.example.com --json` checks a deployment and says what to fix.
