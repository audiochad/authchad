# Recipes

> **Summary:** one short page for each task, with code that compiles. Find your task here.\
> **Key terms:** recipe, feature, start, route, device, tenant, recovery, client, e2ee.\
> **Related:** [Interfaces](interfaces.md) · [Concepts](concepts.md) · [skill for agents](../../skills/auth-chad/SKILL.md)

Each recipe shows how to add one capability to an application, with code that compiles. Find the task in the table,
copy the code, and adapt the names. The table lists the `auth-chad` crate feature that each recipe needs.

## The recipes

| You need | Recipe | Feature |
|---|---|---|
| Passkey accounts in a new application | [start](../recipes/start.md) | `axum`, `sqlite` or `postgres` |
| A handler that needs a user | [protect-a-route](../recipes/protect-a-route.md) | `axum` |
| The passkey again before a risky action | [sensitive-action](../recipes/sensitive-action.md) | `axum` |
| Invite only, admins | [invites](../recipes/invites.md) | `axum` |
| Your own tables in the same transaction | [own-tables](../recipes/own-tables.md) | `sqlite`, `postgres` |
| A CLI, device or machine | [devices](../recipes/devices.md) | `axum` |
| Other apps as clients (OAuth, MCP) | [connected-apps](../recipes/connected-apps.md) | `axum` |
| An API key for a program that can only send a header (not recommended) | [api-keys](../recipes/api-keys.md) | `axum` |
| A person deletes their account or downloads their data | [delete-account](../recipes/delete-account.md) | `axum` |
| A way back into an account | [recovery](../recipes/recovery.md) | `axum` |
| Email addresses as identifiers, changed with a code | [email-identity](../recipes/email-identity.md) | `axum`, `email` |
| Sign-in with an email link, without a passkey | [email-links](../recipes/email-links.md) | `axum`, `email` |
| Mail from the outbox, branded, over SMTP | [mail](../recipes/mail.md) | `axum`, `smtp` |
| "Sign in with Apple", "Sign in with Google", without a passkey | [provider-sign-in](../recipes/provider-sign-in.md) | `axum`, `oidc-http` |
| A company login in addition to a passkey | [external-login](../recipes/external-login.md) | `axum` |
| Keep sessions and connected apps when an existing application moves to authchad | [carry-over](../recipes/carry-over.md) | `axum` |
| Organizations with members (tenants) | [tenants](../recipes/tenants.md) | `axum` |
| Data of each tenant or user in its own database | [directory](../recipes/directory.md) | `axum`, `postgres` |
| Many processes, a load balancer, the worker | [load-balancer](../recipes/load-balancer.md) | `axum` |
| A CLI or a Rust/wasm web app as a client | [client](../recipes/client.md) | `client` |
| End-to-end encryption | [e2ee](../recipes/e2ee.md) | `e2ee` |
| Support staff who see the application as a user | [view-as](../recipes/view-as.md) | `axum` |
| Tests | [testing](../recipes/testing.md) | dev-dependency `auth-chad-testing` |
| A Loco or SeaORM application | [loco](../loco.md) | `auth-chad-loco`, or `sea-orm` |

## How recipes stay correct

- The Rust code on the recipe pages and on the wiki pages compiles: `rust/recipes` includes each page as a
  documentation test. A new page goes into `rust/recipes/src/lib.rs`.
- A recipe shows one task. The wiki pages explain the reasons, and the [spec](../../spec/README.md) has the exact rules.
