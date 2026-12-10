# authchad

> **Summary:** what authchad is, what it is for, what it is not for, and where to start.\
> **Key terms:** passkey, device key, first-party, connected app, authentication, authorization.\
> **Related:** [Concepts](concepts.md) · [Map](map.md) · [Recipes](recipes.md)

authchad is a specification of authentication patterns, with guidance on when and how to use each one. The patterns
cover passkey login, sessions, device login, connected apps and account recovery. The authentication code runs inside
your application and stores its data in your database. The Rust crates are the first implementation; implementations
for other languages will follow the same spec. People sign in with **passkeys**, programs with **device keys** that a
person approves once, and other companies' apps with short, scoped OAuth tokens after the user consents.

authchad establishes who made a request and how recently they proved it. Your application decides what that person
may do.

```mermaid
flowchart LR
    P[Person with a passkey] --> A
    M[Program with a device key] --> A
    O[Another company's app, with consent] --> A
    A[Your application<br/>with authchad inside] --> D[(Your database:<br/>users and your data)]
```

## What it is for

| You want | authchad gives |
|---|---|
| Accounts with passkeys | Signup, login, more passkeys, logout, and a fresh passkey check before a risky action |
| Only invited people | Invite-only signup, with your own data on the invite |
| A CLI or a server that acts for a person, or as itself | Device login (approved in the browser) and machine keys |
| Other apps (for example an AI assistant) that read data for a user | OAuth with consent, short tokens, limited scopes |
| A way back after a lost phone | A recovery key, recovery by tenant owners, or email (unavailable with end-to-end encryption) |
| People who do not want a passkey | Sign-in by email link, off by default and weaker: whoever controls the mailbox controls the account |
| Organizations with members | Tenants and memberships, with your own columns such as a role |
| Data that the server must not read | End-to-end encryption keys that only a passkey or the recovery key can open |
| Growth from one machine to many | The same program on one process or many; see [Scaling](scaling.md) |

## What it is not for

| Not for | Reason and alternative |
|---|---|
| Password logins, SMS codes, authenticator-app codes | They can be phished or copied. A password can be checked once, to move an old account to a passkey |
| "Log in with another company" as the only proof | That company would control the account. authchad accepts it as extra proof of identity only |
| Roles, permissions, sharing rules | These are authorization. Your application decides them with its own data |
| A hosted login service | authchad runs inside your program, on your database |
| SAML, old OAuth grants, a choice of algorithms | Each adds attack surface or allows downgrade attacks. There is one strict profile |
| Servers in many regions that cannot reach the users' database | Unsupported; see [Scaling](scaling.md) |

## Where to start

| You are | Read |
|---|---|
| New to the project | [Concepts](concepts.md): the model and the vocabulary |
| New to passkeys, developer or not | [How passkeys work](passkeys.md) |
| Looking for a key or secret | [Keys](keys.md): every key, who holds it, what a leak gives |
| Adding authchad to an application | [Recipes](recipes.md), starting with `start` |
| Changing authchad | [Map](map.md), [Data](data.md), [Flows](flows.md), [Interfaces](interfaces.md), then the [spec](../../spec/README.md) |
| A coding agent | [INDEX.md](INDEX.md), then one recipe or page |
| Reviewing the security | [Threats](../../THREATS.md) and the [spec](../../spec/README.md) |
| Planning hosting | [Scaling](scaling.md) |

## Getting started

```sh
cd rust && cargo run -p example-minimal   # a whole application with passkeys, on http://localhost:3000
```

```toml
[dependencies]
auth-chad = { git = "https://github.com/audiochad/authchad", tag = "v0.8.0", features = ["axum", "sqlite"] }
```

- **Status:** before a first release. The Rust crates work and are tested. No external security review has happened
  yet; values marked † in the spec need that review.
- **The core rule:** login is proof of a key. Anything that can be copied must be short-lived, single-use or limited.
- **Exact rules:** the [spec](../../spec/README.md) is the contract. Where this wiki and the spec differ, the spec
  is correct.
- **Decisions and their reasons:** [decisions](../decisions/README.md).
- MIT license.
