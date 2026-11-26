# auth-chad

> **Summary:** what auth-chad is, what it is for, what it is not for, and where to start.\
> **Key terms:** passkey, device key, first-party, connected app, authentication, authorization.\
> **Related:** [Concepts](concepts.md) · [Map](map.md) · [Recipes](recipes.md)

## In plain words

auth-chad is a set of parts that lets an application log people in **without passwords** and **without a login
company in the middle**. People log in with a **passkey**: a key that lives in their phone or laptop and that a thief
cannot type into a fake page. Programs (a CLI, a server, a build job) log in with a **device key**. The application
keeps all of it in **its own database**, next to its own data.

auth-chad answers one question: **who is this, and how sure are we?** The application answers the next question:
**may they do this?**

```mermaid
flowchart LR
    P[Person with a passkey] --> A
    M[Program with a device key] --> A
    O[Another company's app, with consent] --> A
    A[Your application<br/>with auth-chad inside] --> D[(Your database:<br/>users and your data)]
```

## What it is for

| You want | auth-chad gives |
|---|---|
| Accounts with passkeys | Signup, login, more passkeys, logout, "use your passkey again" before a risky action |
| Only invited people | Invite-only signup, with your own data on the invite |
| A CLI or a server that acts for a person, or as itself | Device login (you approve it in the browser) and machine keys |
| Other apps (for example an AI assistant) that read data for a user | OAuth with consent, short tokens, limited scopes |
| A way back after a lost phone | A recovery key, recovery by tenant owners, or email (not with end-to-end encryption) |
| Organizations with members | Tenants and memberships; you add your own columns, such as a role |
| Data that the server must not read | End-to-end encryption keys that open only with a passkey or the recovery key |
| Growth from one machine to many | The same program on one process or many; see [Scaling](scaling.md) |

## What it is not for

| Not for | Why, and what to do instead |
|---|---|
| Password logins, SMS codes, authenticator-app codes | They can be phished or copied. A password can be checked once, only to move an old account to a passkey |
| "Log in with a link in your email" | The mailbox becomes the key to the account |
| "Log in with another company" as the only proof | That company becomes the key to the account. auth-chad uses it as extra proof, never as the login |
| Roles, permissions, sharing rules | That is authorization. Your application decides it with its own data |
| A hosted login service | auth-chad runs inside your program, on your database |
| SAML, old OAuth grants, a choice of algorithms | Large attack surface, or downgrade attacks. There is one strict profile |
| Servers in many regions that cannot reach the users' database | Not supported now; see [Scaling](scaling.md) |

## Where to start

| You are | Read |
|---|---|
| Anyone | [Concepts](concepts.md): the ideas and the words, in ten minutes |
| A developer who adds auth-chad to an application | [Recipes](recipes.md), starting with `start` |
| A developer who changes auth-chad | [Map](map.md), [Data](data.md), [Flows](flows.md), [Interfaces](interfaces.md), then the [spec](../../spec/README.md) |
| A coding agent | [INDEX.md](INDEX.md), then one recipe or page |
| Someone who must judge the security | [Threats](../../THREATS.md) and the [spec](../../spec/README.md) |
| Someone who plans hosting | [Scaling](scaling.md) |

## For developers

```sh
cd rust && cargo run -p example-minimal   # a whole application with passkeys, on http://localhost:3000
```

```toml
[dependencies]
auth-chad = { git = "https://github.com/audiochad/auth-chad", rev = "<commit>", features = ["axum", "sqlite"] }
```

- **Status:** before a first release. The Rust crates work and are tested. There was no external security review yet.
  Values marked † in the spec need that review.
- **The rules in one sentence:** login is proof of a key; anything that can be copied must be short-lived, single-use
  or limited.
- **Exact rules:** the [spec](../../spec/README.md) is the contract. This wiki explains; the spec decides.
- **Decisions and their reasons:** [decisions](../decisions/README.md).
- MIT license.
