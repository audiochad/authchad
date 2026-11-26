# Flows

> **Summary:** how data moves through auth-chad: the check on every request, the decide-then-commit loop, and the main journeys (signup, login, device login, recovery, connected apps).\
> **Key terms:** request check, decide, commit, ceremony, DPoP, fresh login, device code, envelope, hold, outbox, worker.\
> **Related:** [Data](data.md) · [Concepts](concepts.md) · [spec 02](../../spec/02-flows.md)

## In plain words

Every request goes through the same gate. The gate reads the cookie or the signed token, looks up the session in the
database, and either makes a proof (`Authenticated`) or says no. Then your handler runs. When a request changes an
account (signup, login, a new device), a **flow** decides what should change, and the change is stored in one
transaction, together with an audit event. Work that must happen after the change, such as a mail, waits in an
**outbox** until the **worker** sends it.

## The gate on every request

```mermaid
sequenceDiagram
    participant C as Client
    participant L as auth-chad layer
    participant DB as Users' database
    participant H as Your handler
    C->>L: request + cookie, or token + DPoP proof
    L->>DB: read the session or token, mark the proof as used
    alt valid
        L->>H: Authenticated (who, tenant, level, key, last passkey use)
        H-->>C: your answer
    else not valid
        L-->>C: 401 or 403 with {"error": code}
    end
```

- The check runs for each request. Its answer is never cached, so a logout works from the next request, in every
  process.
- If the database cannot answer, the answer is `503`. Never "let in".

## Decide, then commit

```mermaid
flowchart LR
    R[Request] --> F["Flow<br/>(reads, decides)"]
    F --> D["Decision<br/>out + writes"]
    D --> A["+ your writes<br/>(hooks)"]
    A --> T[["One transaction<br/>all or nothing"]]
    T -->|ok| O[Use out: answer the client]
    T -->|a condition failed| X[conflict: nothing changed]
```

A login in code: a passkey flow proves the person, a session flow opens a session, and one commit stores both.

```rust
use auth_chad::core::Draws;
use auth_chad::passkey::{self, Assertion};
use auth_chad::session::{self, Bind, Opened};
use auth_chad::{Ctx, Error, Store};

async fn log_in<S: Store>(
    ctx: &Ctx<'_>,
    store: &S,
    draws: &mut impl Draws,
    ceremony: &str,
    assertion: &Assertion,
    jkt: [u8; 32],
) -> Result<Opened, Error> {
    let proved = passkey::login_finish(ctx, store, draws, ceremony, assertion).await?;
    let opened = session::open(ctx, store, draws, &proved.out, Bind::Key { jkt, native: false }).await?;
    let opened = opened.and(proved.writes);
    store.commit(opened.writes).await?;
    Ok(opened.out)
}
```

The `axum` adapter does this for you in its routes. You only write a flow call yourself when you build your own
routes.

## Signup

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    participant DB as Database
    B->>S: signup/start (invite, names)
    S-->>B: challenge, in a sealed ceremony token
    Note over B: the person makes a passkey
    B->>S: signup/finish (ceremony, new passkey, key proof)
    S->>S: check the passkey and the invite
    S->>DB: one commit: user, passkey, session, invite used, event, your rows (commit_signup)
    S-->>B: session
```

- A ceremony is two requests. Its state travels in a sealed token, and the challenge is marked as used at the end,
  so it works once.
- Your `commit_signup` hook adds your own rows (a profile, a first project) to the same commit, or refuses.

## Login and fresh login

1. `login/start` gives a challenge. The person uses a passkey.
2. `login/finish` checks it and opens a session, bound to the client's key (DPoP) or, for page loads, a cookie.
3. A risky action needs a **fresh login**: the passkey was used in the last few minutes. Otherwise the answer is
   `step_up_required`, and the client asks for the passkey again (`step-up`).

## Device login (CLI, app, machine)

```mermaid
sequenceDiagram
    participant D as Device (CLI)
    participant S as Server
    participant P as Person's browser
    D->>S: device_authorization (name, scope, its public key)
    S-->>D: device code + user code + link
    D->>P: shows the link and the code
    P->>S: opens the link, sees name, scope and address
    P->>S: approve (fresh login, your app data)
    S->>S: hooks: may_approve, device_kind, commit_approve
    loop until approved
        D->>S: token (device code, signed with its key)
    end
    S-->>D: key-bound token
```

- A **user device** acts as the person. A **machine** acts as itself, with its own scopes.
- The device never holds a copyable secret: every token request is signed with its own key.

## Recovery

| Method | Who proves it | With end-to-end encryption |
|---|---|---|
| Recovery key | The person, with a key they kept | Yes: the key also opens its envelope |
| Tenant owners | Owners approve | No |
| Email | A mail link, after a wait | No |

After a recovery, the account is on **hold**: old passkeys cannot be removed for a while, so a real owner can
**undo** a recovery that a thief started. Undo removes what was added since: passkeys, sessions, devices,
connected-app grants and API keys.

## Connected apps (OAuth, MCP)

1. The app sends the person to the login origin with a pushed authorization request.
2. The person logs in and gives consent to named scopes. This makes a **grant**.
3. The app gets short tokens for one audience. It can never change passkeys, sessions or recovery.

## After the commit: outbox and worker

`work(&auth)` runs every few seconds, in the web process or in a separate worker process:

- removes expired rows (limits, single-use marks, sessions, codes);
- sends mails from the outbox, again after a failure;
- runs the work of places (`provision`, `remove`).

Each piece of work holds a **lease** in the database, so two processes do not do it at the same time.

## For developers

- The exact contract of a flow (no clock, no randomness, protected reads): [spec 02](../../spec/02-flows.md).
- Every route and its codes: [spec 04](../../spec/04-sessions.md), [05](../../spec/05-signup.md),
  [06](../../spec/06-recovery.md), [07](../../spec/07-devices.md), [08](../../spec/08-provider.md).
- The hooks where your code joins a flow: [Interfaces](interfaces.md#hooks).
- Recipes: [devices](../recipes/devices.md), [recovery](../recipes/recovery.md),
  [sensitive-action](../recipes/sensitive-action.md), [connected-apps](../recipes/connected-apps.md).
