# Flows and decisions

> **Summary:** the architecture behind authchad's Rust crates in seven ideas.\
> **Key terms:** flow, decision, write, commit, Authenticated, tenant, realm, policy, DPoP, ceremony, envelope, X-Wing, ML-DSA, suite, composite verifier, approval without a passkey, action digest.\
> **Related:** [Data](data.md) · [Flows](flows.md) · [Interfaces](interfaces.md) · [spec 01](../../spec/01-model.md)

A **flow** is a pure function that checks all the rules for an account change. Instead of mutating the database directly, it returns a **decision** containing the result and the exact database writes needed to make it happen.

:::example[Accepting an invitation]
Suppose Alice accepts an invite. Your app needs to create her membership and mark the invite as used. If the second write succeeds and the first fails, Alice burns her invite without getting into the workspace.

With decide-then-commit, your app commits both writes in a single database transaction. Only after the commit succeeds do you tell Alice she's in.
:::

## The seven ideas

### 1. Login proves a key

A human proves a **passkey**. A CLI or machine proves a **device key**. A client with a key-bound session signs each request with its **session key** (DPoP), so a stolen access token is useless on its own. Same-origin browsers can also use a locked-down session cookie. See [Sessions](sessions.md).

If you opt in to [email links](../decisions/007-email-links.md), [provider sign-in](../decisions/008-provider-sign-in.md) or [passwords](../decisions/012-passwords.md) (with an optional [TOTP code](../decisions/013-totp.md) after the password), those sessions are tracked as non-passkey sessions and never count as a fresh login.

A password sign-in shows how a flow stays pure around slow work. Argon2id takes tens of milliseconds, so the flow does not run it. `password::sign_in::start` reads the account, counts the try and answers a `Pending` with what to verify. The adapter commits the count, runs `Hasher::verify` on a blocking thread, and gives the result to `sign_in::finish`, which reads nothing and returns the writes of the session:

```rust
use auth_chad::core::{Ctx, Draws, Error, Store};
use auth_chad::password::{Hasher, Password, sign_in};

async fn sign_in(ctx: &Ctx<'_>, store: &impl Store, draws: &mut impl Draws, hasher: &impl Hasher, who: &str, typed: &str) -> Result<bool, Error> {
    let password = Password::new(typed)?;
    let device = None; // the device token of an earlier sign-in, if the client sent one
    let made = sign_in::start(ctx, store, draws, ctx.ip, who, device).await?;
    store.commit(made.writes).await?; // the count, before the hash
    let pending = made.out;
    let verified = hasher.verify(pending.check(), &password, pending.salt()); // on a blocking thread in a server
    Ok(sign_in::finish(ctx, draws, pending, verified).is_ok())
}
```

The example shows why the two steps matter: `start` does the same reads and writes for every identifier, and an unknown one gets a dummy check, so the hash and the answer take the same time. When you add slow work of your own to a flow, split it the same way.

See [Passkeys](passkeys.md) for the user-facing walkthrough and [Keys and secrets](keys.md) for every key in the system.

### 2. A flow decides, your app commits

Every operation (signup, login, recovery, device approval) is a flow: it reads state, checks rules, and returns a `Decision<T>` holding an output (`out`) and a list of `writes`.

Your app commits those writes in one transaction, and can append its own application writes to the exact same transaction. `decision.out` is only valid after the commit succeeds:

```rust
use auth_chad::{Decision, Store};

async fn finish<S: Store, T>(store: &S, decision: Decision<T>) -> Result<T, auth_chad::Error> {
    store.commit(decision.writes).await?; // all or nothing
    Ok(decision.out)                      // valid only after the commit
}
```

If the database rejects any write, `?` bails out before the caller ever sees `decision.out`.

### 3. Every write carries a condition

Another request might change a row between the read and the commit. Every write states what it expects: "no row with this key exists yet" or "this row is still at version 7."

If any condition fails, the transaction rolls back completely and returns `conflict`. When two requests race to use the same single-use token or invite, one wins and the other gets a clean refusal.

### 4. Only the library can construct a proof

When a request passes authentication, authchad creates an **`Authenticated`** value carrying who calls (a user, a device, or the tenant or account of an API key), the active tenant, client level (first-party, connected app or API key), key, and last passkey timestamp.

Application code cannot forge an `Authenticated` value. Your route handlers declare what they require in their function signature, and Axum rejects any request that doesn't qualify before your handler even runs:

```rust
use auth_chad::axum::{FirstParty, FreshLogin, Refused};

async fn notes(who: FirstParty) -> Result<String, Refused> {
    Ok(format!("notes of {}", who.user()?))
}

async fn delete_account(_fresh: FreshLogin<300>) -> &'static str {
    "the passkey was used in the last 5 minutes"
}
```

### 5. Two client levels

| | First-party | Connected app |
|---|---|---|
| Who | Your own web app, mobile apps, CLIs and machines | Third-party apps approved by the user |
| Token | Key-bound (DPoP) or a `__Host-` cookie | Short-lived, single audience, limited scopes |
| Can change passkeys, sessions or recovery | Yes, after a fresh login | Never |

### 6. Rules only get stricter

A release **profile** fixes the allowed algorithms, checks and upper limits. An instance, tenant or route can each attach a **policy**. Policies merge by taking the strictest value — no setting can weaken a baseline check.

### 7. All side effects come from outside

Time, randomness, storage, HTTP calls and outbound mail all enter through traits. The library writes zero log lines. Instead, it emits audit **events** and queued mail as writes inside the same commit, so an account change can never be saved without its audit record. That also makes every flow trivial to test with a fake clock and an in-memory store.

## Where to go deeper

- Formal model (realms, tenants, users, credentials, proofs, policies): [spec 01](../../spec/01-model.md)
- Flow contract (protected reads, writes, single use, effects, audit): [spec 02](../../spec/02-flows.md)
- Rust types: `Authenticated` in `rust/formats/core/src/proof.rs`; `Decision` and `Write` in `rust/formats/core/src/store.rs`
- Why the rules are strict: [decision 001](../decisions/001-authentication-only.md)
- Term-to-code lookup: [Glossary](glossary.md)
