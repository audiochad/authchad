# Concepts

> **Summary:** the mental model of auth-chad in seven ideas, and the words that the code and the spec use.\
> **Key terms:** flow, decision, write, commit, Authenticated, tenant, realm, policy, DPoP, ceremony, envelope.\
> **Related:** [Data](data.md) · [Flows](flows.md) · [Interfaces](interfaces.md) · [spec 01](../../spec/01-model.md)

## In plain words

Think of auth-chad as a careful clerk with a rule book. A request comes in. The clerk checks the key that came with it,
looks in the database, and writes down a **decision**: "this is Jane, she used her passkey two minutes ago". The clerk
never acts alone: the application stores the decision, and only then does anything happen. The rule book has no
"weaker" setting.

## The seven ideas

### 1. Login is proof of a key

A person proves a **passkey**. A program proves a **device key**. A browser session or an app proves a **session key**
on every request (DPoP). A copy of a database row, a log line or a token is not enough to log in.

### 2. A flow decides, the application commits

Every step (signup, login, approve a device) is a **flow**: a function that reads, thinks and returns a
**decision**. A decision has an output and a list of **writes**. Nothing has happened until the writes are
**committed**, all together, in one transaction. The application can add its own writes to the same transaction.

```rust
use auth_chad::{Decision, Store};

async fn finish<S: Store, T>(store: &S, decision: Decision<T>) -> Result<T, auth_chad::Error> {
    store.commit(decision.writes).await?; // all or nothing
    Ok(decision.out)                      // only now is `out` true
}
```

### 3. Every write has a condition

Between the read and the commit, another request can change the same row. So each write says what it expects: "no
row with this key yet", or "the row still has version 7". If any condition fails, nothing is stored, and the answer
is `conflict`. Of two requests that use one single-use token, exactly one wins.

### 4. Only the library makes a proof

When a request passes the checks, the library makes an **`Authenticated`** value: who, which tenant, how (first-party,
connected app or API key), with which key, and when the passkey was last used. Application code cannot make one. A
handler says in its type what it needs, and a request without it never reaches the handler.

```rust
use auth_chad::axum::{FirstParty, FreshLogin, Refused};

async fn notes(who: FirstParty) -> Result<String, Refused> {
    Ok(format!("notes of {}", who.user()?))
}

async fn delete_account(_fresh: FreshLogin<300>) -> &'static str {
    "the passkey was used in the last 5 minutes"
}
```

### 5. Two levels of client

| | First-party | Connected app |
|---|---|---|
| Who | Your own web app, apps, CLIs and machines | Apps of others, with the user's consent |
| Token | Bound to a key, or a secure cookie on page loads | Short, one audience, limited scopes |
| May change passkeys, sessions or recovery | Yes, after a fresh login | Never |

### 6. Rules only get stricter

One **profile** fixes algorithms, checks and upper limits. An instance, a tenant and a route can each add a
**policy**. Policies combine, and the strictest value wins. Nothing can turn a check off.

### 7. Nothing hidden

Time, random bytes, storage, network and mail come in from outside, through traits. The library writes no logs. It
returns **events** as writes, so a change without its event cannot exist. This makes every flow testable with a fake
clock and fake random bytes.

## For developers

- The exact model (realms, tenants, users, credentials, proofs, policies): [spec 01](../../spec/01-model.md).
- The contract of a flow (protected reads, writes, single use, effects, audit): [spec 02](../../spec/02-flows.md).
- `Authenticated` and its fields: `rust/formats/core/src/proof.rs`. `Decision` and `Write`:
  `rust/formats/core/src/store.rs`.
- Why the rules are this strict: [decision 001](../decisions/001-authentication-only.md).

## Glossary

| Term | Meaning | In the code |
|---|---|---|
| **Realm** | One set of users, one passkey domain (RP ID), one login origin | `Config` |
| **Tenant** | An organization or customer inside a realm. Sessions belong to one tenant. Without tenants: the root tenant | `Tenant`, `Tenant::ROOT` |
| **Membership** | A user may enter a tenant. You add your own columns, such as a role | `Membership`, `Member` |
| **Passkey** | A key in a person's device, checked with WebAuthn | `Passkey` row, `passkey` flow |
| **Device key** | A key that a CLI, app or machine holds. A user device acts as its user; a machine acts as itself | `Device`, `Subject::Machine` |
| **Session** | A login that lasts. A cookie for page loads, or a key-bound token | `Session` |
| **DPoP** | "Demonstration of proof of possession": each request is signed with the session's key, so a stolen token is useless | `dpop` crate |
| **Fresh login** | The passkey was used a moment ago. Needed for risky actions | `FreshLogin<SECS>`, `step_up_required` |
| **First-party** | Your own clients | `Level::FirstParty`, `FirstParty` |
| **Connected app** | Another company's app that a user allowed | `Level::Connected`, `ConnectedApp` |
| **API key** | A secret for a program that can only send a header. Off by default, not recommended | `ApiKey` |
| **Flow** | A function that decides a step, without I/O | crates in `rust/flows/` |
| **Decision** | What a flow returns: output and writes | `Decision { out, writes }` |
| **Write** | A change with a condition | `Write` |
| **Commit** | Store writes, all or nothing | `Store::commit` |
| **Ceremony** | A two-request step (start, finish), with its state in a sealed token | `ceremony_invalid` |
| **Policy** | Extra requirements; the strictest wins | `Policy` |
| **Hook** | A place where your application decides or adds its own writes | `Hooks` |
| **Event** | An audit row for each change to an account | `Event` |
| **Outbox** | Work after a commit, such as a mail, run at least once | `Outbox`, `work` |
| **Place** | Where the data of a tenant or user lives, when it is not in the users' database | `Place`, `Placement` |
| **Envelope** | A sealed copy of an end-to-end encryption secret that one passkey (PRF) or the recovery key opens | `Envelope` |
| **Recovery key** | A long random key that the person keeps, to get back in | `RecoveryKey` |
| **Hold** | After a recovery, a time when old passkeys cannot be removed, so the owner can undo a theft | `hold_until` |
| **Profile** | The fixed set of algorithms and limits of a release | `AC1` in the spec |
| **†** | A proposed value that needs a security review | spec |
