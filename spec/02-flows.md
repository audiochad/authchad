# 02 Flows

## Contract

A flow step is a pure function:

```
reads(input)                               -> what to load
step(context, loaded, input, draws)        -> decision
context  = time, realm, tenant, policy, settings
decision = outcome, writes, effects
outcome  = response | refusal
```

- The same arguments give the same decision, in every language.
- A step MUST NOT read a clock, a random source, storage, the network or the environment.
- `draws` are random values by name ([11](11-traces.md)). Each name is used once.
- A refusal can have writes, for example a used challenge or an audit event.

## Writes and preconditions

Between `reads` and commit, another request can change the state. Each write therefore has its precondition:

| Write | Precondition |
|---|---|
| `insert(row)` | No row with this key |
| `replace(row, expect)` | The stored version is `expect` |
| `delete(key, expect)` | The stored version is `expect` |
| `consume(token)` | The token is unused and not expired at the commit time |
| `require(key, expect)` | The row has the version `expect` (no change) |

`commit(writes, app_writes)` runs in one transaction. If a precondition fails, nothing is stored and the result is
`conflict`. A caller MAY run the flow again from `reads`, at most three times. It MUST use new draws.

Security decisions MUST depend only on loaded state that a precondition protects, or on state that cannot become less
permissive in a harmful way. Each flow lists its protected reads.

## Single use

Challenges, invites, codes and refresh tokens are used with `consume`, in the same commit as their result. Of two
requests with one token, exactly one succeeds.

## Effects

An effect is work outside the database: send mail, call back a client. Effects are stored in an outbox in the same
commit, and run at least once after it. An effect has an ID, so that a receiver can ignore a repeat. The secret part of
a mail is in the outbox only until it is sent.

## Audit

Every decision that changes or refuses something gives an event: time, tenant, subject, action, target, client address
if given, and method. Events have no secrets, no names and no free text from a client. They are writes, so a change
without its event cannot exist.

## Ceremonies

A ceremony spans two requests. Its state is in a MAC-protected token that the client returns, with the challenge, kind,
tenant and expiry. The challenge is stored as used at the end ([consume](#single-use)), so a ceremony works once.
