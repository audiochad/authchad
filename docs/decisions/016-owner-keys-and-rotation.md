# 016 API keys of an owner, rotation and a rate limit

> **Summary:** why an account that only the application knows can have API keys, why a rotation keeps the ID of a key, and why a person can renew a key without a limit on the count. It amends 001 and 014.\
> **Key terms:** owner, label, rotation, overlap, renewal, rate limit of a key.\
> **Related:** [001](001-authentication-only.md) · [004](004-optional-tables.md) · [014](014-tenant-keys-and-captcha.md) · [spec 13](../../spec/13-api-keys.md) · [spec 10](../../spec/10-storage.md#after-a-restore) · [API keys](../recipes/api-keys.md#keys-of-your-own-accounts) · [Threats](../../THREATS.md)

**Date:** 2026-12-29. **State:** in force. It replaces "at most 366 days, and no renewal" of [014](014-tenant-keys-and-captcha.md),
and adds one case to the line "API keys without an end, or that act as the user" of [001](001-authentication-only.md) under
"Refused". Both parts of that line stay refused.

## Decided

- **An owner can have API keys, as an opt-in.** An owner is an account that only the application knows, by its own ID.
  `with_owner_keys` turns them on, with the table feature `owner_keys`. The key acts as the owner: `Subject::Owner`, with no
  user.
- **The application says who manages the keys of an owner.** The default is nobody.
- **A label has a prefix of its own**, for example `live` and `test`. Both are part of the key and never change.
- **Every kind of key can get a new secret, and keeps its ID.** The older secrets work for an overlap of at most 30 days, or end
  at once.
- **A person can renew every kind of key, as often as needed.** Each renewal has the approval and the upper limit of a new key:
  366 days for an owner and a tenant, 90 days for a person.
- **A key can rotate another key of its owner** if it has a scope that the application names. No key rotates itself, and no key
  renews one.
- **Each key has a rate limit, 120 calls in a minute.** It is on for every kind. The application changes it for a kind or for one
  key, or turns it off.
- **Server code can add a key of an owner by its hash.**
- **After a restore, the operator chooses if the keys of owners stay.** The default ends them.

## Why

Many applications bill, limit and support accounts that are no tenants in authchad. They could make a tenant for each one, but
a tenant brings memberships, sessions and a place in the address that they do not use. Or they kept a table of keys of their own,
without the checks here.

A key with an end and without a new end made each customer replace the key once a year, with a new ID. Everything that
the application stores under the ID had to move: limits, prices, idempotency records, the log. So people chose the
longest lifetime, and did not rotate after a leak.

## Why the ID stays

The other design gives the successor an ID of its own. Then "a key cannot rotate itself" has a hole. During the overlap, the
replaced secret and its successor are two keys of one owner. A thief of the replaced secret names the successor, gets the next
secret, and works past the end of the overlap, again and again.

```mermaid
sequenceDiagram
    participant T as Thief with the old secret
    participant S as Server
    Note over S: Key A was rotated. The old secret works until the overlap ends
    T->>S: rotate A, with the old secret of A
    S-->>T: forbidden: a key cannot rotate itself
```

With one ID, both secrets are the same key, so the rule closes the way. A second way is two keys of an owner that
may both rotate others: the thief rotates the second one, and with it the first. So a secret that a rotation replaced rotates no
key at all. Two such keys can still rotate each other with their current secrets, so the recipe says to give that scope to one
key only.

## The choices and what each costs

| Choice | Reason | Cost |
|---|---|---|
| The ID stays, with one row for each secret | It closes the hole above, and rows of the application under the ID continue | The index on the ID is no longer unique, so a migration of `api_keys` and `tenant_api_keys`. Code that reads one row by an ID must take the current secret |
| Renewal without a limit on the count | A limit would only make people create a second key. Each renewal asks a person with the approval of a new key | A key can live for ever, if a person confirms it each year. The list shows its last use |
| An overlap of at most 30 days, that the caller names | A deploy in all places takes days, and a leak needs 0 | Two secrets work at the same time. The list shows if the old one is still in use |
| A scope permits the rotation by another key | The approval and the mail of a new key already show its scopes, so the person sees this power | One leaked key with this scope gives every key of its owner. Off by default |
| The same label for a rotation by a key | A test key must not get the secret of a live key | A program needs a key for each label |
| The owner is a text of the application, and not a row | No second list of accounts that must agree with the first | The library does not know when an account closes: the application ends its keys in that commit |
| The rate limit is in the memory of each process | A row for each call would make every read of a program a write, and SQLite has one writer | `n` processes allow up to `n` times the number, and a restart forgets the count. It bounds load. It is no quota to bill by |
| The rate limit is on by default | A program in a loop is the usual accident, and a leaked key reads less in an hour | An application with a faster program must raise it when it updates |
| A key by its hash, with no approval | A program can ask for a key and get it in steps, and old keys can move in | The library does not see the secret, so it cannot check it. Server code only, no route |
| Keeping the keys after a restore is an argument, not configuration | The right answer depends on the age of the copy: a replica of a moment ago, or a backup of last night. A setting would be chosen once and be wrong later | The operator must know it at that moment. The recipe and the answer of the task say it |

## Rules out

- A key without an end, or an end that a request with a key moves.
- A key that rotates itself, also through a secret that a rotation replaced.
- A count of calls in the database, and billing by the count here.
- A key that chooses its own rate limit.
