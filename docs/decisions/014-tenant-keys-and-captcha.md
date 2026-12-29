# 014 API keys of a tenant, and a CAPTCHA hook

> **Summary:** why a tenant can have API keys that outlive the person who made them, and why the library asks the application about a CAPTCHA instead of having one. It amends 001.\
> **Key terms:** API key of a tenant, manager, overlap, CAPTCHA hook.\
> **Related:** [001](001-authentication-only.md) · [003](003-tenants-and-places.md) · [spec 13](../../spec/13-api-keys.md#keys-of-a-tenant) · [spec 05](../../spec/05-signup.md#captcha) · [API keys](../recipes/api-keys.md#keys-of-a-tenant) · [CAPTCHA](../recipes/captcha.md)

**Date:** 2026-12-26. **State:** in force. It adds one case to the line "API keys without an end, or that act as the
user" of [001](001-authentication-only.md) under "Refused". Both parts of that line stay refused. Amended by
[016](016-owner-keys-and-rotation.md): a person can renew a key and give it a new secret.

## Decided

- **A tenant can have API keys, as an opt-in.** `with_tenant_keys` turns them on, with the table feature `tenant_keys`.
- **The key acts as the tenant.** Its subject is `Subject::Tenant`. It has no user, is never first-party and never fresh,
  and only its own extractor `TenantKey` accepts it.
- **The person who made it is a note for the log.** The key lives on when that person leaves, is disabled or deletes the
  account. It ends at its date, when a manager revokes it, and with the tenant.
- **The application says who manages the keys.** The default is nobody. The commit requires the manager's membership
  unchanged.
- **At most 366 days, and no renewal** (renewal: changed by [016](016-owner-keys-and-rotation.md)). A replacement overlaps: make the second key, move the program, revoke the first.
- **A CAPTCHA is a hook of the application.** The library calls it before five unauthenticated requests that make an
  account or send a mail, and before it reads anything about the address.

## Why

A key of a person ends with the person's access. This is right for a script of that person, and wrong for the billing
integration of a company: it stops on the day that somebody leaves. The usual way out is a shared account with a shared
login, which is worse than a key that says what it is.

Rate limits bound what one client address can do. They do not stop a bot with many addresses from sending mails to
strangers. A CAPTCHA raises that cost, but each one is an outside service with its own keys, privacy rules and failures.
That choice belongs to the application.

## The choices and what each costs

| Choice | Reason | Cost |
|---|---|---|
| A new subject, not a user made for the integration | No row of a person that nobody is. A handler that needs a user cannot take the key by mistake | A `match` on `Subject` needs one more case |
| Its own table, as a feature | Applications without tenants get no empty table | One more migration. The shared cleanup does not know the table, so expired keys go when the tenant gets its next key |
| Two prefixes | The prefix alone tells the kind, for the server and for a secret scanner | Two values to choose |
| 366 days | A yearly rotation is a rhythm that companies have. 90 days would break integrations four times a year | A leaked key works for longer. The list shows the last use and its address |
| The keys stay when the person leaves | It is the reason for these keys | Whoever copied a key before leaving still has it. The application should offer to revoke the keys that the person made |
| The same approval as for a key of a person | A stolen session alone makes no key that lasts a year | A manager without a passkey needs `approve_access` |
| The hook gets no address and no identifier | A refusal can then not depend on an account | The application cannot ask only for some addresses |
| No hook for a sign-in with a password | Its counts bound the guesses, and a failing CAPTCHA service would lock out everyone | An application that wants one puts it in front of that route itself |

## Rules out

- A key of a tenant without an end, or one that a request extends.
- A key of the root tenant: it would be a key of the whole application.
- A CAPTCHA service, or its script, in the library.
