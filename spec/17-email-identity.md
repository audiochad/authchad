# 17 Email identity (optional)

An application MAY make the identifier of an account an email address. The library then checks addresses, gives each a
lookup key, and proves a new address with an emailed code. An application without email identity uses none of this. An
address is a contact and a lookup key: it never logs anyone in and never recovers an account.

## Addresses

- ASCII only: an internationalized domain is written in its `xn--` form. Unicode case folding maps some characters to
  ASCII ones, so the key of one address could be another's.
- One `@`, a local part of 1 to 64 bytes that does not start or end with `.`, a domain with a dot and no empty or
  hyphen-edged label, at most 254 bytes, no space, control or quoting character.
- The address as written keeps its local part, with the domain in lower case. The **lookup key** is the whole address
  in ASCII lower case. The identifier of the account is the lookup key; uniqueness and lookups use it.
- An identifier is set only from a proved address: an emailed code, or an invite that names it. A signup that gives an
  identifier of its own, without an invite that names one, is refused (`invalid_request`). A signup without an
  identifier makes an account without one, which can prove an address later.

## Codes

A code is six digits: the first four bytes of a MAC, as a number modulo 10^6, over the purpose, the account (or nothing
for a signup), the lookup key and a random 256-bit challenge. It is stored nowhere. The client keeps a **state**: the
JSON of the account, the address, the challenge and the expiry, with a MAC under the ceremony key and the purpose.

- A code works for 10 minutes†, once. The state's challenge is marked as used ([10](10-storage.md#shared-state)) when a
  code is checked, right or wrong: a wrong code uses the state up, and the person asks for a new code.
- Codes are compared in constant time, after trimming spaces.
- If another account has the address, the answer is a state of the same form and the mail to the address has no code.
  Every code for that state is wrong. The answer tells nobody whether the address has an account.

## Limits

Limits are counted with rows of the limits table for a rolling window. A `+tag` in the local part counts as the address.
The client address counts an IPv6 client by its /64 ([10](10-storage.md#shared-state)).

| Counted | Limit † | Refusal |
|---|---|---|
| Codes for one account, or to one address, in a minute | 2 | `rate_limited` |
| Codes for one account, or to one address from one client, in a day | 10 | `too_many_codes` |
| Codes to one address from all clients in a day | 30 | `too_many_codes` |
| Wrong codes for one address from one client in a day; after them, that client gets no code for the address | 5 | `too_many_codes` |

A refused request writes nothing.

## A new identifier

Both steps need a fresh login of at most 15 minutes ([04](04-sessions.md#fresh-login)), the same as adding a passkey:
a stolen session alone must not move the account to another mailbox, where email recovery could then take it.

1. A person in person (not a machine, not a view) asks for a code to a new address. The library queues a mail with the
   code, or a mail without a code if an account has the address, writes the event `email_code`, and counts it.
2. The person sends the state and the code. The state must name this account. A right code, for an address that no
   other account has, replaces the account's identifier with the lookup key and writes the event `email_change`; the
   application can add its own rows to the same commit. If the old identifier was an address, the same commit queues a
   notice to it: the account now has another address, shortened to its first character and its domain
   (`j…@example.org`). The notice has no link. Otherwise the answer is `wrong_code`, the state is used up, and the wrong
   code counts.

The library's mail kinds are `email_code` (data `<purpose> <code> <minutes>`, a secret), `email_known` (data
`<purpose>`), with the purpose `identifier`, and `email_changed` (data: the new address, shortened).
