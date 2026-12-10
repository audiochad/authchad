# 17 Email identity (optional)

An application MAY make the identifier of an account an email address. The library then checks addresses, gives each a
lookup key, and proves a new address with an emailed code. An application without email identity uses none of this. An
address is a contact and a lookup key. It logs nobody in and recovers no account, unless the application turns on
sign-in by email link ([19](19-email-links.md)).

## Addresses

- ASCII only: an internationalized domain is written in its `xn--` form. Unicode case folding maps some characters to
  ASCII ones, so the key of one address could be another's.
- One `@`, a local part of 1 to 64 bytes that does not start or end with `.`, a domain with a dot and no empty or
  hyphen-edged label, at most 254 bytes, no space, control or quoting character.
- The address as written keeps its local part, with the domain in lower case. The **lookup key** is the whole address
  in ASCII lower case. The identifier of the account is the lookup key; uniqueness and lookups use it. An identifier
  from before email identity can be an address as written: the application changes it to the key before it turns this on.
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
- If another account has the address, the answer is a state of the same form and the mail has no code. It goes to
  the address that the account has.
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

A refused request writes nothing. The limits of codes also hold for requests at the same moment: each code takes one
numbered place of its window in the commit that queues the mail. Of two codes that take the same place, one commit fails
with `conflict`. The limits for a whole server, a domain and a client address, and of wrong codes, can be passed by the
requests that run at the same moment.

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

## Open signup with a code

An application with email identity MAY let anyone sign up who proves an address. The proof gives an invite, and the
signup itself is the usual signup with an invite and a passkey ([05](05-signup.md#invites)).

1. A client asks for a code to an address. Limits per client address, for the whole server and per domain come first,
   each for an hour, then the limits of codes above. A domain in the blocked list, or outside a non-empty allowed list,
   is refused with `domain_refused`; lists hold exact lower-case domains, and a blocked domain wins. The library
   queues a mail with the code, or, if an account has the address, a mail that says so and has no code. Both answers
   are a state of the same form, and both write the same limit marks.
2. The client sends the state and the code. A right code, for an address that has no account, gives the token of an
   invite for the address's lookup key, valid for 30 minutes†, without a creator, with the application's data. A wrong
   code, or an address that has an account by now, is `wrong_code`: the state is used up and the wrong code counts.

| Setting | Default † |
|---|---|
| Codes for one client address in an hour | 5 |
| Codes for the whole server in an hour | 100 |
| Codes for the addresses of one domain in an hour | 100 |
| Blocked domains, allowed domains | none |

Each hourly limit is between 1 and 10 000, and each list holds at most 1 000 domains.

The limits trade abuse against blocking. A few clients can use up the limits of others: three IPv6 /64 networks reach
the daily cap of one address (30), and as many /64 networks as `per_hour` allows can use the hour of the whole server
or of one domain. The block ends with the window, and an invite still works. An application with many signups from one
domain raises `per_domain_per_hour` and `per_hour`, or puts a bot check in front.

## Mail

The library's mail kinds are `email_code` (data `<purpose> <code> <minutes>`, a secret), `email_known` (data
`<purpose>`), with the purpose `identifier`, `signup` or `sign_in` (`email_known` only), and `email_changed` (data: the new address, shortened). An
application MAY queue its own kinds instead. [19](19-email-links.md#mail) adds `email_sign_in` and `email_confirm`.
