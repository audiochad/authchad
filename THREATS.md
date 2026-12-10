# Threat model

## Assets

Accounts, sessions, credentials, the link between a person and an account, tenant boundaries, and (with the `e2ee` part)
the users' identity keys.

## Attackers

| Attacker | Can do | Must not be able to | Defence |
|---|---|---|---|
| Phisher with a look-alike page | Show any page, relay messages live | Log in as the user | Passkeys are bound to the RP ID and origin |
| Thief of a database copy | Read every row | Log in, or call an API | Public keys and hashes only; no reusable secret at rest |
| Thief of a log | Read metadata | Log in | The library writes no logs; tokens are never in URLs, except single-use links |
| Thief of a first-party token | Replay it | Use it | DPoP with server nonces |
| Thief of a session cookie | Use it until it ends | Change credentials, stay forever | Short life, hashed, fresh proof for sensitive actions |
| Thief of a connected-app token | Use its scopes at one audience until it ends | Change the account, use another API, renew after reuse | Audience, scope, one-use refresh tokens |
| Thief of an API key | Use its scopes until it ends or the owner ends it | Change the account, reach a first-party route | Off by default, own level, hashed, at most 90 days, last use and address shown |
| Malicious connected app | Ask for consent | Get more than the consent, pose as another app | Verified client identity, exact redirect URIs, consent page |
| Owner of a mailbox | Receive links | Log in silently, remove the owner's passkeys | Delay, notices, cancel, frozen credential removal. With [sign-in by email link](#sign-in-by-email-link), the mailbox opens accounts without a passkey |
| Malicious identity provider | Claim any identity | Log in without the passkey | Rule 3 |
| Tenant administrator | Set rules, remove members | Log in as a member, weaken a rule, see another tenant | Policies tighten only; tenant in every key |
| Network attacker | Read and change traffic | Anything | TLS; `iss` checks (RFC 9207); exact origins |
| Cross-site page | Send requests with cookies | Change state | Origin and `Sec-Fetch-Site` checks, `SameSite` |
| Bot | Send many requests | Lock out users, enumerate accounts at scale | Rate limits; discoverable login needs no identifier |
| Collector for a future quantum computer ("harvest now, decrypt later") | Copy device envelopes today, from the database, a backup or token answers, and keep them | Open them later with a quantum computer | New device envelopes use the hybrid KEM X-Wing (ML-KEM-768 and X25519): both must break. An `x25519` envelope from before stays at risk until the device is approved again; the policy's end dates refuse new `x25519` requests and stop returning `x25519` envelopes. Signatures are not at risk this way: a recorded signature cannot be forged later |
| Holder of a quantum computer, with a database copy | Compute an Ed25519 private key from a stored public key | Recover an account with a stored recovery key verifier | The composite verifier (ML-DSA-65 and Ed25519): both signatures must verify. A verifier of Ed25519 only stays open to this until the person types the key once, or the end date of `Config::ed25519_verifier_until` |

## What the design does not protect against

- **Code on the application's own origin.** A script there can act as the user, and can read keys that the page can
  read. The defence is a strict CSP and no third-party code.
- **A compromised user device**, while it is unlocked.
- **A malicious server operator.** The operator can log in anyone, except that the `e2ee` part keeps content keys from
  the operator. A malicious page can still steal those keys when the user unlocks them.
- **A compromised passkey provider.** A synced passkey is as strong as the account that syncs it. A policy can require
  passkeys that do not sync.
- **A user who approves a device that is not theirs.** RFC 8628 can be phished. The approval page shows the device key's
  fingerprint and where the request came from, and the user must compare it.
- **Denial of service** beyond rate limits.
- **A quantum computer against a stored `x25519` envelope**, until the device moves to `xwing`, and against the
  classical signature keys (passkeys, device keys, the recovery key verifier) once such a computer exists. See
  [decision 006](docs/decisions/006-hybrid-device-envelope.md).

## Sign-in by email link

Off by default ([spec 19](spec/19-email-links.md), [decision 007](docs/decisions/007-email-links.md)). The application
that turns it on accepts that the mailbox is the credential of an account without a passkey.

| Case | Result |
|---|---|
| A mail scanner opens the link | Nothing: a button posts the token, and another browser also needs the typed address |
| An attacker mails a victim a link of the attacker's account | Refused: the victim's browser has no state for it, and the typed address is another one |
| A page of another site posts a token | Refused: the cookie needs an allowed `Origin` |
| Somebody asks for links to find accounts | The same answer, reads and writes for every address; the rest runs after the answer. That work counts every address as one that got a code, so the limits of the other routes show nothing. Every address also takes a place in the counts of an hour for new accounts, so the last place shows nothing |
| Somebody uses up the hour for new accounts | 17 client addresses can ask for 500 links. New people then get no mail until the hour is over. People with an account still get theirs. `per_hour` is a setting |
| Somebody sends unwanted mails through the server | One client address can mail up to 30 addresses in an hour. The count of an hour stops mails to addresses without an account. Mails to accounts have only the limits for one client and one address |
| Somebody fills a mailbox, or blocks an address | 2 mails a minute and 30 a day for one address, also for requests at the same moment. Three clients can reach this and stop new sign-ins to it until the window ends. Sessions and passkeys still work |
| Somebody asks with another spelling of the address, to send the mail elsewhere | The mail goes to the address that the account has |
| Guessing the code | 40 bits, one try for each mail, 5 wrong codes a day for one client and address |
| Two uses of one token at once | One commit succeeds |
| A thief of a database copy | Only hashes of tokens. A mail that waits in the outbox is readable for some seconds, at most some minutes |
| A thief of the link, for example from a forwarded mail | Signs in within 10 minutes if the link was not used. The thief knows the address |
| A phisher who asks for a mail and for the code on a look-alike page | **Not stopped.** The person gives the code away. The link has no such path; a passkey stops it |
| A thief of the mailbox | **Not stopped** for an account without a passkey. While `with_passkey` is off, the first passkey of the owner ends what the thief opened: sessions, connected apps with their refresh tokens, and codes, links and recoveries that wait. After it, the mailbox opens no session. Where recovery by email is on, the thief can start a **new** recovery, with the full wait of 24 hours and the notices, which the owner can cancel |
| `with_passkey` is turned off later | The sessions by email link of accounts with a passkey end at their next renewal, in 5 to 15 minutes. Connected apps stay until the application ends them |
| The option is turned off | Its sessions are refused at once. **Connected apps stay**, and their refresh has no end. The application ends them ([recipe](docs/recipes/email-links.md#turning-it-off)) |
| An older server runs after a rollback | It refuses the schema version, so it does not accept sessions by email link as passkey sessions |
| Somebody makes an account for another person's address first | An account by email link needs the mail. An invite that names an address must go to that address alone, above all with `with_passkey` |
| One address gets two accounts, because an invite has it with capital letters | The account of an invite has the lookup key, and a signup is refused if an account has the address as written. Identifiers from before email identity need the [check](docs/recipes/email-identity.md#identifiers-from-before) |
| A thief of the session | 30 days without use and one year in all; no fresh login. The owner sees the session and can end it. A sensitive action also needs the code of a second mail. The limits of these mails count for the session, so the thief cannot stop the owner in another session with fewer than three sessions |
| A thief of the session asks for a code and waits for the owner to type it | The code works only with the state that the thief has, and the mail names the action. **Not stopped** if the owner gives the code away |
| A proof for one action is used for another, in another session, or twice | Refused: the MAC covers the session and the action, and the first use commits a mark |
| A thief of the mailbox and the session adds a passkey | **Not stopped** for an account without a passkey. The notice goes to the same mailbox. With a passkey, the mailbox alone adds none |
| A sign-in by mail, a consent or a deletion by mail at the moment of the first passkey | One of the two commits fails, so nothing escapes the end of the others. An action of the application with `Confirmed` needs its own check for this |

## Weakest links, in order

1. Sign-in by email link, where an application turns it on.
2. Recovery by email, where an application enables it.
3. Device approval by a careless user.
4. API keys, where an application turns them on.
5. Session cookies.
6. The passkey provider's account recovery.

A change that adds a weaker link than these needs a change to the thesis first.
