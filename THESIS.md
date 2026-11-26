# Thesis

> **Login is proof of a key. Anything that can be copied must be short-lived, single-use or limited.**

A stolen database, log line or token must not let a thief log in as a user.

## Rules

1. **People use passkeys, machines use device keys.** A secret that a person can type into the wrong page is not a
   login. There are no password logins and no codes by SMS or authenticator app.
2. **Tokens are bound to a key where the platform allows it.** Where it does not (page loads, third-party apps), tokens
   are short-lived, hashed at rest, limited in what they can do, and never able to change a credential.
3. **Identity is not a credential.** An email address or an account at another provider can prove who a person is, for
   an invite, an account link or a company rule. It does not log them in by itself.
4. **One profile, no choices.** A release has one set of algorithms, checks and upper limits. An application cannot
   select an algorithm, turn off a check or accept a weaker flow. A better standard arrives as a new profile with a
   migration path.
5. **Policies only tighten.** Instance, tenant and route policies combine, and the strictest value wins.
6. **The application owns its data.** Its types, tables, transactions, screens and routes. Auth data lives in the
   application's database, next to its own, or in a directory database when the data is in many databases.
7. **Nothing hidden.** The clock, randomness, storage, network and mail are inputs. The library writes no logs. It
   returns audit events, and the application decides what to do with them.
8. **The specification is the product.** Each behavior is written down and has a trace that every language replays.

## Authentication only

The library answers: **who, how, how recently, with which key, in which tenant.** The application answers: **may they
do this.** Roles, permissions and sharing are out of scope. A tenant boundary is in scope, because a session belongs to
a tenant.

## One program, any number of processes

The same program runs in every process; only its configuration changes. Each request is checked in the users' database,
and no process trusts another process's word about a session. Rate limits, single-use marks and leases are in that
database too, so one process and many behave the same. Who and where fit in one database for most applications; what
can be in many ([spec 15](spec/15-places.md)). Many machines need PostgreSQL. Regions are out of scope for now.

## Two levels of client

| | First-party | Connected app |
|---|---|---|
| Who | The application's own web app, native apps, CLIs and machines | Apps from others, with the user's consent |
| Token | Bound to a key (DPoP), or a `__Host-` cookie on page loads | Bearer, short, one audience, scoped; key-bound if the client supports it |
| Can change credentials, sessions or recovery | Yes, after a fresh login | Never |

There is no compatibility mode.

An application can turn on **API keys** for programs that can only send a fixed header. They are off by default, and we do
not recommend them: whoever has the secret can use it. So they are no login. A key has an end (at most 90 days), its own
scopes and its own extractor, is stored as a hash, and reaches no first-party route and no account.

## What we refuse

| Refused | Reason |
|---|---|
| Passwords, SMS codes, TOTP as login | They can be phished or copied |
| Sign-in by email link alone | The mailbox becomes the credential |
| Sign-in at another provider alone | That provider, or its account recovery, becomes the credential |
| OAuth implicit and password grants, PKCE `plain` | Replaced by RFC 9700 |
| SAML | XML signatures are a large attack surface |
| Algorithm negotiation, `alg: none` | Downgrade attacks |
| API keys without an end, or that act as the user | A device key does the same without a copyable secret |

## Not now

| Not now | What can change it |
|---|---|
| Email links as login | An application that needs them. Then only as an opt-in, with short sessions, no fresh login, and never with E2EE |
| Passwords | Only to move old accounts: the application checks an old password once, and uses the result as permission to create a passkey. Never as a login |

## What we write and what we use

We write protocol logic and small, strict parsers, because they must match in every language. We use well-reviewed
libraries for curves, hashes, ciphers, TLS and database drivers, behind traits. Fewer dependencies is a goal; own
cryptography is not.

## Confidence

An application that runs its own authentication needs more than code:

- a working example that is short enough to read;
- a `doctor` command that checks domains, headers, cookies, clock and keys;
- ready screens for login, devices and recovery, that the application can replace;
- runbooks: key rotation, stolen database, lost passkeys;
- an external security review before 1.0.
