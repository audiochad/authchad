# 001 Authentication only, keys only, one strict profile

> **Summary:** why authchad logs people in with keys only, leaves authorization to the application, and has no weaker settings.\
> **Key terms:** passkey, device key, profile, policy, refused, not now.\
> **Related:** [Concepts](../guide/concepts.md) · [007](007-email-links.md) · [008](008-provider-sign-in.md) · [012](012-passwords.md) · [013](013-totp.md) · [Threats](../../THREATS.md)

**Date:** 2026-11-24. **State:** in force, amended by [007](007-email-links.md) (sign-in by email link,
2026-12-09), [008](008-provider-sign-in.md) (sign-in with another provider, 2026-12-09),
[012](012-passwords.md) (passwords, as an opt-in, 2026-12-23) and [013](013-totp.md) (TOTP, as a second factor after
a password, 2026-12-23).

## Decided

- **Login is proof of a key**, unless an application opts in to email links ([007](007-email-links.md)), to
  sign-in with another provider ([008](008-provider-sign-in.md)) or to passwords ([012](012-passwords.md)). Anything that can be copied must be short-lived, single-use or limited. A stolen
  database, log line or token must not let a thief log in.
- **Authentication only.** The library answers who, how, how recently, with which key, in which tenant. The
  application answers what they may do. Roles, permissions and sharing are out of scope.
- **One profile.** A release has one set of algorithms, checks and upper limits. Policies only tighten.
- **The application owns its data.** Auth tables live in its database, next to its own.
- **Nothing hidden.** Clock, randomness, storage, network and mail are inputs. No logs; events are writes.
- **The spec is the product.** Each language implements it. Rust is the first.

## Refused

| Refused | Reason |
|---|---|
| SMS codes, TOTP as login | They can be phished or copied. Passwords were here too: [012](012-passwords.md) decided them as an opt-in. TOTP as a second factor after a password is an opt-in of [013](013-totp.md); as a login alone it stays refused |
| OAuth implicit and password grants, PKCE `plain` | Replaced by RFC 9700 |
| SAML | XML signatures are a large attack surface |
| Algorithm negotiation, `alg: none` | Downgrade attacks |
| API keys without an end, or that act as the user | A device key does the same without a copyable secret. A key that acts as a tenant, with an end, is an opt-in of [014](014-tenant-keys-and-captcha.md), and one that acts as an account of the application an opt-in of [016](016-owner-keys-and-rotation.md) |
| A compatibility mode | Every mode is a weaker way in |

## Not now

| Not now | What can change it |
|---|---|
| (none now) | Passwords were here, to move old accounts. [012](012-passwords.md) decided them as an opt-in, with the check of an old password (`legacy`) |

Sign-in by email link was in both tables. [007](007-email-links.md) decided it as an opt-in, with its limits. Sign-in at
another provider alone was refused, because that provider, or its account recovery, becomes the credential. This is still
true, and [008](008-provider-sign-in.md) decided it as an opt-in.

## What we write and what we use

We write protocol logic and small, strict parsers, because they must match in every language. We use well-reviewed
libraries for curves, hashes, ciphers, TLS and database drivers. Fewer dependencies is a goal; own cryptography is not.

## Before 1.0

A short working example, a `doctor` command, ready screens that an application can replace, runbooks (key rotation,
stolen database, lost passkeys), and an external security review.
