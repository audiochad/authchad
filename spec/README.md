# Specification

This specification is the formal contract for authchad. Use it to verify an implementation, audit a flow, or build an authchad library in another language.

If you're learning how the model works, start with [Core principles](../docs/guide/principles.md) and [Primitives](../docs/guide/primitives.md). To understand *why* a rule exists, read the [Design decisions](../docs/decisions/README.md).

## Reading the rules

Draft 0, profile `AC1`. Keywords follow RFC 2119 and RFC 8174:

- **MUST:** Required.
- **MUST NOT:** Forbidden.
- **SHOULD:** Recommended; only break it if you understand the tradeoff.
- **MAY:** Optional; your app decides.

:::info[Values marked †]
Numbers or limits marked with `†` are working proposals that still need an external security review before profile `AC1` is frozen.
:::

## Chapters

| File | What it covers |
|---|---|
| [00-conventions](00-conventions.md) | Encodings, algorithms, labels, profile `AC1` |
| [01-model](01-model.md) | Realms, tenants, users, credentials, proofs, policies |
| [02-flows](02-flows.md) | Decide-then-commit, preconditions, effects, audit |
| [03-passkeys](03-passkeys.md) | WebAuthn registration and login |
| [04-sessions](04-sessions.md) | Cookies, DPoP key-bound tokens, fresh login |
| [05-signup](05-signup.md) | Open signup, invitations, external proof |
| [06-recovery](06-recovery.md) | Recovery key, owner approval, email recovery, 72-hour hold |
| [07-devices](07-devices.md) | CLIs, user devices and machine keys |
| [08-provider](08-provider.md) | First-party clients and OAuth connected apps |
| [09-external-identity](09-external-identity.md) | OpenID Connect at an external provider |
| [10-storage](10-storage.md) | Tables, prefixes, transactions, conditional writes |
| [11-traces](11-traces.md) | Trace format for testing |
| [12-e2ee](12-e2ee.md) | Identity keys and envelopes for end-to-end encryption |
| [13-api-keys](13-api-keys.md) | Static API keys for clients that can't hold a key |
| [14-tenants](14-tenants.md) | Tenants, memberships, entering a tenant |
| [15-places](15-places.md) | Database directory for per-tenant or per-user databases |
| [16-encrypted-sync](16-encrypted-sync.md) | Draft (not built): encrypted keyring and log per user |
| [17-email-identity](17-email-identity.md) | Email addresses as identifiers and 6-digit codes (optional) |
| [18-account](18-account.md) | Account export and deletion |
| [19-email-links](19-email-links.md) | Email link sign-in without a passkey (optional) |
| [20-provider-sign-in](20-provider-sign-in.md) | Apple/Google sign-in without a passkey (optional) |
| [21-carry-over](21-carry-over.md) | Migrating people, sessions and grants from an older login system (optional) |
| [22-passwords](22-passwords.md) | Password sign-in without a passkey, imported hashes, the check of an old password (optional, not recommended) |
| [23-totp](23-totp.md) | A TOTP code after a password, imported secrets (optional) |
