# Specification

Draft 0, profile `AC1`. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119 and RFC 8174.

| File | Content |
|---|---|
| [00-conventions](00-conventions.md) | Encodings, algorithms, labels, the profile |
| [01-model](01-model.md) | Realms, tenants, users, credentials, proofs, policies |
| [02-flows](02-flows.md) | How a flow decides, preconditions, effects |
| [03-passkeys](03-passkeys.md) | Registration and login |
| [04-sessions](04-sessions.md) | Cookies, key-bound tokens, fresh login |
| [05-signup](05-signup.md) | Open, invite only, external proof |
| [06-recovery](06-recovery.md) | Recovery key, owners, email |
| [07-devices](07-devices.md) | CLIs and machines |
| [08-provider](08-provider.md) | First-party and connected apps |
| [09-external-identity](09-external-identity.md) | OpenID Connect at another provider |
| [10-storage](10-storage.md) | Schema, table prefix, transactions |
| [11-traces](11-traces.md) | Trace format |
| [12-e2ee](12-e2ee.md) | Identity keys for end-to-end encryption |
| [13-api-keys](13-api-keys.md) | Secrets for programs that cannot hold a key |
| [14-tenants](14-tenants.md) | Tenants, memberships, entering a tenant |
| [15-places](15-places.md) | Where the data of a tenant or a user is, with a separate directory |
| [16-encrypted-sync](16-encrypted-sync.md) | Draft, not built: an encrypted keyring and log for each user |
| [17-email-identity](17-email-identity.md) | Email addresses as identifiers, emailed codes (optional) |
| [18-account](18-account.md) | Deleting and exporting an account |
| [19-email-links](19-email-links.md) | Sign-in by email link, without a passkey (optional) |
| [20-provider-sign-in](20-provider-sign-in.md) | Sign-in with another provider, without a passkey (optional) |
| [21-carry-over](21-carry-over.md) | Sessions and connected apps of the login that an application had before (optional) |

Values marked † are proposals that need a review before the profile is final.
