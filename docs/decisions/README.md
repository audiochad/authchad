# Design decisions

> **Summary:** why authchad made each major design choice, what alternatives were rejected, and what tradeoffs remain.\
> **Key terms:** decision, reason, refused, not now.\
> **Related:** [guide](../guide/index.md) · [spec](../../spec/README.md)

Every record here documents one architectural decision, the alternatives we considered, and the tradeoffs we accepted. Check the date and look for amendments before relying on an older record: for example, [001](001-authentication-only.md) established the passkey-only baseline, while [007](007-email-links.md), [008](008-provider-sign-in.md) and [012](012-passwords.md) later added opt-in email, provider and password sign-in, [013](013-totp.md) added TOTP as a second factor after a password, [014](014-tenant-keys-and-captcha.md) added API keys that belong to a tenant, and [016](016-owner-keys-and-rotation.md) added keys of the application's own accounts and a new secret or a new end for every key.

When a decision changes, add a new numbered record and link it back to the one it amends.

| No. | Decision | Date |
|---|---|---|
| [001](001-authentication-only.md) | Authentication only, keys only, one strict profile | 2026-11-24 |
| [002](002-scaling-path.md) | One program and a three-step scaling path | 2026-11-25 |
| [003](003-tenants-and-places.md) | Tenants as session boundaries; places by tenant or by user | 2026-11-25 |
| [004](004-optional-tables.md) | Tenants and places as optional table features | 2026-11-25 |
| [005](005-e2ee-routes.md) | End-to-end encryption and app hooks in the HTTP routes | 2026-11-26 |
| [006](006-hybrid-device-envelope.md) | Post-quantum plan: hybrid device envelope (X-Wing), composite recovery key verifier (ML-DSA-65 + Ed25519) and ML-DSA-44 device keys | 2026-12-02 |
| [007](007-email-links.md) | Sign-in by email link, as an opt-in (amends 001) | 2026-12-09 |
| [008](008-provider-sign-in.md) | Sign-in with another provider (Apple, Google), as an opt-in (amends 001 and 007) | 2026-12-09 |
| [009](009-app-device-flow.md) | Device flow for connected apps without a key, as an opt-in | 2026-12-10 |
| [010](010-carry-over.md) | Carrying over sessions and connected apps from an old login, as an opt-in | 2026-12-10 |
| [011](011-link-by-email.md) | Linking an unmatched provider login via the first email link, as an opt-in (amends 008) | 2026-12-10 |
| [012](012-passwords.md) | Passwords, as an opt-in crate feature and setting (amends 001, 007 and 008) | 2026-12-23 |
| [013](013-totp.md) | TOTP, as an opt-in second factor after a password (amends 001) | 2026-12-23 |
| [014](014-tenant-keys-and-captcha.md) | API keys of a tenant, and a CAPTCHA hook, as opt-ins (amends 001) | 2026-12-26 |
| [015](015-import-a-person.md) | Importing a person of an old login in one commit, as an opt-in (amends 010) | 2026-12-26 |
| [016](016-owner-keys-and-rotation.md) | API keys of an owner as an opt-in; rotation, renewal and a rate limit for every key (amends 001 and 014) | 2026-12-29 |
