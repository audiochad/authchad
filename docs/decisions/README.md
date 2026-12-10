# Decisions

> **Summary:** what we decided, and why, one short page each. The wiki explains how things work; these pages keep the reasons.\
> **Key terms:** decision, reason, refused, not now.\
> **Related:** [wiki](../wiki/index.md) · [spec](../../spec/README.md)

Each page has: the date, what was decided, why, and what it rules out. A new decision gets the next number. A
decision that changes gets a new page that names the old one.

| No. | Decision | Date |
|---|---|---|
| [001](001-authentication-only.md) | Authentication only, keys only, one strict profile | 2026-11-24 |
| [002](002-scaling-path.md) | One program and a scaling path of three steps | 2026-11-25 |
| [003](003-tenants-and-places.md) | Tenants as session boundaries; places by tenant or by user | 2026-11-25 |
| [004](004-optional-tables.md) | Tenants and places are optional table features | 2026-11-25 |
| [005](005-e2ee-routes.md) | End-to-end encryption and app hooks in the HTTP routes | 2026-11-26 |
| [006](006-hybrid-device-envelope.md) | Post-quantum plan: hybrid device envelope (X-Wing), built; composite recovery key verifier (ML-DSA-65 and Ed25519) and ML-DSA-44 device keys, built; other signatures, proposed | 2026-12-02 |
| [007](007-email-links.md) | Sign-in by email link, as an opt-in. Amends 001 | 2026-12-09 |
| [008](008-provider-sign-in.md) | Sign-in with another provider (Apple, Google), as an opt-in. Amends 001 and 007 | 2026-12-09 |
| [009](009-app-device-flow.md) | The device flow for connected apps without a key, as an opt-in | 2026-12-10 |
| [010](010-carry-over.md) | Carrying over the sessions and connected apps of an old login, as an opt-in | 2026-12-10 |
| [011](011-link-by-email.md) | A provider login that finds no account is linked by the first email link, as an opt-in. Amends 008 | 2026-12-10 |
