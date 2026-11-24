# Extraction from `secrets`

Not normative. The first consumer is `audiochad/secrets`, and it uses this library for accounts. `secrets` depends on
`auth-chad`, never the other way. It kept its encrypted formats: crypto labels are parameters here, and it passes its own.
It did not keep its database: the account tables are those of this library.

| Was in `secrets` | Is now |
|---|---|
| `crates/webauthn` | `formats/webauthn` |
| `core/jose.rs` | `formats/jose`, `formats/dpop` (adds ES256) |
| `core/recovery.rs`, the identity part of `envelope.rs` | `flows/e2ee`, `flows/recovery` |
| `server-app`: accounts, auth, invites, replay | `flows/signup`, `flows/passkey`, `flows/session`, `formats/core` |
| `server-app/devices.rs` | `flows/device`; machine scopes stay |
| Account tables | `adapters/sqlite`, `adapters/postgres` |

Stays in `secrets`: the project log, records, environment keys and their wraps, roles and rotation, project audit rows,
the CLI and the web app.

Also still in `secrets`, and a candidate for later: its HTTP routes for accounts (it does not mount `adapters/axum`), its
browser code for passkeys, and its client for accounts. They have their own response formats.
