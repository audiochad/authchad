# Extraction plan

Not normative. The first consumer is `audiochad/secrets`. It keeps its wire format and stored data: crypto labels are
parameters here, and it passes its own.

`secrets` depends on `auth-chad`, never the other way.

| Today in `secrets` | Goes to |
|---|---|
| `crates/webauthn` | `formats/webauthn` |
| `core/jose.rs` | `formats/jose`, `formats/dpop` (adds ES256) |
| `core/recovery.rs`, the identity part of `envelope.rs` and `keys.rs` | `flows/e2ee`, `flows/recovery` |
| `server-app`: `accounts`, `auth`, `invites`, `replay` | `flows/signup`, `flows/passkey`, `flows/session` |
| `server-app/devices.rs` | `flows/device`; machine scopes stay |
| `server-http`: `accounts`, `oauth`, `extract`, rate limits | `adapters/axum` |
| `web`: `passkey`, `login`, `vault.js` | `adapters/web` |
| `client/accounts.rs` and login code | `client`, `flows/e2ee` |
| Identity replacement | New key in `flows/e2ee`; the project rekey stays |

Stays in `secrets`: the project log, records, environment keys and their wraps, roles and rotation, project audit rows,
the CLI and the project screens.

```
secrets/crates/
├── core                project log, records, key wraps, project IDs
├── api                 project and secret requests
├── server-app          projects, roles, rotation
├── server-http         project routes, mounts the auth-chad router
├── store-sqlite        project tables, uses auth-chad sqlite
├── store-postgres      project tables, uses auth-chad postgres
├── store-tests
├── server              config and wiring
├── client              workspace, plans, pins
├── cli
├── web                 project screens, uses auth-chad web
└── test-vectors
```

Each step is one change in each repository, and the consumer's full test suite passes after it. A step does not change
behavior, except where this table says so.
