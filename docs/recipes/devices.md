# CLIs and machines

A device key lets a program you control prove its identity on later requests. A third-party tool, such as an agent that uses your MCP server,
is a [connected app](connected-apps.md#apps-without-a-browser).

Alice installs your CLI on her laptop. She can approve the laptop in her browser by comparing the fingerprint shown there with the one in her terminal.

Merge `auth.oauth_router()` at the root. The device creates a key and sends a [DPoP proof](../guide/sessions.md) with the request.

| Step | Who | Call |
|---|---|---|
| 1 | Device | `POST /oauth/device_authorization` with `device_name`, `scope`, `data` |
| 2 | Device | Shows `user_code`, the link, and **its fingerprint** (`device::fingerprint`) |
| 3 | Page | `GET /auth/device/{code}`: show the name, scope and fingerprint. The person compares |
| 4 | Page | `POST /auth/device/{code}/approve` with `{"machine": false}`. Needs a fresh login |
| 5 | Device | `POST /oauth/token` with the device code, every 5 seconds |
| 6 | Device | Later: `POST /oauth/token` with a signed assertion. There is no refresh token to lose |

`scope` and `data` mean what your application wants. Decide in the hook:

```rust
use auth_chad::{Authenticated, Store};
use auth_chad::axum::Hooks;
use auth_chad::core::rows::DeviceKind;

#[derive(Clone)]
struct App;

impl<S: Store> Hooks<S> for App {
    async fn may_request_device(&self, scope: &str, _data: &str) -> bool {
        scope == "user" || scope == "machine"   // anything else: invalid_scope
    }

    async fn may_approve(&self, _who: &Authenticated, scope: &str, _data: &str) -> bool {
        scope == "user"   // also who may see and deny the request
    }

    fn device_kind(&self, scope: &str, _data: &str, _asked: DeviceKind) -> Option<DeviceKind> {
        Some(if scope == "machine" { DeviceKind::Machine } else { DeviceKind::User })   // the scope decides
    }
}
```

Here the requested scope distinguishes a user’s device from a machine. A request for another scope fails before anyone can approve it. The approval hook in this example allows only the `user` scope, so a machine request can start but can’t be approved through that hook.

- `commit_approve` gets the approval's own `"app"` field and the writes: add your rows, for example a key sealed to the
  device, in the same commit. `commit_revoke` does the same for a revocation, and can refuse it.
- An approval again (a device that moves to a new encryption key) also reaches `commit_approve`: `request.device` is
  an approved device. It is no new device, so send no new-device notice for it. A notice for it says that the device
  got a new encryption key.
- These hooks get `By { who, ip }`: who acts, and the address of the request, for your own audit rows. `ip` is `None`
  with `without_addresses`.
- A hook refuses with a `Refusal`: a library code, or your own status and code (`Refusal::App`).
- `GET /auth/devices?kind=user` lists only one kind.
- `PATCH /auth/devices/{id}` with `{"name": "work laptop"}` renames a device of the account, with the name rules
  of a request: without the spaces around it, not blank, at most 64 characters, no control, format (Cf) or separator
  (Zl, Zp) characters (`invalid_request`). It needs no fresh login, as for `DELETE /auth/devices/{id}`.
  `commit_rename` gets the device before the rename and the writes, and can refuse it, for example for a machine. The
  Rust client has `rename_device`, the JS client `renameDevice`.
- The request page and the list have the device's `public_key` (a canonical JWK), and the list has your `data`: an
  application can show a fingerprint of its own.

A user device acts as the user. A machine acts as itself (`Subject::Machine`). Neither is ever fresh.
