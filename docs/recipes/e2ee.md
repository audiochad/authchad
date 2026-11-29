# End-to-end encryption

Each user has a 64-byte identity secret. The client makes it and seals it; the server stores envelopes.

```rust
use auth_chad::core::Draws;
use auth_chad::e2ee::{self, Context, Method, OpenError, RecoveryKey};

fn seal(draws: &mut impl Draws, prf: &[u8; 32], user: &str, kid: &str, secret: &[u8; 64]) -> Result<e2ee::Envelope, OpenError> {
    let context = Context { namespace: "myapp/v1", user, kid, method: Method::Prf };
    e2ee::seal(draws, prf, context, secret)
}

fn new_recovery_key(draws: &mut impl Draws) -> RecoveryKey {
    RecoveryKey::generate(draws)   // show `display()` once, seal with Method::Recovery
}
```

Turn the mode on in the routes with `Auth::with_e2ee()` (feature `e2ee`; the facade's `axum` feature does not turn it on).
The routes then keep each envelope in the commit that adds, uses or removes its passkey or user device:

| Call | Adds | Gets |
|---|---|---|
| `POST /auth/signup/finish` | `"e2ee": { "envelope", "recovery_envelope", "recovery_verifier" }` | |
| `POST /auth/login/finish` | | `"envelope"`: the one of the passkey that was used |
| `POST /auth/passkeys` | `"envelope"` for the new passkey | |
| `DELETE /auth/passkeys/{id}` | | its envelope goes too |
| `PUT /auth/recovery/key` | `"envelope"` sealed with the new recovery key | |
| `POST /auth/recovery/key/start` | | `"envelope"` sealed with the recovery key; a decoy for an unknown name |
| `POST /auth/recovery/key/finish` | `"envelope"` for the new passkey | |
| `POST /oauth/device_authorization` | `enc_key`: the device's X25519 public key (form field, base64url) | |
| `GET /auth/device/{code}` | | `"enc_key"`, and a fingerprint of both device keys |
| `POST /auth/device/{code}/approve` | `"envelope"`: the identity secret sealed to `enc_key`, for a user device that sent one | |
| `POST /oauth/token` (a user device) | | `"user"` and `"envelope"`: the device's envelope |
| `DELETE /auth/devices/{id}` | | its envelope goes too |

- A call without its envelope, or with one when the mode is off, gets `400 invalid_request`.
- A passkey from before the mode logs in without an envelope. Give it one by adding a new passkey with the secret.
- `recovery_verifier` is the public key of `recovery::recovery_signer(namespace, key)`: the recovery key both opens its
  envelope and proves the recovery.
- Recovery by email, by a link or by an owner gets `403`: it cannot restore the key.
- Ask for the PRF extension with `e2ee::prf_input(namespace)` in `create` and `get`. Never send its output.
- Without the routes: add `e2ee::attach_passkey` and `attach_recovery` to the signup's commit, and `e2ee::detach` to a
  passkey's removal.
- **New identity:** `replace_identity`, with your own rewrapped data in the same commit.
- Losing every passkey, the recovery key and every device loses the data. Say so in the page.

## A user device

A CLI that needs the identity key makes an X25519 key and sends its public part with the device request. The approving
client compares the fingerprint of both device keys with the person, then seals the secret to the key with HPKE. The
device opens the envelope from its token answer. With the `client` feature, `Client::request_device_sealed`,
`waiting_device`, `approve_user_device` and `device_secret` do these steps.

```rust
use auth_chad::core::{DeviceId, Draws};
use auth_chad::e2ee::{self, DeviceContext, DeviceEnvelope, DeviceKey, OpenError};

fn approve(draws: &mut impl Draws, enc_key: &[u8; 32], user: &str, device: DeviceId, secret: &[u8; 64]) -> Result<DeviceEnvelope, OpenError> {
    e2ee::seal_to_device(draws, enc_key, DeviceContext { namespace: "myapp/v1", user, device }, secret)
}

fn on_the_device(key: &DeviceKey, user: &str, device: DeviceId, sealed: &DeviceEnvelope) -> Result<[u8; 64], OpenError> {
    let opened = e2ee::open_on_device(key.as_bytes(), DeviceContext { namespace: "myapp/v1", user, device }, sealed)?;
    Ok(*opened)
}
```

- A machine never gets an envelope: an approval as a machine with one gets `400 invalid_request`.
- Revoking a device deletes its envelope. Undoing a recovery deletes the envelopes sealed since, and a new identity
  (`replace_identity`) deletes every envelope: approve the user devices again.
- Without the routes: add `e2ee::attach_device` to the approval's commit. `device::revoke` deletes the envelope.
