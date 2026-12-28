# End-to-end encryption

To keep user data private from the server, the client creates a 64-byte identity secret for each user. It encrypts that secret before sending it to the server. Each encrypted copy is called an envelope.

Alice wants to open a private notebook with either a passkey or a recovery key. She needs a separate envelope for each method.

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

The first function seals her identity secret using a value derived through the passkey. The second generates a recovery key. To make recovery work, also seal the same secret with `Method::Recovery`. Each method then has its own envelope.

Turn the mode on in the routes with `Auth::with_e2ee()` (feature `e2ee`; the facade's `axum` feature does not turn it on).
The routes then keep each envelope in the commit that adds, uses or removes its passkey or user device:

| Call | Adds | Gets |
|---|---|---|
| `POST /auth/signup/finish` | `"e2ee": { "envelope", "recovery_envelope", "recovery_verifier", "recovery_verifier_mldsa" }` | |
| `POST /auth/login/finish` | | `"envelope"`: the one of the passkey that was used |
| `POST /auth/passkeys` | `"envelope"` for the new passkey | |
| `DELETE /auth/passkeys/{id}` | | its envelope goes too |
| `PUT /auth/recovery/key` | `"envelope"` sealed with the new recovery key | |
| `POST /auth/recovery/key/start` | | `"envelope"` sealed with the recovery key; a decoy for an unknown name |
| `POST /auth/recovery/key/finish` | `"envelope"` for the new passkey | |
| `POST /oauth/device_authorization` | `enc_key`: the device's public encryption key, and `enc_suite`: `xwing` (form fields; without `enc_suite` the key is `x25519`). `device_id`: an approved device that asks to be approved again | |
| `GET /auth/device/{code}` | | `"enc_key"`, `"enc_suite"`, `"again"`, and a fingerprint of both device keys |
| `POST /auth/device/{code}/approve` | `"envelope"`: the identity secret sealed to `enc_key` with its suite, for a user device that sent one | |
| `POST /oauth/token` (a user device) | | `"user"` and `"envelope"`: the device's envelope |
| `DELETE /auth/devices/{id}` | | its envelope goes too |

- A call without its envelope, or with one when the mode is off, gets `400 invalid_request`.
- A passkey from before the mode logs in without an envelope. Give it one by adding a new passkey with the secret.
- `recovery_verifier` and `recovery_verifier_mldsa` are the composite verifier, `recovery::Verifier::of(namespace, key)`
  ([spec 06](../../spec/06-recovery.md#verifier)): the recovery key both opens its envelope and proves the recovery.
- Recovery by email, by a link or by an owner gets `403`: it cannot restore the key.
- Ask for the PRF extension with `e2ee::prf_input(namespace)` in `create` and `get`. Never send its output.
- Without the routes: add `e2ee::attach_passkey` and `attach_recovery` to the signup's commit, and `e2ee::detach` to a
  passkey's removal.
- **New identity:** `replace_identity`, with your own rewrapped data in the same commit.
- Losing every passkey, the recovery key and every device loses the data. Say so in the page.

## A user device

A CLI that needs the identity key makes an X-Wing key (`DeviceKey::generate(draws, DeviceSuite::XWing)`) and sends
its public part with the device request. The approving client compares the fingerprint of both device keys with the
person, then seals the secret to the key with HPKE and the key's suite. The device opens the envelope from its token
answer. With the `client` feature, `Client::request_device_sealed`, `waiting_device`, `approve_user_device` and
`device_secret` do these steps.

```rust
use auth_chad::core::{DeviceId, Draws};
use auth_chad::e2ee::{self, DeviceContext, DeviceEnvelope, DeviceKey, DeviceSuite, OpenError};

fn approve(draws: &mut impl Draws, suite: DeviceSuite, enc_key: &[u8], user: &str, device: DeviceId, secret: &[u8; 64]) -> Result<DeviceEnvelope, OpenError> {
    e2ee::seal_to_device(draws, suite, enc_key, DeviceContext { namespace: "myapp/v1", user, device }, secret)
}

fn on_the_device(key: &DeviceKey, user: &str, device: DeviceId, sealed: &DeviceEnvelope) -> Result<[u8; 64], OpenError> {
    let opened = e2ee::open_on_device(key, DeviceContext { namespace: "myapp/v1", user, device }, sealed)?;
    Ok(*opened)
}
```

### Moving a device to `xwing`

An `x25519` envelope stays open to a quantum computer that gets a copy of it. A device from before makes a new X-Wing
key and calls `Client::request_device_again` (form field `device_id`, with a `DPoP` proof of the device's own key). The
page shows `"again": true`; the approval seals to the new key, and the new envelope replaces the old one in the same
commit. The device keeps its ID and its tokens, and forgets its old key.

- `Policy::x25519_requests_until`: from then on, a device request with an `x25519` key gets `400 invalid_request`.
- `Policy::x25519_envelopes_until`: from then on, a token answer leaves out an `x25519` envelope. Set it after your
  devices had time to move.
- Count what did not move before you set a date: `auth-chad suites sqlite --db <file>`, `auth-chad suites postgres`
  (it prints the query), or the Loco task `auth_chad:suites`. They count `x25519` device envelopes, `x25519` device
  requests and recovery key verifiers of Ed25519 only. Counts only, no rows. Steps: [start](start.md#upgrading-from-040-to-060).

- A machine never gets an envelope: an approval as a machine with one gets `400 invalid_request`.
- Revoking a device deletes its envelope. Undoing a recovery deletes the envelopes sealed since, and a new identity
  (`replace_identity`) deletes every envelope: approve the user devices again.
- Without the routes: add `e2ee::store_device` to the approval's commit (it replaces the envelope of a device that is
  approved again). `device::revoke` deletes the envelope.
