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
| 4 | Page | `POST /auth/device/{code}/approve` with `{"machine": false}`. Needs a fresh login, or for a machine [a proof](#people-without-a-passkey) if you turn it on |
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

## People without a passkey

By default, only a passkey approves a device. If people sign in with [email links](email-links.md),
[another provider](provider-sign-in.md) or a [password](passwords.md), they can approve a **machine** with what a consent takes
from them. Turn on both:

```rust
use auth_chad::core::{Config, EmailLinks};

fn machines(config: Config) -> Config {
    config
        .with_email_links(EmailLinks { approve_access: true, ..EmailLinks::default() })
        .with_machine_proofs()
}
```

- A user device still needs a passkey: it acts as the person. So does each approval of a person who has a passkey.
- `device_kind` decides the kind. Let the scope decide it, not the page.
- **Check the scope in `may_request_device`**, and refuse each one that you do not know. The program chose it, and the mail
  shows it. A scope with more than 200 characters, or with characters that an OAuth scope cannot have, gets no mail.
- **`data` must not give a machine more than its scope says**, unless your page and your mail show it. The mail has it in
  `machine.machine.data`, as the program sent it, and `text()` does not show it.
- **Forbid framing of the approval page**, with the header `Content-Security-Policy: frame-ancestors 'none'`. In the 5
  minutes after a sign-in an approval is one click, and another site could get that click in a frame.
- **Adding a passkey stops the person's running machines**, if a method has `with_passkey` off, and so does a recovery of an
  account without a passkey. Whoever had the mailbox could have approved one, and nothing says which. Say it on the page
  that adds the passkey. The person approves the machines again.
- The event says how a machine was approved: `device_approve` with a passkey, `device_approve_proof` with a proof and
  `device_approve_sign_in` with a recent sign-in.
- **Risk:** whoever has the session and the mailbox of a person without a passkey can approve a machine of their own, for each
  scope that your hooks allow. It works until somebody revokes it, also after a logout everywhere. Give machines few scopes,
  and send a notice from `commit_approve`. See [THREATS](../../THREATS.md#approval-of-a-device).

The page asks what the approval needs, and shows what the machine may do:

```js
import { call, confirmMachine, proofHeaders } from "/auth/auth-chad.js";

const waiting = await call("GET", `device/${code}?machine=true`);
// Show waiting.name, waiting.scope in your own words, and waiting.fingerprint. The person compares the fingerprint.
// waiting.kind is "machine", "user", or null if your application refuses it.

let headers = {};
if (waiting.needs_fresh) {
  // A person without a passkey. A person with one gets step_up_required here: use stepUp("approve_device").
  const { state } = await confirmMachine({ userCode: code, fingerprint: waiting.fingerprint });
  headers = proofHeaders({ state, code: typed }); // `typed`: the code of the mail
}
await fetch(`/auth/device/${code}/approve`, {
  method: "POST",
  headers: { "content-type": "application/json", ...headers },
  body: JSON.stringify({ machine: true }),
});
```

If the approval answers `step_up_required`, the 5 minutes after the sign-in ended: ask for the proof then. For a new login at a
provider or a password, use `machineAction(code, waiting.fingerprint)` as the action of `confirmWithProvider` or
`confirmWithPassword`.

Your mailer must send one more mail. It comes as `Mail::App`, so ask for it before your `match`:

```rust
use auth_chad::axum::Mail;

fn text(mail: &Mail<'_>) -> Option<String> {
    if let Some(machine) = mail.machine_code() {
        return Some(machine.text()); // or your own text, from machine.machine, machine.code and machine.minutes
    }
    None // the other mails
}
```

The text names the program as it calls itself, the code of the request, the fingerprint and the scope. The program chose its
name and its scope. `text()` escapes quotes and breaks up addresses, so that a mail program makes no link of them: a name
`evil.example` becomes `evil[.]example`. If you write your own text or an HTML mail, do the same, and escape both.

If you keep a row for each machine, end it in the same commit when a first passkey or a recovery revokes the machine.
`commit_revoke` is not called then. The first passkey and the recovery have a hook each, so give both one function:

```rust
use auth_chad::axum::{Hooks, Refusal};
use auth_chad::core::rows::Device;
use auth_chad::core::{CommitError, owner};
use auth_chad::sqlite::SqliteStore;
use auth_chad::{UserId, Write};

struct App;

/// Commits `writes`, and ends the rows of the application for the machines that they revoke.
async fn end_machines(store: &SqliteStore, revoked: &[Device], writes: Vec<Write>) -> Result<(), CommitError> {
    let ids: Vec<_> = revoked.iter().map(|device| device.id.0).collect();
    store
        .commit_with(writes, move |tx| {
            for id in ids {
                tx.execute("UPDATE machines SET ended = 1 WHERE device = ?1", (id,)).map_err(|_| CommitError::Backend)?;
            }
            Ok(())
        })
        .await
}

impl Hooks<SqliteStore> for App {
    // Each first passkey. `revoked` is empty if there was no machine.
    async fn commit_first_passkey(
        &self,
        store: &SqliteStore,
        _user: UserId,
        revoked: &[Device],
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        Ok(end_machines(store, revoked, writes).await?)
    }

    // Each recovery.
    async fn commit_recovery(&self, store: &SqliteStore, _user: UserId, writes: Vec<Write>) -> Result<(), CommitError> {
        let revoked = owner::revoked_devices(&writes).map_err(|_| CommitError::Backend)?;
        // Add your notices of a recovery to `writes` here.
        end_machines(store, &revoked, writes).await
    }
}
```

## A machine in Python

The package `auth-chad-client` in `python/client` does the steps of the device: the request, the wait, the tokens and the proofs. It has no session, no passkey and no end-to-end encryption.

Suppose a render agent runs on a Windows computer. Alice approves it once in her browser, and it then calls your API as itself.

```python
import httpx
from auth_chad_client import DeviceClient
from auth_chad_client.httpx import DeviceAuth, HttpxTransport

http = httpx.Client()
device = DeviceClient("https://api.example.com", HttpxTransport(http), store)  # `store` keeps the key: yours

if not device.approved:
    waiting = device.pending or device.request_device("render box 1", scope="machine")
    print(f"Open {waiting.verification_uri} and enter {waiting.user_code}")
    print(f"Check that the page shows {waiting.fingerprint}")
    device.wait()

auth = DeviceAuth(device, http)  # once for each `http`
jobs = http.get("https://api.example.com/api/jobs", auth=auth)
```

The agent needs no password and no API key. After a restart it reads its key from `store` and asks nobody. When Alice revokes this computer, the next call that needs the server raises `DeviceRevoked`, and her other computers continue.

- **The key:** `store` has the only credential. A plain file is a secret that can be copied: on Windows, encrypt it with DPAPI. The [README](../../python/client/README.md) has an example.
- **The hook:** the agent asks for the scope `machine`, so `may_approve` must accept this scope, and `device_kind` must make it a machine.
- **Other HTTP libraries:** `device.headers(method, url)` gives the two headers of one request. Do not follow redirects with them.
