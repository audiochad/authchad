# A way back into an account

Recovery gives a user permission to register a replacement passkey. If Alice loses her phone, first check whether she has [another working passkey](../guide/recovery.md). If she does, she can sign in directly. Otherwise choose which recovery methods your app will accept.

| Method | Routes below `/auth` | The application does | Strength |
|---|---|---|---|
| Recovery key | `recovery/key`, `recovery/key/start`, `recovery/key/finish` | Nothing, if users have an `identifier` | Strong |
| Approval by an owner | `recovery/owner`, then the link | `Hooks::may_recover` | Strong, if people check each other |
| Email | `recovery/email`, then the link | `Config::with_email_recovery`, `verified_address`, `send` | Weak: 24 hours of waiting, notices, 72 hours of hold |

```rust
use auth_chad::axum::{Hooks, Mail};
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Authenticated, UserId};

struct App;

impl Hooks<SqliteStore> for App {
    async fn verified_address(&self, _store: &SqliteStore, address: &str) -> Option<UserId> {
        None   // look up an address that you verified, never one that a person only typed
    }

    async fn may_recover(&self, who: &Authenticated, user: UserId) -> bool {
        false  // is `who` an owner of an organization of `user`?
    }

    async fn send(&self, mail: Mail<'_>) -> bool {
        match mail {
            // Only with `with_machine_proofs()`: the code that approves a machine. Send `machine.text()` to `machine.to`.
            _ if let Some(machine) = mail.machine_code() => false,
            // A secret. The link opens a page with a button: mail scanners open links.
            Mail::Link { to, token } => false,
            // "Someone asked for a new passkey. It works at … . Cancel it here."
            Mail::Notice { to, ready_at } => false,
            // An entry that you queued with `auth_chad_recovery::queue`, of your own kind.
            Mail::App { kind, to, data } => false,
            // "A passkey was added to (or removed from) your account. Not you? Use your recovery key." No link. It goes
            // to `Hooks::notice_address`: by default the identifier with email identity.
            Mail::Passkey { to, added } => false,
            Mail::Identity { to, issuer, added } => false,
            // With the feature `password`: "The password of your account was changed. Not you? Reset it." No link.
            Mail::Password { to, change } => false,
            // With the feature `totp`: "TOTP was added to (or removed from) your account. Not you? Reset your password." No link.
            Mail::Totp { to, added } => false,
            // "Your password was entered, then wrong codes. If this was not you, change your password." No link; at most one an hour.
            Mail::TotpFailed { to } => false,
            // Emailed codes: see the email-identity recipe.
            Mail::Code { .. } | Mail::SignIn { .. } | Mail::Confirm { .. } | Mail::Known { .. } | Mail::Changed { .. } => false,
        }
    }
}
```

The example starts with recovery by owner approval denied and the address lookup empty. For owner approval, check the approver’s role in Alice’s organization. For email recovery, look up a previously verified address. A recovery key works independently of those two hooks.

In the browser (`/auth/auth-chad.js`):

```js
const text = await newRecoveryKey();                                  // show it once; needs a recent passkey
await recoverWithKey({ identifier: "jane", displayName: "Jane", key: text });
await upgradeRecoveryKey(text);                                       // an older key: the person types it once
await recoverByEmail("jane@example.com");                             // the same answer if there is no account
await recoverWithLink({ token, userName: "jane", displayName: "Jane" });
const { ready_at, hold_until } = await recovery();                    // show it: cancelRecovery(), undoRecovery()
```

- The script sends the composite verifier of ML-DSA-65 and Ed25519 (spec 06). It loads `/auth/mldsa65.js` (ML-DSA-65
  from `@noble/post-quantum`) at the first recovery-key call. Ask for `upgradeRecoveryKey` when `recovery()` has
  `has_key` and not `key_composite`.
- Run the worker (`auth_chad::axum::work`, see [load-balancer](load-balancer.md)): it sends a mail that failed again.
- Show `ready_at` on every page of a logged-in user. A cancel there stops someone who has the mailbox.
- Use `Hooks::commit_recovery` to add a notice for every other address of the user. With `with_machine_proofs()`, a recovery
  can revoke [machines](devices.md#people-without-a-passkey): `owner::revoked_devices(&writes)` names them, for your own rows.

Never use email recovery with `e2ee`: it cannot restore a key.
