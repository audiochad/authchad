# Recovery

**Account recovery** is how a user registers a replacement passkey when they've lost every passkey they had.

:::question[Lost your phone? Check your other devices first.]
Before starting recovery, try opening the app on a laptop or another device. If your password manager synced your passkey, or if you registered a backup security key, you can sign in normally and just remove the lost device's passkey.
:::

## How recovery works

When a user truly has no working passkey left, they need another way to prove who they are so they can register a replacement. Your app chooses which recovery methods to allow:

- **Recovery key (on by default):** A long random secret generated on the client and shown once at signup. The server only stores a public verifier (Ed25519 + ML-DSA-65), never the key itself. The user types it in to register a new passkey.
- **Organization owner approval (optional):** Owners of a tenant can approve recovery for a member after verifying their identity out of band.
- **Email recovery (optional):** Sends a recovery link to the user's verified email address, with a 24-hour wait before it takes effect. This trusts whoever controls that mailbox.

:::warning[End-to-end encryption limits your recovery choices]
If your app enables [end-to-end encryption](../recipes/e2ee.md), only another passkey or the recovery key can decrypt the user's data. Email recovery and owner approval are refused because neither can open the encrypted envelopes.
:::

## What happens right after recovery

The moment a replacement passkey is registered:

1. authchad ends every active session and token on the account.
2. Security notices go into the outbox so the user hears about the change.
3. The account enters a **72-hour recovery hold**.

During that 72-hour hold, older passkeys still work and cannot be removed. If someone stole a recovery key or took over a mailbox and ran recovery without permission, the real owner can sign in with an older passkey and undo the recovery.

Keep in mind that undoing recovery removes the attacker's new passkey, but it can't roll back edits someone already made to your app's own data.

To configure recovery in Rust, see [Configure recovery](../recipes/recovery.md). For exact timings and state transitions, read [spec 06](../../spec/06-recovery.md).
