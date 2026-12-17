# Passkeys

> **Summary:** what a passkey is, how signup and login work, why passkeys stop phishing, what happens when a device is lost, and how authchad runs WebAuthn.\
> **Key terms:** passkey, key pair, challenge, user verification, RP ID, synced passkey, cross-device login, security key, signature counter, backup eligible, PRF.\
> **Related:** [Keys](keys.md) · [Flows](flows.md) · [spec 03](../../spec/03-passkeys.md) · [Threats](../../THREATS.md)

A **passkey** is a cryptographic key pair that a user's phone, computer, security key or password manager creates for your website. People sign in by unlocking their device instead of typing a password.

:::example[Signing in with a fingerprint]
Alice opens her notes app, picks her account, and unlocks her phone with her fingerprint. The phone signs a one-time challenge from the server and sends back the signature. Her fingerprint never leaves her phone.
:::

## How the key pair works

When a user signs up, their device creates a private key and a public key tied to your domain:

- **The private key stays on the device.** Phones and laptops usually store it in a secure chip. Password managers can sync it across the user's devices with end-to-end encryption.
- **Your server stores only the public key.** A public key can verify a signature, never create one.
- **Nothing to remember or type.** There's no shared secret for a user to reuse across sites or paste into a phishing page.

## Signing up

1. The browser asks your server to start signup. The server replies with a random one-time **challenge** and your site's domain (`RP ID`).
2. The device asks the user to unlock it (face, fingerprint, PIN or device password).
3. The device creates a new key pair for your domain and signs the challenge with the private key.
4. The device sends back the public key and signature. Your server verifies the signature and saves the public key.

By default, authchad also creates a **recovery key** at signup and shows it once so the user can save it somewhere safe.

## Logging in

1. Your server sends a fresh random challenge. Notice the login page doesn't ask for a username or email address.
2. The device shows the passkeys it holds for your site. The user picks one and unlocks the device.
3. The device signs the challenge with that passkey's private key.
4. Your server looks up the stored public key, checks the signature, and starts a new session.

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Authenticator (phone, computer or security key)
    participant S as Server
    B->>S: POST login/start
    S-->>B: challenge and RP ID, in a ceremony token with a MAC
    B->>A: navigator.credentials.get with the challenge, RP ID and userVerification required
    Note over A: user unlocks device with face, fingerprint or PIN
    A->>A: sign authenticator data and hash of client data
    A-->>B: credential ID, user handle, authenticator data, signature
    B->>S: POST login/finish with the ceremony token and assertion
    S->>S: check MAC, expiry, origin, RP ID, flags, signature and counter
    S->>S: one commit: mark challenge used, update counter, create session, write event
    S-->>B: new session
```

Every challenge works once and expires within five minutes. If someone captures Alice's signed response, replaying it won't start another session.

## Why passkeys stop phishing

- Each passkey belongs to one domain, the site's **RP ID** (for example `example.com`).
- The browser only offers a passkey on that domain and its subdomains. A look-alike site such as `examp1e.com` gets nothing.
- The signed payload includes the exact page origin, and authchad only accepts the origins you configured.
- Even if a user falls for a fake email and clicks a bad link, there's no password or 6-digit code they can type into the fake page.

:::info[Biometrics stay on the device]
The face scan, fingerprint or PIN only unlocks the local device so it can use the private key. Your server receives a signature and a `user verified` flag, never a biometric image or PIN. authchad requires **user verification** on every signup and login.
:::

## Passkeys across multiple devices

### Synced passkeys

A password manager (like iCloud Keychain, Google Password Manager, or 1Password) can sync a passkey across every device signed into that manager. When a user buys a new phone, their passkeys come right back.

The tradeoff is that a synced passkey is as strong as the password manager account syncing it. If your app needs passkeys locked to a single physical device, enable `Policy::device_bound_passkeys`.

### Signing in on a laptop using a phone

If a user sits down at a computer that doesn't have their passkey, browsers support **cross-device login** (WebAuthn hybrid transport):

1. The laptop's browser displays a QR code.
2. The user scans it with their phone.
3. The phone and laptop verify over Bluetooth that they are physically nearby (so a remote attacker can't relay a screenshot of the QR code).
4. The user unlocks their phone, which signs the challenge and sends the signature to the laptop over an encrypted tunnel.

Your server receives a normal login. You don't need any extra configuration for this.

### Hardware security keys

USB and NFC security keys (like YubiKeys) keep the private key locked in hardware. Because authchad requires user verification, the key will prompt for its PIN. authchad uses discoverable credentials, so keep in mind that hardware keys have a finite number of slots.

### Managing multiple passkeys

Users can register passkeys on several devices. authchad enforces a few safety rules:

- Adding or removing a passkey requires a **fresh login** (a passkey check within the last 15 minutes on a first-party session).
- Users can't remove their last remaining passkey (the server returns `last_passkey`).
- Removing a passkey ends any sessions started with it, except the current session sending the request.
- Every add or remove writes an audit event (`passkey_add`, `passkey_remove`) and queues a notification email (`Mail::Passkey`) in the same transaction when the user has a notice address.
- For 72 hours after a recovery, passkeys older than the recovery cannot be removed. See [Recovery](recovery.md).

## What your server stores

| Column | Purpose |
|---|---|
| Credential ID | Looks up the passkey at login (unique per realm) |
| User ID | Account owner, returned by the device as the user handle |
| Public key (COSE) | Verifies login signatures |
| Signature counter | Helps detect cloned authenticators |
| Backup eligible | Whether the passkey is allowed to sync |
| AAGUID | Authenticator model reported by the device |
| Created / last used | Displayed in account settings |

Your database holds zero private keys, zero biometric data, and zero shared secrets. A leaked database backup cannot log anyone in. (An attacker who compromises your *running* server is a different threat — see [THREATS.md](../../THREATS.md).)

## Developer reference: WebAuthn in authchad

authchad implements WebAuthn Level 3 under profile `AC1` ([spec 00](../../spec/00-conventions.md#profile-ac1), [spec 03](../../spec/03-passkeys.md)).

### Two-request ceremonies

Every WebAuthn operation has a `start` request and a `finish` request. `start` returns a `ceremony` token: JSON holding a 32-byte random challenge, the tenant, an expiry (at most 5 minutes), the ceremony kind and its state, sealed with an HMAC-SHA256 tag under the server's ceremony key.

`finish` sends that token back. The server verifies the MAC, kind, tenant and expiry, and writes a single-use mark for the challenge's hash into the `used` table in the same commit as the result. Ceremony kinds include `login`, `step_up`, `add_passkey`, signup and recovery.

### WebAuthn options authchad sends

| Ceremony | Option | Value |
|---|---|---|
| Registration | `authenticatorSelection.residentKey` | `required` (plus `requireResidentKey: true`) |
| Registration | `authenticatorSelection.userVerification` | `required` |
| Registration | `attestation` | `none` (other attestation formats are refused) |
| Registration | `pubKeyCredParams` | ES256 (`-7`), Ed25519 (`-8`), RS256 (`-257`) |
| Registration | `excludeCredentials` | Passkeys the user already registered |
| Registration | `user.id` | The 16-byte user ID (not personal data) |
| Login | `userVerification` | `required` |
| Login | `allowCredentials` | Omitted (discoverable credentials only) |

### Server-side checks on every response

- Client data is valid UTF-8 JSON with the expected `type` and challenge. The `origin` matches a configured origin exactly; `crossOrigin: true` and `topOrigin` are refused.
- The RP ID hash matches the realm, and both User Present (`UP`) and User Verified (`UV`) flags are set.
- **Registration:** Attestation format is `none` with an empty statement, the COSE public key has the exact required parameters, and the credential ID is unique in the realm (at most 1023 bytes).
- **Login:** The returned user handle matches the credential's owner and the user is not disabled.
- **Signature counter:** If either the stored or new counter is non-zero, the new counter must be strictly greater. Many synced passkeys send `0` every time, so `0` on both sides passes. A failed counter check refuses login with `passkey` and records a `passkey_counter` event alongside the single-use challenge mark.
- **Backup flags:** Backup Eligible (`BE`) means the passkey can sync; Backup State (`BS`) means it is currently synced. `BS` without `BE` is refused. `BE` is recorded at registration and must not change on later logins. Enabling `device_bound_passkeys` (at the instance, tenant or route level) refuses any passkey with `BE` set.

### Fresh login, sessions, PRF and browser gestures

- **Fresh login:** A step-up ceremony binds a new passkey check to the current user, session and action name, updating the session's last passkey use timestamp for `FreshLogin<SECS>` (900 seconds on passkey routes; see [spec 04](../../spec/04-sessions.md#fresh-login)).
- **New session on login:** Every login opens a brand-new session (cookie or DPoP) and never reuses an old one.
- **PRF extension (e2ee only):** When `Auth::with_e2ee()` is enabled, the client requests the WebAuthn PRF extension with `<namespace>/passkey-prf` so one prompt both signs in and unlocks the passkey's encryption envelope locally. Without e2ee, authchad doesn't request PRF ([spec 12](../../spec/12-e2ee.md)).
- **One prompt per click:** Browsers may reject a second passkey prompt without a fresh user gesture, so clients trigger at most one prompt per click.

### Where the code lives

- `rust/formats/webauthn`: parsing, `verify_registration`, `verify_assertion`, flag and counter checks.
- `rust/flows/passkey`: `check_new`, `login_finish`, `step_up_finish`, `add_finish`, `remove`.
- `rust/formats/core/src/ceremony.rs`: ceremony tokens.
- `rust/formats/core/src/policy.rs`: `device_bound_passkeys`.
