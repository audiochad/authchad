# How passkeys work

> **Summary:** what a passkey is, how signup and login with a passkey work, why passkeys stop phishing, what happens when a device is lost, and how authchad runs the WebAuthn steps.\
> **Key terms:** passkey, key pair, challenge, user verification, RP ID, synced passkey, cross-device login, security key, signature counter, backup eligible, PRF.\
> **Related:** [Keys](keys.md) · [Flows](flows.md) · [spec 03](../../spec/03-passkeys.md) · [Threats](../../THREATS.md)

A passkey is a pair of keys that the person's device makes for one website. The device keeps the private key, and the
website stores only the public key. To log in, the device signs a random message from the website after the person
unlocks the device. The first sections of this page use no technical terms. The last section describes the WebAuthn
steps as authchad runs them, for developers.

## What a passkey is

- A passkey is a **key pair**: a private key and a public key. The person's phone, computer, security key or password
  manager makes the pair for one website.
- The private key stays with the person. Phones and computers often keep it in a secure chip that never lets it out. A
  password manager can copy it to the person's other devices, and that copy is end-to-end encrypted by the password
  manager.
- The website stores only the public key. A public key can check a signature. It cannot make one.
- The person has nothing to remember and nothing to type.

## Signing up

1. The person asks for an account. The website sends a random **challenge** that works once, and the name of the
   website.
2. The device asks the person to unlock it: with a face, a fingerprint, a PIN or the device password.
3. The device makes a new key pair for this website and signs the challenge with the new private key.
4. The device sends the public key and the signature. The website checks the signature and stores the public key.

By default, authchad also makes a **recovery key** at signup. The browser shows it once, and the person keeps it in a
safe place. See [What happens when a device is lost](#what-happens-when-a-device-is-lost).

## Logging in

1. The website sends a new random challenge. The login page asks for no name and no email address.
2. The device shows the passkeys that it has for this website. The person picks one and unlocks the device.
3. The device signs the challenge with the private key of that passkey.
4. The website finds the stored public key of that passkey and checks the signature. If the signature is correct, the
   person is logged in.

A challenge works once, for at most 5 minutes. A copied signature therefore cannot log anyone in a second time.

```mermaid
sequenceDiagram
    participant B as Browser
    participant A as Authenticator (phone, computer or security key)
    participant S as Server
    B->>S: POST login/start
    S-->>B: challenge and RP ID, in a ceremony token with a MAC
    B->>A: navigator.credentials.get with the challenge, RP ID and userVerification required
    Note over A: the person unlocks the device with a face, a fingerprint or a PIN
    A->>A: sign the authenticator data and the hash of the client data
    A-->>B: credential ID, user handle, authenticator data, signature
    B->>S: POST login/finish with the ceremony token and the assertion
    S->>S: check the MAC, expiry, origin, RP ID, flags, signature and counter
    S->>S: one commit with the used challenge, the new counter, the session and an event
    S-->>B: a new session
```

## Why the face or fingerprint never reaches the website

The face, fingerprint or PIN unlocks the device. The device checks it locally and uses the private key only after a
match. The website receives a signature and a flag that says that the person unlocked the device. It never receives an
image, a fingerprint or the PIN. This local check is called **user verification**, and authchad requires it on every
signup and login.

## Why passkeys stop phishing

- Each passkey belongs to one domain: the website's **RP ID** (relying party ID), for example `example.com`.
- The browser offers a passkey only on its own domain and the subdomains of that domain. A look-alike domain such as
  `examp1e.com` gets no passkey for `example.com`.
- The signed data contains the address of the page that asked for the signature. authchad accepts only its configured
  addresses (origins).
- There is no secret that a person can type into a fake page.

## Passkeys on several devices

### Synced passkeys

A password manager can copy a passkey to every device that is signed in to the same password-manager account. This is a
**synced passkey**. When the person gets a new phone and signs in to the password manager, the passkey comes back. A
synced passkey is as strong as the password-manager account that syncs it. An application that needs passkeys that stay
on one device turns on the policy `device_bound_passkeys`.

### Logging in on a computer with a phone

A computer without a passkey for the website can use a passkey on the person's phone. This is **cross-device login**
(the WebAuthn "hybrid" transport).

1. The browser on the computer shows a QR code.
2. The person scans it with the phone.
3. The phone and the computer check over Bluetooth that they are near each other. A QR code that an attacker copies to
   another place therefore does not work.
4. The person unlocks the phone, and the phone signs the challenge.
5. The signature goes to the computer over an encrypted connection. The private key stays on the phone.

The website receives a normal login. authchad needs no extra setting for it.

### Security keys

A security key is a small USB or NFC device that holds passkeys. The private key never leaves it. Because authchad
requires user verification, the security key asks for its PIN. A security key has room for a limited number of
passkeys, and authchad uses passkeys that the security key stores (discoverable credentials).

### More than one passkey

A person can add passkeys for more devices or password managers. authchad has these rules:

- Adding or removing a passkey needs a **fresh login**: a passkey use in the last 15 minutes, on the first-party
  level.
- At least one passkey stays. A request to remove the last one gets `last_passkey`.
- Removing a passkey ends the sessions that it started, except the session that sends the request: that session has a
  fresh login, so the person who removes the passkey keeps working.
- Each change writes an audit event (`passkey_add`, `passkey_remove`) and queues a notice without a link
  (`Mail::Passkey`) in the same commit. The notice goes to the address from `Hooks::notice_address`; by default
  that is the identifier with email identity, a proved address. Without an address, no notice is queued.
- After a recovery, passkeys that are older than the recovery cannot be removed for 72 hours. See
  [Recovery](flows.md#recovery).

Two passkeys on different devices, or one synced passkey, plus the recovery key, keep an account safe from the loss of
one device.

## What happens when a device is lost

- **Another passkey:** the person logs in with it, then removes the passkey of the lost device.
- **A synced passkey:** a new device that signs in to the password manager gets the passkey back.
- **The recovery key:** the person types the recovery key and creates a new passkey. All sessions of the account end.
  The other passkeys stay, and for 72 hours a login with an older passkey can undo the recovery. This protects the
  owner if someone else used the recovery key.
- **Other methods,** where the application turns them on: approval by tenant owners, or email after a 24-hour wait.
  With end-to-end encryption only a passkey or the recovery key can open the encrypted data, so these methods are
  refused.

A thief who has the lost device must still unlock it before a passkey works. The rules are in
[spec 06](../../spec/06-recovery.md).

## What the server stores

| Stored for each passkey | Purpose |
|---|---|
| Credential ID | Finds the passkey at login. Unique in the realm |
| User ID | The owner. The device also returns it as the user handle |
| Public key (COSE) | Checks signatures |
| Signature counter | Detects some copied authenticators |
| Backup eligible | Whether the passkey can sync |
| AAGUID | The model of the authenticator, as the authenticator reports it |
| Creation time, last use | Shown to the person |

The server stores no private key, no biometric data and no shared secret. A copy of the database therefore cannot log
anyone in:

- A public key checks a signature and cannot make one.
- Each login needs a signature over a new challenge. The challenge travels in a ceremony token with a MAC under a key
  that the application holds outside the database.
- Sessions and tokens are stored as hashes. See [Keys](keys.md).

An attacker who controls the running server can act as any user. See [Threats](../../THREATS.md).

## For developers: the WebAuthn ceremonies in authchad

authchad follows WebAuthn Level 3 with the policy in [spec 03](../../spec/03-passkeys.md). The algorithms are in
profile `AC1` of [spec 00](../../spec/00-conventions.md#profile-ac1).

### Two requests and a ceremony token

Each ceremony has a start request and a finish request. The start answer has a `ceremony` token: JSON with a 32-byte
random challenge, the tenant, the expiry (at most 5 minutes), the kind of ceremony and its data, followed by an
HMAC-SHA256 tag under the ceremony key. The client can read the token and cannot change it. The finish request
sends the token back. The server checks the tag, the kind, the tenant and the expiry, and adds a mark for the hash of
the challenge to the `used` table in the same commit as the result. Each ceremony therefore works once. The kinds are
`login`, `step_up`, `add_passkey`, the signup and the recovery ceremonies.

### Options that authchad sets

| Ceremony | Option | Value |
|---|---|---|
| Registration | `authenticatorSelection.residentKey` | `required` (also `requireResidentKey: true`) |
| Registration | `authenticatorSelection.userVerification` | `required` |
| Registration | `attestation` | `none`. A response with another attestation format is refused |
| Registration | `pubKeyCredParams` | ES256 (-7), Ed25519 (-8), RS256 (-257) |
| Registration | `excludeCredentials` | The passkeys that the user already has |
| Registration | `user.id` | The 16-byte user ID. It is not personal data |
| Login | `userVerification` | `required` |
| Login | `allowCredentials` | Not sent: login uses discoverable credentials only |

The browser script `rust/adapters/axum/js/auth-chad.js` sets these options. Other clients use the options that the
start request returns.

### Checks on each response

- The client data is valid UTF-8 JSON with the right `type` and challenge. The origin matches a configured origin
  exactly. `crossOrigin: true` and any `topOrigin` are refused.
- The RP ID hash matches the realm. The user present (UP) and user verified (UV) flags are set.
- Registration: the attestation format is `none` with an empty statement, the public key has exactly the required COSE
  parameters, and the credential ID is unique in the realm, at most 1023 bytes.
- Login: the user handle equals the owner of the credential, and the user is not disabled.
- **Signature counter:** if the stored or the new counter is non-zero, the new counter must be greater than the stored
  one. Many synced passkeys always send zero, and zero on both sides passes. A failed check refuses the login with
  `passkey` and writes the event `passkey_counter`, with the credential ID. The event commits with the ceremony's
  single-use mark, because the refused login commits nothing, so a replay of a used ceremony writes no event.
- **Backup flags:** backup eligible (BE) means that the passkey can sync, and backup state (BS) means that it is synced
  now. BS without BE is refused. BE is stored at registration and must be the same at every login. With
  `device_bound_passkeys`, a passkey with BE is refused at registration and at login, so synced passkeys that already
  exist stop working. A policy of an instance, a tenant or a route can turn it on, and the strictest value wins.

### Fresh login

A step-up is a login ceremony bound to the user, the session and the name of the action. The passkey must belong to
the same user. The result sets the time of the last passkey use on the session, and `FreshLogin<SECS>` accepts it for
`SECS` seconds. The passkey routes use 900 seconds. See [spec 04](../../spec/04-sessions.md#fresh-login).

### Sessions after login

A login always starts a new session: key-bound with DPoP, or a cookie for page loads. A login never continues an old
session. See [Keys](keys.md) and [spec 04](../../spec/04-sessions.md).

### PRF, only with end-to-end encryption

With `Auth::with_e2ee()`, the client asks for the WebAuthn PRF extension with the fixed input
`<namespace>/passkey-prf`. One prompt signs the challenge and gives the PRF output. The output opens the passkey's
envelope of the identity secret on the client and never leaves the client. Without end-to-end encryption, authchad
asks for no PRF. See [spec 12](../../spec/12-e2ee.md).

### Client rule

A browser can refuse a second passkey prompt without a new user gesture. A client starts at most one prompt for each
click.

### Where the code is

- `rust/formats/webauthn`: parsing, `verify_registration`, `verify_assertion`, the flag and counter checks.
- `rust/flows/passkey`: `check_new`, `login_finish`, `step_up_finish`, `add_finish`, `remove`.
- `rust/formats/core/src/ceremony.rs`: the ceremony token.
- `rust/formats/core/src/policy.rs`: `device_bound_passkeys`.
