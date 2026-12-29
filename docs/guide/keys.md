# Keys

> **Summary:** every key and secret in authchad: who makes it, who holds it, what it proves, what the server stores, and what a leak gives an attacker.\
> **Key terms:** passkey, session key, DPoP proof, device key, ML-DSA, ML-DSA-44, device encryption key, suite, X-Wing, master key, ceremony key, nonce key, link key, token hash, recovery key, verifier, composite verifier, identity secret, PRF output, envelope, device envelope, API key.\
> **Related:** [How passkeys work](passkeys.md) · [Data](data.md) · [spec 00](../../spec/00-conventions.md#server-keys) · [Threats](../../THREATS.md)

A **key** lets its holder perform a particular operation, such as signing a message or checking a signature. A **secret** is a value that needs to stay private. Some keys are public by design.

Suppose a backup of the notes app leaks. Can someone use Alice’s stored passkey record to sign in? Find the credential in these tables and compare what the server stores with what an attacker would need. [Signatures, encryption and hashes](cryptography.md) explains the differences.

The server keeps its master key outside the database. It derives keys for message authentication codes (MACs) from that secret. A MAC lets the server detect a change to a message it protected earlier. Entries marked **e2ee only** apply when you enable `Auth::with_e2ee()`.

## People and sessions

| Key or secret | Made by | Held by, stored where | Proves or protects | On the server | If it leaks | Rules |
|---|---|---|---|---|---|---|
| Passkey key pair | The authenticator, at signup or when a passkey is added | The private key stays on the authenticator: a secure chip, or a password manager that syncs it end-to-end encrypted | That the person was present and verified, for this RP ID | Public key (COSE), counter, backup flag, AAGUID in `passkeys` | The public key gives nothing. The private key logs in as the user until the passkey is removed | [03](../../spec/03-passkeys.md) |
| Session key (DPoP key pair) | The client, for each session: ES256 or Ed25519. ML-DSA-44 is refused here | The client: a browser script, an app or a CLI. Spec 04 asks for platform hardware keys where they exist | That each request comes from the client that logged in | The key's thumbprint (`jkt`) in `sessions` and `tokens` | Together with the access token: the session, until it ends or logs out | [04](../../spec/04-sessions.md#key-bound-sessions) |
| DPoP proof | The client, for each request, signed with the session key or the device key | Sent once in the `DPoP` header | The method, URL, time, server nonce and access token (`ath`) of one request | The `jti` as a single-use mark in `used`, for the proof's window | Nothing: it works once, for one method and URL, for a few minutes | [04](../../spec/04-sessions.md#key-bound-sessions), [RFC 9449](https://www.rfc-editor.org/rfc/rfc9449) |
| Access token of a session or device | The server: 256 random bits | The client. It works for at most 15 minutes; after that, one of a session only renews the session | That a request belongs to a session or a device | SHA-256 hash in `tokens`, with the key's thumbprint | Nothing without the private key that it is bound to | [04](../../spec/04-sessions.md#key-bound-sessions) |
| Session cookie | The server: 256 random bits | The browser, in a `__Host-` cookie with `Secure`, `HttpOnly`, `SameSite` | A page load of a cookie session | SHA-256 hash in `tokens` | The session until it ends (1 day idle, 7 days at most; 30 days idle and a year at most without a passkey, or with long passkey sessions). No sensitive action without a fresh login | [04](../../spec/04-sessions.md#cookie-sessions) |
| Recovery key | The client, at signup or when the person replaces it: 256 random bits | The person: a 56-character text, shown once | Permission to create a new passkey. **e2ee:** also opens the recovery envelope | The verifier: an Ed25519 public key (HKDF, `<namespace>/recovery-key`) and an ML-DSA-65 public key (HKDF, `<namespace>/recovery-key-mldsa`, as the FIPS 204 seed), in `recovery_keys`. A verifier from an older client has the Ed25519 key only | A new passkey for the account. All sessions end, notices go out, and for 72 hours an older passkey can undo it. **e2ee:** also the identity secret | [06](../../spec/06-recovery.md#recovery-key) |

The backup contains the public key from Alice’s passkey. That lets someone check a signature, but signing a new challenge still requires her private key.

## Devices and machines

| Key or secret | Made by | Held by, stored where | Proves or protects | On the server | If it leaks | Rules |
|---|---|---|---|---|---|---|
| Device key | The CLI, app or machine, before its first request: Ed25519 by default, ES256, or ML-DSA-44 when the application asks (`new_key(Algorithm::MlDsa44, ..)`; hedged signatures) | The device | Its token requests (signed assertions, RFC 7523) and its DPoP proofs. A user device acts as its user, a machine as itself | Public key (canonical JWK; `AKP` for ML-DSA-44, about 1.8 KB) and thumbprint in `devices` | The device's access (the user, or the machine's scope) until the device is revoked | [07](../../spec/07-devices.md) |
| Device code | The server | The device, for at most 15 minutes | Which device request a token request polls | SHA-256 hash, as the key of `device_requests` | Nothing without the device key, which signs each token request | [07](../../spec/07-devices.md#request) |
| User code | The server: 8 characters | Shown on the device, typed by the person | Which request the person approves | A MAC under the link key, in `device_requests` | Nothing alone: approval needs a fresh login (a machine can take a proof without a passkey, if the application turns it on), and the person compares the fingerprint of the device keys | [07](../../spec/07-devices.md#approval) |

### ML-DSA-44 device keys

A device key can be ML-DSA-44 (FIPS 204), a post-quantum signature. Its JWK has `kty` `AKP` (draft-ietf-cose-dilithium),
and its thumbprint covers `alg`, `kty` and `pub`. Its `DPoP` proof is about 6 KB, so every proxy in front of the server
must pass an 8 KB header. Only device flows accept it: a session, a passkey, a connected app, a client key and an ID
token refuse it ([spec 00](../../spec/00-conventions.md#profile-ac1)). Ed25519 stays the default. A signature is at risk
only once a quantum computer exists, and a device moves to a new key quickly when the person approves it again. The
default changes when ML-DSA is mature and composite signatures in JOSE are settled ([decision
006](../decisions/006-hybrid-device-envelope.md#signatures)).

## Server keys

The application gives the server one 32-byte **master key**, from its configuration. The database does not hold it.
The server derives four keys from it with HKDF-SHA256, each with the label `<namespace>/<purpose>`. A new master key
ends open ceremonies, emailed-code states, signed links and waiting device requests. Sessions stay.

| Key or secret | Made by | Held by, stored where | Proves or protects | On the server | If it leaks | Rules |
|---|---|---|---|---|---|---|
| Master key | The operator: 32 random bytes | The application's configuration, outside the database | All derived keys, and the pepper of every password hash | Nothing in the database | Everything in the derived rows below. Replace it at once | [00](../../spec/00-conventions.md#server-keys) |
| Ceremony key (`/ceremony`) | Derived from the master key | Server memory | The MAC of ceremony tokens, the MAC of emailed-code states, and the emailed codes | Nothing | Forged ceremony tokens with any data, for example the permission of a signup or the user of a recovery, and emailed codes for any address | [00](../../spec/00-conventions.md#server-keys), [17](../../spec/17-email-identity.md#codes) |
| Nonce key (`/dpop-nonce`) | Derived from the master key | Server memory | DPoP nonces: a MAC of the current 5-minute window. The current and the previous nonce are accepted | Nothing | Valid nonces. Each proof still needs the session key | [04](../../spec/04-sessions.md#key-bound-sessions) |
| Link key (`/link`) | Derived from the master key | Server memory | Signed links for media (at most 10 minutes), the stored form of user codes, and the stand-in user and decoy envelope that recovery with the key answers for an unknown name | Nothing | Signed links for any path and user, and a way to tell decoys from real users | [04](../../spec/04-sessions.md#media-and-downloads) |
| Password pepper (`/password-pepper`) | Derived from the master key, with the feature `password` | Server memory | The Argon2 secret of every password hash, so that a database copy alone checks no guess | Nothing; each hash names its pepper (`/password-pepper-id`) | With a database copy, offline guesses at the cost of Argon2id. A new master key moves each hash at its next sign-in (`with_previous_masters`) | [22](../../spec/22-passwords.md#the-hash) |
| TOTP key (`/totp-secret`) | Derived from the master key, with the feature `totp` | Server memory | Encrypts every TOTP secret (XChaCha20-Poly1305), so that a database copy alone gives no secret | Nothing; each row names its key (`/totp-secret-id`) | With a database copy, every TOTP secret: codes of any time. A new master key moves each row at its next accepted code (`with_previous_masters`) | [23](../../spec/23-totp.md#the-secret) |
| External token key (`/external-token`) | Derived from the master key | Server memory | The encryption of a token of another provider until it is revoked | Nothing | The tokens in copied cookies and outbox entries. Each is revoked within minutes | [20](../../spec/20-provider-sign-in.md#revoking-the-permission) |
| Ceremony token | The server, at the start of a ceremony | The client, for at most 5 minutes | The challenge and the state of a two-request step | A single-use mark for the challenge's hash in `used`, at the finish | Little: it works once, for at most 5 minutes, and the finish needs a WebAuthn response or a recovery-key signature over its challenge | [00](../../spec/00-conventions.md#upper-limits), [03](../../spec/03-passkeys.md) |
| ID token signing key | The application, only for `openid` clients: ES256, or RS256 if it adds an RSA key | The application's configuration, with a `kid` | ID tokens of this provider | Nothing. The public keys are published as a key set | ID tokens that clients accept. Rotate with an overlap longer than the longest token | [08](../../spec/08-provider.md), [00](../../spec/00-conventions.md#server-keys) |

## Connected apps

| Key or secret | Made by | Held by, stored where | Proves or protects | On the server | If it leaks | Rules |
|---|---|---|---|---|---|---|
| Client key | The connected app, if it uses `private_key_jwt` | The app | The client's identity at the token endpoint | The client's public key set in `clients` | Requests as that client. A token still needs the user's consent and a grant | [08](../../spec/08-provider.md#connected-apps) |
| Grant | The server, when the user consents | A record | The scopes and the one audience that the user allowed. Once a grant used DPoP, it stays bound to that key | Scope, audience and key thumbprint in `grants` | A grant is no secret | [08](../../spec/08-provider.md#connected-apps) |
| Authorization code | The server | The app, for 60 seconds. PKCE `S256` binds it to the app's code verifier | One exchange for tokens | SHA-256 hash in `codes` | Nothing without the code verifier. Reuse revokes what the code gave | [08](../../spec/08-provider.md#both-levels) |
| Device code of an app | The server: 256 random bits, where the application turns on `Provider::device_flow` | The app, for at most 15 minutes | Which consent a token request polls, with the `client_id` | SHA-256 hash in `codes` | The tokens, if the person consents and the thief polls first with the `client_id`. A second use ends the grant | [08](../../spec/08-provider.md#apps-without-a-browser) |
| User code of an app | The server: 8 characters | Shown by the app, typed by the person | Which request the person consents to | A MAC under the link key, in `codes` | Nothing alone. Whoever has it can connect the app to their own account first | [08](../../spec/08-provider.md#apps-without-a-browser) |
| Connected-app access token | The server | The app, for at most 1 hour | Access to one audience with the granted scopes | SHA-256 hash in `tokens` | Those scopes at that audience until it ends. With DPoP: nothing without the app's key | [08](../../spec/08-provider.md#connected-apps) |
| Refresh token | The server | The app. One use, at most 90 days idle | A new access token | SHA-256 hash in `tokens`. A used one stays, so reuse is detected | One renewal. Reuse of an old one revokes the grant | [08](../../spec/08-provider.md#connected-apps) |
| API key | The server: `<prefix>` and 256 random bits, shown once | The program, in `Authorization: Bearer` | A request of the key's level, with its scopes. Never first-party, never fresh | SHA-256 of the whole text in `api_keys` | Its scopes until it expires (at most 90 days), the user ends it, or a rotation replaces it and its overlap ends. Off by default | [13](../../spec/13-api-keys.md) |
| API key of a tenant | The server: `<prefix>` and 256 random bits, shown once | A program of the organization, in `Authorization: Bearer` | A request as the tenant, with the key's scopes. It has no user | SHA-256 of the whole text in `tenant_api_keys` | Its scopes in that tenant until it expires (at most 366 days) a manager revokes it, or a rotation replaces it and its overlap ends. It stays when its maker leaves. Off by default | [13](../../spec/13-api-keys.md#keys-of-a-tenant) |
| API key of an owner | The server: the `<prefix>` of its label and 256 random bits, shown once | A program of an account that the application knows, in `Authorization: Bearer` | A request as that account, with the key's scopes. It has no user | SHA-256 of the whole text in `owner_api_keys` | As a key of a tenant, for that account. The application ends it when the account closes. Off by default | [13](../../spec/13-api-keys.md#keys-of-an-owner) |

## Invites, codes and links

| Key or secret | Made by | Held by, stored where | Proves or protects | On the server | If it leaks | Rules |
|---|---|---|---|---|---|---|
| Invite token | The server | The invited person, in a link or a message. At most 7 days; 30 minutes from an open signup | Permission to sign up, possibly with a named identifier | SHA-256 hash in `invites` | One signup with it | [05](../../spec/05-signup.md) |
| Emailed code | The server: six digits from a MAC under the ceremony key over the purpose, the account, the address and a 256-bit challenge | The mailbox, for 10 minutes. The client keeps the state with a MAC | That the person reads that mailbox, once | Nothing. The state's challenge becomes a single-use mark when a code is checked | One proof of that address. A wrong code uses the state up | [17](../../spec/17-email-identity.md#codes) |
| Sign-in link | The server: 256 random bits, where the application turns on email links | The mailbox, for 10 minutes. After the `#` of a link | One session without a passkey, in the browser where the person presses the button | SHA-256 hash in `codes` | One session, if it was not used. Another browser also needs the address, or one press with `confirm_by_press` | [19](../../spec/19-email-links.md) |
| Confirm code | The server: 8 characters from a MAC under the ceremony key over the account, the session and the action (for a key or a consent, an action digest of its details) | The mailbox, for 10 minutes | One action of the session that asked | Nothing; a mark after its use | Nothing without that session and its state | [19](../../spec/19-email-links.md#emailed-proof) |
| Sign-in code | The server: 8 characters from a MAC under the ceremony key over the address and the hash of the link's token | The mailbox, with the link. It works only with the state of the client that asked | The same session, in that client | Nothing | Nothing without the state. A phisher who asked for the mail has the state | [19](../../spec/19-email-links.md) |
| Token of another provider | The provider, for a login that confirms an action | The browser or the app, encrypted, for five minutes; then the outbox, encrypted, until it is revoked | The permission that the person gave the application there | The outbox entry, with XChaCha20-Poly1305 | Nothing without the master key | [20](../../spec/20-provider-sign-in.md#revoking-the-permission) |
| Client secret, or Apple's signing key | The provider | The application's configuration. `ProviderHttp` keeps it in memory | The application at the provider | Nothing | Codes and tokens of this application can be exchanged and revoked. No account opens: the server still checks the nonce. Replace it at the provider | [20](../../spec/20-provider-sign-in.md) |
| Email recovery link | The server, where the application enables email recovery | The mailbox | One passkey registration after a 24-hour wait | SHA-256 hash in `recoveries` | A new passkey after the wait. Notices go out, any session can cancel, and an older passkey can undo it | [06](../../spec/06-recovery.md#email) |

## End-to-end encryption keys (e2ee only)

These keys exist only with `Auth::with_e2ee()`. The server stores ciphertext and never sees what opens it.

| Key or secret | Made by | Held by, stored where | Proves or protects | On the server | If it leaks | Rules |
|---|---|---|---|---|---|---|
| Identity secret | The client, at signup: 64 random bytes. The application derives its own keys from it | Client memory. In a browser, for the life of the session, encrypted with a non-extractable key | The application's end-to-end encrypted data | Only the envelopes | The user's encrypted data. Replacing it needs a passkey assertion, a signature by the old secret, and the application's new ciphertext in the same commit | [12](../../spec/12-e2ee.md) |
| PRF output | The authenticator, from the passkey's own PRF secret and the fixed input `<namespace>/passkey-prf` | The client, during one login. It never leaves the client | Opens the envelope of that passkey (HKDF with the envelope's salt, then XChaCha20-Poly1305) | Nothing | That passkey's envelope, which gives the identity secret | [12](../../spec/12-e2ee.md) |
| Envelope | The client: the identity secret sealed once for each passkey (PRF) and once for the recovery key | The server | Keeps the identity secret from the server | Salt, nonce, ciphertext and tag in `envelopes`, in the commit that adds, uses or removes its passkey | Nothing without the PRF output or the recovery key | [12](../../spec/12-e2ee.md#in-the-routes) |
| Device encryption key | A user device that needs the identity secret, with its device request: an X-Wing key pair (suite `xwing`, ML-KEM-768 and X25519, from a 32-byte seed; 1,216-byte public key). Devices from before have an X25519 key pair (`x25519`) | The device. The private key never leaves it | Opens the device envelope | The public key and its suite in `device_requests` until the decision. The fingerprint that the person compares covers the whole public key | The device envelope, which gives the identity secret | [12](../../spec/12-e2ee.md#user-devices) |
| Device envelope | The approving client, which has the identity secret open: HPKE (RFC 9180) to the device encryption key with its suite (X-Wing for new devices), bound to the namespace, the user and the device ID | The server, and the device in each token answer | Gives the identity secret to one approved user device | Suite, `enc`, ciphertext and tag in `envelopes` (key ID `device:<id>`), in the approval's commit. Approving the device again replaces it; revoking the device deletes it | Nothing without the device's private key. An `x25519` envelope also falls to a future quantum computer, so a copy taken today is at risk until the device moves to `xwing` | [12](../../spec/12-e2ee.md#user-devices) |

With end-to-end encryption, the recovery key has one more use: it also seals the recovery envelope, and recovery by
email, by a link or by owners is refused. A machine never gets a device envelope.

## Which key is used when

| Step | Keys |
|---|---|
| Login | The ceremony key seals the challenge. The passkey's private key signs it, and the stored public key checks it. The client's new session key goes with a DPoP proof, and the server stores the access token's hash, or a cookie's hash for page loads |
| A normal request | The access token and a DPoP proof signed with the session key, with a nonce from the nonce key. Or the session cookie for page loads |
| Device login | The device key signs the first request, a DPoP proof. The person approves with a fresh login and compares the key's fingerprint. The device then signs each token request with its key and gets an access token bound to that key |
| Recovery with the recovery key | The ceremony key seals the challenge. The client derives the Ed25519 and the ML-DSA-65 signing keys from the recovery key and signs the challenge with both, and the server checks both with the verifier. A verifier of Ed25519 only becomes the composite in the same commit. A new passkey is created in the same commit |
| Unlocking the identity secret (e2ee) | At login, the server returns the passkey's envelope, and the PRF output from the same prompt opens it on the client. In a recovery, the recovery key opens the recovery envelope |
| Approving a user device (e2ee) | The device sends its encryption key and suite (`xwing`) with its request. The approving client shows the fingerprint of both device keys, seals the identity secret to the encryption key with that suite, and sends the device envelope with the approval. The device opens it from its token answer with its private key. A device with an `x25519` key moves by asking to be approved again with a new `xwing` key |

```mermaid
flowchart LR
    M[Master key<br/>in the configuration] --> CK[Ceremony key]
    M --> NK[Nonce key]
    M --> LK[Link key]
    CK --> CT[Ceremony token<br/>with a challenge]
    CT --> PK[Passkey signs the challenge<br/>on the device]
    PK --> SE[New session]
    SK[Session key<br/>on the client] --> SE
    NK --> PR[DPoP proof<br/>for each request]
    SK --> PR
    SE --> AT[Access token<br/>stored as a hash]
    AT --> PR
    PK -. e2ee only .-> PRF[PRF output]
    PRF -. e2ee only .-> EN[Envelope]
    RK[Recovery key] -. e2ee only .-> EN
    EN -. e2ee only .-> IS[Identity secret]
    IS -. e2ee only .-> DE[Device envelope<br/>HPKE]
    DK[Device encryption key<br/>on the device] -. e2ee only .-> DE
```
