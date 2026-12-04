# 006 Post-quantum plan: hybrid device envelope, ML-DSA signatures

> **Summary:** plan to seal the device envelope with the hybrid KEM X-Wing (ML-KEM-768 and X25519), so that a copy of it taken today stays closed to a future quantum computer; and the order in which signatures move to ML-DSA.\
> **Key terms:** device envelope, device encryption key, KEM, ML-KEM-768, X25519, X-Wing, harvest now, decrypt later, suite, ML-DSA, composite signature, recovery key verifier.\
> **Related:** [spec 12](../../spec/12-e2ee.md#user-devices) · [Keys](../wiki/keys.md) · [005](005-e2ee-routes.md) · [Threats](../../THREATS.md)

**Date:** 2026-12-02, signatures added 2026-12-03. **State:** device envelope steps 1 to 7 built (2026-12-03, see
"Built"); the recovery key verifier step built (2026-12-03, [spec 06](../../spec/06-recovery.md#verifier)); ML-DSA-44
device keys built as an option (2026-12-03, [spec 00](../../spec/00-conventions.md#profile-ac1),
[07](../../spec/07-devices.md#keys)); the composite in the bundled browser script and the doctor's TLS check built
(2026-12-03); the other signature steps wait.

## Decided

- **The device envelope uses X-Wing.** A new device makes an X-Wing key pair in place of its X25519 key pair. The
  approving client seals the identity secret to it with HPKE (RFC 9180), base mode, KEM X-Wing (`0x647a`),
  HKDF-SHA256 and ChaCha20-Poly1305. The `info` and the empty AAD do not change.
- **A suite in each envelope.** The stored envelope and the device request name their suite: `x25519` (the current
  form) or `xwing`. A reader opens both. A writer makes only `xwing` once the client supports it.
- **The fingerprint covers the X-Wing public key**, the same way it covers the X25519 key now.
- **Non-contributory X25519 results are refused** (`XWingRejectNonContrib` in the `hpke` crate), the behavior that
  CFRG chose for the X-Wing standard.
- **Signatures move to ML-DSA in steps**, the recovery key verifier first. See "Signatures".

## Why

Today the device envelope is HPKE with DHKEM(X25519). The server stores it, and every token answer of the device sends
it. A person who copies it today, from the database, a backup or the network, can open it once a quantum computer can
solve X25519. The envelope holds the identity secret, which opens all of the user's encrypted data. This attack does
not need a quantum computer now, so it is a risk now ("harvest now, decrypt later").

X-Wing combines ML-KEM-768 (FIPS 203) and X25519. An attacker must break both. A flaw in ML-KEM leaves X25519, and a
quantum computer leaves ML-KEM. The combiner hashes both shared secrets with the X25519 ciphertext and public key, so it
needs no generic combiner of our own.

The other end-to-end keys are symmetric (XChaCha20-Poly1305 under a passkey's PRF output or the recovery key) and need
no change. Token hashes, MACs and HKDF use SHA-256 with 256-bit secrets and also need no change.

## The library

`hpke` 0.15.2, the line in use (the lock files hold 0.15.1), already has X-Wing:

- The feature `mlkem` adds `kem::XWing` and `kem::XWingRejectNonContrib`, with the dependencies `ml-kem` 0.3 and
  `x-wing` 0.1.1. `XWingRejectNonContrib` is new in 0.15.2: update the lock file.
- The crate follows draft-connolly-cfrg-xwing-kem-10 and draft-ietf-hpke-pq. These are drafts: the KEM ID, the
  labels and the vectors can still change. Pin the version, and check the vectors against the RFC when it is published.
- The crate is `no_std` with `alloc`, so the e2ee flow and the wasm client can use it.

## Draft tracking

- X-Wing (draft-connolly-cfrg-xwing-kem) and HPKE-PQ (draft-ietf-hpke-pq) are drafts. The KEM ID `0x647a`, the
  labels and the vectors can still change.
- The conformance tests run the official vectors of draft-connolly-cfrg-xwing-kem-11 and draft-ietf-hpke-pq-05 on our
  `seal` and `open` ([spec 12](../../spec/12-e2ee.md#hpke-profile)).
- When the RFCs are published, fetch the final vectors and run them on the same code.
- If the KEM ID or the construction changes, add a new suite tag (for example `xwing2`). Do not change `xwing` in
  place: stored `xwing` envelopes and device keys must still open.

## Sizes

| Part | `x25519` | `xwing` |
|---|---|---|
| Device encryption public key (`enc_key`) | 32 bytes | 1,216 bytes |
| `enc` of an envelope | 32 bytes | 1,120 bytes |
| Private key on the device | 32 bytes | 32-byte seed |

The device request and each token answer grow by about 2.3 KB. The upper limits in
[spec 00](../../spec/00-conventions.md#upper-limits) must allow it.

## Work

1. `rust/flows/e2ee`: an `xwing` suite next to the current one in `device.rs`; open by suite. Enable the `mlkem`
   feature of `hpke`. Vectors in `rust/flows/e2ee/tests/vectors/device-envelope.json` for both suites.
2. Spec 12 and spec 07: the suite field, the key and `enc` sizes, the refusal of non-contributory results. Spec 00: the
   algorithm table and the upper limits.
3. Store and API: a suite column (or a suite tag on `enc_key` and the envelope), with a migration that marks current
   rows `x25519`.
4. Clients (`rust/client`, `js`): make X-Wing keys, show the fingerprint over them, seal with `xwing`.
5. Moving existing devices: an `x25519` envelope stays open to the attack until it is replaced. Offer a step where the
   person approves the device again, so it gets an `xwing` envelope, and the old envelope is deleted in the same commit.
6. An end date: after it, a server refuses new `x25519` device requests. Later it refuses to return `x25519` envelopes.
7. Wiki: `keys.md` (device encryption key and device envelope rows), `THREATS.md`.

## Built

- Step 1: `DeviceSuite` (`x25519`, `xwing`) in `auth-chad-core`; `seal_to_device` and `open_on_device` by suite with
  `XWingRejectNonContrib`; vectors for both suites, the `x25519` values unchanged. `hpke` 0.15.2 with `mlkem`.
- Step 2: spec 12, 07, 00 (algorithms and accepted sizes; the upper limits there are times, so sizes have their own
  paragraph) and 10.
- Step 3: schema version 8: `device_requests.enc_suite` and `envelopes.suite`, existing rows marked `x25519`; a row
  without a suite reads as `x25519`. The form field `enc_suite`, the envelope member `suite` (absent means `x25519`).
- Step 4: `rust/client` and the wasm module (so the TypeScript client) make, show and seal with `xwing`. The JS client
  needs no new runtime dependency: it seals in the wasm module built from the same Rust crate. A test opens the Rust
  vector with an independent X-Wing HPKE implementation (`@hpke/hybridkem-x-wing`, dev only).
- Step 5: `device::request_again` and `Client::request_device_again`. The approval keeps the device ID and replaces the
  envelope in its commit (`e2ee::store_device`).
- Step 6: `Policy::x25519_requests_until` and `x25519_envelopes_until`. The dates themselves are the application's
  choice; none by default.
- Step 7: wiki `keys.md`, `data.md`, `flows.md`, `concepts.md`, `js-client.md`, and `THREATS.md`.

An approval again is no new device: the hook `commit_approve` gets it with the event `device_approve_again`, and an
application that sends a new-device notice does not send it then (spec 07). A notice for it says that the device got a
new encryption key, because the approval gives the identity secret to that key.

Not built: asking the person to move (a notice or a page prompt is the application's), deleting stored `x25519`
envelopes after the end date (they stay in `envelopes` until the device is approved again or revoked), and
secretschad's own wrap.

## Signatures

A signature is at risk only when a quantum computer exists: a recorded signature cannot be forged after the fact. A
stored public key is different. Once a quantum computer exists, it gives the private key. So the order of the work
follows how long each migration takes to finish.

### The keys

| Key | Who makes it | Plan |
|---|---|---|
| Recovery key verifier | authchad's client, from the recovery key | **First.** See below |
| Device key (CLI, app, machine) | authchad's client, in Rust | **Built as an option** (2026-12-03): ML-DSA-44 as a device key algorithm. Ed25519 stays the default. See below |
| DPoP session key in a browser | WebCrypto, non-extractable P-256 | **Wait** for ML-DSA in WebCrypto. A wasm key can be copied by a script on the page, which is worse today |
| Passkey | The authenticator | **Wait** for authenticators and WebAuthn. Then accept the COSE algorithm |
| ID token signing key | The application | **Wait** until relying parties accept ML-DSA. Keep ES256 |

### The recovery key verifier first

**Built** on 2026-12-03. As built: pure ML-DSA-65 with an empty context (the message carries the label
`<namespace>/recovery-proof`); clients sign hedged; `ml-dsa` is pinned at `=0.1.2`; the JS client loads
`@noble/post-quantum` at the first recovery-key call. The end date is `Config::ed25519_verifier_until`, none by
default; the upgrade route (fresh login, and a signature by the stored Ed25519 key that shows the person typed the
same key) works after it. A composite verifier is never replaced by one of Ed25519 only. Vectors:
`rust/client/tests/vectors/client.json`. The bundled script `auth-chad.js` of the axum adapter sends and uses the
composite too (2026-12-03), with a vendored build of `@noble/post-quantum` (`mldsa65.js`) because it has no build step.

The verifier is an Ed25519 public key, derived from the recovery key with HKDF-SHA256 (`<namespace>/recovery-key`) and
stored in `recovery_keys` ([spec 06](../../spec/06-recovery.md#recovery-key)). A quantum computer gives the private key
from it, and with that key a recovery: a new passkey for the account. The verifier changes only when the person types
the recovery key or sets a new one. Many people never do, so a late migration leaves many accounts open. Starting early
gives the long tail time.

- **Algorithm:** a composite of ML-DSA-65 and Ed25519. Both signatures must verify, so a flaw in ML-DSA leaves Ed25519.
- **Key:** the ML-DSA key pair comes from a 32-byte seed (FIPS 204 key generation from a seed), derived from the
  recovery key with HKDF-SHA256 and the new label `<namespace>/recovery-key-mldsa`. The Ed25519 part stays as it is.
- **Stored:** both public keys, about 2 KB. A recovery signs once, so the 3.3 KB signature costs nothing.
- **Moving:** a server accepts the old verifier until an end date. When a person types the recovery key or sets a new
  one, the client sends the composite verifier, and it replaces the old one in the same commit. A signed-in client can
  ask the person to type the recovery key once to move it.
- **Clients:** WebCrypto has no ML-DSA, so the JS client needs a library for this one signature (for example
  `@noble/post-quantum`). This key is derived from text that the person types, so a non-extractable key gives nothing
  here. The Rust client uses `ml-dsa` (RustCrypto, 0.1.2 on 2026-10-31, pre-1.0). Each new dependency needs its reason
  in the pull request.

### Device keys as an option

**Built** on 2026-12-03. As built:

- **Algorithm:** pure ML-DSA-44 with an empty context; JOSE `alg` `ML-DSA-44`. The JWK follows
  draft-ietf-cose-dilithium: `kty` `AKP`, `alg`, `pub` (1,312 bytes). The thumbprint (RFC 7638) is over `alg`, `kty`
  and `pub`. No COSE value is used: passkeys cannot have it.
- **Where:** device requests, device assertions (RFC 7523) and the `DPoP` proofs of device tokens. A session login
  (`session::Bind::key`), a session token, a connected app's token request, a client key (`Jwk::key`,
  `provider::configured`), `KeySet::find` (ID tokens) and passkeys refuse it. The verifier takes the algorithm from the
  key: `Jwk::device_key` accepts `AKP`, `Jwk::key` does not.
- **Clients:** `auth_chad_client::new_key(Algorithm::MlDsa44, draws)` makes one; signatures are hedged with the
  client's `Draws` (`SigningKey::sign_with`, `jose::sign_with`). The JS client computes the fingerprint of an
  ML-DSA-44 device key, so a person approves the device from the browser; its own session keys stay WebCrypto P-256.
- **Limits:** the `DPoP` proof limit rose from 4,096 to 8,192 bytes (`auth_chad_dpop::MAX_PROOF`). A proof is about
  6 KB, an assertion about 3.5 KB. The production path (Cloudflare Worker, cloudflared, axum) passes it.
- **Dependency:** `ml-dsa` is no longer optional in `auth-chad-keys` (the feature `ml-dsa` is gone): every server
  verifies device keys.
- **Vectors:** `rust/client/tests/vectors/client.json`, `device_key_mldsa44`.

Ed25519 stays the default. Device keys move quickly: the person approves the device again with a new key. A
signature is at risk only once a quantum computer exists. The default changes when ML-DSA is mature and the ecosystem
settles composite signatures in JOSE.

### Size limits the rest

| | Ed25519 | ML-DSA-44 | ML-DSA-65 |
|---|---|---|---|
| Public key | 32 bytes | 1,312 bytes | 1,952 bytes |
| Signature | 64 bytes | 2,420 bytes | 3,309 bytes |

A DPoP proof carries the public key (JWK) and a signature in the `DPoP` header of every request: about 5 KB with
ML-DSA-44 and 7 KB with ML-DSA-65, in base64url. Many proxies and servers limit one header to 8 KB (nginx by default).
Check the edge and the origin before a device key algorithm is chosen. ML-DSA-44 is the first choice for device keys.

### Format work for each signature algorithm

- `rust/formats/keys`: a variant in `Algorithm` (`jose`, `cose`), the verifying key, the JWK form and its thumbprint.
  The JOSE draft uses the key type `AKP`, with its own thumbprint members. The COSE IDs come from the draft
  (draft-ietf-cose-dilithium); check them before use, because the drafts can still change.
- Spec 00: the algorithm table and the upper limits. Spec 06 or 07 for the key that uses it.
- Test vectors, the Rust and JS clients, the Loco crate and the wiki (`keys.md`).
- Composite signatures in JOSE and COSE are also drafts (draft-ietf-lamps-pq-composite-sigs and the JOSE/COSE work).
  Until one is final, the recovery verifier uses our own composite: two public keys and two signatures over the same
  challenge, each checked by its own algorithm.

## secretschad

secretschad receives the identity key through this envelope, so step 1 to 5 cover that path. secretschad also wraps
each environment key to each recipient with its own HPKE X25519 suite (its spec, §5.1). That wrap needs the same change
in its own repository: an X-Wing encryption key for each identity and device, and a new wrap of every environment key
at its next rotation. The stored wraps hold every secret value, so this is the larger exposure of the two.

## Not now

- **Pure ML-KEM** (`0x0041`). The hybrid keeps the protection of X25519 while ML-KEM is new.
- **TLS.** Hybrid key exchange (X25519MLKEM768) on every connection that carries envelopes is a separate check: the
  edge, the origin, the CLI and the mail client. Built on 2026-12-03: the doctor and the SMTP sender offer it first
  (rustls with `aws-lc-rs`), and the doctor warns when the API does not choose it. The edge and the origin stay the
  operator's.
