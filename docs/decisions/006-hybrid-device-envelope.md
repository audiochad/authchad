# 006 Hybrid post-quantum device envelope

> **Summary:** plan to seal the device envelope with the hybrid KEM X-Wing (ML-KEM-768 and X25519), so that a copy of it taken today stays closed to a future quantum computer.\
> **Key terms:** device envelope, device encryption key, KEM, ML-KEM-768, X25519, X-Wing, harvest now, decrypt later, suite.\
> **Related:** [spec 12](../../spec/12-e2ee.md#user-devices) · [Keys](../wiki/keys.md) · [005](005-e2ee-routes.md) · [Threats](../../THREATS.md)

**Date:** 2026-12-02. **State:** proposed, not built. This page is the plan for future work.

## Decided

- **The device envelope uses X-Wing.** A new device makes an X-Wing key pair in place of its X25519 key pair. The
  approving client seals the identity secret to it with HPKE (RFC 9180), base mode, KEM X-Wing (`0x647a`),
  HKDF-SHA256 and ChaCha20-Poly1305. The `info` and the empty AAD do not change.
- **A suite in each envelope.** The stored envelope and the device request name their suite: `x25519` (the current
  form) or `xwing`. A reader opens both. A writer makes only `xwing` once the client supports it.
- **The fingerprint covers the X-Wing public key**, the same way it covers the X25519 key now.
- **Non-contributory X25519 results are refused** (`XWingRejectNonContrib` in the `hpke` crate), the behavior that
  CFRG chose for the X-Wing standard.
- **Signatures do not change** (passkeys, DPoP, device keys, ID tokens). See "Not now".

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

## secretschad

secretschad receives the identity key through this envelope, so step 1 to 5 cover that path. secretschad also wraps
each environment key to each recipient with its own HPKE X25519 suite (its spec, §5.1). That wrap needs the same change
in its own repository: an X-Wing encryption key for each identity and device, and a new wrap of every environment key
at its next rotation. The stored wraps hold every secret value, so this is the larger exposure of the two.

## Not now

- **Post-quantum signatures** (ML-DSA). A recorded signature cannot be forged after the fact, so the risk starts only
  when a quantum computer exists. Passkeys depend on browsers and authenticators, which do not offer ML-DSA yet. The
  key already fixes the algorithm ([spec 00](../../spec/00-conventions.md)), so a new signature algorithm fits later.
  Device and DPoP keys, which authchad makes itself, can move first.
- **Pure ML-KEM** (`0x0041`). The hybrid keeps the protection of X25519 while ML-KEM is new.
- **TLS.** Hybrid key exchange (X25519MLKEM768) on every connection that carries envelopes is a separate check: the
  edge, the origin, the CLI and the mail client (`lettre` uses the `ring` provider, which has no hybrid group).
