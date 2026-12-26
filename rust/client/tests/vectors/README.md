# Test vectors for clients

| File | What it checks |
|---|---|
| `client.json` | The recovery key's text, composite verifier (Ed25519 and ML-DSA-65), and its signatures: the recovery proof with both algorithms (ML-DSA-65 deterministic), the upgrade with Ed25519 ([spec 06](../../../../spec/06-recovery.md#recovery-key)), and device fingerprints without an encryption key, with an `x25519` key (32 bytes) and with an `xwing` key (1,216 bytes) ([spec 07](../../../../spec/07-devices.md#request)) |
| `client.json`, `actions` | The actions of a new API key and of consents ([spec 04](../../../../spec/04-sessions.md#approval-without-a-passkey)): names with whitespace that is not ASCII, scopes above U+FFFF, and user codes in other spellings. `action` is `null` for a text that is no user code |
| `client.json`, `device_key_mldsa44` | An ML-DSA-44 device key from a seed (FIPS 204 key generation): its canonical JWK (`AKP`), RFC 7638 thumbprint and fingerprint, a `DPoP` proof of a device request with its nonce, and an assertion (RFC 7523). Both are hedged, so another client compares the key, the thumbprint and the fingerprint, and verifies the two signatures ([spec 00](../../../../spec/00-conventions.md#profile-ac1)) |
| `client.json`, `device_key_ed25519` | An Ed25519 device key from a seed: its canonical JWK, thumbprint and fingerprint, `DPoP` proofs of a device request and of a request with a token (`ath`), and an assertion (RFC 7523). A client makes the same claims with the `jti` of the vector, and checks the signatures ([spec 04](../../../../spec/04-sessions.md#key-bound-sessions), [spec 07](../../../../spec/07-devices.md#tokens)) |

Binary values are base64url. The Rust test `vectors.rs` generates the file and checks it; `AUTH_CHAD_BLESS=1` writes it
again. The TypeScript client checks itself against it (`js/client/test/vectors.test.mjs`), and
the Python client against the parts for devices (`python/client/tests/test_vectors.py`).
