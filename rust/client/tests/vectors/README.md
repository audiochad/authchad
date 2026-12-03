# Test vectors for clients

| File | What it checks |
|---|---|
| `client.json` | The recovery key's text, composite verifier (Ed25519 and ML-DSA-65), and its signatures: the recovery proof with both algorithms (ML-DSA-65 deterministic), the upgrade with Ed25519 ([spec 06](../../../../spec/06-recovery.md#recovery-key)), and device fingerprints without an encryption key, with an `x25519` key (32 bytes) and with an `xwing` key (1,216 bytes) ([spec 07](../../../../spec/07-devices.md#request)) |

Binary values are base64url. The Rust test `vectors.rs` generates the file and checks it; `AUTH_CHAD_BLESS=1` writes it
again. The TypeScript client checks itself against it (`js/client/test/vectors.test.mjs`).
