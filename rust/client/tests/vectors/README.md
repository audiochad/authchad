# Test vectors for clients

| File | What it checks |
|---|---|
| `client.json` | The recovery key's text, verifier and signature ([spec 06](../../../../spec/06-recovery.md#recovery-key)), and device fingerprints with and without an X25519 key ([spec 07](../../../../spec/07-devices.md#request)) |

Binary values are base64url. The Rust test `vectors.rs` generates the file and checks it; `AUTH_CHAD_BLESS=1` writes it
again. The TypeScript client checks itself against it (`js/client/test/vectors.test.mjs`).
