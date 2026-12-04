# Test vectors

| File | What it checks |
|---|---|
| `app-data.json` | The application's data sealed with the identity secret ([spec 12](../../../../../spec/12-e2ee.md#application-data)): the format, a fixed nonce, opening it, and contexts and a secret that must not open it |
| `device-envelope.json` | The identity secret sealed to a user device ([spec 12](../../../../../spec/12-e2ee.md#user-devices)), one set for each suite (`x25519`, `xwing`): the HPKE `info`, the envelope for a fixed ephemeral input (`ikmE`: 32 bytes for X25519, 64 for X-Wing), opening it, and contexts and a key that must not open it. For `xwing`, `skRm` is the 32-byte seed |

Binary values are lower-case hex. `envelope_json` is the envelope as the routes send it (base64url fields). The Rust
tests generate the files and check them (`device_vectors.rs`, `data_vectors.rs`); `AUTH_CHAD_BLESS=1` writes them
again. The TypeScript client checks itself against them (`js/client/test/vectors.test.mjs`), and an independent X-Wing HPKE
implementation (`@hpke/hybridkem-x-wing`, a test dependency) opens the `xwing` envelope.
