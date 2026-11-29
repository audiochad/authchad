# Test vectors

| File | What it checks |
|---|---|
| `device-envelope.json` | The identity secret sealed to a user device ([spec 12](../../../../../spec/12-e2ee.md#user-devices)): the HPKE `info`, the envelope for a fixed ephemeral input (`ikmE`), opening it, and contexts and a key that must not open it |

Binary values are lower-case hex. `envelope_json` is the envelope as the routes send it (base64url fields). The Rust
tests generate the file and check it (`device_vectors.rs`); `AUTH_CHAD_BLESS=1` writes it again.
