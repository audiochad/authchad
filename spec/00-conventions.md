# 00 Conventions

## Encodings

- Time is an integer: seconds since the Unix epoch. There are no leap seconds.
- Binary values in JSON and URLs are base64url without padding. A decoder MUST reject padding, other characters and
  non-zero trailing bits.
- JSON that is signed, hashed or compared is canonical (RFC 8785). A parser MUST reject duplicate members.
- A parser MUST reject trailing data. Each format has a maximum size, and a parser checks it first.
- Random values have at least 128 bits. Tokens and challenges have 256 bits.

## Profile `AC1`

A profile is a fixed set. A deployment runs one profile. There is no negotiation inside a profile.

| Use | Algorithms |
|---|---|
| Passkey signatures | ES256, Ed25519, RS256 (COSE -7, -8, -257) |
| DPoP of sessions and connected apps | ES256, Ed25519 |
| Device keys: device requests, device assertions, DPoP of device tokens ([07](07-devices.md#keys)) | ES256, Ed25519, ML-DSA-44 |
| ID tokens of other providers, client assertions | ES256, Ed25519, RS256 |
| ID tokens of this provider | ES256, or RS256 if the application adds an RSA key |
| Hash of tokens at rest | SHA-256 over 256 bits of entropy |
| Recovery key verifier | Ed25519 and ML-DSA-65, both ([06](06-recovery.md#verifier)) |
| Derivation | HKDF-SHA256 |
| MAC | HMAC-SHA256 |
| Encryption of a provider's token ([20](20-provider-sign-in.md#revoking-the-permission)) | XChaCha20-Poly1305 |
| Encryption (`e2ee`) | XChaCha20-Poly1305; HPKE with X-Wing (ML-KEM-768 and X25519, `0x647a`) for new user devices, or DHKEM(X25519) for older ones, HKDF-SHA256, ChaCha20-Poly1305 |

The key fixes the algorithm. A verifier MUST NOT take the algorithm from a message: it compares the message's `alg`
with the key's and rejects a difference. `alg: none` and symmetric `alg` values are always rejected.

ECDSA: keys are uncompressed P-256 points on the curve. Ed25519: verification is strict, and small-order keys are
rejected. RSA: 2048 to 4096 bits, exponent 65537, PKCS #1 v1.5 with SHA-256. Only passkeys and other parties use RSA:
this profile never makes an RSA key for a user, a device or a session.

ML-DSA-44 (FIPS 204) is pure ML-DSA with an empty context: the signed message is the JWS signing input. The JOSE `alg`
is `ML-DSA-44`. Its JWK follows draft-ietf-cose-dilithium, which can still change: `kty` `AKP`, `alg` `ML-DSA-44`, and
`pub`, the base64url of the 1,312-byte public key (`pkEncode`). A JWK without `alg`, with another `alg`, with members of
another key type (`crv`, `x`, `y`, `n`, `e`) or with `priv` is rejected. Its thumbprint (RFC 7638) is over the required
members `alg`, `kty` and `pub`, in this order:

```
{"alg":"ML-DSA-44","kty":"AKP","pub":"<base64url>"}
```

A signature is 2,420 bytes. A client SHOULD sign hedged (with fresh randomness); a verifier cannot tell. ML-DSA-44 is
accepted for device keys only. A server MUST refuse it for passkeys (it has no COSE algorithm in this profile), for the
key of a session or a connected app (`invalid_dpop_proof`), for client keys and for ID tokens. The provider metadata
(`dpop_signing_alg_values_supported`) does not list it, because connected apps cannot use it.

## Labels

Every derivation, MAC and signature has a label `<namespace>/<purpose>`. The application sets the namespace once, for
example `example/v1`. Two purposes never share a label.

```
input(label, parts…) = label || for each part: u32_be(len) || part
```

## Server keys

The server holds one 32-byte master key. Six keys are derived from it with HKDF-SHA256, without salt, with the info
`<namespace>/<purpose>`:

| Purpose | Key for |
|---|---|
| `/ceremony` | The MAC of ceremony tokens ([02](02-flows.md)) |
| `/dpop-nonce` | The MAC of DPoP nonces ([04](04-sessions.md)) |
| `/link` | Signed links ([04](04-sessions.md#media-and-downloads)), and keyed hashes that must not be guessable: device user codes, the stand-in user and the decoy envelope of an unknown name in a recovery with the key |
| `/external-token` | The encryption of a token of another provider that waits to be revoked ([20](20-provider-sign-in.md#revoking-the-permission)) |
| `/password-pepper` | The Argon2 secret of password hashes ([22](22-passwords.md#the-hash)). Never stored |
| `/password-pepper-id` | The name of that pepper, which each hash keeps: the first 8 bytes, base64url ([22](22-passwords.md#the-hash)) |
| `/totp-secret` | The XChaCha20-Poly1305 key of TOTP secrets ([23](23-totp.md#the-secret)). Never stored |
| `/totp-secret-id` | The name of that key, which each TOTP row keeps: the first 8 bytes, base64url ([23](23-totp.md#the-secret)) |

Cookies and tokens are random and stored as hashes, so no key signs them. Provider signing keys are separate, have a
`kid`, and rotate with an overlap that is longer than the longest token.

## Errors

A refusal has a stable code. The text for a person is the application's. Two refusals that would let a caller learn if
an account exists MUST have the same code, the same shape and comparable work.

## Upper limits

| Value | Upper limit † |
|---|---|
| Ceremony | 5 minutes |
| First-party access token | 15 minutes |
| Browser session | 1 day idle, 7 days absolute. With [long passkey sessions](04-sessions.md#long-passkey-sessions): those of a session without a passkey |
| Native or CLI session, key-bound | 90 days idle |
| Session without a passkey ([19](19-email-links.md), [20](20-provider-sign-in.md)) | 30 days idle, 365 days absolute |
| Emailed sign-in link and its code | 10 minutes |
| Connected-app access token | 1 hour |
| Connected-app refresh token | 90 days idle, one use |
| Invite | 7 days |
| Device code | 15 minutes |
| API key of a person | 90 days |
| API key of a tenant or of an owner | 366 days |
| Older secrets of an API key after a rotation | 30 days |
| Fresh login | 15 minutes |

An application MAY set shorter values. It cannot set longer ones.

Sizes that a server and a client MUST accept: a device's encryption key of 1,216 bytes (`xwing`; 1,622 characters of
base64url) in a device request, and a device envelope with an `enc` of 1,120 bytes in an approval and a token answer
([12](12-e2ee.md#user-devices)). Each of these bodies grows by about 2.3 KB over `x25519`.

A `DPoP` header of up to 8,192 bytes, and a JWS of up to 16,384 bytes. A proof of an ML-DSA-44 device key is about
6 KB (5,879 bytes in the vector): the JWK (1,790 characters as canonical text) and the signature (3,227 characters).
An assertion of that key is about 3.5 KB, and its canonical JWK in `devices` and `device_requests` is 1,790
characters. A proof of ES256 or Ed25519 stays below 1 KB. Every proxy in front of the server MUST pass a request
header of 8 KB.
