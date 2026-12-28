# 06 Recovery

Recovery gives **permission to create a passkey** for an existing user. It is not a login. An application chooses its
methods; policy can only remove some.

| Method | Strength |
|---|---|
| Another passkey | Not recovery: log in with it |
| Recovery key | Strong: 256 bits, shown once, stored as a verifier |
| Approval by tenant owners | Strong, if people check each other by another channel |
| Email | Weak. MUST NOT be enabled together with `e2ee` |

## All methods

- All sessions and tokens of the user end in the same commit that adds the new passkey.
- The same commit deletes the password ([22](22-passwords.md)) and its TOTP ([23](23-totp.md)), where they exist.
- Where the application turned on machine proofs ([07](07-devices.md#approval-of-a-machine-without-a-passkey)), and the
  account had no passkey, the same commit revokes its machines and their tokens, each with the event `device_revoke`:
  whoever had the mailbox could approve one. This holds for every method of recovery. The machines of an account that had a
  passkey stay.
- The user gets a notice on every known channel.
- Other passkeys stay. For 72 hours† a recovered account cannot remove passkeys that are older than the recovery,
  change its recovery methods or its addresses. A person who lost the mailbox but has a passkey can therefore take the
  account back.
- A login with an older passkey in this time can undo the recovery. One commit removes what was added since the
  recovery: passkeys and their sessions, devices and their tokens, external identities and a recovery key. It also
  removes every connected-app grant, authorization code and API key. Anything of these that
  is added at the same moment MUST NOT survive: the addition and the undo change the version of the user, and an
  addition needs a session that still exists. What the caller did to application data, or to other accounts, belongs
  to the application: the audit log shows it.

## Email

1. A request gives the same answer, after the same time, for known and unknown addresses. With email identity
   ([17](17-email-identity.md)), the mail goes to the address that the account has, not to the spelling of the request.
   A message that cannot be sent is tried five times and then removed: it has a secret.
2. The account waits 24 hours†. Notices go out at the start. Any logged-in session can cancel.
3. After the wait, a single-use link allows one passkey registration.

A tenant with stricter rules can require a longer wait or an owner's approval in addition.

## Recovery key

A user signs a server challenge with a key from the recovery key, or opens an envelope with it (`e2ee`). The server
never sees the recovery key. It can be replaced after a fresh login.

### Verifier

The verifier is a composite of two public keys, derived from the 32-byte recovery key `k` with HKDF-SHA256 without
salt:

| Part | Derivation | Size |
|---|---|---|
| Ed25519 | Private key = HKDF(`k`, info `<namespace>/recovery-key`) | 32 bytes |
| ML-DSA-65 (FIPS 204) | Seed `xi` of `ML-DSA.KeyGen_internal` = HKDF(`k`, info `<namespace>/recovery-key-mldsa`) | 1,952 bytes (`pkEncode`) |

This is authchad's own composite until the JOSE and COSE composite drafts are final: two public keys and two
signatures over the same message, each checked by its own algorithm. A proof is valid only if both signatures verify.
ML-DSA is the pure form (no pre-hash) with an empty context: the message carries the label. The signer MAY sign
hedged or deterministic; a client signs hedged.

| Message | Use |
|---|---|
| `input("<namespace>/recovery-proof", challenge, user ID)` | A recovery with the key |
| `input("<namespace>/recovery-upgrade", challenge, user ID)` | A signed-in client adds the ML-DSA-65 key |

On the wire, binary values are base64url. A verifier is `verifier` (or `recovery_verifier` in a signup) and
`verifier_mldsa` (`recovery_verifier_mldsa`). A proof is `signature` (Ed25519), `verifier_mldsa` and `signature_mldsa`.
A verifier or proof that has one of the two ML-DSA fields without the other is refused with `invalid_request`.

### Verifiers of Ed25519 only

Clients of earlier versions send the Ed25519 part only. A server stores what the client sends. Until the configured
end date (`Config::ed25519_verifier_until`, none by default):

- A new verifier of Ed25519 only is accepted, unless the stored verifier is composite: a verifier never goes back to
  Ed25519 only. After the end date it is refused with `invalid_request`.
- A recovery with a stored verifier of Ed25519 only needs the Ed25519 signature. If the proof also has the ML-DSA
  part, and its signature verifies with the ML-DSA key of the proof, the stored verifier becomes the composite in the
  commit of the recovery. After the end date, such a recovery is refused with `forbidden`.
- A signed-in client with a fresh login can make the verifier composite: the person types the recovery key once, the
  server gives a challenge (`POST recovery/key/upgrade/start`), and the client sends the composite proof over the
  upgrade message (`POST recovery/key/upgrade/finish`). The upgrade works after the end date too: it is the way off
  Ed25519 only.

The protection of both routes that change a verifier, `PUT recovery/key` and the upgrade, is the fresh login: a passkey
assertion. The Ed25519 signature on the upgrade route shows that the person typed the same recovery key, so the upgrade
keeps the key that the person already stored.

A stored composite verifier needs both signatures. The recovery status says `key_composite`. An undo of a recovery
([All methods](#all-methods)) removes an ML-DSA-65 key that was added since the recovery, also one that the upgrade
route added during the hold: the verifier is then Ed25519 only again, and the owner upgrades it again.

The policy `recovery_key_required` is on by default. Then a signup is complete only with the verifier of a recovery key
in its commit, and a signup without one is refused with `recovery_key_required`. The client makes the key, sends only
the verifier (with `e2ee` also the identity key sealed with it, [12](12-e2ee.md)), and shows the key to the person
once. Without `e2ee`, the recovery key is a recovery method like the others; with `e2ee`, it is also the only way back to
the identity key. An application turns the policy off only where it has another way back.
