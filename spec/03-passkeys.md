# 03 Passkeys

WebAuthn Level 3, with the following policy.

## Both ceremonies

- User presence and user verification are required.
- The origin matches a configured origin exactly. `crossOrigin: true` and any `topOrigin` are rejected.
- The RP ID hash matches the realm.
- Client data is valid UTF-8 JSON. Authenticator data has no trailing bytes. Extension data is one CBOR map.
- BS without BE is rejected. BE MUST NOT change after registration.

## Registration

- `residentKey: required`, `userVerification: required`, `attestation: none`.
- The public key has exactly the required COSE parameters.
- The client sends `excludeCredentials` for a user that has passkeys.
- A credential ID is unique in the realm, at most 1023 bytes. One that starts with `method:` is refused: sessions use
  these values for other methods ([19](19-email-links.md#the-session)).
- The WebAuthn user handle is the user ID. It is not personal data.

## Registration and the recovery key

A signup's first passkey comes with a recovery key while the policy requires one ([06](06-recovery.md#recovery-key)).
A passkey added later needs none.

## Login

- Discoverable credentials only. The login page asks for no identifier.
- The assertion carries the user handle, and it matches the credential's owner.
- The signature counter MUST increase if either side is non-zero. Otherwise the assertion is refused and an event
  (`passkey_counter`, with the credential ID) is written. The event commits with the ceremony's single-use mark, because
  the refused login commits nothing else; a replay of a used ceremony writes no second event.
- A login starts a new session. It never continues an old one.

## Managing

- Adding and removing a passkey needs a fresh login on the first-party level.
- A user keeps at least one passkey. Removing one ends the sessions that it started, except the session that removes it:
  that session proved the user with a fresh login a short time ago.
- A change queues a notice without a link (outbox kind `passkey_changed`, data `added` or `removed`) in the commit of the
  change, if the application has an address for the user.

## Client rule

A browser can refuse a second passkey prompt without a new user gesture. A client MUST NOT start two prompts from one
gesture.
