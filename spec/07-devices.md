# 07 Devices

CLIs and machines of the application use RFC 8628, with a key from the first request. The connected apps of others have a
flow without a key, as an option ([08](08-provider.md#apps-without-a-browser)). The metadata (RFC 8414) names the endpoint
only for them: the application's own devices know its path.

## Keys

A device key is ES256, Ed25519 or ML-DSA-44 ([00](00-conventions.md#profile-ac1)). It signs the device request (its
`DPoP` proof), the assertions of its token requests and the `DPoP` proofs of its tokens. The key fixes the algorithm.
ML-DSA-44 is accepted for device keys only: a passkey login, a session and a connected app refuse it. A client makes
Ed25519 by default and ML-DSA-44 when the application asks for it.

## Request

The device makes its keys and sends the public key, a name and a requested scope with a DPoP proof. With end-to-end
encryption ([12](12-e2ee.md#user-devices)) a device that needs the identity key also sends a public encryption key and
its suite: `xwing` (1,216 bytes) for a new device, or `x25519` (32 bytes). A request with one when the mode is off is
refused. The answer has a device code, a user code and the verification address. The **fingerprint** of the device keys
is shown on the device: 80 bits of the SHA-256 of the canonical JWK, followed by the encryption key if the device sent
one.

A device **name** is stored without the spaces around it. It is not blank, has at most 64 characters, and has no
control characters (Unicode category Cc), format characters (Cf: bidirectional controls, zero-width characters, the
byte order mark, tags) or line and paragraph separators (Zl, Zp), so that it shows on the approval page as it is.
Another name is `invalid_request`. The rules apply to the name of a new request and of a rename; a stored name from
before them stays.

An approved user device can ask to be approved again with a new encryption key, for example to move to `xwing`: its
request names its device ID and has a DPoP proof of its device key ([12](12-e2ee.md#user-devices)). It moves the key
only: a scope other than the device's is refused (`invalid_scope`), and the device's stored name and data stay.

## Approval

- On the first-party level, with a fresh login. For a machine only, the application can also accept what a person without a
  passkey has ([below](#approval-of-a-machine-without-a-passkey)).
- The page shows the fingerprint, the name, the requested scope, the time, and the country or network of the request if
  the application knows it. The user confirms that the fingerprint is the same on the device.
- A user code alone opens nothing: 8 characters from an unambiguous alphabet, rate-limited, single use, at most 15
  minutes.
- Denying is one click, and ends the request.
- The application decides which scopes a device may ask for, who may see, approve and deny a request, and the kind of
  the approved device. It can add its own writes to the commits of an approval and a revocation.
- With end-to-end encryption, the approval of a user device that sent an encryption key carries the identity key
  sealed to it with the key's suite, and stores it in the approval's commit. A machine never gets one.
- An approval again is shown as one. Only the device's own user approves it, as a user device. It replaces the device's
  envelope and keeps its ID, tokens, name, scope and data.
- An approval again is recorded as `device_approve_again`, and a first approval with a fresh login as `device_approve`. A
  first approval of a machine without one has an event of its own ([below](#approval-of-a-machine-without-a-passkey)). An
  approval again is not a new device: an application that sends a new-device notice does not send it for an approval again. The
  approval gives the identity key to a new encryption key, so a notice for it names the device and says that it got
  a new key. authchad sends no device notice itself.

### Approval of a machine without a passkey

Optional, and off unless the application turns on **machine proofs**. Without them, only a fresh login approves, and the
answers have none of the fields below.

- With them, an approval as a machine accepts what a consent with write scopes accepts: a proof by a method with
  `approve_access`, or a recent sign-in by one ([04](04-sessions.md#approval-without-a-passkey)). The second factor counts as it
  does there. An account that has a passkey uses it.
- A user device acts as the person, so its approval MUST have a fresh login on every path, and so MUST an approval again.
- The proof names the user code and the fingerprint of the program's key. It approves no other request, no other key, no
  consent and no other action, and works once.
- The application decides the kind at the approval, on the server. If it is not a machine, the answer is `step_up_required`,
  whatever the proof says: a proof never makes a user device. Before the mail of an emailed proof, the server asks the
  application too, and sends nothing if it is not a machine. For a password proof or a new login at a provider it does not:
  the server sees only the name of the action then.
- The mail of an emailed proof names the program as it calls itself, its scope, the user code and the fingerprint
  ([19](19-email-links.md#emailed-proof)). It says that a person who did not start this ignores the mail. The scope has at
  most 200† characters, all of them of an OAuth scope or spaces, or there is no mail (`invalid_request`). The name and the
  scope are untrusted: the ready text escapes quotes and breaks up addresses, so that a mail program makes no link of them.
- The data of the request is not in the ready text. It MUST NOT give a machine more than its scope says, unless the mail and
  the page of the application show it.
- The event says how a machine was approved: `device_approve` with a fresh login, `device_approve_proof` with a proof, and
  `device_approve_sign_in` with a recent sign-in.
- The page of the request answers `kind`, what an approval as the page asks for it makes (none if the application refuses
  it), and `needs_fresh`, whether that needs a fresh login or a proof now. The page shows the person what the machine may do,
  from its scope and data.
- The approval changes the version of the user, so of it and a first passkey, or an end of all sessions, at the same moment
  one fails. A first passkey that ends what the mailbox opened ([19](19-email-links.md#the-first-passkey)) revokes the
  machines of the account in the same commit, each with the event `device_revoke`. So does a recovery of an account without a
  passkey ([06](06-recovery.md#all-methods)). The application can add its own writes to that commit, or refuse it.

## Tokens

- A device gets access tokens by signing an assertion (RFC 7523) with its key. There is no refresh token and no shared
  secret.
- The device key is the only credential. Revoking it ends its tokens and deletes its envelope of the identity key in
  the same commit.
- The token answer of a user device names the user, and with end-to-end encryption has the device's envelope.

## Names

- A device's name comes from its request. The account renames its own device (`PATCH /devices/{id}` with `{"name"}`)
  on the first-party level, without a fresh login, as for a revocation. A device that the account did not approve, a
  revoked device and a device of another tenant are `not_found`.
- A new name has the rules of a request ([Request](#request)): stored without the spaces around it, not blank, at
  most 64 characters, no control, format or separator characters. Another name is `invalid_request`.
- A rename changes the name only: the key, tokens, scope, data and envelope stay. A rename is recorded as
  `device_rename`.
- An approval again copies the device's name into its request when the device asks. A rename while that request waits
  does not change the request: the approval page shows the name from before the rename. The approval keeps the
  device's name at the time it reads the device, so after the approval the device has the name of the latest rename
  that committed before it; a rename that commits between the approval's read and its commit makes one of the two
  commits fail on the device's version.
- The application can refuse a rename and add its own writes to its commit.

## Kinds

| Kind | Acts as | Ends |
|---|---|---|
| User device | The user, first-party | With the user or when revoked |
| Machine | Itself, with a scope from the application | When revoked; survives the user that approved it, if the application says so |

A machine never satisfies `Fresh`.
