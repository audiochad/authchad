# 23 TOTP after a password (optional)

An application with [passwords](22-passwords.md) MAY ask for a time-based one-time code (TOTP, RFC 6238) after a right
password. It is a second factor, never a login alone: it is not asked after a passkey, which is stronger already, nor
after an email link ([19](19-email-links.md)) or a provider sign-in ([20](20-provider-sign-in.md)). It adds little
against phishing: a page that relays the password and the code at once signs in. Passkeys stay the recommendation
([decision 013](../docs/decisions/013-totp.md)).

An implementation puts it behind a build option that is off by default and turns on passwords, and behind a setting that
is off by default. The setting works only while password sign-in is on. While it is off, its routes answer `not_found`,
a password sign-in asks for no code, and nothing is written. An adapter whose setting is fixed when it builds its routes
leaves them out. A server with the setting on and without the build option MUST NOT start: its accounts with TOTP would
sign in with the password alone.

| Setting | Default | Meaning |
|---|---|---|
| Required | off | The application asks each account with a password to add TOTP. It forces nothing: a sign-in without TOTP still works, its session has the method `password`, and it is marked [`totp_missing`](#the-session). The application decides what that session may do |

Every count of this spec needs the client address of the request, as in [22](22-passwords.md). Without one the routes
answer `backend`.

## The profile

| Part | Value |
|---|---|
| Algorithm | HOTP (RFC 4226) with HMAC-SHA1 and the dynamic truncation |
| Step | 30 seconds, T0 = 0: the step of a time is its Unix seconds divided by 30, rounded down |
| Digits | 6, the truncated value modulo 10^6, with leading zeros |
| Window | The step of now, and one step either side |
| Secret | 20 random bytes at an enrolment; 16 to 64 bytes at an import |

There is no other profile and no negotiation. A code is 6 ASCII digits; spaces in the text are ignored. Any other text
is a wrong code. The server computes the code of each step of the window and compares each with the text in constant
time. A step at or before the **last step** of the account (the step of its last accepted code) is wrong, so a code
works once. The vectors of RFC 6238 Appendix B (SHA-1) and RFC 4226 Appendix D check an implementation.

## The secret

| Part | Value |
|---|---|
| Cipher | XChaCha20-Poly1305 |
| Key | 32 bytes, HKDF of the master key with the label `<namespace>/totp-secret` ([00](00-conventions.md#server-keys)) |
| Nonce | 24 random bytes for each encryption |
| Associated data | The labels `<namespace>` and `/totp-secret`, and the user ID, as `labelled` encodes them ([00](00-conventions.md)) |
| Stored | The ciphertext with its 16-byte tag, the nonce, and the name of the key: the first 8 bytes of `<namespace>/totp-secret-id`, base64url |

- The key is never stored. A row with the name of an older master key's key decrypts if the server has that key as a
  previous one. The commit of its next accepted code encrypts it again under the current key, with a new nonce.
- A row of an unknown key, or one that does not decrypt, is `backend`: the server lacks a previous master key.
- The server MUST NOT log or send the secret, other than in the answer of the enrolment.

## Signing in

1. The client signs in with the password as in [22](22-passwords.md#signing-in). While the setting is on, the password
   step also reads the TOTP row of the account, and of the user ID of nobody for an unknown identifier. So the reads,
   the writes, the counts and the hash up to the answer stay the same for every identifier, also for an account with
   TOTP. A wrong password is `wrong_credentials`.
2. The password step decides, not the adapter: for a right password of an account whose TOTP is confirmed, it gives no
   proof that opens a session, only what the second step needs. The commit has the writes of the password step (its
   counts, the rehash, a device token) and the event `password_right`. The answer is `200` with
   `{"totp_required": true, "state", "expires_in"}`, and the device token as after a session.
3. The state is sealed ([00](00-conventions.md)), of its own kind `totp_sign_in`, for 5† minutes. It holds the user ID,
   the time of the last change of the password, the time of the confirmation of the TOTP, and the binding of the
   client. For a client with a key, the binding is the thumbprint of the key. For a page, it is the SHA-256 of a nonce of
   32 random bytes (base64url), which the answer sets as a cookie: `__Secure-totp-state` over TLS, else `totp-state`,
   `HttpOnly`, `SameSite=Strict`, for the path of the routes, for 5† minutes. So a state alone is no bearer token: it
   works only for the same key or in the same browser.
4. The client sends the state and the code, and a page its cookie. A state that is not of this server, expired, of
   another binding, or used is `ceremony_invalid`. So is a state of a page without its cookie or with another nonce. So
   is one whose account is disabled, changed its password, lost its TOTP since, or has another TOTP (a removal and a new
   enrolment in the 5 minutes).
5. Each code takes a place in three counts before the check: 3† for the state, 5† an hour for the account, and 30† an
   hour for the client address. A full count of the state is `ceremony_invalid`: sign in with the password again. A full
   count of the account or of the address is `rate_limited`. Only a client that knows the password reaches the count of
   the account, so nobody outside fills it.
6. A wrong code commits the places and answers `wrong_totp`. The state works for the next code. The last code of a
   state (its 3rd†) that is wrong also queues the notice `totp_failed` to the account, in the same commit: somebody
   knows the password. So does a wrong code that takes the last place in the count of the account, so that a client
   that sends 2 codes for each state still warns. The notice takes a place in a count of 1† an hour for the account, so
   wrong codes cannot flood the mailbox; with that place taken, the commit has no notice.
7. A right code opens the session in the same commit, with the method `password_totp`. The commit marks the state used,
   changes the version of the account, requires the password row at its version, and replaces the TOTP row at its version
   with the new last step. The event is `login`, with the target `password_totp`. A page's state cookie is cleared.
8. A commit that conflicts is decided again from fresh reads. So of two uses of one code at once, one opens the
   session, and the other sees the new last step and is `wrong_totp` (or `ceremony_invalid` for the same state, now
   used). A write at the same moment that has nothing to do with the code gives no refusal.

The second step exists only after a right password. It shows only what the right password proves already: that the
account exists and has TOTP.

## The session

The method is `password_totp`. The credential column is empty. The session has the limits and the rules of the method
`password` ([22](22-passwords.md#the-session)), and is never a fresh login. `GET session` shows the method.

A session **passed a second factor** when a passkey opened it, when a password with a code opened it (`password_totp`),
or when a passkey was used in it since (a step-up: `proved_at` is set). An application that needs a second factor for a
route accepts these sessions, and refuses others with `second_factor_required` (`403`).

While the setting "required" is on, a session with the method `password` of an account
without a confirmed TOTP is marked `totp_missing`: `GET session` has `"totp_missing": true`, and the session that the
application sees says so too. The field is absent for every other session. The mark is a hint for the application, for
example to show the enrolment; it grants and refuses nothing. A device token of [22](22-passwords.md#device-tokens) works for the
password step as before.

## Enrolling, confirming and removing

| Action | Needs | Effect |
|---|---|---|
| Start (`set_totp`) | A passkey use in the last 15 minutes, or a proof of `set_totp`: emailed, at a provider, or a password proof. An account with a passkey needs the passkey use | A new pending secret, encrypted at once. The answer has it once, as base32 and as a URI. A pending secret is replaced; a confirmed one must be removed first (`invalid_request`). The account needs a password (else `not_found`) |
| Confirm | A session in person, and a right code of the pending secret | The code counts as at sign-in (5† an hour for the account, 30† for the address). A wrong code is `wrong_totp`. A right one confirms the secret, and its step becomes the last step. The other sessions with the method `password` or `password_totp` end. When the caller's own session has the method `password`, it ends too, and the same commit opens a new session with the method `password_totp` and the same binding: the answer is that session, as after a sign-in, as a first passkey replaces a session ([19](19-email-links.md#the-first-passkey)). For other sessions the answer is `204`. The event `totp_add`, and the notice `totp_changed` with `added` |
| Remove (`remove_totp`) | The same as start, with the action `remove_totp` | The row is deleted, pending or confirmed (else `not_found`). The other password sessions end. The event `totp_remove`, and the notice with `removed` if it was confirmed |

- Start, confirm and remove change the version of the account.
- The URI is `otpauth://totp/<issuer>:<account>?secret=<base32>&issuer=<issuer>&algorithm=SHA1&digits=6&period=30`.
  The issuer is the name of the service, and the account is its identifier. Both are percent-encoded: every byte other
  than `A`–`Z`, `a`–`z`, `0`–`9`, `-`, `.`, `_` and `~`. The base32 is RFC 4648 without padding.
- A pending secret asks for no code at sign-in.
- **A lost device.** There are two paths, and no recovery codes. The person signs in with an email link and removes TOTP
  with an emailed proof of `remove_totp`. Or the person recovers the account ([06](06-recovery.md)), which deletes the
  password and its TOTP. A recovery key is no proof of `remove_totp`: it only starts a recovery.
- The password takes TOTP along: a removal of the password, the first passkey that replaces it
  ([22](22-passwords.md#adding-changing-and-removing)), a recovery and a deletion ([18](18-account.md)) delete the TOTP
  row in the same commit.

## Imported secrets

A server MAY import TOTP secrets of another system, so that its people keep their app. There is no route: it is server
code.

- An import is a base32 secret of 16 to 64 bytes, of the fixed profile, and optionally the last step that the old
  system accepted. The base32 is strict RFC 4648: only `A`–`Z` and `2`–`7`, in any case, with spaces ignored. Padding
  is optional; if present, it is only at the end and of the right amount. The length without padding modulo 8 is 0, 2, 4,
  5 or 7, and the unused bits of the last character are zero. Anything else is `invalid_request`, also a last step later than the
  next one of the server: such a step would refuse every code.
- The account needs a password, else `not_found`. One commit for each account. The row is confirmed and encrypted at
  once. The account with the same secret confirmed gets nothing, so a second run changes nothing. Another secret replaces
  the old one.

## Mail

| Kind | Data |
|---|---|
| `totp_changed` | `added` or `removed`. No link, no secret |
| `totp_failed` | None. "Your password was entered, then wrong codes. If this was not you, change your password." Also after the person's own typos, so the text does not say that someone else did it. No link. At most one an hour for an account |

## Storage

The optional table feature `totp` ([10](10-storage.md)) has the table `totp`: the user ID as key, the ciphertext with
its tag, the nonce, the name of the key, the last step (none until a code is accepted), the time of the confirmation
(none while pending), the time of the enrolment, and the version. A server with the setting on MUST NOT start without
the table.
