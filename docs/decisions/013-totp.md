# 013 TOTP, as a second factor, opt-in

> **Summary:** why an application with passwords may ask for a TOTP code after the password, behind a crate feature and a setting, and the limits that it then has. Passkeys stay the recommendation. It amends 001.\
> **Key terms:** TOTP, step, second factor, second-step state, last step, import.\
> **Related:** [001](001-authentication-only.md) · [012](012-passwords.md) · [spec 23](../../spec/23-totp.md) · [recipe](../recipes/totp.md) · [Threats](../../THREATS.md#totp)

**Date:** 2026-12-23. **State:** in force. It replaces "TOTP" in the line "SMS codes, TOTP as login" of
[001](001-authentication-only.md) under "Refused", and the line "SMS codes and TOTP as login" under "Rules out" of
[012](012-passwords.md). TOTP as a login alone stays refused. SMS codes stay refused.

## Decided

- **TOTP is a second factor after a password, and only there.** A code never signs in alone. It is never asked after a
  passkey, because a passkey is stronger already. It is not asked after an email link or a provider sign-in in this
  release.
- **TOTP is a crate feature, off by default.** The feature `totp` of `auth-chad` turns on `password` and brings in the
  crate `auth-chad-totp` and `sha1`. The bundle `axum` does not turn it on.
- **The application turns TOTP on in its configuration too** (`Config::with_totp`). It works only while password
  sign-in is on. While it is off, its routes are not mounted, a password sign-in asks for no code, and nothing is
  written. `Auth::new` refuses the setting without the crate feature, so no account with TOTP signs in without its code.
- **One profile of RFC 6238:** HMAC-SHA1, a step of 30 seconds, 6 digits, T0 = 0. The server accepts the current step
  and one step either side. It refuses a step at or before the last accepted step of the account, so a code works once.
  The commit replaces the row at its version, so of two uses of one code at once, only one opens a session. The code is compared in
  constant time. The library writes the HOTP truncation, which is protocol logic; HMAC and SHA-1 come from RustCrypto.
- **The secret is 20 random bytes** (160 bits, the recommendation of RFC 4226), encrypted with XChaCha20-Poly1305 under a
  key from HKDF of the master key (label `totp-secret`), with a random nonce for each row and the user ID in the
  associated data. Each row names its key, so an older master key still decrypts, and the next accepted code encrypts it
  again under the current one. The server never answers the secret after the enrolment.
- **A right password does not open a session for an account with TOTP, and the password flow decides it.** While TOTP is
  on, the password step reads the TOTP row (for every identifier, so the work stays equal), and its finish gives no proof
  for an account with a confirmed TOTP: only a value that the second step of `auth-chad-totp` turns into a session. It
  answers a second-step state: sealed, of its own kind, for 5 minutes, bound to the key of the client, or for a page to
  a nonce in an `HttpOnly` cookie, and to the time of the TOTP's confirmation. The code with the state opens the session,
  with the method `password_totp`. A wrong password answers as before, with equal work.
- **Codes count before the check:** 5 an hour for the account and 30 an hour for the client address. A state takes up
  to 3 codes, then it is used up. When wrong codes use up a state, or fill the count of the account, the owner gets a
  notice mail: somebody knows the password, so change it. At most one such mail an hour for an account.
- **A confirmation with a password session gives a new session.** The caller just typed a code, so its password session
  ends and a `password_totp` session replaces it, as a first passkey replaces a session. A session also passed a second
  factor after a passkey use in it (a step-up).
- **A conflict is decided again.** The sign-in with a code decides again from fresh reads after a conflict, so a second
  use of one code gets `wrong_totp`, and unrelated writes at the same moment refuse nothing.
- **Enrolment needs a confirmation of `set_totp`**, and a right code confirms the secret. **Removal needs a confirmation
  of `remove_totp`.** Both end the other password sessions and send a notice mail.
- **A lost device has two paths:** an emailed proof of `remove_totp` after a sign-in by email link, or a full recovery
  ([spec 06](../../spec/06-recovery.md)), which deletes the password and its TOTP. A recovery key confirms no action: it
  only starts a recovery.
- **The password takes TOTP along.** A removal of the password, the first passkey that replaces it, a recovery and a
  deletion delete TOTP too.
- **The setting `required` forces nothing.** The library does not force an enrolment. A session without TOTP keeps the
  method `password`, and while `required` is on it is marked `totp_missing` (in `GET session` and in the session that
  the application sees). The application decides what it may do, for example with the extractor `SecondFactor`.
- **Secrets of another system can move in** (`import`), as base32 of the fixed profile, from 16 to 64 bytes. One commit
  for each account, and a second run changes nothing.

## Why

An application that moves from another system has people who use TOTP today. Without it, those people lose a factor at
the move, or the application writes its own TOTP next to the library. Such code often accepts a code twice, compares in
variable time, has no limit of tries, or stores the secret in clear text. A strict, opt-in path is safer than none.

TOTP adds little against phishing. A page that relays the password and the code in real time signs in. It stops a thief
who has only the password, for example from a breach of another site. A passkey stops both: it stays the recommendation.

## The choices and what each costs

| Choice | Reason | Cost |
|---|---|---|
| A crate feature and a setting | No dependency and no route for applications that do not want TOTP | Two switches |
| Only after a password | A code alone is a weaker password: 6 digits. After a passkey it adds nothing | People with email links or provider sign-in get no second factor in this release |
| SHA-1, 30 seconds, 6 digits, no other profile | Every authenticator app supports it. HMAC-SHA1 has no known weakness of use here (RFC 6238). One profile has no negotiation | No 8-digit codes or SHA-256, which few apps support |
| One step either side | Clocks of phones drift | A code works for up to 90 seconds |
| The last accepted step | A code that a person typed cannot be used again, also not in the same 90 seconds | A person who signs in twice within 30 seconds waits for the next code |
| An encrypted secret, with a key from the master key | A stolen database alone gives no secret | A lost master key loses every secret: those people remove TOTP with an emailed proof |
| XChaCha20-Poly1305 | A random 24-byte nonce for each row is safe without a counter. The crate is in the workspace already | None known |
| A second-step state of 5 minutes, bound to the client | Only the client that typed the right password sends its code. A page's state alone is no bearer token: it needs the cookie of the same browser | A person who waits longer types the password again |
| The decision in the password flow | No adapter, and no application that calls the flows, can open a password session for an account with TOTP by mistake | The password step reads the TOTP row while TOTP is on, also for unknown identifiers |
| 3 codes for each state | A typo does not need the password again. More codes for one state would make it a long-lived permit | After 3 wrong codes, the password again |
| Counts for the account, 5 an hour | Only a client that knows the password reaches the count, so nobody outside fills it. 5 codes an hour, each right for 3 of 1,000,000 values, bound the guesses | A thief with the password who guesses without a stop for a year has about 1 chance in 8 (43,800 tries). A person who mistypes 5 codes waits up to an hour |
| A notice mail when wrong codes use up a state or fill the count of the account, at most one an hour | The owner learns that the password is known, and changes it, which ends the guessing. A thief who sends only 2 codes for each state still fills the count of the account | A person who mistypes 5 codes in an hour gets the mail too |
| Removal with an emailed proof | The lost-device path, without recovery codes | Whoever controls the mailbox removes TOTP. A thief of the mailbox who also has the password gets in |
| `required` forces nothing, and marks the session | Forcing an enrolment in the library needs screens that only the application has. The mark `totp_missing` tells the application when to show them | The application must check the method on the routes that need TOTP. The mark costs one read of the TOTP row for each request of a password session while `required` is on |

## Rules out

- TOTP on by default, or in the bundle `axum`.
- TOTP as a login alone, or without a password.
- A second profile (SHA-256, 8 digits, another step) or negotiation of one.
- A secret in clear text in the database, or in an answer after the enrolment.
- SMS codes.

## Not now

| Not now | What can change it |
|---|---|
| Recovery codes | People who lose the device remove TOTP with an emailed proof of `remove_totp`, or recover the account. Recovery codes of another system do not move in |
| TOTP after an email link or a provider sign-in | A need, and an answer to what a second factor adds to a mailbox |
| A setting that forces an enrolment | Screens for it in the application, and a need |
