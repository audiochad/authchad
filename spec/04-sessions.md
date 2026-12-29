# 04 Sessions

## Key-bound sessions

For JavaScript clients, native apps and CLIs. The client makes a key pair for the session and proves it with DPoP
(RFC 9449).

- When the policy requires key-bound sessions, a login without a proof is refused with `invalid_dpop_proof`.
- The server requires a nonce in each proof, and accepts each `jti` once in the proof's window, in all its processes
  ([10](10-storage.md#shared-state)).
- `htm`, `htu`, `iat`, `nonce` and, with a token, `ath` are checked. The key's thumbprint (RFC 7638) is in the token
  record.
- The access token is opaque: 256 random bits. The server stores its hash.
- A renewal needs a token of the session and a proof with the session's key. It gives a new token and does not extend the
  absolute limit. The token MAY be expired: an expired token only renews, until its session ends. Every other request
  refuses it.
- A renewal does not end the token that asked, so a client that did not get the answer asks again with the same one. It
  deletes the other expired tokens of the session, and keeps at most 50† others that still work.
- Two renewals of one session at the same moment: one can be `conflict`, and that client reads the shared token again
  and asks again, once. Parts of an application that share the key MUST share the last token too, and read it again
  before a renewal and before they delete it. A client renews one token at a time: a request that needs a renewal while
  one runs waits for it.
- A shared token that differs from the client's own: a newer token of the same account replaces the client's own, with
  its key, and the client does not renew or delete it. A token of another account, or of an account that the store does
  not name, ends the session in that client only, with `unauthenticated`: the client keeps no token, switches to no
  other account, and leaves the shared token as it is. A client that ends its session deletes the shared token only
  if it is a token of the same session.
- A client saves a renewed token in one step with a read of the shared token, and only if the shared token is of the
  same session or did not change since the client read it. Else the client treats the shared token as above. It
  deletes the shared token in one step with a read too, and only if it did not change since its check.
- A logout ends the client's own session at the server with the token that the client holds, after a renewal of that
  token without the shared token if the token ends soon. It then deletes the shared token as above.
- Platform hardware keys SHOULD be used where they exist. That is why the profile has ES256.
- The session key is ES256 or Ed25519. A login with a proof of a device-only key (ML-DSA-44,
  [00](00-conventions.md#profile-ac1)) is refused with `invalid_dpop_proof`, and a token of a session never accepts one.

## Cookie sessions

For page loads, where a browser cannot send a proof. A script on a page of the server's own origin MAY use the cookie
session too. A script on another origin uses a key-bound session.

- Name `__Host-…`, with `Secure`, `HttpOnly`, `Path=/`, `SameSite=Strict`. An application that needs to arrive
  logged in from a link MAY use `Lax`.
- The value is 256 random bits, stored as a hash. It changes at login, at step-up, at the first passkey of an
  account ([19](19-email-links.md#the-first-passkey)) and when the tenant changes.
- A request that can change state MUST have an allowed `Origin`, and `Sec-Fetch-Site: same-origin` if the header is
  present. `GET` changes nothing. The callback of a provider that answers with a form post is the one exception, without
  a session ([20](20-provider-sign-in.md#the-login-in-a-browser)).
- A cookie session reaches sensitive handlers only with a fresh login.

## Long passkey sessions

A web session (key-bound in a browser, or with a cookie) that a passkey opened has shorter limits than one without a passkey
([00](00-conventions.md#upper-limits)). An application MAY give it the limits of a session without a passkey. This is off by
default, and allowed only if all of this is true:

- [Email links](19-email-links.md), [sign-in with another provider](20-provider-sign-in.md) or
  [passwords](22-passwords.md) is on, and the setting "with passkey" is on for each of these methods. Then they open an account with a passkey too.
- The policy needs no passkeys that do not sync, no login at another provider, and has no longest age of the passkey use.

The configuration is refused otherwise. While a later change breaks a condition, the shorter limits apply, also to sessions
that are open. Fresh logins, native sessions and views do not change.

## Fresh login

A session that was opened without a passkey ([19](19-email-links.md), [20](20-provider-sign-in.md),
[22](22-passwords.md), [23](23-totp.md)) has no passkey use, so it is not fresh. A TOTP code is a second factor, not
a fresh login.

A fresh login is a new passkey assertion, bound to the session and to the action's name. It satisfies `Fresh<n>` for at
most `n` seconds. Sensitive actions include: credentials, recovery, sessions of others, account deletion, approving a
device, and consent to a connected app with write scopes. A person without a passkey can confirm the actions that the
application names for it with an [emailed proof](19-email-links.md#emailed-proof), a
[new login at a provider](20-provider-sign-in.md#a-new-login-as-a-proof) or a
[password proof](22-passwords.md#password-proof), which are weaker.

### Approval without a passkey

A new API key, a rotation or renewal of one ([13](13-api-keys.md)), and a consent with write scopes ([08](08-provider.md)) accept such a proof only if the
application turned on `approve_access` for its method, and only for an action that names the details:

- The name is `<kind>_` and the first 32 hexadecimal digits of SHA-256 of `<kind>` and each detail, each after a line feed.
- An API key: the kind `api_key`, and the name without ASCII whitespace at both ends, the scope list, and the lifetime in
  seconds as a decimal number.
- An API key of a tenant ([13](13-api-keys.md#keys-of-a-tenant)): the kind `tenant_key`, and the ID of the tenant in
  base64url, then the details of an API key.
- An API key of an owner ([13](13-api-keys.md#keys-of-an-owner)): the kind `owner_key`, and the ID of the owner, the label,
  then the details of an API key.
- A rotation of an API key of any kind ([13](13-api-keys.md#rotation)): the kind `rotate_key`, and the ID of the key in
  base64url, and the overlap in seconds as a decimal number.
- A renewal of an API key of any kind ([13](13-api-keys.md#renewal)): the kind `renew_key`, and the ID of the key in
  base64url, and the new lifetime from now in seconds as a decimal number.
- A consent: the kind `connect_app`, and the request ID or the user code in its canonical form, and the scope list of the
  granted scopes.
- A program that waits for its approval as a machine ([07](07-devices.md#approval-of-a-machine-without-a-passkey)), only where the
  application turned on machine proofs too: the kind `approve_machine`, and the user code in its canonical form, and the
  fingerprint of the program's key as the page shows it.
- ASCII whitespace is space, tab, line feed, form feed and carriage return. Other whitespace, such as U+00A0 or U+FEFF, is a
  character like any other.
- The scope list: the scopes sorted by their UTF-8 bytes (not by UTF-16 code units), without repeats, with one space between
  them.
- The canonical form of a user code: without `-` and ASCII whitespace, `a`–`z` as `A`–`Z`. A text that is then not 8
  characters of the code alphabet is no code. The device page reads typed codes with the same rule, so every spelling of
  one code gives one action.
- The vectors in `rust/client/tests/vectors/client.json` (`actions`) check a client against these rules.
- A proof of other details is `step_up_required`. So is a proof of an account that has a passkey by then: the first passkey
  changes the version of the user, which the approval touches.
- The mail of an emailed proof has the details: the key, or the app and the scopes, or the program
  ([19](19-email-links.md#emailed-proof)). The person sees there that the code is for what they started.

A **recent sign-in** approves the same actions without a proof: the person proved the mailbox or the provider account a
moment ago, and a second code for it adds nothing. It counts only if all of these hold, otherwise the action needs a
proof:

- The session was opened by an email link, a login at another provider or a password, and the application turned on
  `approve_access` for that method. A session of an old login (carried over) or of a viewer never counts.
- The sign-in is at most 5 minutes old, and not older than the limit of a fresh login. A renewal keeps the time of the
  sign-in. A session in a tenant counts from the sign-in of its root session.
- The account has no passkey, as for a proof.
- The consent page answers `needs_fresh: false` for write scopes while the sign-in counts, and so does the approval page for
  a machine, where the application turned on machine proofs. A page that sends its choice
  after the window gets `step_up_required`, and asks for a proof then.

## Media and downloads

Some players and download managers send neither a proof nor a safe cookie. The application can create a **signed
link**: one path, one method, one subject, at most 10 minutes†, MAC with a purpose label. It gives no session.

## Ending

Logout ends one session, and the sessions in tenants that it is the root session of ([14](14-tenants.md)). "Log out everywhere" ends all sessions, tokens, connected-app grants and API keys of the user, and can
keep device keys. Both are commits: after them, no token works. "Log out everywhere" also changes the version of the user, and so
do a consent and a new API key. Of two at the same moment one commit fails, so nothing that a session gave survives.

## Refused

Tokens in URLs, tokens in `localStorage` without encryption, sessions without an absolute limit, and "remember me" that
skips the passkey. An application that opts in to email links or to sign-in with another provider has sessions
without a passkey, with their own limits, and MAY use these for web sessions with a passkey ([19](19-email-links.md#the-session), [20](20-provider-sign-in.md#the-session)). An application that carries over
the sessions of an old login has such sessions too ([21](21-carry-over.md#a-session)).

## View as another user

A person can see the application as another user, for example for support. The application decides who may.

- It needs a fresh login, and is a session of the user with the person (`actor`) and the person's session (`parent`).
- It is valid only with the parent session, for one hour†, and not longer than the parent. It opens no other view.
- It is not a proof of the user: there is no time of a proof, so nothing that needs a fresh login accepts it. Functions that
  change an account, a session or a credential, or make a link or a grant, refuse it.
- A read-only view allows safe methods only.
- With cookies, it has its own cookie beside the person's cookie. If it is there and not valid, the request is refused, and
  not treated as the person's own.
- Both users have an event that names the other. The user sees it in the list of sessions, and can end it.
