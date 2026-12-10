# 21 Carrying over an old login (optional)

An application that had another login before MAY carry over its sessions and its connected apps, so that its people do not
sign in and consent again. The library cannot check the old credentials: **the application does, and vouches for each one.**
There is no route for this. The application calls it from its own code, with its accounts already in the users table.

Every refusal below changes nothing.

## A session

It is off by default, and never on with end-to-end encryption ([12](12-e2ee.md)). While it is off, every session that was
carried over is refused.

The application checks the old session in a request of its client. Then it gives the account, a name of the old session that
no other one has (for example its hash), and the end of the old session.

- The method is `carried_over`. The credential column has the end, as 8 bytes, big-endian (seconds). With another length the session
  is refused.
- It has the limits of a session without a passkey ([19](19-email-links.md#the-session)), and it never lives longer than that
  end. A renewal, and a session in a tenant that it opens, do not move the end.
- There is no time of a proof, so it is never a fresh login. A policy that a session by email link does not satisfy is not
  satisfied here.
- For an account with a passkey it is `passkey_required`, unless a method without a passkey is on and "with passkey" is on
  for each such method. A session that was carried over before ends at its next renewal under the same rule.
- One old session opens one session. The commit records a single-use mark of its name for the longest life of such a
  session. Two at once: one commit fails. Later, it is `unauthenticated`, also after a logout.
- With a key, the client proves it as at a login. With a cookie, the request MUST come from an allowed origin.
- The event is `login`, with the target `carried_over`.

| Refused | Code |
|---|---|
| The end is over | `unauthenticated` |
| The end is later than the longest life of a session without a passkey (365 days†), or the name is empty | `invalid_request` |
| The account is unknown, disabled, or was recovered ([06](06-recovery.md)) | `forbidden` |

The application MUST end the old session in the same commit. If the answer is lost, the person signs in again.

## A connected app

The application gives the SHA-256 hash of the refresh token and, if it still works, of the access token, each with its end.
It never gives a token. It also gives the account, the client, the scopes, the audience, and when the grant was made and
last used. The result is a grant as after a consent ([08](08-provider.md#connected-apps)): one use of each refresh token,
reuse ends the grant, and the person can list and end it. It is not bound to a key.

- The single-use mark of the refresh token lives as long as a refresh token can. A grant that was carried over before
  is skipped, so the application can run the import again. A grant that the person ended does not come back.
- A client that an app registered keeps its ID: the application gives the ID and the metadata of the registration. The ID
  is printable ASCII, at most 255 characters, without `://`. The client is public afterwards. A client that the server knows
  does not change.
- Where the first passkey ends the connected apps of an account ([19](19-email-links.md#the-first-passkey)), an account that
  has a passkey is `passkey_required`.
- The event is `grant_carry_over`, with the client as the target.

| Refused | Code |
|---|---|
| The client is unknown, expired or a first-party client | `invalid_client` |
| A scope that connected apps cannot get, or none | `invalid_scope` |
| An audience that the configuration does not have | `invalid_target` |
| An end that is over, or later than a new token would have; a time of the grant in the future | `invalid_request` |
| The account is unknown, disabled or was recovered; in a tenant, no active member | `forbidden` |

## What the application keeps

Until the last old row is gone, the functions that end logins here do not know it. "Log out everywhere", a recovery and the
first passkey MUST also delete the old sessions and grants of the person. A disabled or recovered account is refused here in any case.

API keys are not carried over: the person makes a new one ([13](13-api-keys.md)).
