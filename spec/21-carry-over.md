# 21 Carrying over an old login (optional)

An application that had another login before MAY carry over its sessions and its connected apps, so that its people do not
sign in and consent again. The library cannot check the old credentials: **the application does, and vouches for each one.**
There is no route for this. The application calls it from its own code, with its accounts already in the users table.

It is off by default, and never on with end-to-end encryption ([12](12-e2ee.md)). While it is off, the functions for
sessions, grants and clients answer `not_found` before they check anything else, and every session that was carried over is
refused. The setting MUST be on from the deploy that starts the move until the last old session is over. Every refusal below
changes nothing.

## Marks

- A **single-use mark** names one old session or one old refresh token. It never expires. So a later run that finds the same
  old row does nothing, also after the new session or grant ended, and also when it gives other ends.
- A **closed mark** names an account. These flows write it while the setting is on: disabling the account, a recovery,
  "log out everywhere", and a first passkey that ends the other logins ([19](19-email-links.md#the-first-passkey)). They
  end every login that the library knows, and the mark ends the old ones too: an account with it takes no old session and no
  old grant. Undoing a recovery or enabling the account again does not remove it. A flow and a carry-over at the same
  moment change the same account, so one commit fails.
- A **closed mark in a tenant** names an account and a tenant ([14](14-tenants.md)). Suspending or ending the membership
  writes it while the setting is on. In that tenant the account takes no old session and no old grant, also after a resume
  or a new membership. A flow and a carry-over at the same moment change the same membership, so one commit fails.
- An application that commits `end_everything` or `end_in_tenant` itself MUST commit the write of `carry::close` (with the
  root tenant or with that tenant) with it.

## A session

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
- One old session opens one session: the commit records its single-use mark. Two at once: one commit fails. Later, it is
  `unauthenticated`, also after a logout.
- With a key, the client proves it as at a login. With a cookie, the request MUST come from an allowed origin.
- The event is `login`, with the target `carried_over`.

| Refused | Code |
|---|---|
| The end is over | `unauthenticated` |
| The end is later than the longest life of a session without a passkey (365 days†), or the name is empty | `invalid_request` |
| The account is unknown, disabled, or was recovered ([06](06-recovery.md)); in a tenant, no active member | `forbidden` |
| The account has the closed mark | `unauthenticated` |

The application SHOULD delete the old session in the same commit. If the answer is lost, the person signs in again.

## A connected app

The application gives the SHA-256 hash of the refresh token and, if it still works, of the access token, each with its end.
It never gives a token. It also gives the account, the client, the scopes, the audience, and when the grant was made and
last used. The result is a grant as after a consent ([08](08-provider.md#connected-apps)): one use of each refresh token,
reuse ends the grant, and the person can list and end it.

- With the thumbprint of a `DPoP` key, the grant and its tokens are bound to that key, as after a consent with a proof.
  Without it, the grant is bound to the key that the app uses first.
- The single-use mark of the refresh token makes a second run skip the grant (`Before`), also after the person ended it. The
  application SHOULD delete or mark its old grant in the same commit.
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
| The account is unknown, disabled, was recovered or has the closed mark; in a tenant, no active member | `forbidden` |

## What the application keeps

The old rows need no deletion for safety: the marks refuse them. The application deletes them when the move is over.

API keys are not carried over: the person makes a new one ([13](13-api-keys.md)).
