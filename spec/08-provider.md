# 08 Provider

An OAuth 2.1 authorization server with two fixed levels ([decision 001](../docs/decisions/001-authentication-only.md)).

## Both levels

- Authorization code with PKCE `S256` only. A code lives 60 seconds, works once, and reuse revokes what it gave.
- The end of a grant (reuse, a revocation by the app or by the person) wins over a refresh at the same moment. It does not depend
  on the version of the grant, and the tokens of that refresh end too.
- Redirect URIs match exactly. Loopback addresses (RFC 8252) may differ in port only.
- A bad request shows an error page and never redirects: anyone can register a client, so a redirect without the user's
  choice would make the server an open redirector.
- `iss` in every authorization response (RFC 9207). Metadata per RFC 8414.
- `resource` (RFC 8707) is required in an authorization request. A token has one audience, and an API MUST check it.
- Tokens are opaque. ID tokens exist only for `openid` requests, are signed, and are for the client only.
- A consent changes the version of the user, and in a tenant it depends on the membership. So a consent at the same moment as
  the end of the person's sessions, or of the membership, does not survive it.
- The consent page gets every scope that the consent grants, also `openid`.
- The user is asked for consent by the login origin. No consent is remembered for write scopes of connected apps.
- The person can grant some of the scopes that the app asked for, at least one, and never another one. A choice with no
  scope or with another one is `invalid_scope`. The token answer names the granted scopes (RFC 6749, section 5.1).
- Each consent has an ID of 16 random bytes, also for a device code. The code carries it, and the application gets it twice:
  in the commit of the consent, and in the commit of the grant that the code gives. So it can connect terms of its own to the
  grant, also when one person consents to one client twice at once. The ID is no secret and gives no access. The client
  never gets it. The application can refuse the grant: then nothing is committed, and the client gets `invalid_grant`, or `server_error` for
  a failure that passes.
- Write scopes need a fresh login. A person without a passkey can use instead a proof of the action `connect_app_<digest>`
  ([04](04-sessions.md#approval-without-a-passkey)) if the application turned it on for the method of the proof. The details
  are the request ID, or the user code in its canonical form, and the granted scopes. A recent sign-in by that method is
  enough too ([04](04-sessions.md#approval-without-a-passkey)).

## First-party clients

Registered by the application in its configuration. They use pushed requests (RFC 9126) and DPoP. Confidential clients
use `private_key_jwt`. This is the base for login on tenant domains. Their client keys are ES256, Ed25519 or RS256: a
device-only key (ML-DSA-44, [00](00-conventions.md#profile-ac1)) is never used, and a configuration without a usable
key is refused.

## Connected apps

Apps by others, for example agents that connect through a protocol with public clients and bearer tokens.

| Rule | |
|---|---|
| Name | Stored without control, format and separator characters, as a [device name](07-devices.md#request) is checked |
| Registration | Client ID Metadata Documents first; RFC 7591 where a protocol needs it, rate-limited. A client that never got a token is removed after 7 days†. A client in use lives at least as long as its refresh tokens |
| Client authentication | `private_key_jwt` if the client offers it, else public with PKCE. No client secrets |
| Token | Bearer, or DPoP if the client offers it, with an ES256 or Ed25519 key (a device-only key is refused). Once a grant used DPoP, it stays with DPoP |
| Access token | At most 1 hour |
| Refresh token | One use. Reuse of an old one revokes the grant |
| Scope | From a list that the application marks as allowed for connected apps |
| Never | Credentials, sessions, recovery, devices, consent, invites |
| Protected resource metadata | RFC 9728 for each API |
| The user can | List, inspect and revoke grants |

A metadata document is fetched over HTTPS from a public address only. The fetcher refuses redirects, private, loopback
and link-local addresses after DNS resolution, and more than 64 KiB†, and has a timeout. The consent page shows the
client's host name, because a name in a document proves nothing.

## Apps without a browser

An application can let connected apps use RFC 8628 without a key, for example an agent on a server. It is off by default
([decision 009](../docs/decisions/009-app-device-flow.md)). The application's own devices have another flow
([07](07-devices.md)), with a key and a first-party token. It does not change.

| Rule | |
|---|---|
| Who can start | A client of RFC 7591 without keys. A first-party client, a client with a metadata document and an unknown client are `invalid_client` |
| Registration | `redirect_uris` may be missing if `grant_types` has the device flow and, at most, `refresh_token` besides. Such a client can never use the authorization endpoint |
| Request | `client_id`, `scope`, and `resource`, which may be missing if the server has exactly one audience. The scopes and the audience have the rules of an authorization request. No `DPoP` proof: a request with one is a request of the application's own device |
| Limit for starting | 30† in an hour for one client address |
| Device code | 256 random bits, at most 15 minutes, for the `client_id` that asked. Single use |
| User code | The form of [07](07-devices.md#approval), stored as a MAC with a label of its own |
| Limit for guessing | Only a person who is logged in can look up a code. 20† wrong codes in an hour for one account; then also a right one is `rate_limited` |
| Calls at the same moment | Each start and each lookup takes a numbered place of its limit in its commit ([17](17-email-identity.md)). A right code takes it for no time. Without its place, a call gets no answer about the code |
| Verification address | A page of its own, which is not the approval page of the application's devices |
| Poll | Every 5 seconds. `authorization_pending`, `slow_down`, `access_denied`, `expired_token`, or `invalid_grant` for an unknown, used or foreign code |
| Result | The grant and the tokens of the authorization code flow: scopes, one audience, a refresh token of one use, `DPoP` if the poll offers a key. Never a first-party token |

- **The page** shows the name of the app, that the name is not verified, the scopes, the user code, the time and, if known,
  the address of the request. It asks the person to compare the code with the one on the device, also if the code came in
  the link. It does not show a redirect address: anybody can register the one of somebody else, and this flow does not use it.
- **The consent** is on the first-party level and needs the same proof as the consent of an authorization request: a fresh
  login, or the proof of the action, for write scopes. Every request gets its own consent. Denying needs no fresh login.
- **One choice.** A code that was allowed or denied is `not_found` for the page.
- **One grant.** The first poll after the consent gives the grant. The server keeps the used code for 5 minutes, and a
  second use by the same client ends the grant, as for an authorization code. An app that lost the answer starts again.
  Two polls at the same moment give one grant, and the other answer is `authorization_pending`.
- **The end of the sessions of the person** (a logout everywhere, the undo of a recovery, a first passkey that ends the rest,
  a deleted account) also ends a consent that no poll has used.
- **The two flows have no code in common.** A code of one is unknown to the pages and to the token requests of the other.
- **The metadata** has `device_authorization_endpoint` and the grant type only when the option is on, and the answer of a
  registration lists the grant type then.
- The events are `device_consent` and `device_consent_deny`, with the client.

## Relation to other profiles

First-party clients follow the direction of FAPI 2.0, plus rules for public clients. ID tokens are signed with ES256. An
application whose clients need RS256 adds an RSA key, which OpenID Connect Core requires of a provider. Other parts of
OpenID Connect (userinfo, dynamic scopes, front-channel logout) do not exist, so this is not a certified provider.
