# 09 External identity

Another OpenID provider can prove a claim. Uses: permission to sign up, linking, a tenant rule ("a valid company login
is required"). It opens no session, unless the application turns on sign-in with that provider
([20](20-provider-sign-in.md)).

- Authorization code with PKCE, `state` and `nonce`, all bound to the browser. `iss` is checked (RFC 9207) where the
  provider sends it, and one redirect URI is used for each provider.
- The ID token's signature is always verified, with keys from the provider's published set. The key fixes the algorithm.
- The identity is the pair `(iss, sub)`. An email address is never used as a key for an account.
- `email_verified` counts only for a provider that the application lists as authoritative for that domain, or that names
  it as a domain that it hosts (`hd`), where the application turns this on for the provider.
- Tokens from the provider are discarded. The one exception is a token to revoke
  ([20](20-provider-sign-in.md#revoking-the-permission)).
- The rules for the provider's keys, and for a provider that answers with a form post, are in
  [20](20-provider-sign-in.md).

## The way back

The provider's redirect comes from another site, so the browser does not send the session there. The callback checks the
answer, opens no session, and puts the checked identity into a `__Host-` cookie (`HttpOnly`, `SameSite=Lax`, five minutes,
for one purpose). A page of the application then uses it: for a signup, or with a fresh login for a link. A start needs an
allowed `Origin`.

## Required company login

A signup with an identity of this provider has the required login.

A tenant can require a recent login at its own provider **and** a passkey. The requirement has a maximum age. When the
company removes a person, the next check fails, and the person cannot enter the tenant.

Linking needs a fresh login, or a proof of the action `link_identity` from a person without a passkey
([20](20-provider-sign-in.md#linking-to-an-account-that-exists)). Two users cannot link one `(iss, sub)` in a realm.
