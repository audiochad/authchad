# 09 External identity

Another OpenID provider can prove a claim. Uses: permission to sign up, linking, a tenant rule ("a valid company login
is required").

- Authorization code with PKCE, `state` and `nonce`, all bound to the browser. `iss` is checked (RFC 9207) where the
  provider sends it, and one redirect URI is used for each provider.
- The ID token's signature is always verified, with keys from the provider's published set. The key fixes the algorithm.
- The identity is the pair `(iss, sub)`. An email address is never used as a key for an account.
- `email_verified` counts only for a provider that the application lists as authoritative for that domain.
- Tokens from the provider are discarded, unless the application asks for them and stores them itself.

## Required company login

A tenant can require a recent login at its own provider **and** a passkey. The requirement has a maximum age. When the
company removes a person, the next check fails, and the person cannot enter the tenant.

Linking needs a fresh login. Two users cannot link one `(iss, sub)` in a realm.
