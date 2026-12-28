# 008 Sign-in with another provider, as an opt-in

> **Summary:** why an application may let people sign in with Apple, Google or another provider alone, and the limits that it then has. It amends 001 and 007.\
> **Key terms:** provider sign-in, issuer and subject, linking, private relay address, revocation, last way in.\
> **Related:** [001](001-authentication-only.md) · [007](007-email-links.md) · [spec 20](../../spec/20-provider-sign-in.md) · [recipe](../recipes/provider-sign-in.md) · [Threats](../../THREATS.md)

**Date:** 2026-12-09. **State:** in force, amended by [011](011-link-by-email.md) (a link by the first email link,
2026-12-10) and [012](012-passwords.md) (passwords, 2026-12-23). It replaces one line of [001](001-authentication-only.md): "Sign-in at another
provider alone" under "Refused". It also replaces the last paragraph of [007](007-email-links.md) before "Rules out".

## Decided

- **An application can turn on sign-in for one provider at a time.** Passkeys are then optional for its people. While it
  is off, there is no new row, the new purposes and routes answer `not_found`, and every policy stays as it is.
- **SMS codes and TOTP stay refused.** Passwords were refused here too; [012](012-passwords.md) decided them as an
  opt-in. [013](013-totp.md) later decided TOTP as a second factor after a password, not after this sign-in.
- **Never with end-to-end encryption.** A provider cannot open the identity key.
- **The account is found by issuer and subject, never by an email address.** An address from a provider opens, links and
  names no account. The application gets the claims and decides about its own rows in the same commit.
- **Linking needs a proof of the account first:** a fresh passkey, an emailed proof, or a new login at a provider that is
  linked already. [011](011-link-by-email.md) adds the sign-in by email link of the same client.
- **The session has the limits of 007** and is never a fresh login. It names its identity, so that the end of the identity
  ends its sessions and no others.
- **A new login at the provider can confirm one named action** for a person who has no passkey and no address that gets
  an emailed proof. It has its own type, as the emailed proof has.
- **The first passkey replaces the provider**, unless every method without a passkey has "with passkey" on. It also unlinks
  the identities that did not open the session and did not prove the action.
- **The last way in cannot be removed.** An unlink is refused with `last_sign_in`.
- **No token of a provider is stored.** The one exception is a token that waits for its own revocation, encrypted.
- **A company login stays an addition.** A provider in `policy.external` is no sign-in, also if it is turned on.

## Why

People expect these buttons, and App Store rules can ask for one of them. An application without them in the library would
build its own sign-in next to it, and often find the account by the address. The provider is then the credential: this is
weaker than a passkey, and the application accepts it for its people.

## The choices, and what each costs

| Choice | Reason | Cost |
|---|---|---|
| Issuer and subject only | Google says that `sub` is the only stable value, and that an address can change. A company gives the address of a person who left to the next one | A person with an account from before gets a second one, unless the application refuses and asks for the proof of the first |
| A new account has no identifier | An identifier is the lookup key of recovery and of email links. One from a provider would let the mailbox open an account that the mailbox did not prove here | No emailed recovery until the person adds a passkey and an address |
| The application can refuse a sign-in, and the same login then links | The person proves the account that exists, and does not go to the provider again | The application writes the page for it |
| The callback opens no session; a request of the page does | The callback comes from another site, and has no `Origin` to check | One more request |
| The ceremony of a form post is in its own cookie with `SameSite=None` | Apple answers with a form post as soon as a name or an address is asked for. A browser sends no `Lax` cookie with it | A cookie that other sites can make the browser send. It is worth nothing without the `state`, and the session cookie does not change |
| Two names of cookies, for an identity and for a proof | A person without a passkey needs both at once to link a second provider | Two cookies for five minutes |
| PKCE is always sent | Google checks it. Apple's documents do not name it, so there the nonce binds the code to the login | None known: an unknown parameter is ignored |
| A native app gets a nonce from the server first | Without one, an ID token of the last minutes opens a session for whoever has it | One more request |
| The checked identity of a native app works with the key of the app only | It is a secret in a response for five minutes | None |
| The emailed proof wins where there is an address that gets one | A browser is often still logged in at the provider, so a new login there can be one click | The person opens a mail |
| "With passkey" counts only if every method without a passkey has it | A weaker method could link the stronger one, and go around its own switch | One switch can turn the others off |
| A token is exchanged again when the account is deleted | A stored refresh token is a secret for years, and serves only this | The person logs in at the provider before the deletion. Without that login the deletion works, and the person removes the permission by hand, as Apple's TN3194 allows |
| `consent-revoked` ends the sessions and keeps the link | The person can give the permission again and has the same account | The row stays until the account is deleted |
| The first passkey unlinks the other identities that could sign in | A thief can have linked one. It would open the account again if "with passkey" is turned on later | The person links a second provider again |
| Keys are fetched at most once in a minute | A token with an unknown key ID must not make the server fetch | A new key of the provider can be refused for up to a minute |
| Only the exact issuer | Google also wrote `accounts.google.com` without `https://` in the past. Two names for one issuer make two accounts | A provider with a different text is refused |

## Rules of Apple and Google that this follows

Read on 2026-12-09.

| Rule | Page |
|---|---|
| A scope needs `response_mode=form_post`; the code works once, for five minutes; `user` comes only the first time; the redirect URI has `https` and a domain | [Apple: request an authorization](https://developer.apple.com/documentation/signinwithapplerestapi/request-an-authorization-to-the-sign-in-with-apple-server.) |
| The client secret is a JWT with ES256, of at most 15,777,000 seconds | [Apple: creating a client secret](https://developer.apple.com/documentation/accountorganizationaldatasharing/creating-a-client-secret) |
| What the server checks in an ID token | [Apple: verifying a user](https://developer.apple.com/documentation/signinwithapple/verifying-a-user) |
| An app with account creation offers deletion, and revokes the tokens | [Apple: offering account deletion](https://developer.apple.com/support/offering-account-deletion-in-your-app) |
| Revocation needs a refresh or an access token, which a new code gives. Without a token, the account is deleted too, and the person is told how to remove the permission | [Apple: TN3194](https://developer.apple.com/documentation/technotes/tn3194-handling-account-deletions-and-revoking-tokens-for-sign-in-with-apple), [revoke tokens](https://developer.apple.com/documentation/signinwithapplerestapi/revoke-tokens), [generate and validate tokens](https://developer.apple.com/documentation/signinwithapplerestapi/generate-and-validate-tokens) |
| The notifications: `email-disabled`, `email-enabled`, `consent-revoked`, `account-deleted`. There is none for a changed address | [Apple: processing changes](https://developer.apple.com/documentation/signinwithapple/processing-changes-for-sign-in-with-apple-accounts) |
| `sub` is the key of the account; Google is authoritative for `@gmail.com`, and for a verified address with `hd` | [Google: verify the ID token](https://developers.google.com/identity/gsi/web/guides/verify-google-id-token), [OpenID Connect](https://developers.google.com/identity/openid-connect/openid-connect) |
| Google sends `iss` in the callback (RFC 9207): `authorization_response_iss_parameter_supported` is `true`. So `External::google` requires it | [Google: discovery document](https://accounts.google.com/.well-known/openid-configuration) |
| The nonce and the server client ID of a native app | [Google: Android](https://developer.android.com/identity/sign-in/credential-manager-siwg-implementation), [iOS](https://developers.google.com/identity/sign-in/ios/backend-auth) |

Google also has notifications ([RISC](https://developers.google.com/identity/protocols/risc)). They are optional there, and
are not built. `ProviderEvent` has room for them.

## Rules out

- Finding, linking or naming an account by the address of a provider.
- A setting that gives a provider session a fresh login.
- A stored refresh token, or a call to an API of the provider for the person.
- A provider that is both the sign-in and the company login of one policy.
