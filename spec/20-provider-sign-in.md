# 20 Sign-in with another provider (optional)

An application MAY let a person sign in with an OpenID provider alone, without a passkey. It is off by default, and is
turned on for each issuer. It is never on with end-to-end encryption ([12](12-e2ee.md)). Chapter
[09](09-external-identity.md) has the login at the provider; this chapter has what a sign-in adds.

| Setting of an issuer | Default | Meaning |
|---|---|---|
| New accounts | off | An identity that is not linked gets an account. The policy must allow the signup mode `external` ([05](05-signup.md)) |
| With passkey | off | An account that has a passkey can sign in with the provider too. It has an effect only if every issuer that is on, and sign-in by email link ([19](19-email-links.md)) if it is on, have it |
| Delete account | off | A [new login](#a-new-login-as-a-proof) is enough to delete an account ([18](18-account.md#deletion)) |
| Approve access | off | A new login for its details, or a sign-in at the provider in the last 5 minutes, is enough for a new, rotated or renewed API key and a consent with write scopes ([04](04-sessions.md#approval-without-a-passkey)), and with machine proofs for a machine ([07](07-devices.md#approval-of-a-machine-without-a-passkey)) |
| Link by email | off | A login that finds no account can wait for a sign-in by email link in the same client, which [links it](#linking-with-the-first-email-link). Needs sign-in by email link ([19](19-email-links.md)) |

An issuer is **on** if it has settings, is not in the policy's list of required external identities
([01](01-model.md)), and the policy does not need passkeys that do not sync. While it is off, its sign-in and its proofs
answer `not_found` or are refused, and every session that it opened is refused. A required company login is needed in
addition to a sign-in, so it cannot be the sign-in.

## The account

- The key is the pair `(iss, sub)`, compared byte for byte. An email address MUST NOT find, open, link or name an account.
- A linked identity opens its account. A disabled account is `external_identity_refused`. An account with a passkey is
  `passkey_required` while "with passkey" is off. Only the owner of the identity gets these answers.
- An identity that is not linked gets a new account, or `signup_closed`. The account has no identifier and no passkey, and
  `recovery_key_required` does not apply to it. Of two first sign-ins at once, one gets `conflict`.
- The commit marks the checked identity as used, and changes the version of the account. So of a sign-in and a first
  passkey at the same moment, one fails. The event is `signup` or `login`, with the target `external`.
- The application commits the sign-in. It learns whether the account is new, and what the provider said: the address, if the
  provider calls it verified, if it is a private relay address, and if this provider is authoritative for it. It can
  refuse, or write its own rows in the same commit. A refusal commits nothing, so the same identity can then be linked.

### Linking to an account that exists

A person who has an account proves it first, then links: with a fresh login, or with a proof of the action
`link_identity` ([19](19-email-links.md#emailed-proof), [below](#a-new-login-as-a-proof)) if the account has no passkey.
A login with the purpose `link` that starts in a session carries the account and the session: in another one, the link is
`ceremony_invalid`. One that starts without a session, and the identity of a sign-in, carry none. So the application shows the
provider's account before the link. An identity that is linked already is `taken`. If the issuer is on, the notice `identity_changed` goes out.

### Linking with the first email link

With the setting "link by email", a person who has an account and logs in at the provider for the first time proves the
mailbox once ([decision 011](../docs/decisions/011-link-by-email.md)). The login **waits** in its client; the sign-in by
email link of that client links it, if the person agrees. Only the mailbox decides which account opens: the provider's
address MAY fill in the form, and nothing else.

The start of a sign-in at a provider with this setting asks the provider to let the person pick the account
(`prompt=select_account` where the provider has it): a session at the provider in a shared browser can be of somebody else.
The page MUST show the provider and its verified address in both questions below, and warn when that address is hidden or is
not the address of the mail.

1. **A name.** The checked identity of a sign-in, in the cookie or with the key of a native application, can wait. Its name
   is a hash of the issuer and the subject. `GET external/waiting` answers it for the cookie, with the provider and the
   address if the provider calls it verified, or `null`.
2. **The request for the mail** names it: `link` (the name) with the cookie and an allowed `Origin`, or `identity` (the
   sealed identity) with a key proof. The server checks it, marks it as used, and gives it back with the purpose
   `link_by_email` for as long as the mail works, but at most 30 minutes† after the first such request. The state of the
   mail has the name. A login with this purpose signs nobody in, and confirms nothing. A request for a mail that names no
   login clears the cookie of a login that waits. Each request for a mail with the login gives a new text. The sign-in
   compares names, so a mail that was asked for with an older text of the same login links it too, while that mail works;
   the commit that links uses the text up.
3. **The sign-in** carries the person's consent: `link` with the name that the page showed, or `identity`. It is linked
   only if the state that the client gives back names the same login, the client has that login, and the consent names it.
   A link from another client without the state links nothing. The commit of the sign-in marks the login as used and
   inserts the identity, with the event `identity_link` and the notice `identity_changed`.

Every other case signs the person in, links nothing, and answers why in the field `link` of the session. A refusal of the
sign-in itself (a wrong code, `conflict`) has no session and no `link`.

| Case | `link` |
|---|---|
| The request has no `link` and no `identity`: the person did not agree | no field |
| Linked, also if the account had this identity already | `linked` |
| The state or the consent names another login or none; the client has no login, or one that ended or is used; `link` is not a name | `ceremony_invalid` |
| Another account has the identity | `taken` |
| The account has a passkey. The login stays in the client for `external/link` after a step-up | `step_up_required` |
| The provider of the login has no "link by email" any more | `not_found` |
| A native application sends `identity` without a key proof | `invalid_dpop_proof` |
| The request has both `link` and `identity` | `invalid_request` |

Every new session with a cookie clears the cookie of a login that waits: a passkey, a provider, an email link, a signup or a
recovery. The only exception is the sign-in by email link whose `link` is `step_up_required`: the person who proved the
mailbox can link it after the step-up. Of two sign-ins with the same login at the same moment,
one gets `conflict`, and the next try links nothing more. The account is new or changes its version in the commit, so a
first passkey at the same moment stops one of the two. The login can also be linked with `external/link` and a fresh login;
the page then names it with `link`.

An application that had rows for addresses before MAY connect one to a **new** account in the commit, only if this provider
is authoritative for the address and the row has no user. It MUST NOT replace a user. Otherwise somebody who made an account
first would share it with the owner of the address.

## The login in a browser

As in [09](09-external-identity.md): authorization code, PKCE `S256`, `state`, `nonce`, one redirect URI for each provider,
and `iss` where the provider sends it. The start of a sign-in needs an allowed `Origin`.

- **Redirect.** The ceremony is in a `__Host-` cookie with `SameSite=Lax`.
- **Form post.** The ceremony is in another `__Host-` cookie, with `SameSite=None`. This is the only cookie with that value,
  and the callback of such a provider is the only route that accepts a `POST` from another site. It MUST NOT read the
  session, open one, or change an account, with one exception: a login with the purpose `refresh` records the time of the
  last check of a linked identity ([09](09-external-identity.md)). A provider answers in one of the two forms only.
- **State.** The answer works only with the ceremony that has its `state` and its issuer. This stops login CSRF and the
  mix-up of two providers. The ID token must have the nonce of that ceremony.
- **The checked identity** goes into a `__Host-` cookie with `SameSite=Lax` for five minutes. The answer of a form post
  clears its ceremony. The end of the browser's session (a logout, also by the ID of the own session, a logout everywhere, the deletion of the account) clears all
  the cookies of this chapter, so the next person in that browser gets no login that waits.
- **The session** opens when the application's page asks for it, with the rules of a login: an allowed `Origin`, or a key
  proof. The checked identity works once, and for its purpose only.

A name beside the ID token is not signed. It MUST be treated as text of the person: the server removes control characters,
characters that change the direction of text, and characters that show nothing (such as U+00AD, U+115F, U+3164 and the tags
U+E0000 to U+E007F), and cuts it to 64 characters. An address beside the ID token is
ignored.

## The login in a native application

1. With a proof of its key ([04](04-sessions.md#key-bound-sessions)), the application asks for a nonce and names the
   purpose. The answer is the nonce and a sealed state with the issuer, the purpose, the nonce and the key. Both work for
   five minutes†.
2. The system's login gets the nonce, and gives an ID token.
3. The application sends the state and the ID token, with the same key. The server checks them as below, and marks the state
   as used. The answer is the checked identity, sealed, for this key only.
4. The application uses it for a session, a link or a proof. The session is bound to the key.

The audience MUST be one of the client IDs of the native applications, which are configured apart from the client ID of the
web. `azp`, if it is there, must be one of them too.

**A page with a key** can use the same steps with a redirect in its own tab: the provider answers with the ID token in the
fragment of the page's address (`response_type=id_token`). The client then MUST:

- keep its key, not extractable, with the server's state and a `state` of its own (at least 128 random bits) until the answer
  comes, refuse an answer after 10 minutes†, and delete what is older when the page opens again, and at a logout;
- take the fragment out of the address and the history before anything else;
- refuse an answer whose `state` is not the one that it keeps, without a request to the server, and without losing what it keeps;
- use what it keeps once.

The client ID of the page is one of the native ones. The server cannot tell such a page from a native application.

The application drops the authorization code of a sign-in. It sends one only to confirm an action that revokes the
permission, and the server then exchanges it for the token to revoke. The code can be one of another person. So the server MUST check the
ID token of the exchange: the signature, the issuer, `exp`, the same subject, and as its only audience the client ID of the first
ID token. Otherwise, or without an ID token, it drops the token, and the action still works. The nonce is not checked there: a
provider can leave it out, and this ID token opens nothing.

## The ID token

The server MUST check the signature with the published keys, the issuer, the audience, `exp`, `iat` (at most 10 minutes old,
at most 60 seconds in the future), and the nonce. An ID token from before a [revocation](#events-of-the-provider) of its
identity is refused. Every failure is `external_identity_refused`.

### Keys

- They come only from the configured address, over HTTPS, without redirects, and with limits for the time and the size.
- They are fresh for one hour†. If the provider does not answer, older ones work for 24 hours†.
- An unknown key ID, or keys that are not fresh, cause a fetch, at most once in a minute† for each provider. Requests at the
  same moment share it. The minute starts before the fetch. The fetch MUST go on when the client that caused it goes away:
  otherwise a stranger could use up each minute with a request that is closed early. It ends after 10 seconds† at most.
- In the web flow, the server looks for keys only after the exchange of a code with a good `state`.

## The session

The method is `external`. The credential column has 16 bytes of the hash of the issuer, then the 32-byte hash of issuer and
subject. The limits are those of a [session without a passkey](19-email-links.md#the-session), and the same rules apply: it
is never fresh, a policy with a longest age of the passkey use refuses it, and "with passkey" is checked at renewal and
when the session opens one in a tenant.

## A new login as a proof

A person without a passkey confirms one action with a new login at a linked provider. The rules of the
[emailed proof](19-email-links.md#emailed-proof) apply: it is no fresh login, and an action accepts it only if the server
names that action.

1. In a session and in person, the client starts a login with the purpose `confirm` and names the action. The ceremony has
   the account, the session and the action. The answer says whether the login will prove the action.
2. The checked identity goes with the request for the action: the header `external-proof` has `cookie`, or the sealed
   identity of a native application.
3. The server commits its single-use mark when a route that takes the proof runs, before the action runs, as for an
   [emailed proof](19-email-links.md#emailed-proof): a path without a route uses up nothing. Another session is
   `ceremony_invalid`. An identity that is not linked to this account is `external_identity_refused`. Another action is
   `step_up_required`.

It proves nothing for an account that has a passkey, or that has an address that gets emailed proofs: the stronger
method is needed there (`step_up_required`). The server checks this again when it takes the proof, and requires the version of
the account. The login is then still of use for a [revocation](#revoking-the-permission), and a request whose `external-proof`
is refused is refused also with a passkey.

A browser can be logged in at the provider already. The server can ask the provider to show the choice of account, but a
provider does not prove that the person typed anything.

### The first passkey

The proof of the action `add_passkey` starts it. Everything in [19](19-email-links.md#the-first-passkey) applies. With one
method without a passkey that has "with passkey" off, the commit ends the other sessions, connected apps, API keys, codes
and recoveries that wait, and needs a recovery key where the policy does.

The same commit then unlinks the identities of issuers that are on, except the one that opened the session and the one that
proved the action. Each one gets the notice `identity_changed`. Otherwise an identity that a thief linked before would open the
account if "with passkey" is turned on later. The identities that remain are claims, and so are those of a required company
login.

### Deletion

The proof of the action `delete_account` is enough if the setting of its issuer is on. An account without an identifier types
`delete` ([18](18-account.md#deletion)).

## Unlinking

It needs a fresh login, or a proof of the action `unlink_identity` from a person without a passkey. One commit deletes the
identity and ends exactly the sessions that it opened, with their tokens and their sessions in tenants. The connected apps
stay, as after the removal of a passkey.

- **The last way in stays.** Without a passkey, the answer is `last_sign_in` unless another way in remains: an address
  that gets email links, or another identity of an issuer that is on and that is not revoked. The commit requires that
  other identity and changes the version of the account, so two unlinks at once cannot take the last two.
- The last passkey stays too ([03](03-passkeys.md)), also if an identity is linked.
- After a recovery, an older identity that can sign in is on hold as an older passkey is ([06](06-recovery.md)).

## Revoking the permission

Some providers need the application to revoke its permission when the account is deleted. The server MUST NOT store a token
of the provider for this. It gets one from the login that confirms the action:

- The refresh token, or the access token if there is none, is encrypted with XChaCha20-Poly1305 under the key
  `/external-token` ([00](00-conventions.md#server-keys)), with the namespace and the issuer as associated data. It is
  in the checked identity only, for five minutes. A token of more than 1,024 bytes is dropped.
- The commit of the action moves it, still encrypted, into the outbox (kind `external_revoke`). The worker posts it to the
  revocation endpoint (RFC 7009) and deletes the entry. After five tries it is deleted too. The worker
  sends the mails first. A pass of revocations has a limit for its entries and its time (about 30 seconds†). After a failure,
  it skips the other entries of that issuer. So a provider that does not answer delays no mail, and other providers little.
- An unlink does this only if the token is of the identity that goes.
- Without such a login, the action still works, and the person removes the permission at the provider.

## Events of the provider

A provider MAY tell the server about an identity. The route is off by default. The server checks the signature, the issuer,
the audience (the web client or a native one) and the time (at most 30 days old). Each event works once. A replay, an
unknown type and an identity that is not linked are accepted and do nothing.

| Event | Result |
|---|---|
| The person took the permission back; the account there is gone | The sessions that the identity opened until the event (and 60 seconds after it) end, and ID tokens from before are refused. The identity stays linked, and its last check is gone, also for a required company login |
| The relay address stopped or started to forward mail | Only the application is told |

The application commits the event with its own writes. After a conflict the server decides again.

## Mail

| Kind | Data |
|---|---|
| `identity_changed` | `added <issuer>` or `removed <issuer>`. No link |
