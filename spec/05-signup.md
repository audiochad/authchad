# 05 Signup

Signup has two parts: **permission**, then **a passkey**. Permission alone creates nothing. Where the application turns
on passwords with new accounts ([22](22-passwords.md#signing-up)), the second part can be a password in place of the
passkey.

## Modes

| Mode | Permission |
|---|---|
| `open` | Anyone, with rate limits. With email identity, a proved address gets an invite for itself ([17](17-email-identity.md#open-signup-with-a-code)) |
| `invite` | A single-use invite |
| `external` | A verified claim from an external identity provider ([09](09-external-identity.md)), that matches an invite or a tenant's rule. Where the application turns it on, the claim alone makes an account without a passkey ([20](20-provider-sign-in.md)) |
| `app` | The application says so, for example after it checked an old password ([22](22-passwords.md#checking-an-old-password)) |

A tenant's policy gives the allowed set. The instance can allow fewer. The application chooses who may create invites.

## Grant

Permission gives a **signup grant**: realm, tenant, mode, optional fixed identifier, optional verified claims, expiry.
It is part of the ceremony token, and the step that creates the user consumes its source in the same commit. If an
invite is cancelled while a signup runs, that signup is refused.

## Creating the user

One commit: consume the permission, insert the user, insert the passkey, insert external identities, insert the recovery
key (required while the policy `recovery_key_required` is on, [06](06-recovery.md#recovery-key)), write the event, add
the application's own rows. The answer to the start of a signup says whether the recovery key is required. The step
that creates the user checks the policy itself, so no route or adapter can skip it.

## Invites

- 256 random bits, stored as a hash, shown once, at most 7 days, single use.
- An invite can be listed and cancelled. A list never shows the link.
- An invite gives no rights by itself. The application can attach its own data to it.
- An invite can fix the identifier of the new user. A signup with that invite gets this identifier: it MAY leave the
  identifier out, and a different identifier is refused (`forbidden`). The passkey's user name is then the identifier.
  The application's name check at signup sees the invite's identifier, so it can refuse an invite without one.
- With email identity ([17](17-email-identity.md)), an invite for an address means its lookup key, also for an invite
  into a tenant. The row keeps the address as written. The start and the last step of a signup refuse (`taken`) if an
  account has the lookup key, or has the address as written from before email identity.

## CAPTCHA

An application MAY ask for a CAPTCHA before a request that needs no login and makes an account or sends a mail. The
library has no CAPTCHA of its own. It gives the application the kind of the request, the `captcha` field of the body, the
client address and the headers, and the application answers yes or no.

| Request | Kind |
|---|---|
| Start of a signup with a passkey | `Signup` |
| Signup with a password ([22](22-passwords.md#signing-up)) | `PasswordSignup` |
| Emailed code of an open signup ([17](17-email-identity.md#open-signup-with-a-code)) | `SignupCode` |
| Sign-in link ([19](19-email-links.md)) | `EmailSignIn` |
| Recovery link ([06](06-recovery.md)) | `EmailRecovery` |

- The decision MUST come before every read that depends on the address or the identifier, and it does not get them. So
  the refusal `captcha_failed` says nothing about an account.
- A refused request writes nothing and sends nothing. It takes no place in a count of an address.
- The limit of calls of a client address comes first.
- The default asks for nothing. A sign-in with a password has no such hook: its own counts bound the guesses.

## Verifying an email address

A link with a single-use token. Opening the link shows a page with a button; only the button's request uses the token,
because mail scanners open links. A verified address is a claim. It is a login only with
sign-in by email link ([19](19-email-links.md)), which can also create the account.
