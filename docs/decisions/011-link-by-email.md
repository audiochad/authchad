# 011 A provider login that finds no account is linked by the first email link

> **Summary:** why a login at another provider that matches no account can wait in its client for one sign-in by email
> link, which links it to the account of the mailbox if the person agrees. It amends 008.\
> **Key terms:** login that waits, link by email, consent, shared browser, provider sign-in, email link.\
> **Related:** [007](007-email-links.md) · [008](008-provider-sign-in.md) · [spec 20](../../spec/20-provider-sign-in.md#linking-with-the-first-email-link) · [recipe](../recipes/provider-sign-in.md#people-who-have-an-account-already) · [Threats](../../THREATS.md)

**Date:** 2026-12-10. **State:** in force. It amends one line of [008](008-provider-sign-in.md), "Linking needs a proof of
the account first": the sign-in by email link of the same client is that proof. Everything else in 008 stays.

## Decided

- **An opt-in for each provider** (`ProviderSignIn::link_by_email`), with email links on. While it is off, nothing changes.
- **Only the mailbox decides which account opens.** The provider's address can fill the form, and nothing else. The person
  can type another address, so a hidden address (Apple's relay) or a changed one works.
- **The login waits in the client where it happened**: a cookie of the browser, or a text that works with the key of the
  native app only. It waits for 30 minutes in all. Each request for a mail with it gives the client a new text, which
  works as long as that mail. The check compares the names of the login, so an older mail that was asked for with the same
  login links it too, while that mail works. The login is linked once.
- **Three things must name the same login:** the request for the mail, the login in the client that finishes the sign-in,
  and the person's consent in the request that finishes it. Then the commit of the sign-in links it.
- **A request for a mail without that name takes the login back** from the browser. So the usual form, which never shows a
  login, ends one that somebody else left.
- **A sign-in in another client links nothing**, and the login stays in the first one until it ends.
- **A login that cannot be linked does not stop the sign-in.** The answer says why: `taken`, `step_up_required`,
  `ceremony_invalid`.
- **An account with a passkey is not linked by mail.** The login waits for `external/link` after a step-up, as every link of
  such an account.
- **Every new session in a browser takes the login back**, except the sign-in by email link that answers `step_up_required`.
  A login that waits must not reach the session of the next person.
- **The notice of a new identity goes out**, and the event is `identity_link`, as for every link.

## Why

People with an account press "Sign in with Google" before they think of their address. 008 finds an account only by issuer
and subject, so they got a refusal or a second account. The emailed proof of 008 links in a session, so the person needed a
sign-in mail and then a second mail for the link. One mail proves the mailbox once: it can open the session and agree to the
link in the same step.

## The choices, and what each costs

| Choice | Reason | Cost |
|---|---|---|
| The existing calls (sign-in mail, then `linkExternal` with a proof) | No new code | A second mail, or a passkey: the person proves the same mailbox twice within minutes. Refused |
| Link at the first sign-in in the same browser, without a question | One click less | **A takeover:** an attacker leaves their login in a shared browser, and the victim's sign-in links it. Refused |
| A name of the login in the request for the mail | The usual form does not send it, so a login that a stranger left is never linked by it | The page asks before the mail, and asks again before the sign-in |
| The consent in the request that finishes the sign-in, with the name that the page showed | The person who opens the mail decides, not the one who asked for it. A login that changed after the question is not linked | The page shows the provider and the address first |
| The login waits in a cookie or with the app's key | Another browser or device has no way to name it | The person who opens the link on the phone links on the next sign-in on the computer |
| One link for each login, 30 minutes in all | The login is a fresh proof of the provider; a stale one should not wait for long | A slow person asks for the provider login again |
| A sign-in that cannot link still opens the session | The mail is the hard part for the person | The page must show the answer `link` |
| Not for an account with a passkey | The mailbox alone adds no way in to such an account ([007](007-email-links.md)) | A step-up with the passkey |
| No new table and no schema change | The login is sealed state in the client, as every ceremony | The client keeps a cookie or a text for up to 30 minutes |

## Rules out

- Finding, opening or linking an account by the address of a provider.
- A link without the person's consent in the request that finishes the sign-in.
- A link by a mail that was asked for without that login, or in another client.
