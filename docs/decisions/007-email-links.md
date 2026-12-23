# 007 Sign-in by email link, as an opt-in

> **Summary:** why an application may let people sign in with a mail alone, and the limits that it then has. It amends 001.\
> **Key terms:** email link, session without a passkey, opt-in, login CSRF, session method.\
> **Related:** [001](001-authentication-only.md) · [spec 19](../../spec/19-email-links.md) · [recipe](../recipes/email-links.md) · [Threats](../../THREATS.md)

**Date:** 2026-12-09. **State:** in force, amended by [012](012-passwords.md) (passwords, 2026-12-23). It replaces two lines of [001](001-authentication-only.md): "Sign-in by email
link alone" under "Refused", and "Email links as login" under "Not now".

## Decided

- **An application can turn on sign-in by email link.** Passkeys are then optional for its people. Without the setting
  there is no route and no new row, and every policy stays as it is.
- **SMS codes and TOTP stay refused.** Passwords were refused here too; [012](012-passwords.md) decided them as an
  opt-in. [013](013-totp.md) later decided TOTP as a second factor after a password, not after this sign-in.
- **Never with end-to-end encryption.** A mailbox cannot open the identity key.
- **A session records how it was opened.** One that was opened without a passkey has its own upper limits (30 days
  without use, one year in all) and is never a fresh login. A policy can only tighten them.
- **An account with a passkey is not opened by mail**, unless the application turns that on too.
- **A second mail can confirm one named action** for a person without a passkey. The proof has its own type, so an action
  that needs a fresh login refuses it. Adding the first passkey accepts it; deleting the account is a setting.
- **The first passkey replaces the email link**, unless the application keeps both. Everything that the mailbox alone
  could open then ends: the other sessions, the connected apps, and the codes and recoveries that wait.
- **A new account by email link is a second setting**, with hooks where the application refuses or asks for a condition.

## Why

Some applications have people who come rarely, on many devices, and who leave when they must create a passkey first.
Such an application would build its own email sign-in next to the library, without its limits and its tests. The
mailbox is then the credential: this is weaker than a passkey, and the application accepts it for its people.

## The choices, and what each costs

| Choice | Reason | Cost |
|---|---|---|
| The link and the code work for 10 minutes, once | A mail stays in a mailbox for years | A slow mail needs a second try |
| Opening the link does nothing; a button uses it | Mail scanners open links | One more click |
| The link opens the session where the button is pressed | A link that signs in another browser gives the session to whoever asked for it | The browser that asked stays signed out |
| In another browser, the person types the address | Without this, an attacker mails a link of their own account, and a victim works in it (login CSRF) | One more field, on another browser only |
| `confirm_by_press`, off by default, replaces the typed address with the masked address and a button | People open links in the browser of a mail app, or on another device, and do not understand why they must type the address again | Login CSRF is possible again, when the victim presses the button of an attacker's link. The masked address and the text of the page reduce it. An application chooses it |
| The mail also has a code for the client that asked | A person asks on a computer and reads the mail on a phone; a native app has no browser | A person can be talked into typing the code on an attacker's page. A link has no such path |
| The code has 8 characters and one try | 40 bits with one try for each mail cannot be guessed | Longer to type than 6 digits |
| The method is a required column of the session | The credential stays the ID of a passkey, with room for the identity of another method. An unknown method cannot be read, so it is refused. The schema version makes an older server refuse to start, which would accept these sessions without the setting | Every application migrates, also without email links |
| The session that adds the first passkey becomes a new passkey session | One rule for "with passkey" off: no session by email link of an account with a passkey. An old session would also be past the limits of a passkey session | The client gets a new cookie or token from `POST passkeys` |
| That rule is checked at renewal | A check at every request needs one more read | Such a session can live 5 minutes after the setting changes, and a key-bound one until its access token ends (15 minutes) |
| Every request for a link counts for the hour of new accounts, also one for an account | If only new addresses counted, the last place would show which addresses have an account | The limit is higher than that of open signup (500), and a busy application must raise it |
| Codes for an action count for each session | A thief of one session cannot stop the owner in another one | An account gets up to 30 of these mails in a day |
| A code confirms an action, and the mail has no link | The proof belongs to the session that asked. A link opens in some other browser | The person copies 8 characters |
| The proof is used up before the action runs | Each route gets single use without its own code | An action that fails needs a new mail |
| The first passkey stops the email link, and ends the other sessions and the connected apps | The account is then as strong as a passkey account, and a thief of the mailbox stays out | The person connects their apps again. A person who loses the passkey needs recovery, so a recovery key is needed where the policy asks for one |
| 30 days without use, one year in all | 30 days suit an application that is used each month. The year keeps the rule of spec 04: no session without an absolute limit | A thief of the cookie has it longer than a passkey session |

A sign-in at another provider alone is decided in [008](008-provider-sign-in.md), with the same limits.

## Rules out

- A setting that gives a session without a passkey a fresh login.
- A link that signs in on a `GET`, or that signs in another browser than the one with the button.
- A longer life for the link, or for the session.
