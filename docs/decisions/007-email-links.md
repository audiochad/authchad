# 007 Sign-in by email link, as an opt-in

> **Summary:** why an application may let people sign in with a mail alone, and the limits that it then has. It amends 001.\
> **Key terms:** email link, session without a passkey, opt-in, login CSRF, session method.\
> **Related:** [001](001-authentication-only.md) · [spec 19](../../spec/19-email-links.md) · [recipe](../recipes/email-links.md) · [Threats](../../THREATS.md)

**Date:** 2026-12-09. **State:** in force. It replaces two lines of [001](001-authentication-only.md): "Sign-in by email
link alone" under "Refused", and "Email links as login" under "Not now".

## Decided

- **An application can turn on sign-in by email link.** Passkeys are then optional for its people. Without the setting
  there is no route and no new row, and every policy stays as it is.
- **Passwords stay refused**, as do SMS codes and TOTP.
- **Never with end-to-end encryption.** A mailbox cannot open the identity key.
- **A session records how it was opened.** One that was opened without a passkey has its own upper limits (30 days
  without use, one year in all) and is never a fresh login. A policy can only tighten them.
- **An account with a passkey is not opened by mail**, unless the application turns that on too.
- **A second mail can confirm one named action** for a person without a passkey. The proof has its own type, so an action
  that needs a fresh login refuses it. Adding the first passkey accepts it; deleting the account is a setting.
- **The first passkey replaces the email link**, unless the application keeps both.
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
| The mail also has a code for the client that asked | A person asks on a computer and reads the mail on a phone; a native app has no browser | A person can be talked into typing the code on an attacker's page. A link has no such path |
| The code has 8 characters and one try | 40 bits with one try for each mail cannot be guessed | Longer to type than 6 digits |
| The method is a mark in the credential column of the session | No schema change, so an application that does not use this has nothing to migrate. An older server finds no passkey use in such a session | The column has two meanings. `Method` is the only code that reads them |
| A code confirms an action, and the mail has no link | The proof belongs to the session that asked. A link opens in some other browser | The person copies 8 characters |
| The proof is used up before the action runs | Each route gets single use without its own code | An action that fails needs a new mail |
| The first passkey stops the email link and ends the other sessions of that kind | The account is then as strong as a passkey account, and a thief of the mailbox stays out | A person who loses the passkey needs recovery. So a recovery key is needed where the policy asks for one |
| 30 days without use, one year in all | 30 days suit an application that is used each month. The year keeps the rule of spec 04: no session without an absolute limit | A thief of the cookie has it longer than a passkey session |

A sign-in at another provider alone stays refused here. `Method` and `Proved::without_passkey` have room for it: a new
method is a new mark, with the same limits.

## Rules out

- A setting that gives a session without a passkey a fresh login.
- A link that signs in on a `GET`, or that signs in another browser than the one with the button.
- A longer life for the link, or for the session.
