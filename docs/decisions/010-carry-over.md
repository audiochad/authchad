# 010 Carrying over an old login

> **Summary:** why an application that moves to authchad may carry over its sessions and connected apps, and what bounds it.\
> **Key terms:** carry-over, old login, single-use mark, promise of the application.\
> **Related:** [007](007-email-links.md) · [008](008-provider-sign-in.md) · [spec 21](../../spec/21-carry-over.md) · [recipe](../recipes/carry-over.md) · [Threats](../../THREATS.md)

**Date:** 2026-12-10. **State:** in force. [015](015-import-a-person.md) adds the accounts, with their password hashes.

## Decided

- **An application can vouch for a session of its old login**, if it turns this on. It gets a session without a passkey with its
  own method, which is never fresh and ends when the old one would have.
- **It can carry over the grant of a connected app** by the hash of its tokens.
- **Server code only, no route.** The types name what the application promises.
- **Once for each old row, for ever.** A mark stays after the new row is ended, and never expires.
- **What ends every login ends the old ones too.** Disabling, recovery, "log out everywhere" and a first passkey that
  replaces the other logins close the account for old logins, while the setting is on. The library cannot see the old
  tables, so it refuses them in place of deleting them.

## Why

Without this, a move signs everybody out and breaks every connected app. An application would then write into the library's
tables itself, without the checks of a flow.

## The choices, and what each costs

| Choice | Reason | Cost |
|---|---|---|
| An own method, and not `email_link` | The setting of email links must not decide about these sessions, and the list of sessions must be honest | One more value that clients can see |
| The end is in the credential column | No new column for rows that are gone in a year | The column has a third meaning |
| A session is exchanged in a request of its client | A cookie gets a new value, and a native app proves its key. Copied hashes would keep old bearer tokens alive | A person who does not come back before the end signs in again |
| Marks that never expire | A later run with new ends must not bring back an ended grant or session | One row in `used` for each old login and each closed account |
| One commit for each grant | Each changes the version of the account, so that a disabled account gets none | The import is not one transaction. It can run again |

## Rules out

- Carrying over client secrets and API keys. A person makes a new API key. Password hashes were ruled out too, until
  [012](012-passwords.md) and [015](015-import-a-person.md).
- A longer life than the library gives to its own rows.
