# 18 The account as a whole

The library deletes, exports and disables accounts, with its own data. The application deletes and exports its own data in the
same step, and decides about roles such as administrators, which the library does not know.

## Deletion

A person deletes their own account. It is optional for an application, and off unless it turns it on.

- It needs a fresh login of at most 15 minutes ([04](04-sessions.md#fresh-login)), by the user in person, and the
  account's identifier as the person typed it (case and spaces around it do not matter). An account without an
  identifier types `delete`. Another text is refused with `unconfirmed`.
- An application MAY also accept an emailed proof of the action `delete_account` from a person without a passkey
  ([19](19-email-links.md#emailed-proof)), a new login at a provider that signs the person in
  ([20](20-provider-sign-in.md#deletion)), or a password proof ([22](22-passwords.md#password-proof)). Each is off by
  default. If the account has a passkey by then, the answer is
  `step_up_required`.
- One commit deletes the library's rows of the account: sessions, tokens, user devices and their tokens, passkeys,
  envelopes ([12](12-e2ee.md)) and the recovery key where they exist, recoveries, grants and codes of connected apps,
  API keys, outside identities, the password and its TOTP ([22](22-passwords.md), [23](23-totp.md)), the open invites that the user made, memberships ([14](14-tenants.md)), the user's
  events and the user. The user's own place ([15](15-places.md)) goes to `removing` in the same commit, with the work
  that removes its data, as any removal of a place. It writes one event `account_delete` for the user, without an address or device.
- If the request has a token of another provider to revoke, the commit queues it
  ([20](20-provider-sign-in.md#revoking-the-permission)).
- Machines that the user approved act as themselves ([07](07-devices.md#kinds)) and stay. The commit requires their
  versions, so a change to one in between refuses it. The application revokes them if they must go.
- The application adds its own writes to the commit, or refuses the deletion with its own code, for example while
  the user is the last enabled administrator or the only owner of something. A refusal deletes nothing.
- The identifier is free afterwards.

## Export

Optional, and off unless the application turns it on. A person in person, with a first-party client, gets what the
library knows about their account: the identifier, the creation time, devices (name,
kind, creation, revoked), passkeys (creation, last use, whether they sync), the password if the account has one
([22](22-passwords.md): the time it was set, of its last change, and its scheme), TOTP if the account has one
([23](23-totp.md): the time of the enrolment and of the confirmation) and the account's own events, newest
first, at most 10 000. It has no key, hash, name of a pepper, TOTP secret, envelope or token. The application adds its own part.

## Disabling

The application decides who may disable or enable an account, for example an administrator or the operator of the
server, and refuses to disable its last enabled administrator itself.

- A disable sets the account's state to `disabled` and, in the same commit, ends every session, token, connected-app
  grant and API key, revokes the user devices of the account and their tokens, and deletes the open invites that the
  user made. It writes the events `disable` and `device_revoke`. The application adds its own writes.
- The machines that the user approved are revoked only when the application asks for it.
- An enable sets the state to `active` and revokes nothing back. A change to the state the account already has writes
  nothing.
- A device that is approved between the reads of a disable and its commit escapes it. After that commit every approval
  by the user fails, so a **second pass** after the commit revokes the user devices that are still live (and the
  machines, if asked).
- A dry run is the same decision without the commit: it says how many devices, machines and invites the disable would
  touch.
