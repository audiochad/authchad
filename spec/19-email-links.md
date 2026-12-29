# 19 Sign-in by email link (optional)

An application with email identity ([17](17-email-identity.md)) MAY let a person sign in with a mail to the address of
the account, without a passkey. It is off by default. It is never on with end-to-end encryption ([12](12-e2ee.md)).
While it is off, its routes answer `not_found`, and every session that it opened is refused.

| Setting | Default | Meaning |
|---|---|---|
| New accounts | off | A proved address without an account gets one. The policy must allow signups by the application ([05](05-signup.md)) |
| With passkey | off | An account that has a passkey can sign in by email link too |
| Delete account | off | An [emailed proof](#emailed-proof) is enough to delete an account ([18](18-account.md#deletion)) |
| Approve access | off | An emailed proof of its details, or a sign-in in the last 5 minutes, is enough for a new, rotated or renewed API key and a consent with write scopes ([04](04-sessions.md#approval-without-a-passkey)), and with machine proofs for a machine ([07](07-devices.md#approval-of-a-machine-without-a-passkey)) |
| Confirm by press | off | In another client, the page of the link shows the masked address of the mail, and a press signs in without the typed address ([below](#signing-in)) |

## Asking

1. The client sends an address. An invalid address is `invalid_request`. More than 30† requests of one client address
   in an hour are `rate_limited`.
2. The answer is a **state** and the minutes that the mail works. The state is the sealed JSON of
   [17](17-email-identity.md#codes) with the purpose `sign_in`; its challenge is the hash of the token.
3. Up to the answer, the reads and the writes MUST be the same for every address. All work that depends on the address
   runs after the answer: the limits of codes to one address ([17](17-email-identity.md#limits)), the lookup, the
   application's decision, the row and the mail. A failure there does not reach the client.

| The address has | Mail |
|---|---|
| An account without a passkey, or any account with the setting "with passkey" | The link and the code |
| An account with a passkey | `email_known` with the purpose `sign_in`: the person logs in with the passkey |
| A disabled account | None |
| No account | The link and the code if new accounts are on, the application agrees, the domain lists of open signup allow it ([17](17-email-identity.md#open-signup-with-a-code)) and the hour has room. Otherwise none |

- The mail goes to the address of the account, where there is one. The spelling of the request is not used.
- Every row of this table counts as a code to the address, also when no mail follows. The routes of
  [17](17-email-identity.md) refuse more codes to one address, so a count for some rows only would show an account there.
- While new accounts are on, every address also takes a place in two counts of an hour: 500† for the whole server and 500†
  for its domain. A full count refuses only addresses without an account, and then no address takes a place. If only
  addresses without an account took a place, the last one would show them. Open signup has other counts.
- Of requests for one address at the same moment, each takes its own place in the limit, or sends nothing.

## The link and the code

- The **token** is 256 random bits. The server stores its hash in the codes table, with the kind `sign_in`, the account
  if there is one, the address and the expiry.
- The **code** is 8 characters of `0123456789ABCDEFGHJKMNPQRSTVWXYZ`: the first 8 bytes, each modulo 32, of a MAC over
  the purpose, the lookup key and the challenge. It is stored nowhere. Before the comparison, spaces and dashes go,
  letters become upper case, `O` becomes `0`, and `I` and `L` become `1`.
- Both work for 10 minutes†. One commit deletes the row and opens the session, so one use ends both. Of two uses at
  once, one gets `conflict`.
- An application SHOULD put the token after the `#` of the link, so that no server log and no `Referer` has it. The page
  of the link MUST NOT use the token before the person presses a button: mail scanners open links.

## Signing in

The client sends one of these, and the session opens in that client:

- **The token and the state.** The state shows that this client asked for the link.
- **The token and the address** that the person typed. Another client needs this. A missing or different address is
  `unconfirmed`, and the link still works. A link of an attacker's account therefore does not sign a victim in to it.
- **The token alone**, with the setting "confirm by press". The person signs in to the address of the mail. Before the
  button, the page of the link SHOULD show the masked address of the peek below and a text such as "Only continue if
  you asked to sign in". A typed address that is different, or a state that is not the one of this mail, is still
  `unconfirmed`. A login at another provider that waits is never linked this way. A person who presses the button of
  a link that an attacker mailed is signed in to the attacker's account (login CSRF): the application accepts this
  when it turns the setting on ([THREATS](../THREATS.md#sign-in-by-email-link)).
- **The state and the code.** A wrong code is `wrong_code`. It uses the state up and counts as in
  [17](17-email-identity.md#limits). The link still works.

A token or state that is unknown, used, expired or for another purpose is `ceremony_invalid`. The same refusal answers
when something changed since the mail: the account is disabled, has a passkey and the setting does not allow it, or
another account has the address. The account is required at its version in the commit.

**Peek.** With "confirm by press", a client can send a token alone to get the address of its mail, masked: the first
character of the address, `•••`, `@` and the domain. The peek writes nothing, so the link still works. It has the
limits of the sign-in with the link, for example the calls of one client address in a minute. A token that is unknown, used, expired or
for another purpose is `ceremony_invalid`. It shows no account: a link exists for every address that got its mail,
also one without an account. Without the setting, it is `not_found`.

With the setting "link by email" of a provider, the request for the mail and the sign-in can also name a login at that
provider, which the sign-in then links ([20](20-provider-sign-in.md#linking-with-the-first-email-link)).

A request without a key proof gets a cookie, so it needs an allowed `Origin` ([04](04-sessions.md#cookie-sessions)). A
request with a key proof gets a key-bound session, also for a native application.

A new account has the lookup key as its identifier and no passkey. The policy `recovery_key_required` does not apply to
it: the mailbox is its way back. The application commits the sign-in. It learns the proved address and whether the
account is new, and it can refuse, or connect its own row of that address in the same commit. A refusal commits nothing,
so the link still works. The event is `signup` or `login`, with the target `email_link`.

## The session

A session records its **method** in a required column: `passkey`, `email_link`, `external` ([20](20-provider-sign-in.md)), `password` ([22](22-passwords.md)),
`password_totp` ([23](23-totp.md)) or `carried_over` ([21](21-carry-over.md)).
The credential column holds the ID of the passkey, and is empty for `email_link`. A session with another method is refused. `GET session` and `GET sessions`
always have the field `method`. It is `null` for a device and for a view.

| Limit | Upper limit † |
|---|---|
| Without use | 30 days (a native session: also the limit of native sessions) |
| In all | 365 days |

- It has no time of a passkey use, so it never satisfies a fresh login, and a policy with a longest age of the passkey
  use refuses it. A policy that needs passkeys that do not sync refuses it too.
- While the policy needs a login at another provider ([09](09-external-identity.md)), the limits of a browser session
  apply too: the lower value counts, also for a native session.
- While the setting "with passkey" is off, a session of an account that has a passkey is refused. The server checks this
  when it renews the session and when the session opens one in a tenant. So after a change of the setting, a cookie
  session works for at most 5 minutes, and a key-bound one until its access token ends (at most 15 minutes). A view as
  another user ([04](04-sessions.md#view-as-another-user)) that such a session opened can stay up to its own limit of one hour.
- A step-up with a passkey of the account makes it fresh as usual. The method and the limits stay.
- While the option is off, these sessions are refused. The connected apps that they consented to ([08](08-provider.md))
  stay: the application ends them if it does not want them.
- The removal of a passkey ends that freshness in the user's other sessions of this kind. The undo of a recovery
  ([06](06-recovery.md)) ends those that were opened since the recovery.

## Emailed proof

A person without a passkey confirms one action with a second mail. It is no fresh login: an action accepts it only if the
server names that action for it. Every action that needs a fresh login refuses it otherwise.

1. In a session and in person, the client names the action: 1 to 64 characters of `a-z`, `0-9` and `_`. An account with
   a passkey gets `step_up_required`. One session gets 2† codes in a minute (`rate_limited`) and 10† in a day
   (`too_many_codes`), and all sessions of an account together 30† in a day. A session in a tenant counts as its root
   session. A stolen session can therefore not use up the codes of the owner.
2. The answer is a sealed state with the purpose `confirm`, the account, the session, the action and a random challenge.
   The address of the account gets a mail with a code and without a link. The event is `email_confirm`, with the action
   as its target.
3. The client sends `<state>:<code>` in the header `email-proof` of the request for the action.

The actions of a new API key of any kind, of its rotation or renewal, and of a consent ([04](04-sessions.md#approval-without-a-passkey)) need their details in the
request of the mail, in place of the name or with it: the key's name, scopes and lifetime, for a key of a tenant also the
tenant's name, for a key of an owner also the owner's ID and the label; for a rotation the key's ID and the overlap, for a
renewal the key's ID and the new lifetime, both with the tenant's name or the owner's ID if the key is not the person's; or the consent's request ID or user code and the granted scopes. Details are `forbidden` while `approve_access` is off. The server checks them as the
action will: a key needs API keys on (else `not_found`), the policy, name, lifetime and offered scopes of
[13](13-api-keys.md), and the application's consent to the scopes; a key of a tenant also needs that the person may manage
the keys of that tenant, and a key of an owner that the person may manage the keys of that owner (else `not_found`); a
rotation or a renewal needs a key that works and that the person may change, and the limits of the overlap or the lifetime,
and the server reads the name and scopes of the key from its row; a consent needs scopes with a write scope, since others
need no proof (else `invalid_request`). The approval of a machine ([07](07-devices.md#approval-of-a-machine-without-a-passkey)), where
the application turned on machine proofs, needs the user code of its request, which counts as a typed code; the server
reads the program and its key from the request, and a request that the application gives to a user device is
`step_up_required`. The server computes the action from them. A name that is not theirs is
`invalid_request`, and so is such an action without details. For a consent, the server reads the app's name from its own
row, and a scope that the app did not ask for is `invalid_scope`; a user code counts as a typed code. The mail has the
details, so the person sees what the code approves. The names are untrusted text: the server removes control and
invisible characters and keeps at most 100† characters of each, and the mail shows them as quoted text, never as a link.
The scopes are never cut: a list of more than 1,000† characters, or with a control or invisible character, gets no mail
(`invalid_request`).

The code has the form of a sign-in code, from a MAC over the purpose, the account, the session, the action and the
challenge. It works for 10 minutes†, in that session only. The server commits its single-use mark when a route that
takes the proof runs, before the action runs, so the proof is used up also if the action then fails. A request to a path
without a route, or to a route that takes no proof, uses up nothing and writes nothing for the proof. Of two uses at
once, one gets `conflict`. A wrong code is `wrong_code` and uses the state up, also only at a route that takes it. A state that is used, expired, or of another session or purpose is
`ceremony_invalid`. A proof of another action is `step_up_required`. If the account got a passkey since the mail, the
proof is refused with `step_up_required`.

The account can get a passkey between this check and the commit of the action. The deletion of an account checks it again
and requires the version of the account. Other actions SHOULD do this if the mailbox must not decide them then.

## The first passkey

An account without a passkey adds its first one with an emailed proof of the action `add_passkey`. The proof starts the
ceremony, and the ceremony works in that session only. A session in a tenant is refused (`forbidden`). An account with a
passkey needs a fresh login instead: its mailbox alone MUST NOT add one. The notice of a new passkey is sent
([03](03-passkeys.md)).

The commit changes the version of the account, as a sign-in by email link does. So of a sign-in and a first passkey at
the same moment, one fails. What follows depends on the setting "with passkey", which counts as off if a provider that signs people in has it off
([20](20-provider-sign-in.md)):

| With passkey | Sign-in by email link | Other sessions, connected apps, API keys, and codes, links and recoveries that wait | Recovery key |
|---|---|---|---|
| off | Stops for this account | End in the same commit, with their tokens | Needed with the passkey if the policy `recovery_key_required` is on and the account has none. Otherwise `recovery_key_required` |
| on | Goes on | Stay | Not needed |

The session that added the passkey ends, with its sessions in tenants. The same commit opens a new one with the same
binding, the method `passkey` and the new credential, as after a signup: it is fresh, and it has the limits of a passkey
session. The answer is this session, with a new cookie value or access token. A policy that needs a login at another
provider applies to it ([09](09-external-identity.md)): without a recent one, the ceremony does not start.

With "with passkey" off, a recovery by email that waits ([06](06-recovery.md)) ends too: its link would take the account
from the new passkey without a new wait. The mailbox can start a new one where the application allows recovery by email,
with the full wait and the notices.

A user device needs no rule here: its approval needs a fresh login, so an account without a passkey has none. A machine needs
one where the application turned on machine proofs ([07](07-devices.md#approval-of-a-machine-without-a-passkey)): with "with
passkey" off, the same commit revokes the machines of the account, since the mailbox alone could approve them. With it on,
they stay.

## Mail

| Kind | Data, a secret |
|---|---|
| `email_sign_in` | `<token> <code> <minutes>` |
| `email_confirm` | `<action> <code> <minutes>` |
| `machine_confirm` | `<user code> <fingerprint> <code> <minutes>`, then on lines of their own the scope and the name of the program, then its data as it was sent |

The text of `email_confirm` SHOULD say what the action does: a thief of a session can ask for this mail.
