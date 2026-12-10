# 19 Sign-in by email link (optional)

An application with email identity ([17](17-email-identity.md)) MAY let a person sign in with a mail to the address of
the account, without a passkey. It is off by default. It is never on with end-to-end encryption ([12](12-e2ee.md)).
While it is off, its routes answer `not_found`, and every session that it opened is refused.

| Setting | Default | Meaning |
|---|---|---|
| New accounts | off | A proved address without an account gets one. The policy must allow signups by the application ([05](05-signup.md)) |
| With passkey | off | An account that has a passkey can sign in by email link too |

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
| No account | The link and the code if new accounts are on and the application agrees. Otherwise none. The limits and domain lists of open signup apply ([17](17-email-identity.md#open-signup-with-a-code)) |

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
- **The state and the code.** A wrong code is `wrong_code`. It uses the state up and counts as in
  [17](17-email-identity.md#limits). The link still works.

A token or state that is unknown, used, expired or for another purpose is `ceremony_invalid`. The same refusal answers
when something changed since the mail: the account is disabled, has a passkey and the setting does not allow it, or
another account has the address. The account is required at its version in the commit.

A request without a key proof gets a cookie, so it needs an allowed `Origin` ([04](04-sessions.md#cookie-sessions)). A
request with a key proof gets a key-bound session, also for a native application.

A new account has the lookup key as its identifier and no passkey. The policy `recovery_key_required` does not apply to
it: the mailbox is its way back. The application commits the sign-in. It learns the proved address and whether the
account is new, and it can refuse, or connect its own row of that address in the same commit. A refusal commits nothing,
so the link still works. The event is `signup` or `login`, with the target `email_link`.

## The session

A session records its **method**: `passkey` or `email_link`. The credential column holds the ID of the passkey, or the
mark `method:email_link`. A passkey whose ID starts with `method:` is refused. A session with an unknown mark is refused.

| Limit | Upper limit † |
|---|---|
| Without use | 30 days (a native session: also the limit of native sessions) |
| In all | 365 days |

- It has no time of a passkey use, so it never satisfies a fresh login, and a policy with a longest age of the passkey
  use refuses it. A policy that needs passkeys that do not sync refuses it too.
- A step-up with a passkey of the account makes it fresh as usual. The method and the limits stay.
- The removal of a passkey ends that freshness in the user's other sessions of this kind. The undo of a recovery
  ([06](06-recovery.md)) ends those that were opened since the recovery.

## Mail

The kind is `email_sign_in`, with the data `<token> <code> <minutes>`, a secret.
