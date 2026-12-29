# 22 Passwords (optional)

An application MAY let a person sign in with an identifier and a password, without a passkey. It is NOT RECOMMENDED:
a password can be phished, guessed and reused, and passkeys stay the default ([decision 012](../docs/decisions/012-passwords.md)).
An implementation puts it behind a build option that is off by default, and behind a setting that is off by default.
It is never on with end-to-end encryption ([12](12-e2ee.md)), or with a policy that needs device-bound passkeys. While
the setting is off, its routes answer `not_found`, every session that it opened is refused, and nothing is written. An
adapter whose setting is fixed when it builds its routes leaves them out; a request to their paths then uses up no proof
of its headers, as any path without a route.

Every count of this spec needs the client address of the request ([10](10-storage.md#shared-state)). A server that has
none (no connection address, or proxy settings that give none) answers `backend` at sign-in, signup, a password proof and
the check of an old password, before any write or hash and for every identifier alike: it is set up wrong.

| Setting | Default | Meaning |
|---|---|---|
| New accounts | off | A person can sign up with a password. The policy must allow the mode of the signup ([05](05-signup.md)) |
| With passkey | off | An account that has a passkey can sign in with its password too |
| Delete account | off | A [password proof](#password-proof) is enough to delete an account ([18](18-account.md#deletion)) |
| Approve access | off | A password proof of its details, or a sign-in in the last 5 minutes, is enough for a new, rotated or renewed API key and a consent with write scopes ([04](04-sessions.md#approval-without-a-passkey)), and with machine proofs for a machine ([07](07-devices.md#approval-of-a-machine-without-a-passkey)) |
| Shortest password | 15 code points | Only higher |
| Memory, passes | 19,456 KiB, 2 | Only higher, up to 1 GiB† and 16† |

## The password

- A password is text of at least 15† code points after Unicode NFKC, and at most 256†. A longer one is
  `invalid_request`, before any read and any hash. A shorter new one is `weak_password`.
- There are no rules of composition and no forced change (NIST SP 800-63B-4). Spaces count as characters.
- The application MAY refuse a new password, for example one in a list of breached passwords: `weak_password`. The
  library ships no list.
- The server MUST NOT store, log or send a password.

## The hash

| Part | Value |
|---|---|
| Algorithm | Argon2id, version 0x13 (RFC 9106) |
| Memory, passes, lanes | 19,456 KiB, 2, 1: the profile. A setting can only make them higher |
| Salt | 16 random bytes for each hash |
| Output | 32 bytes |
| Secret (the pepper) | 32 bytes, HKDF of the master key with the label `<namespace>/password-pepper` ([00](00-conventions.md#server-keys)) |
| Input | The password in NFKC, as UTF-8 |
| Stored | A PHC string, and the name of the pepper: the first 8 bytes of `<namespace>/password-pepper-id`, base64url |

- The pepper is never stored. A hash with the name of an older master key's pepper verifies if the server has that key
  as a previous one, and the next good sign-in rehashes it.
- The comparison of the output is in constant time.
- A stored hash whose costs are outside the bounds of the server, or that does not parse, verifies as a dummy and is
  wrong.
- A right password whose hash has an older pepper, older costs or another scheme is rehashed with the profile and the
  current pepper, in the commit of the session.

### Older costs

A server that raises the memory or the passes still has hashes of the older costs, and their verify takes another time.
The server declares at start each older cost set that the table still has. Every verify then runs one Argon2id for the
current costs and one for each declared older set: the stored hash in its place, a dummy of the same costs in the others.
So an account of older costs takes the time of every other sign-in. A hash of older costs that are not declared verifies
in the place of the current costs and takes another time: the operator who raises the costs MUST declare the old ones
until a count of the hashes of other costs than the current ones is 0. The rehash at each good sign-in brings the count
down.

## Signing in

1. The client sends an identifier and a password. The identifier is the lookup key of [01](01-model.md); a longer one
   than 254 bytes, an empty one, or one with a control character is `invalid_request`.
2. The server reads the account of the identifier, the password of that account, and its passkeys. For an unknown
   identifier it reads them for a user ID that no account has.
3. The try takes a place in two counts of an hour, before any hash: 30† for the client address, and 10† for the
   identifier, whether or not an account has it. A try with a valid [device token](#device-tokens) of this account
   counts 10† for the pair of the token and the identifier instead of the count of the identifier. A full count is
   `rate_limited`. A place frees itself after the hour. The places commit before the hash, so two tries at once cannot
   both take the last one.
4. The server verifies the password once. It verifies against the stored hash if the account is not disabled, has a
   password, and has no passkey or has the setting "with passkey". Otherwise it verifies against a **dummy hash**: one
   hash of a random password with the profile and the current pepper, made at start.
5. A wrong password and every case of step 4 that used the dummy answer `wrong_credentials`, with no more writes.
6. A right password opens a session in the same commit, unless the account has TOTP ([23](23-totp.md#signing-in)). The commit changes the version of the account, and requires the
   password row at its version, or replaces it with a rehash. The event is `login`, with the target `password`. The
   answer has a new device token of the identifier.

Up to the answer, the reads, the writes and the work of the hash MUST be the same for every identifier. The hash runs on
its own thread. A server MUST bound the hashes at once; a request that waits longer than 5 seconds† for its turn is
`rate_limited`, with `Retry-After: 5`. A request without a key proof gets a cookie, so it needs an allowed `Origin`
([04](04-sessions.md#cookie-sessions)). A request with a key proof gets a key-bound session.

### Device tokens

The count of an identifier lets anyone who knows the identifier use up its hour. Device tokens (OWASP "device
cookies") keep that from the devices that signed in before:

- A right password gets a device token: a sealed state ([00](00-conventions.md)) of its own kind, `password_device`,
  with the SHA-256 of the lookup key of the identifier, the user ID and the time of the last change of the password, for
  180† days. It is not single use.
- A page gets it in a cookie: `HttpOnly`, `Secure`, `SameSite=Strict`, for the path of the API only. A client with a key
  proof gets it in the answer (`device_token`) and sends it back in the body of its next sign-ins.
- A try with a token counts for the pair only if its seal is valid, it names the same identifier, and the lookup of
  step 2 finds the same account, not disabled, with a password of the same change time. Any other token (of another
  identifier, expired, forged, or of an account whose password changed, that was deleted or disabled, or whose
  identifier another account has now) counts as none. The check is one MAC and the same comparisons for every
  identifier, an unknown one against the user ID of nobody and no password. A token is only issued after a right
  password: it shows nothing that the person did not know. A rehash does not change the change time.
- A wrong password with a token counts for the pair: a stolen token gives no more than 10† guesses an hour.

So a person who knows an identifier can block sign-ins with a password **from new devices** for that identifier, an hour
at a time, renewed each hour. Devices that signed in before are not blocked. Passkeys and email links are not affected.

## Signing up

With "new accounts" on (else `signup_closed`), a person signs up with an identifier, a display name and a password, with the permission of
[05](05-signup.md): open, by the application, or an invite. In a tenant, only an invite of the tenant. With email
identity ([17](17-email-identity.md)), only an invite that names the address gives the permission, because nobody proved
the address otherwise. An identifier that exists is `taken`, as at every signup: without email identity, a signup can
therefore show that an identifier exists ([THREATS](../THREATS.md#passwords)). The policy `recovery_key_required` does not
apply. The event is `signup`, with the target `password`.

Before the hash, the server checks "new accounts", the mode of the policy, the tenant and the invite, without writes,
and decides a place in a count of an hour of the client address: 30†, else `rate_limited`. Then it checks the new
password ([the rules](#the-password) and the application's check). It commits the place only then, and only then hashes.
The commit of the account checks again. A refused signup therefore costs no hash, and a refused password no place.

## The session

The method is `password`. The credential column is empty. The session has the limits and the rules of the sessions of
[19](19-email-links.md#the-session): 30† days without use, 365† days in all, never a fresh login, refused by a policy
with a longest age of the passkey use and by one that needs passkeys that do not sync. While "with passkey" is off, a
session of an account that has a passkey is refused when it renews or opens one in a tenant.

## Password proof

A person without a passkey confirms one named action with the password. It is no fresh login: an action accepts it only
if the server names that action for it.

1. In a session and in person, the client sends the action (1 to 64 characters of `a-z`, `0-9` and `_`) and the password.
   The try takes a place in two counts of an hour: 30† for the client address, and 10† for the account
   (`password_proof_user`), apart from the counts of [signing in](#signing-in). Only a session of the account fills its
   count, so nobody outside can block the owner's proofs by filling the count of the identifier. The cost: a thief of a
   session gets 10† guesses an hour through proofs, beside the guesses of sign-in. An account with a passkey gets
   `step_up_required`, and one without a password `not_found`.
2. A wrong password is `wrong_credentials`. A right one answers a sealed proof with the account, the session and the
   action. It works for 5 minutes†, in that session only. The commit that issues it requires the password row at the
   version that was verified: a change at the same moment gives no proof.
3. The client sends it in the header `password-proof` of the request for the action. The server commits its single-use
   mark when a route that takes the proof runs, before the action runs: a path without a route uses up nothing. Of two
   uses at once, one is refused. A proof of another session, or used, is `ceremony_invalid`; of another action,
   `step_up_required`. If the account got a passkey since, the proof is refused with `step_up_required`.

## Adding, changing and removing

| Action | Needs | Effect |
|---|---|---|
| Add or change (`set_password`) | A passkey use in the last 15 minutes, or a proof of `set_password`: emailed, at a provider, or a password proof | The row is new or replaced. The other sessions with the method `password` end, with their tokens. The notice `password_changed` with `added` or `changed` |
| Remove (`remove_password`) | The same, with the action `remove_password` | The row is deleted. Every session with the method `password` ends, the caller's too: the answer says if it did (`session_ended`), so that a client forgets it. The notice with `removed` |

- A new password follows [the rules](#the-password).
- An account with a passkey adds one only while "with passkey" is on (else `passkey_required`), and only with a passkey
  use.
- The last way in cannot be removed: without a passkey, an address that gets email links, or an identity of a provider
  that signs in, the removal is `last_sign_in`. The commit requires that identity at its version.
- The first passkey of an account ([19](19-email-links.md#the-first-passkey)) deletes the password in the same commit,
  unless "with passkey" is on for every method without a passkey. A password proof of `add_passkey` starts it.
- A recovery ([06](06-recovery.md)) and a deletion ([18](18-account.md)) delete the password. Every deletion of the
  password deletes its TOTP ([23](23-totp.md)) in the same commit.
- A person who forgot the password resets it with an emailed proof of `set_password` where the application has email
  identity and email links, and otherwise by recovery.

## Imported hashes

A server MAY import Argon2 hashes of another system, so that its people need no reset. There is no route: it is server
code, like a carry-over ([21](21-carry-over.md)).

- An import is a PHC string of `argon2id`, `argon2i` or `argon2d` with at least 8 MiB of memory and 1 pass, within the
  bounds of the server, without a pepper. Anything else is `invalid_request`. Other schemes are not supported: those
  people reset with an emailed proof.
- One commit for each account. A user with a password gets nothing, so a second run changes nothing and never takes back
  a rehash. The scheme is `imported-argon2`. The event is `password_import`.
- The input of an imported hash is the password as typed, not in NFKC.
- The next good sign-in rehashes it to the profile with the pepper, in the commit of the session.
- **Equal work.** The server declares at start a sample hash of each set of parameters that the table still has. While
  there is one, every verify runs one Argon2 for the profile and one for each sample: the stored hash in its place, a
  dummy of the same shape in the others. Each sign-in is slower while imports remain. A row whose parameters match no
  sample verifies in the place of the first one and takes another time, so declare one sample for each distinct set.
  A count of the imported rows tells when the samples can go.

## Checking an old password

An application that moves its own old login MAY check an old Argon2 hash once, and use the result as the permission to
create an account or a passkey ([05](05-signup.md)). The check runs exactly one Argon2 for every request: against the
stored hash, or against a dummy of the shape of a sample hash for an unknown person, a person without a hash and a text
that does not parse. It has the counts of [signing in](#signing-in), without device tokens. A password of more than 256†
code points is `invalid_request` before any read. The hashes at once are bounded as at sign-in, with the same wait.
Other schemes are not supported.

## Mail

| Kind | Data |
|---|---|
| `password_changed` | `added`, `changed` or `removed`. No link, no secret |

## Storage

The optional table feature `passwords` ([10](10-storage.md)) has the table `passwords`: the user ID as key, the scheme
(`argon2id` or `imported-argon2`), the PHC string, the name of the pepper (none for an import), the time of the first
password and of the last change, and the version. An index on the scheme counts the imports. A server with the setting
on MUST NOT start without the table.
