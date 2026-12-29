# 13 API keys

For programs that can only send a fixed header. Off unless the application turns them on, and not recommended: a device
key ([07](07-devices.md)) or a connected app ([08](08-provider.md)) does the same without a secret that can be copied.

There are three kinds, and an application turns on each one alone. A key **of a person** acts for the user who made it. A key
[**of a tenant**](#keys-of-a-tenant) acts as the tenant. A key [**of an owner**](#keys-of-an-owner) acts as an account that only
the application knows. The sections below hold for all, except where the sections of a kind say something else.

## Form

`<prefix><secret>`. The prefix matches `^[a-z][a-z0-9_]{0,14}_$`, belongs to the application and never changes, so that
scanners find keys. The secret is 256 random bits in base64url, 43 characters. No other token has this length with the
prefix. The server stores SHA-256 of the whole text.

A key has an ID, 16 random bytes, that never changes. It has one current secret, and after a [rotation](#rotation) also older
ones for a time. Each secret is one row with the ID of its key, so the ID is not unique in the table.

## Creation

- It needs the user in person, with a fresh login, or for a person without a passkey the proof of the action of this key
  or a recent sign-in ([04](04-sessions.md#approval-without-a-passkey)). The application decides who may, and for which scopes.
- Name, scopes and lifetime are required. The lifetime is at most 90 days†. An implementation refuses a longer one and
  does not shorten it. Use does not extend it: only a person does, with a [renewal](#renewal).
- Scopes come from the list of the application, which is not empty.
- The secret is in the answer once.

## Use

- Only `Authorization: Bearer`. Never a URL, a cookie or a body.
- The level is `api_key`, the binding is `bearer`, and there is no time of a proof. It is not first-party, not fresh, and
  not a connected app. An account API never accepts it, except for the [rotation of another key](#rotation-by-another-key).
- Scopes that the application no longer offers are not given.
- The record gets the time and address of the use at most every five minutes. A new address makes an event.
- A policy that needs key-bound sessions refuses every API key. So does an application that turned them off.

## Rate limit

Each key has a limit of calls in a minute, 120 unless the application sets another number. It can set one for each kind, and
for one key, and it can turn the limit off. All secrets of a key count as one key.

- A call over the limit is `rate_limited`, with the seconds until the next minute in `Retry-After`. It writes nothing.
- Only a key that works is counted. An unknown or ended one is `unauthenticated`.
- The count is in the memory of a server process and starts at zero in each minute, so `n` processes allow up to `n` times the
  number. This is the one limit that is not in the store ([10](10-storage.md#shared-state)): a row for each call would make
  every read of a program a write.

## Rotation

A rotation gives a key a new secret. The key keeps its ID, name, scopes and end, so everything that an application stores
under the ID continues.

- It needs the same person, permission and approval as a new key with the scopes of this one, for the action of the rotation
  ([04](04-sessions.md#approval-without-a-passkey)).
- The request names the **overlap**: the seconds that the older secrets still work, at most 30 days†. A longer one is
  `invalid_request`. Each older secret, also one of an earlier rotation, ends at its own end or at the end of the overlap,
  whichever is first. A rotation never makes the time of an older secret longer.
- An overlap of 0 deletes the older secrets in the same commit. This is the answer to a leaked secret.
- The new secret is in the answer once. Its row has the time of the rotation as its creation, and no last use.
- An ended key is `not_found`. Of two rotations at the same moment one commit fails with `conflict`.

### Rotation by another key

A program can rotate the keys of its own owner, if the application names one of its scopes for this. It is off by default.

- The caller is an API key with that scope. The request names another key, by its ID. A key that names itself is `forbidden`:
  otherwise a thief with a secret that a rotation replaced could take the new one.
- The other key MUST have the same owner: the same person in the same tenant, the same tenant, or the same
  owner with the same label. Any other
  one is `not_found`.
- A secret of the caller that a rotation replaced is `forbidden` too, also for another key. Otherwise its thief could rotate a
  second key with this scope, and come back through it after the overlap.
- The commit has a precondition on the caller's key, and for a key of a person it changes the version of the user, so a key that is revoked or rotated at the same moment rotates nothing.
- The caller gets the new secret, and so all scopes of the other key. The application can refuse in the commit. Two keys with
  this scope can rotate each other: after a leak of one, a person rotates or ends both.
- No request with a key renews a key, makes one or ends one.

## Renewal

A renewal gives a key a new end, counted from now, with the upper limit of a new key of its kind. The secret stays.

- It needs the same person, permission and approval as a new key with the scopes of this one, for the action of the renewal.
  There is no limit on the number of renewals: a person confirms each one.
- Only the current secret gets the new end. Older secrets keep theirs, but none ends after its key.
- An ended key is `not_found`. A new end can be earlier than the old one.

## List

A list has one entry for each key that works: its ID, name, scopes and end, and the creation, last use and address of the
current secret. A key of a tenant or an owner has its maker, and a key of an owner its label. `older` has the older secrets
that still work, each with its creation, the time when it was replaced, its end, its last use and its address. So the person
sees if a program still sends an old secret. No list has a secret or its hash.

A server can read the keys that end in a given time, without the older secrets, to tell their owners.

## End

A key ends with its lifetime, when its user ends it, with "log out everywhere", a recovery or the undo of one, and when the
user is disabled. Ending it ends all its secrets, needs no fresh login and works while the key is in use.
A rotation at the same moment does not stop it, and MUST NOT leave a secret that works: the commit of a rotation and the commit
that ends the key wait for each other.

The events are `api_key_create`, `api_key_use` (a new address), `api_key_rotate`, `api_key_rotate_by_key`, `api_key_renew` and
`api_key_revoke`.

## Keys of a tenant

An integration of an organization should not stop when the person who set it up leaves. A key of a tenant
([14](14-tenants.md)) therefore belongs to the tenant and to no person. Its table is the feature `tenant_keys`
([10](10-storage.md#features)).

- **Subject:** the tenant. A request with the key has no user, so nothing that needs a user accepts it. The level, the
  binding and the missing time of a proof are as for a key of a person.
- **Prefix:** an application that has both kinds MUST give them two prefixes, so that the prefix alone says which one a
  secret is.
- **Who may:** the application decides who may list, make and revoke the keys of a tenant. Nobody may unless it says so.
  The commit has a precondition on the membership of that person as it was before the decision, so a manager who is
  suspended or loses a role meanwhile cannot finish. A suspended member MUST be refused before the application
  decides, because the root session of that person stays open. Anyone else gets `not_found`, as for an unknown tenant. The root
  tenant has no such keys.
- **Creation** needs the same approval as a key of a person, for the action of this key
  ([04](04-sessions.md#approval-without-a-passkey)). The lifetime is at most 366 days†. The commit has a precondition on
  the row of the tenant.
- **Renewal** has the same upper limit of 366 days†.
- **The person who made it** stays in the row, for the log only. It gives no rights and no check reads it.
- **Where it works:** in its tenant, and on a path or host that names no tenant. A request in another tenant refuses it.
- **Events:** `tenant_key_create`, `tenant_key_use` (a new address), `tenant_key_rotate`, `tenant_key_rotate_by_key`,
  `tenant_key_renew` and `tenant_key_revoke` have the tenant, and the key's ID as the target.

A key of a tenant ends with its lifetime, when a manager of the tenant revokes it, and with the tenant. It does **not**
end when the person who made it logs out everywhere, recovers the account, leaves the tenant, is disabled or deletes the
account. An application that wants this revokes the keys itself.

## Keys of an owner

Many applications have accounts of their own, such as a customer, a shop or a project, that are no tenants here. A key of an
owner belongs to such an account. Its table is the feature `owner_keys` ([10](10-storage.md#features)), and it needs no
tenants.

- **Owner:** the application's own ID of the account, 1 to 64† visible ASCII characters. The library does not know if the
  account exists. In a request, a text that no owner can have is `not_found`.
- **Subject:** the owner. A request with the key has no user, so nothing that needs a user accepts it. The level, the binding
  and the missing time of a proof are as for a key of a person. The proof also has the label of the key and the person who
  made it, if there is one.
- **Labels:** the application offers one or more labels, for example `live` and `test`, each with a prefix of its own. A label
  has 1 to 32 characters of `a-z`, `0-9` and `_`. It is in the row and never changes. The label of the prefix MUST be the
  label of the row, otherwise the key is refused.
- **Prefix:** no prefix of a label can be the prefix of another label or of another kind.
- **Who may:** the application decides who may list, make, rotate, renew and revoke the keys of an owner. Nobody may unless it
  says so. Anyone else gets `not_found`, as for an owner that does not exist. The session MUST be one outside tenants. The
  library has no row of the account: an application that needs a precondition on one adds it in its hook of the commit.
- **Creation** needs the same approval as a key of a person, for the action of this key
  ([04](04-sessions.md#approval-without-a-passkey)). The lifetime is at most 366 days†, also after a renewal.
- **The person who made it** stays in the row, also after a rotation or a renewal. It gives no rights in the library. The
  application can read it.
- **Where it works:** on a path or host that names no tenant. A request in a tenant refuses it.
- **Events:** `owner_key_create`, `owner_key_add`, `owner_key_use` (a new address), `owner_key_rotate`,
  `owner_key_rotate_by_key`, `owner_key_renew` and `owner_key_revoke` have the key's ID as the target. `owner_keys_end` has the
  owner.

A key of an owner ends with its lifetime, when a person who may revokes it, and when the application ends all keys of the
owner. The library does not know when an account closes: the application MUST commit that end with the change that closes it.
A key does **not** end when the person who made it logs out everywhere, recovers the account, is disabled or deletes the
account.

### Adding a key by its hash

Server code of the application can add a key of an owner without a person, for example when a program asks for a key and a person
approves it in another way, or for keys that the application had before. It gives the SHA-256 of the whole text, never the
text.

- The label, the name, the scopes and the end are checked as for a new key. The end is required, at most 366 days† from now.
- The secret MUST have the [form](#form) of a key with the prefix of its label. The library sees only the hash and cannot
  check this: a key with another form never works.
- A hash that is there already fails the commit.
- No route does this.
