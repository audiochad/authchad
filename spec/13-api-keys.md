# 13 API keys

For programs that can only send a fixed header. Off unless the application turns them on, and not recommended: a device
key ([07](07-devices.md)) or a connected app ([08](08-provider.md)) does the same without a secret that can be copied.

There are two kinds, and an application turns on each one alone. A key **of a person** acts for the user who made it. A key
[**of a tenant**](#keys-of-a-tenant) acts as the tenant. The sections below hold for both, except where the last one says
something else.

## Form

`<prefix><secret>`. The prefix matches `^[a-z][a-z0-9_]{0,14}_$`, belongs to the application and never changes, so that
scanners find keys. The secret is 256 random bits in base64url, 43 characters. No other token has this length with the
prefix. The server stores SHA-256 of the whole text.

## Creation

- It needs the user in person, with a fresh login, or for a person without a passkey the proof of the action of this key
  or a recent sign-in ([04](04-sessions.md#approval-without-a-passkey)). The application decides who may, and for which scopes.
- Name, scopes and lifetime are required. The lifetime is at most 90 days†. An implementation refuses a longer one and
  does not shorten it. Use does not extend it, and there is no renewal.
- Scopes come from the list of the application, which is not empty.
- The secret is in the answer once.

## Use

- Only `Authorization: Bearer`. Never a URL, a cookie or a body.
- The level is `api_key`, the binding is `bearer`, and there is no time of a proof. It is not first-party, not fresh, and
  not a connected app. An account API never accepts it.
- Scopes that the application no longer offers are not given.
- The record gets the time and address of the use at most every five minutes. A new address makes an event.
- A policy that needs key-bound sessions refuses every API key. So does an application that turned them off.

## End

A key ends with its lifetime, when its user ends it, with "log out everywhere", a recovery or the undo of one, and when the
user is disabled. Ending it needs no fresh login and works while the key is in use.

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
- **No renewal.** To replace a key, make a second one, move the program to it, then revoke the first. Both work until then.
- **The person who made it** stays in the row, for the log only. It gives no rights and no check reads it.
- **Where it works:** in its tenant, and on a path or host that names no tenant. A request in another tenant refuses it.
- **Events:** `tenant_key_create`, `tenant_key_use` (a new address) and `tenant_key_revoke` have the tenant, and the
  key's ID as the target.

A key of a tenant ends with its lifetime, when a manager of the tenant revokes it, and with the tenant. It does **not**
end when the person who made it logs out everywhere, recovers the account, leaves the tenant, is disabled or deletes the
account. An application that wants this revokes the keys itself.
