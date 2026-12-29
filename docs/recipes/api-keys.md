# API keys

An API key is a secret a program sends with a request. Anyone who copies it can use it. API keys are off by default. Prefer a [device key](devices.md) for your own tools or a [connected app](connected-apps.md) for third-party software.

Suppose a reporting tool can send only a fixed header. It needs to read reports. Enable API keys with the single permission `reports:read`.

```rust
use auth_chad::api_key::ApiKeys;
use auth_chad::axum::{ApiKey, Auth, Hooks};
use auth_chad::{Authenticated, Error, Store};

fn turn_on<S: Store, H>(auth: Auth<S, H>) -> Result<Auth<S, H>, Error> {
    Ok(auth.with_api_keys(ApiKeys::new("example_", &["reports:read"])?))
}

struct App;

impl<S: Store> Hooks<S> for App {
    async fn may_create_key(&self, _who: &Authenticated, scopes: &[&str]) -> bool {
        scopes == ["reports:read"]
    }
}

async fn reports(key: ApiKey) -> Result<String, auth_chad::axum::Refused> {
    if !key.0.has_scope("reports:read") {
        return Err(auth_chad::Code::Forbidden.into());
    }
    Ok(format!("reports of {}", key.user()?))
}
```

The creation hook limits which keys the tool can obtain. The handler checks the permission again on each request. A key without `reports:read` gets `forbidden`.

| Call | Does |
|---|---|
| `POST /auth/keys` with `name`, `scopes`, `lifetime` in seconds | Makes a key. Needs a fresh login, or a proof of this key. `secret` is in the answer once |
| `GET /auth/keys` | Lists them, with the last use and its address (up to five minutes old) |
| `POST /auth/keys/{id}/rotate`, `POST /auth/keys/{id}/renew` | A new secret, or a new end. See [Rotate and renew](#rotate-and-renew) |
| `DELETE /auth/keys/{id}` | Ends one, with all its secrets |

In the browser: `newApiKey({ name, scopes, days })`, `apiKeys()`, `endApiKey(id)`. Show the secret once, and keep it nowhere.

A person without a passkey needs `approve_access` on for the method of the proof, in `EmailLinks` or `ProviderSignIn`. In
the first 5 minutes after the sign-in, the sign-in is enough. Later the person needs a proof of exactly this key: `confirmApiKey(ask)`, then `newApiKey({ ...ask, proof: { state, code } })`. Your mailer gets
`Mail::Confirm` with `about: Some(About::ApiKey { name, scopes, lifetime })`: name the key in the mail, as quoted text that it cannot end:
`format!("the API key {name:?}")` in plain text, escaped for HTML in an HTML mail. For a
new login at a provider, `apiKeyAction(ask)` is the action of `confirmWithProvider`.

`Hooks::commit_api_key` gets each new key (its ID, name, scopes and end, never the secret): add the row of your activity log
to the same commit.

- A key lives at most 90 days. A person can [renew](#rotate-and-renew) it as often as needed. Use does not extend it.
- Only `ApiKey` accepts a key. `FirstParty`, `InPerson`, `FreshLogin` and `ConnectedApp` refuse it, and so does the whole
  account API, except the [rotation of another key](#let-a-program-rotate-keys). A route for both a user and a key decides with `Caller`.
- `ApiKey` is the user that made the key, not the user in person. Let a key read before you let it write.
- Tell your users: never in a page, an app or a repository. The prefix lets secret scanners find it. Never change the
  prefix: every key stops working.
- `Policy.key_bound` refuses every key. Without `with_api_keys`, no key works.
- Do not log the `Authorization` header.

## Keys of a tenant

A key of a person ends when that person leaves. A key of a [tenant](tenants.md) belongs to the organization, so it does not. Suppose Alice connects the billing system of Acme to your app. She leaves in March, and the invoices must still arrive in April.

```rust
use auth_chad::api_key::ApiKeys;
use auth_chad::axum::{Auth, Hooks, Refused, TenantKey};
use auth_chad::core::member;
use auth_chad::core::rows::MemberState;
use auth_chad::{Authenticated, Code, Error, Store, Tenant};

auth_chad::core::member_columns! {
    pub struct Role { role: String }
}

struct Owners;

impl<S: Store> Hooks<S> for Owners {
    async fn may_manage_keys(&self, store: &S, who: &Authenticated, tenant: Tenant, _scopes: &[&str]) -> bool {
        let Ok(user) = who.user() else { return false };
        let found = member::read::<Role>(store, tenant, user).await;
        matches!(found, Ok(Some(m)) if m.state == MemberState::Active && m.columns.role == "owner")
    }
}

fn turn_on_for_tenants<S: Store, H>(auth: Auth<S, H>) -> Result<Auth<S, H>, Error> {
    auth.with_tenant_keys(ApiKeys::new("example_org_", &["invoices:read"])?)
}

async fn invoices(key: TenantKey) -> Result<String, Refused> {
    if !key.0.has_scope("invoices:read") {
        return Err(Code::Forbidden.into());
    }
    Ok(format!("invoices of {}", key.tenant()))
}
```

An owner of Acme makes the key, and the handler gets the tenant instead of a user. Select your rows by `key.tenant()`: the key has no person whose rights you could check.

- **Tables:** the features `tenants` and `tenant_keys`, for example `auth-chad feature sqlite tenant_keys`.
- **Prefix:** another one than the prefix of `with_api_keys`. Call `with_tenant_keys` after it: the same prefix is refused.
- **Who:** `may_manage_keys` decides for the list (`scopes` is empty), a new key, a rotation, a renewal and a revocation. The default is nobody. A person who may not gets `not_found`, and so does a suspended member, before your hook runs.

| Call, at the login origin with the root session | Does |
|---|---|
| `POST /auth/tenants/{name}/keys` with `name`, `scopes`, `lifetime` in seconds | Makes a key, for at most 366 days. Needs a fresh login, or a proof of this key. `secret` is in the answer once |
| `GET /auth/tenants/{name}/keys` | Lists them, with `created_by` and the last use |
| `DELETE /auth/tenants/{name}/keys/{id}` | Ends one |

In the browser: `newTenantKey(tenant, { name, scopes, days }, proof?)`, `tenantKeys(tenant)`, `endTenantKey(tenant, id)`. A manager without a passkey uses `confirmTenantKey(tenant, ask)` first, and your mailer gets `About::TenantKey`. For a new login at a provider, `tenantKeyAction(tenantId, ask)` is the action, with the ID of the tenant and not its name.

- **Replace a secret without a gap:** [rotate](#rotate-and-renew) the key with an overlap. Its ID stays.
- **When a person leaves,** their keys of the tenant stay. Show the owner the keys with that `created_by`, and offer to revoke them: the person can have a copy.
- **Your log:** `Hooks::commit_tenant_key` gets each new key. Add your row to the same commit.
- **Decide in one handler:** `TenantKey` accepts only these keys and `ApiKey` only the keys of people. A route for both takes `Caller`.

## Keys of your own accounts

Your app can have accounts that are no [tenants](tenants.md) in authchad: customers, shops or projects in your own tables. A key can belong to such an account, the **owner** of the key. The owner is your own ID of the account, for example `acct_42`.

Suppose a shop system must read the orders of the account `acct_42`, first with test data and then live. Offer two **labels**, `live` and `test`, each with a prefix of its own.

```rust
use auth_chad::api_key::owner::OwnerKeys;
use auth_chad::axum::{Auth, Hooks, OwnerKey, Refused};
use auth_chad::core::OwnerId;
use auth_chad::{Authenticated, Code, Error, Store, UserId};

/// Your own table says who runs an account.
async fn runs(_user: UserId, account: &str) -> bool {
    account == "acct_42"
}

struct Accounts;

impl<S: Store> Hooks<S> for Accounts {
    async fn may_manage_owner_keys(&self, _: &S, who: &Authenticated, owner: OwnerId, _scopes: &[&str]) -> bool {
        let Ok(user) = who.user() else { return false };
        runs(user, owner.as_str()).await
    }
}

fn turn_on_for_accounts<S: Store, H>(auth: Auth<S, H>) -> Result<Auth<S, H>, Error> {
    let labels = [("live", "example_live_"), ("test", "example_test_")];
    auth.with_owner_keys(OwnerKeys::new(&labels, &["orders:read", "orders:write"])?)
}

async fn orders(key: OwnerKey) -> Result<String, Refused> {
    if !key.has_scope("orders:read") {
        return Err(Code::Forbidden.into());
    }
    Ok(format!("{} orders of {}", key.label(), key.owner()))
}
```

A person who runs `acct_42` makes the key, and the handler gets the account and the label. A key of another account can never read these orders, because the handler takes the owner from the key and not from the request.

- **Table:** the feature `owner_keys`, for example `auth-chad feature sqlite owner_keys`. It needs no tenants.
- **Owner:** 1 to 64 visible ASCII characters. The library does not know if the account exists: your hook decides.
- **Prefixes:** one for each label, and other ones than those of the other kinds. Call `with_owner_keys` after `with_api_keys`: a prefix that is in use is refused. Never change a label or a prefix: its keys stop working.
- **Who made it:** `key.created_by()` is the person, or `None` for a key that your server added. The key stays when that person leaves. Decide what this means for your app.

| Call, with a session outside tenants | Does |
|---|---|
| `POST /auth/owners/{owner}/keys` with `label`, `name`, `scopes`, `lifetime` in seconds | Makes a key, for at most 366 days. Needs a fresh login, or a proof of this key. `secret` is in the answer once |
| `GET /auth/owners/{owner}/keys` | Lists them, with `label`, `created_by` and the last use |
| `POST /auth/owners/{owner}/keys/{id}/rotate`, `POST …/renew` | A new secret, or a new end. See [Rotate and renew](#rotate-and-renew) |
| `DELETE /auth/owners/{owner}/keys/{id}` | Ends one, with all its secrets |

In the TypeScript client: `newOwnerKey(owner, { label, name, scopes, days }, proof?)`, `ownerKeys(owner)`, `endOwnerKey(owner, id)`. A person without a passkey uses `confirmOwnerKey(owner, ask)` first, and your mailer gets `About::OwnerKey`. For a new login at a provider, `ownerKeyAction(owner, ask)` is the action.

**Your own terms of a key**, such as a spending limit, belong in a table of yours, by the ID of the key. `Hooks::commit_owner_key` gets each new key: add your row to the same commit. Lock the row of the account there too, so that nobody makes a key while the account closes.

**When an account closes**, end its keys in the same commit. The library cannot see it:

```rust
use auth_chad::api_key;
use auth_chad::axum::Service;
use auth_chad::core::OwnerId;
use auth_chad::{Error, Tenant, UserId, Write};

fn close_account<A: Service>(auth: &A, by: UserId, account: &str) -> Result<Vec<Write>, Error> {
    let p = auth.auth();
    let owner = OwnerId::parse(account).ok_or(auth_chad::Code::NotFound)?;
    Ok(api_key::owner::end_all(&p.ctx(Tenant::ROOT, None), &mut p.draws(), Some(by), owner))
}
```

Commit these writes with your own change of the account ([own tables](own-tables.md)).

## Rotate and renew

A **rotation** gives a key a new secret. The ID, name, scopes and end stay, so your rows by the key's ID continue. A **renewal** gives a key a new end and keeps the secret. Both work for every kind of key.

Suppose a key ends in a week, and the program that uses it runs on ten servers. Alice renews the key for another year. Then she rotates it with an overlap of 7 days, and puts the new secret on the servers one after the other. The old secret works until the overlap ends.

| Call, below the path of the keys of a person, a tenant or an owner | Does |
|---|---|
| `POST …/keys/{id}/rotate` with `overlap` in seconds, at most 30 days | Answers `id`, `secret` (once), `expires` and `overlap_until`. The older secrets end after the overlap |
| `POST …/keys/{id}/renew` with `lifetime` in seconds from now | Answers `id` and `expires`. At most 90 days for a key of a person, 366 for the others |

In the TypeScript client: `rotateApiKey(id, { overlapDays }, proof?)` and `renewApiKey(id, { days }, proof?)`, and for the other kinds `rotateTenantKey(tenant, id, …)`, `renewTenantKey(tenant, id, …)`, `rotateOwnerKey(owner, id, …)` and `renewOwnerKey(owner, id, …)`.

- **A secret leaked:** rotate with an overlap of 0. Every older secret ends at once. Or end the key.
- **Is the old secret still in use?** The list has `older` for each key: the replaced secrets that still work, with their last use. `created` and `last_used` of the key are those of the current secret.
- **Approval:** the same as for a new key, a fresh login or a proof. A person without a passkey uses `confirmKeyRotation({ id, overlapDays, tenant or owner })` or `confirmKeyRenewal({ id, days, tenant or owner })`, and sends the code with the same values. Your mailer gets `About::RotateKey` or `About::RenewKey`, with the name and the scopes of the key. For a provider: `rotateKeyAction(id, overlapSeconds(days))` and `renewKeyAction(id, days)`.
- **Who:** your hook of a new key decides, with the scopes of the key: `may_create_key`, `may_manage_keys` or `may_manage_owner_keys`.
- **Your log:** `Hooks::commit_key_change` gets each rotation and renewal. Add your row to the same commit.
- **A key that ended** has no renewal: make a new one. [Warn people before](#keys-that-end-soon).

### Let a program rotate keys

A program can rotate the keys of its own owner, if you name one of your scopes for it:

```rust
use auth_chad::Error;
use auth_chad::api_key::owner::OwnerKeys;

fn offer() -> Result<OwnerKeys, Error> {
    let labels = [("live", "example_live_"), ("test", "example_test_")];
    OwnerKeys::new(&labels, &["orders:read", "keys:rotate"])?.with_rotation("keys:rotate")
}
```

```bash
curl https://api.example.com/auth/keys/rotate -H "Authorization: Bearer $ROTATION_KEY" \
  -H "Content-Type: application/json" -d '{"id": "<id of the other key>", "overlap": 86400}'
```

The answer has the new secret of the other key. The scope is one that a person sees when they make the key, so give it to a key that does nothing else.

- **Whoever has such a key can use every key of that owner**, with all their scopes: the answer is a secret. After a leak of it, end it, and rotate the other keys with an overlap of 0.
- A key never rotates itself (`forbidden`), and never renews, makes or ends a key. Nor does it rotate another key with a secret that a rotation replaced: put its new secret in place first. Give the scope to one key of an owner only: two such keys can rotate each other.
- The other key has the same owner, and for `OwnerKeys` the same label. Any other one is `not_found`.
- `commit_key_change` gets the calling key in `by`. If your own terms of the two keys differ, for example a spending limit, refuse there.
- `ApiKeys::with_rotation` does the same for keys of a person and of a tenant.

## Limit the calls of a key

Each key can make 120 calls in a minute. This is on for every kind. One more call gets `429` with `rate_limited`, and `Retry-After` has the seconds to wait. Change the number for a kind, or for one key:

```rust
use auth_chad::axum::{Auth, Hooks, KeyRates};
use auth_chad::{Authenticated, Store};

fn limits<S: Store, H>(auth: Auth<S, H>) -> Auth<S, H> {
    auth.with_key_rates(KeyRates { owner: Some(600), ..KeyRates::default() }) // people and tenants keep 120
}

struct Plans;

impl<S: Store> Hooks<S> for Plans {
    async fn key_rate(&self, _: &S, key: &Authenticated, usual: Option<u32>) -> Option<u32> {
        if key.key_note().is_some_and(|note| note.label == "test") { Some(30) } else { usual }
    }
}
```

A live key of an account now has 600 calls in a minute, and a test key 30.

- `None` is no limit. `with_key_rates(KeyRates::all(None))` turns the limit off for every kind. `Some(0)` refuses every call.
- `key_rate` can decide by the key (`key.level()`), the owner (`key.subject()`), the label or a scope. It runs for each request with a key: read from memory, not from the database.
- All secrets of a key count together, so a rotation does not double the number.
- Each server process counts in its own memory, and a restart starts at zero. Three processes allow up to three times the number. It bounds the load of a program in a loop. It is no quota: count in your own tables what you bill.
- The [limit by client address](load-balancer.md) is another one: it counts the calls of the routes that need no session.

## Keys that end soon

A program stops when its key ends. Read the keys that end soon once a day, and tell the people who can renew them:

```rust
use auth_chad::api_key;
use auth_chad::axum::Service;
use auth_chad::{Error, Tenant};

const DAY: u64 = 86400;

async fn warn<A: Service>(auth: &A) -> Result<(), Error> {
    let p = auth.auth();
    for key in api_key::owner::ending(&p.ctx(Tenant::ROOT, None), p.store, 14 * DAY).await? {
        println!("{} of {} ends at {}", key.id, key.owner, key.expires.0); // queue a mail of yours here
    }
    Ok(())
}
```

`api_key::ending` and `api_key::tenant::ending` do the same for keys of people and of tenants. The first end comes first, and a secret that a rotation replaced is not in the answer. The library sends no mail and remembers no warning: keep in a table of yours, by the ID and the end, what you sent.

## Add a key from server code

Sometimes the person who approves is not the program that gets the key. A command-line tool asks for a key, a person approves it in a page of yours, and the tool then gets the secret. Your server draws the secret, and stores the key by its hash after the approval:

```rust
use auth_chad::api_key::owner::{Add, OwnerKeys, add};
use auth_chad::core::{Draws, OwnerId};
use auth_chad::{Ctx, Error, Reader, UserId, Write};

async fn approved<R: Reader>(
    ctx: &Ctx<'_>,
    store: &R,
    draws: &mut impl Draws,
    keys: &OwnerKeys,
    (owner, by): (OwnerId, UserId),
) -> Result<(String, Vec<Write>), Error> {
    let drawn = keys.draw("live", draws)?;
    let key = Add {
        hash: drawn.hash,
        owner,
        label: "live",
        name: "command line",
        scopes: &["orders:read"],
        created_by: Some(by),
        expires: ctx.now.plus(90 * 86400),
    };
    let added = add(ctx, store, draws, keys, key).await?;
    Ok((drawn.secret, added.writes)) // commit the writes with rows of your own, then give the secret out once
}
```

**Nothing in `add` asks a person.** Ask for a fresh login in your own route, for example with `FreshLogin`. The label, the scopes and the end (at most 366 days ahead) are checked. The library never sees the secret, so a hash of a text that is no key of this label gives a key that never works. A hash that is there already fails the commit.
