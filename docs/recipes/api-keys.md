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
| `DELETE /auth/keys/{id}` | Ends one |

In the browser: `newApiKey({ name, scopes, days })`, `apiKeys()`, `endApiKey(id)`. Show the secret once, and keep it nowhere.

A person without a passkey needs `approve_access` on for the method of the proof, in `EmailLinks` or `ProviderSignIn`. In
the first 5 minutes after the sign-in, the sign-in is enough. Later the person needs a proof of exactly this key: `confirmApiKey(ask)`, then `newApiKey({ ...ask, proof: { state, code } })`. Your mailer gets
`Mail::Confirm` with `about: Some(About::ApiKey { name, scopes, lifetime })`: name the key in the mail, as quoted text that it cannot end:
`format!("the API key {name:?}")` in plain text, escaped for HTML in an HTML mail. For a
new login at a provider, `apiKeyAction(ask)` is the action of `confirmWithProvider`.

`Hooks::commit_api_key` gets each new key (its ID, name, scopes and end, never the secret): add the row of your activity log
to the same commit.

- A key lives at most 90 days, and has no renewal. Make the next one before it ends.
- Only `ApiKey` accepts a key. `FirstParty`, `InPerson`, `FreshLogin` and `ConnectedApp` refuse it, and so does the whole
  account API. A route for both a user and a key decides with `Caller`.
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
- **Who:** `may_manage_keys` decides for the list (`scopes` is empty), a new key and a revocation. The default is nobody. A person who may not gets `not_found`, and so does a suspended member, before your hook runs.

| Call, at the login origin with the root session | Does |
|---|---|
| `POST /auth/tenants/{name}/keys` with `name`, `scopes`, `lifetime` in seconds | Makes a key, for at most 366 days. Needs a fresh login, or a proof of this key. `secret` is in the answer once |
| `GET /auth/tenants/{name}/keys` | Lists them, with `created_by` and the last use |
| `DELETE /auth/tenants/{name}/keys/{id}` | Ends one |

In the browser: `newTenantKey(tenant, { name, scopes, days }, proof?)`, `tenantKeys(tenant)`, `endTenantKey(tenant, id)`. A manager without a passkey uses `confirmTenantKey(tenant, ask)` first, and your mailer gets `About::TenantKey`. For a new login at a provider, `tenantKeyAction(tenantId, ask)` is the action, with the ID of the tenant and not its name.

- **Replace a key without a gap:** make the second key, move the program to it, then revoke the first. A key has no renewal.
- **When a person leaves,** their keys of the tenant stay. Show the owner the keys with that `created_by`, and offer to revoke them: the person can have a copy.
- **Your log:** `Hooks::commit_tenant_key` gets each new key. Add your row to the same commit.
- **Decide in one handler:** `TenantKey` accepts only these keys and `ApiKey` only the keys of people. A route for both takes `Caller`.
