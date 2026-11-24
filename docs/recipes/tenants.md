# Tenants

A tenant is 16 bytes in `Ctx`. A session, token, invite, device and grant belongs to one.

```rust
use auth_chad::{Authenticated, Ctx, Error, Reader, Tenant};
use auth_chad::core::policy::Policy;
use auth_chad::session;

async fn who<R: Reader>(ctx: &Ctx<'_>, reader: &R, cookie: &str) -> Result<Authenticated, Error> {
    Ok(session::authenticate_cookie(ctx, reader, cookie).await?.out)   // another tenant's cookie is refused
}

fn stricter(instance: &Policy, tenant: &Policy) -> Policy {
    instance.clone().and(tenant)   // only gets stricter
}

const ACME: Tenant = Tenant([7; 16]);
```

- **May this user enter this tenant?** `Hooks::may_enter`, or before `session::open`.
- **Other domains:** a passkey belongs to one domain. Log in at one login domain, and send the user back with the
  provider (a configured first-party client for each domain).
- The router of `auth-chad-axum` serves the root tenant. With several tenants, call the flows with a `Ctx` for the
  tenant of the request.
