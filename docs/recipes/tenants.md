# Tenants

A membership connects an account to an organization. Store the user’s role on that membership. For example, Alice can manage the design team and have read-only access to the finance team. If you’re deciding how to divide accounts, read [organizations and roles](../guide/organizations.md) first.

See [the membership rules](../../spec/14-tenants.md), [scaling](../guide/scaling.md) and [load balancer settings](load-balancer.md).

```rust
use std::sync::Arc;
use auth_chad::{Authenticated, Store, Tenant};
use auth_chad::axum::{Auth, FirstParty, Here, Hooks, Member, Tenancy};
use auth_chad::core::member;
use auth_chad::core::rows::MemberState;

auth_chad::core::member_columns! {
    pub struct Membership { role: String }   // your columns; `auth-chad memberships` writes their migration
}

#[derive(Clone)]
struct App;

impl<S: Store> Hooks<S> for App {
    async fn may_create_tenant(&self, who: &Authenticated) -> bool {
        who.is_first_party()   // replace with your rule
    }

    async fn may_manage(&self, store: &S, who: &Authenticated, tenant: Tenant) -> bool {
        let Ok(user) = who.user() else { return false };
        let found = member::read::<Membership>(store, tenant, user).await;
        matches!(found, Ok(Some(m)) if m.state == MemberState::Active && m.columns.role == "owner")
    }

    async fn may_invite(&self, store: &S, who: &Authenticated, tenant: Tenant) -> bool {
        tenant != Tenant::ROOT && self.may_manage(store, who, tenant).await
    }
}

fn setup<S: Store + 'static>(auth: Auth<S>) -> Arc<impl auth_chad::axum::Service> {
    Arc::new(auth.with_hooks(App).with_members::<Membership>().with_tenancy(Tenancy::Host { parent: "example.com".into() }))
}

async fn report(who: FirstParty, here: Here, member: Member<Membership>) -> String {
    format!("{} in {:?} as {}", who.0.tenant(), here.name, member.0.columns.role)
}
```

The handler reads the role from `Member<Membership>` in the active tenant. When Alice switches workspaces, the role the handler sees changes with her membership.

- **Where the tenant is in a request:** `Tenancy::Host` (`acme.example.com`: each tenant has its own web origin; needs a
  wildcard DNS record and certificate) or `Tenancy::Path` (`/t/acme/`: one host and certificate, one cookie for each
  tenant). The hosts of your configured origins are the root.
- **Tables:** tenants are an optional feature. Migrate with it (`SqliteStore::create(…, &[auth_chad::Feature::Tenants])`, or
  `auth-chad feature sqlite tenants`), and call `auth.check_tables()` at start: it fails if they are missing.
- **A suspended member** keeps the root session. The library refuses a suspended member before `may_manage`, `may_invite` and
  `may_manage_keys`. `member::read` also gives suspended rows, so check `state` where you call it yourself, as above.
- **Members:** the table is in the database of the users. Your columns need a default:
  `auth-chad memberships sqlite role:text=member` prints the migration and the declaration. `Member<Membership>` reads
  them with each request in a tenant.
- **Routes**, all at the login origin with the root session: `GET/POST /auth/tenants`, `POST
  /auth/tenants/{name}/enter`, `/members`, `/members/{user}` (`PATCH {"state":"suspended"}`, `DELETE`), `/invites`,
  `/accept`.
- **Entering on a tenant's host:** send the browser to `https://acme.example.com/auth/enter/start?return=/`. Without a
  session, the login page of `with_login_page` comes first. Key-bound clients `POST /auth/tenants/{name}/enter` with
  their root token.
- **Signup with an invite of a tenant:** add `"tenant": "<name>"` to both signup calls. The new user is a member.
- **Ending a membership** ends the person's sessions, tokens, devices, grants and API keys in that tenant at once.
  Machines stay, and so do the [API keys of the tenant](api-keys.md#keys-of-a-tenant). Your own accounts that are no tenants can have [keys too](api-keys.md#keys-of-your-own-accounts). Add your own changes to the same commit with `tenant::end` and `commit_with`.
