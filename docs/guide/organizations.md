# Organizations and tenants

A **tenant** is a workspace or organization with its own members and data. One user can belong to several tenants and hold a different role in each one.

:::example[One account, two teams]
Alice owns her design team's workspace and has read-only access to the finance team's workspace. Both teams use the same login page and the same passkey:

| User | Workspace | Role | Can edit notes? |
|---|---|---|---|
| Alice | Design | Owner | Yes |
| Alice | Finance | Reader | No |
:::

## Realms, tenants and memberships

Three terms keep the boundaries clear:

- **Realm:** One set of users sharing a login origin and passkey domain (`RP ID`). Alice registers her passkey once in the realm.
- **Tenant:** An organization inside that realm. If your app doesn't have organizations, everything simply lives in the default root tenant.
- **Membership:** The link between Alice's account and a tenant. Store your own columns (like `role` or `seat`) directly on the membership row.

:::warning[Don't put an "owner" flag on the user row]
If you store a single `is_admin` or `role` flag on Alice's user record, it's way too easy to accidentally treat her as an owner in every workspace she belongs to. Keep roles on the membership row so they only apply to the active tenant.
:::

## Sessions stay inside one tenant

Every session belongs to a single tenant. When Alice opens a notebook, your handler checks two things:

1. Does this notebook belong to the session's active tenant?
2. Does Alice's membership in that tenant allow the action?

Changing a notebook ID in the URL should never leak data across workspaces.

## Where tenant data lives

By default, every tenant shares one database. If you later outgrow a single database or need a dedicated database per customer, a **place** maps each tenant (or user) to its PostgreSQL database without changing how your auth checks work.

See [Organizations](../recipes/tenants.md) to add memberships, [Scaling](scaling.md) for when to split databases, and [spec 01](../../spec/01-model.md#isolation) for the isolation rules.
