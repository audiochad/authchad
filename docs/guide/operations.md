# Connect and operate

Most auth guides stop at a browser login form. Once your app ships, you end up needing CLIs, third-party integrations, outbound email, workspaces, and a plan for running more than one server.

This section covers connecting non-browser clients to your app and running authchad in production.

## Connecting clients and apps

- **[Devices and CLIs](../recipes/devices.md):** Let a user approve a CLI or native app from their browser, or register a machine key for background jobs.
- **[OAuth and MCP](../recipes/connected-apps.md):** Turn your app into an OAuth provider so outside apps and MCP clients can ask for scoped access with user consent.
- **[API keys](../recipes/api-keys.md):** Support legacy clients that can only send a static header. Off by default because a leaked key works anywhere until revoked. An organization can have [its own keys](../recipes/api-keys.md#keys-of-a-tenant), which stay when a person leaves, and so can [an account that only your app knows](../recipes/api-keys.md#keys-of-your-own-accounts). Each key has a [limit of calls in a minute](../recipes/api-keys.md#limit-the-calls-of-a-key).
- **[End-to-end encryption](../recipes/e2ee.md):** Give each user an identity key that stays on their devices so your server can store private data without being able to read it.

## Running in production

- **[Send account email](../recipes/mail.md):** Deliver queued outbox messages (security notices, verification codes, sign-in links) over SMTP.
- **[Organizations](../recipes/tenants.md):** Isolate memberships, roles and sessions by tenant.
- **[Scaling](scaling.md):** See when one SQLite process is plenty, when to move to PostgreSQL behind a load balancer, and when to split customer data across databases.
- **[Load balancing](../recipes/load-balancer.md):** Tell authchad how many proxies sit in front of your server so rate limits see the real client IP.
- **[Database directory](../recipes/directory.md):** Map each tenant or user to its own PostgreSQL database while keeping auth centralized.

:::tip[Start simple]
One process with SQLite can handle a lot more traffic than most apps ever see. You don't need a load balancer, PostgreSQL or a database directory on day one. Read [Scaling](scaling.md) before adding moving parts.
:::
