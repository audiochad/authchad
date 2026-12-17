# Delegation and OAuth

**Delegation** lets a user give another app limited access to their account without handing over their login credentials.

:::example[Connecting a calendar to a notes app]
Alice wants her calendar app to display due dates from her notebooks, while keeping the rest of her notes private. Your notes app defines a scope like `dates:read`. Alice reviews the consent screen and approves just that scope.

The calendar gets a short-lived access token bound to `dates:read`. If it tries to fetch a full note, your handler refuses the request, even though Alice herself can read the whole notebook.
:::

## Scopes and consent

A **scope** names a specific permission a connected app can request. When a third-party app or MCP client asks for access:

1. Alice sees the requested scopes and can approve all of them or pick a subset.
2. authchad issues a short-lived access token restricted to that app's audience and the granted scopes.
3. Connected-app tokens can never change passkeys, sessions or recovery settings, even if the user approved them.
4. Your handlers still check both the granted scopes and Alice's own permissions on the target resource.

## Two directions of OAuth

It's easy to mix up the two directions OAuth runs:

- **Your app as a provider ([OAuth and MCP](../recipes/connected-apps.md)):** An outside app asks *your* app for a token to access Alice's data. Your app owns the login, the consent screen and the token.
- **Your app as a client ([Apple and Google sign-in](../recipes/provider-sign-in.md)):** Alice signs in to *your* app using Google or Apple. Here you're relying on another provider to tell you who Alice is.

## What about CLIs and your own apps?

If you're building a CLI, desktop app or background worker that you control, use a [device key](../recipes/devices.md) instead of a third-party OAuth client. Alice approves the device from her browser by comparing a short code and key fingerprint, and the tool signs its own requests from then on.

Use [OAuth and MCP](../recipes/connected-apps.md) when an outside app needs scoped, user-consented access.
