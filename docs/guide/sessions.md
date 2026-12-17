# Sessions

A **session** is the server's record that someone signed in. It lets your app recognize the same user across requests without asking for their passkey on every click.

:::example[Alice's notes app]
Alice signs in, opens a notebook, and switches to another one. She only unlocks her phone once. On the requests that follow, her browser sends proof that ties each request back to the session she just started.
:::

## Two ways a client proves its session

authchad supports two session bindings depending on where your client runs:

- **Cookie sessions** (default for same-origin browsers): The server sets a `__Host-` cookie with `HttpOnly`, `Secure` and `SameSite=Strict`. JavaScript can't read it, and the browser sends it automatically on same-origin requests and server-rendered pages. Anyone who steals a session cookie can act as that user until the session ends, so protect it as a secret.
- **Key-bound sessions (DPoP)** (for cross-origin web apps, native apps and CLIs): The client generates a key pair when it signs in and signs a short proof header for every request (Demonstrating Proof of Possession, RFC 9449). The server checks that signature against the key bound to the access token.

If someone copies Alice's access token from a key-bound session and tries to use it from another machine, the server rejects it because the attacker doesn't have the matching private key.

## When to ask for the passkey again

Reading a note and deleting an account don't carry the same risk. For sensitive operations, ask Alice to confirm with her passkey again (a **fresh login**).

A fresh check ties her passkey confirmation to that specific session and action. Renewing an access token doesn't refresh that timer, so an old stolen session can't silently stay "fresh." See [Sensitive actions](../recipes/sensitive-action.md) to require a fresh check in an Axum route.

## How a session ends

Every request checks the session directly in your users' database. When Alice signs out, or when you revoke a session or disable her account, the very next request fails across every server process.

:::info[No stateless JWT caching]
authchad intentionally skips stateless JWT sessions and cached session lookups. Checking the database on every request means sign-out and account suspension take effect immediately, with no stale window where a revoked token keeps working.
:::

For the exact lifetimes and rules, see [spec 04](../../spec/04-sessions.md). To wire this up in a browser, see [Browser client](js-client.md).
