# Core principles

Most authentication bugs happen in the cracks: a password gets phished, a stolen cookie works forever, two requests redeem the same invite at the same moment, or a third-party auth service gets out of sync with your own database.

authchad is built around six straightforward rules that close those cracks.

## 1. Separate identity from permissions

**Authentication** answers "who made this request?" **Authorization** answers "are they allowed to do this?"

:::example[Alice's shared notebook]
Alice shares a notebook with Sam and gives him read-only access. Sam signs in once. On every request that follows, authchad tells your handler "this is Sam." Your app checks what Sam can do on that specific notebook:

| Sam's request | What your app checks | Result |
|---|---|---|
| Open Alice's notebook | Alice shared it with Sam | Show the notes |
| Edit a note | Sam only has read access | Refuse the change |
| Open another notebook by guessing its URL | Nobody shared it with Sam | Refuse access |
:::

Keeping those two jobs separate stops authchad from dictating your data model. You design your own roles, groups and sharing tables. [Protect a route](../recipes/protect-a-route.md) shows how a handler reads the caller's identity.

## 2. Prove a key, don't type a secret

Anyone can type Alice's email address into a form, and anyone can trick Alice into typing a password or a 6-digit code into a look-alike site.

With a [passkey](passkeys.md), the server sends a random one-time challenge. Alice unlocks her device, and the device signs the challenge with a private key that never leaves her device. The server checks the signature against the public key it saved at signup.

If someone steals your database, they only get public keys. A public key can verify a signature, never create one.

## 3. Bound what a stolen token can do

Assume a token or message will eventually be copied and design around it:

- A login challenge works once and expires within five minutes.
- A session expires, and revoking it in the database ends it on the very next request.
- A key-bound (DPoP) session requires a fresh signature per request, so a copied access token is useless without the client's private key.
- A connected app only gets the specific scopes the user approved.
- Risky actions (like deleting an account or adding a passkey) ask for a [fresh passkey check](../recipes/sensitive-action.md) tied to that specific action.

## 4. Decide first, commit once

If two people try to redeem the same invite link at the exact same millisecond, naive code lets both of them see an unused invite and create two accounts.

In authchad, every flow reads state, checks all rules, and returns a list of conditional writes ("insert only if absent", or "update only if this row is still at version 7"). Your database runs every write in one transaction. If any condition fails, the whole transaction rolls back and nothing changes.

You can include your own app tables in that exact same transaction. If creating Alice's account fails, her default notebook isn't created either. See [Flows and decisions](concepts.md) for how this works in Rust.

## 5. Make trust explicit

Every time you let another party open an account, you expand your attack surface.

- Turn on [email sign-in links](../recipes/email-links.md), and whoever controls the user's mailbox can sign in.
- Turn on [Apple or Google sign-in](../recipes/provider-sign-in.md), and you trust that provider's account checks.
- Turn on [passwords](../recipes/passwords.md), and anyone who phishes, guesses or reuses the password can sign in. We do
  not recommend them; they exist for applications that must keep them, behind a crate feature.

All are supported when your product needs them, and all are **off by default**. Even when enabled, sessions started without a passkey can't perform sensitive account changes without an extra confirmation step.

## 6. Rules only get stricter

authchad fixes one modern set of algorithms and upper limits per release profile. You can layer stricter policies on top at the instance, tenant, or route level, and the strictest rule always wins. No configuration flag quietly disables a security check.

Next, [try the local example](quickstart.md) to see passkey signup and login in action, or explore the [Primitives](primitives.md).
