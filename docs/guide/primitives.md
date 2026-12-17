# Primitives

Authentication gets messy when everything gets mashed into one giant "user" blob. authchad splits auth into small, focused building blocks that you compose to fit your app.

Each primitive solves one problem and hands a clean boundary to the next one.

```mermaid
flowchart LR
    P["Passkey<br/>(proves who you are)"] --> S["Session<br/>(remembers you across requests)"]
    S --> D["Delegation / Device<br/>(lets another app or CLI act)"]
    S --> O["Organization<br/>(scopes your session to a workspace)"]
    R["Recovery<br/>(replaces a lost passkey)"] --> P
    K["Keys & Crypto<br/>(underpins every proof and envelope)"] -.-> P
    K -.-> S
    K -.-> R
```

## The building blocks

- **[Passkeys](passkeys.md):** How a user proves who they are using a key pair on their device, with no password for anyone to phish or leak.
- **[Sessions](sessions.md):** How your server recognizes a signed-in user on the requests that follow, using either a locked-down cookie or a key-bound DPoP token.
- **[Recovery](recovery.md):** How a user gets back into their account when they lose their phone or laptop, and how the 72-hour recovery hold protects against account takeover.
- **[Delegation and OAuth](delegation.md):** How a user grants a third-party app or MCP server limited scopes without handing over their credentials.
- **[Organizations and tenants](organizations.md):** How one account can belong to multiple workspaces with different roles, without permissions bleeding across teams.
- **[Keys and cryptography](cryptography.md):** When you need a signature, when you need encryption, and when a plain hash does the job.

:::info[One mental model, any language]
These primitives come straight from the [specification](../../spec/README.md). Even if you aren't writing Rust, the same concepts, tables and security boundaries apply. If you run into an unfamiliar word, check the [glossary](glossary.md).
:::

## Where to start

If you're new to passkey-first auth, read [Passkeys](passkeys.md) and [Sessions](sessions.md) first. Those two cover 90% of day-to-day requests. Come back to [Recovery](recovery.md), [Delegation](delegation.md) and [Organizations](organizations.md) when you're ready to wire them up in your app.
