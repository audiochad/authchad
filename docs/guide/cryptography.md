# Keys and cryptography

You don't need to write cryptography to use authchad (and you shouldn't). You just need to know which primitive solves which problem so you can reason about what happens if a database or token leaks.

:::example[Signing in vs. keeping notes private]
Alice signs in to her notes app and writes a private note she doesn't want the server operator to read. Proving her identity is a job for a **signature**. Keeping the note unreadable to the server is a job for **encryption**.
:::

## Signatures prove who holds a key

A passkey or device key has two halves: a private key that stays on the user's device, and a public key stored on your server.

When Alice signs in, her device signs a fresh random challenge from your server. Your server checks the signature with her public key. If anyone alters the message, the check fails. Because the challenge only works once and expires within five minutes, replaying an old signature won't start a new session.

A signature proves authenticity, not secrecy — anyone can read the message itself.

## Encryption controls who can read data

HTTPS protects data in transit, but your server still sees plaintext once it arrives.

When you want your server to store user data without being able to read it, the client encrypts the data before sending it. To let multiple devices of the same user open that data, authchad uses an **envelope**: an encrypted copy of the user's identity secret sealed for one specific passkey, device, or recovery key.

:::warning[Encryption changes recovery]
If nobody has a working passkey or the recovery key, restoring a database backup only restores ciphertext. Always plan [Recovery](recovery.md) together with [End-to-end encryption](../recipes/e2ee.md).
:::

## Hashes let the server compare secrets safely

When your server issues a random session token or API key, it doesn't store the raw token in the database. It stores a SHA-256 hash of it.

When a client sends the token back, the server hashes what it received and looks up that hash. If an attacker steals a copy of your database, they only see hashes — sending a hash as a token fails because the server hashes it again. This only works because the original tokens have 256 bits of randomness and can't be guessed by brute force.

## Think in leak consequences

When reviewing a feature, ask one question: *what happens if this value leaks?*

- **Public passkey leaks:** Nothing. Public keys can't sign challenges.
- **Session cookie leaks:** An attacker can use that session until it expires or gets revoked (though sensitive actions still require a fresh passkey check).
- **Master key leaks:** Severe. Rotate it immediately, because ceremony tokens, nonces and signed links derive from it.
- **End-to-end encryption secret lost:** The encrypted user data is gone for good.

For the full inventory of every key and secret in authchad, see [Keys and secrets](keys.md).
