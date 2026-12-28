# Try the example

The fastest way to see how authchad feels is to run the minimal example app locally. You'll create an account with a passkey, save a recovery key, sign out, and sign back in.

You'll need a browser that supports passkeys and the Rust toolchain listed in `rust/rust-toolchain.toml`.

## 1. Start the server

Run this from the repository root and leave the terminal open:

```sh
cd rust
cargo run -p example-minimal
```

Open [http://localhost:3000](http://localhost:3000) in your browser.

:::warning[Stick to localhost, not 127.0.0.1]
Your browser binds passkeys to the exact hostname. If you register on `localhost` and later open `127.0.0.1`, your browser treats them as two completely different sites and won't offer your passkey.
:::

## 2. Create an account

Click signup and follow your browser's passkey prompt (Touch ID, Face ID, Windows Hello, a PIN, or your password manager).

By default, signup also generates a **recovery key**. The page shows it once, because the server never stores the key itself (only a public verifier). Save it if you want to test recovery later.

## 3. Sign out and sign back in

Click sign out, then click login. Notice you don't type a username or email address. Your device lists the passkeys it holds for `localhost`, you unlock it, and your browser sends a signed challenge to the server.

## What next?

- Want to know what just happened under the hood? Read [Passkeys](passkeys.md) and [Sessions](sessions.md).
- Ready to put this into your own app? Jump to [Build an app](recipes.md) or [Set up Axum and SQLite](../recipes/start.md).
