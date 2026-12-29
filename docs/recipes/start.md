# Set up Axum and SQLite

Start a brand-new project with `auth-chad new myapp` (pass `--postgres` for PostgreSQL). If you're adding authchad to an existing Axum app, follow the steps below.

## 1. Add the dependency

Add `auth-chad` to your `Cargo.toml`:

```toml
[dependencies]
auth-chad = { git = "https://github.com/audiochad/authchad", tag = "v0.18.0", features = ["axum", "sqlite"] }
```

## 2. Open the database and configure `Auth`

Suppose your app runs at `https://app.example.com` and stores its SQLite file at `/var/lib/myapp/app.db`. Apply the schema before calling `SqliteStore::open` (run `auth-chad schema sqlite` to print the SQL).

```rust,no_run
use std::{path::Path, sync::Arc};
use auth_chad::{Config, Prefix, axum::Auth, sqlite::SqliteStore};

fn auth(master: &[u8; 32]) -> Result<Arc<Auth<SqliteStore>>, Box<dyn std::error::Error>> {
    let config = Config::new(
        "myapp/v1",                    // never change it
        "https://app.example.com",     // where the API is
        "app.example.com",             // passkeys belong to this domain: never change it
        "My app",
        &["https://app.example.com"],  // pages that may call the API
    )?;
    let store = SqliteStore::open(Path::new("/var/lib/myapp/app.db"), &Prefix::default(), 4)?;
    Ok(Arc::new(Auth::new(config, master, store)?))
}
```

:::critical[Keep your namespace and passkey domain stable]
Never change the namespace (`"myapp/v1"`) or the passkey RP ID (`"app.example.com"`) after users sign up. Changing either breaks existing passkeys and derived keys.
:::

## 3. Wire up routes, browser calls, and housekeeping

- **Master key:** Load 32 random bytes from your secret store. Never commit it to git.
- **Migrations:** Run schema upgrades as a deploy step, not on server startup. `auth-chad schema sqlite` prints the SQL, and `SqliteStore::create(path, prefix, readers, &[])` applies it. `open` never creates tables. If you enable optional features like tenants or places, pass `&[Feature::Tenants]` and call `auth.check_tables()` at startup.
- **Mount the routes:** `Router::new()….with_state(auth.clone()).merge(auth.router())` mounts the account API under `/auth`.
- **Browser calls:** Import `{ signup, login, logout, session, stepUp } from "/auth/auth-chad.js"` (or use `@auth-chad/client` from [Browser client](../guide/js-client.md)). Trigger passkey flows from a click handler. By default `signup()` returns a `recovery_key` — show it to the user once.
- **Behind a reverse proxy:** Call `with_proxies(n)` so rate limits see real client IPs ([Load balancing](load-balancer.md)).
- **Separate frontend origin:** If `app.example.com` calls `api.example.com`, list the frontend origin in both `Config` origins (for WebAuthn) and `with_web_origins` (for CORS). Cross-origin calls use key-bound DPoP tokens instead of cookies.
- **Privacy:** Call `without_addresses()` if you don't want client IP addresses stored in audit events (rate limits still use them).
- **Housekeeping loop:** Call `auth_chad::axum::work(&auth)` every few seconds to prune expired rows, send queued mail, and run place jobs.

See `rust/examples/minimal` for a complete working app.

## Upgrading to schema version 11

0.17.0 has schema version 10. 0.18.0 has schema version 11, also for an application without API keys. It adds the
optional column `replaced` to `auth_api_keys`, and an index there on `id` that is not unique in place of the unique one. The keys that exist
continue. If the database has the feature `tenant_keys`, its table gets the same change: this is level 2 of the feature.

1. **Upgrade the tables, as a deploy step.** Run `SqliteStore::create` or `auth_chad::postgres::migrate`. With SeaORM, add a new
   migration that calls `auth_chad::sea_orm::upgrade(conn, &prefix, &[])` ([Loco](../loco.md#upgrading)). All three also upgrade
   `tenant_keys`, whether or not you name it.
2. **Or run the SQL by hand:** `auth-chad schema sqlite --from 10` (or `postgres`), and, only if the database has API keys of
   tenants, `auth-chad feature sqlite tenant_keys --from 1`.
3. **Check the limit of calls.** Each API key now has [120 calls in a minute](api-keys.md#limit-the-calls-of-a-key). If a program
   of a customer is faster, set `with_key_rates` before you deploy.
4. **Deploy the new version** on every server. `check_tables` refuses to start with the older level of `tenant_keys`. A server
   of 0.17.0 that still runs continues until it stops, but it cannot start again.

## Upgrading to schema version 10

0.8.2 has schema version 9. The release after it has schema version 10, also for an application without email links. It adds the required column
`method` to the sessions, and the optional column `revoked` to the identities. The sessions that exist get `passkey`, and nobody has to log in again.
It also replaces the indexes of `auth_tokens` on `session` and on `expires` with one index on both, and deletes the tokens
whose session is gone. Sign-ins and other writes wait while this step runs: on PostgreSQL, about 1 s for a million tokens.

1. **Upgrade the tables, as a deploy step.** Run `SqliteStore::create` or `auth_chad::postgres::migrate`, or the SQL of
   `auth-chad schema sqlite --from 9` (or `postgres`). With SeaORM, add a new migration that calls
   `auth_chad::sea_orm::upgrade(conn, &prefix, &[])` ([Loco](../loco.md#upgrading)).
2. **With [email identity](email-identity.md), check the stored identifiers.** Every application that uses
   `with_email_identity` or `with_open_signup` must do this, also without email links: 0.8.2 and older releases stored the
   address of an invite as written. Follow [identifiers from before](email-identity.md#identifiers-from-before).
3. **Deploy the new version** on every server. A server of 0.8.2 that still runs can write sessions until it stops. It
   cannot start again: it refuses the schema version. Its cleanup reads every token without the old index of `expires`, so
   keep this time short.
4. **Then turn on [email links](email-links.md)** or [sign-in with Apple or Google](provider-sign-in.md), if you want them.

To go back to 0.8.2:

1. Turn email links and sign-in with other providers off, and end the connected apps of people without a passkey
   ([turning it off](email-links.md#turning-it-off)): 0.8.2 does not know how they were connected.
2. Stop every server of the new version. One that still runs could open more sessions without a passkey.
3. Make a backup. Run these statements, with your table prefix, in one transaction:

   ```sql
   BEGIN;
   DELETE FROM auth_tokens WHERE session IN (SELECT id FROM auth_sessions WHERE method <> 'passkey');
   DELETE FROM auth_sessions WHERE method <> 'passkey';
   DELETE FROM auth_codes WHERE kind = 'sign_in';
   DELETE FROM auth_outbox WHERE kind IN ('external_revoke', 'identity_changed');
   ALTER TABLE auth_sessions DROP COLUMN method;
   ALTER TABLE auth_identities DROP COLUMN revoked;
   DROP INDEX auth_tokens_session_expires;
   CREATE INDEX auth_tokens_session ON auth_tokens (session);
   CREATE INDEX auth_tokens_expires ON auth_tokens (expires);
   UPDATE auth_meta SET version = 9;
   COMMIT;
   ```

4. Start 0.8.2. Without the first two deletions, it would accept the sessions without a passkey as passkey sessions. A person
   without a passkey can sign in again only after a recovery.

## Upgrading from 0.4.0 to 0.6.0

0.4.0 has schema version 7, and 0.5.0 and 0.6.0 have schema version 9. The new columns hold the suite of device
envelopes and the ML-DSA-65 key of recovery key verifiers. Do these steps in this order:

1. **Upgrade the tables, as a deploy step.** `SqliteStore::create` and `auth_chad::postgres::migrate` upgrade an older
   schema. With a migration tool, `auth-chad schema sqlite --from 7` (or `postgres`) prints the SQL from schema 7. With
   SeaORM, add a migration that calls `auth_chad::sea_orm::upgrade(conn, &prefix, &[])` ([Loco](../loco.md#upgrading)).
   Existing device envelopes and device requests get the suite `x25519`.
2. **Deploy the server before the clients.** A server of 0.4.0 refuses an `xwing` key, and an approving client of 0.4.0
   refuses to seal to an `xwing` key. A server of 0.6.0 accepts the old and the new forms.
3. **Let the clients move.** A device from before makes an X-Wing key and calls `Client::request_device_again`; the
   person approves it again ([e2ee](e2ee.md#moving-a-device-to-xwing)). A person with a recovery key verifier of
   Ed25519 only types the key once: `upgradeRecoveryKey(text)` in the browser, `Client::upgrade_recovery_key` in Rust
   ([recovery](recovery.md)).
4. **Set the end dates.** `auth-chad suites sqlite --db <file>` counts the rows that did not move yet
   (`auth-chad suites postgres` prints the query, for `psql`). Set the dates when the counts are low enough. Before a
   date, nothing is refused.

```rust
use auth_chad::{Config, UnixTime};

fn with_end_dates(mut config: Config) -> Config {
    let end = UnixTime(1_798_761_600);                    // 2027-01-01
    config.policy.x25519_requests_until = Some(end);      // a new device request with an x25519 key is refused
    config.policy.x25519_envelopes_until = Some(end);     // a token answer leaves out an x25519 envelope
    config.with_ed25519_verifier_until(end)               // then a verifier of Ed25519 only works on the upgrade route only
}
```

The CHANGELOG has every API change of 0.5.0 and 0.6.0.
