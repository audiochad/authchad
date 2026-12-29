# Ask for a TOTP code after a password

TOTP is an opt-in second factor for an application with [passwords](passwords.md). After a right password, the person
types the six digits of an authenticator app, and only then gets a session. Read
[decision 013](../decisions/013-totp.md) and [the threats](../../THREATS.md#totp) before you turn it on.

**Passkeys stay the recommendation.** TOTP stops a thief who has only the password, for example from a breach of another
site. It adds little against phishing: a false page that relays the password and the code at once signs in. A passkey
stops both. Offer TOTP to people who keep a password, and a passkey to everybody.

## Turn it on

TOTP needs two switches, as passwords do. The crate feature `totp` turns on `password` and brings in the crate
`auth-chad-totp` and `sha1`; the bundle `axum` does not include it. The setting in `Config` turns the routes on, and
works only while password sign-in is on:

```toml
auth-chad = { git = "https://github.com/audiochad/authchad", tag = "v0.18.0", features = ["axum", "sqlite", "totp"] }
```

```rust
use std::sync::Arc;

use auth_chad::axum::Auth;
use auth_chad::core::{PasswordSignIn, Totp};
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Config, Error};

fn auth(config: Config, master: &[u8; 32], store: SqliteStore) -> Result<Arc<Auth<SqliteStore>>, Error> {
    let config = config.with_password_sign_in(PasswordSignIn::default()).with_totp(Totp::default());
    Ok(Arc::new(Auth::new(config, master, store)?))
}
```

TOTP is an optional table feature, next to `passwords`. Migrate with both
(`SqliteStore::create(…, &[Feature::Passwords, Feature::Totp])`, `auth_chad::postgres::migrate` with them, or
`auth-chad feature sqlite totp`), and call `check_tables` at start: it fails while the table is missing. `Auth::new`
refuses a `Config` with TOTP when the crate feature `totp` is off (`invalid_request`): else accounts with TOTP would sign
in with the password alone.

| Route below `/auth` | Body | Answer |
|---|---|---|
| `POST sign-in/password` | As for [passwords](passwords.md) | For an account with TOTP: `{"totp_required": true, "state", "expires_in"}`, no session, and the device token. A page also gets the cookie `__Secure-totp-state` (`totp-state` without TLS) |
| `POST sign-in/totp` | `{"state", "code"}`, and a page's state cookie | A session, as after a login. `wrong_totp`: try again with the same state. `ceremony_invalid`: the state is used up, expired, or sent without its cookie, so sign in with the password again |
| `GET me/totp` | | `{"created", "confirmed"}`; `confirmed` is `null` while pending. `not_found` without TOTP |
| `POST me/totp` | With a fresh login or a proof of `set_totp` | `201` with `{"uri", "secret"}`, once |
| `PUT me/totp` | `{"code"}` | The secret is confirmed. For a caller whose session a password opened: a new session with the method `password_totp`, as after a login, and the old one ends. Else `204`. `wrong_totp` for a wrong code |
| `DELETE me/totp` | With a fresh login or a proof of `remove_totp` | `204` |

The [TypeScript client](../guide/js-client.md) has `signInWithTotp`, `startTotp`, `confirmTotp`, `removeTotp` and
`totpStatus`, and `signInWithPassword` answers `{ totpRequired: true, state }` for the second step.

## Enrol a person

1. The person confirms the action `set_totp`: with the current password (`confirmWithPassword("set_totp", …)`), an
   emailed proof, or a passkey use for an account with a passkey.
2. `POST me/totp` with that proof answers the secret once. Show `uri` as a QR code, and `secret` as text for people who
   type it. The server never shows it again.
3. The person types the first code of the app. `PUT me/totp` with it confirms the secret. Until then, a password sign-in
   asks for no code, and a new `POST me/totp` replaces the pending secret.

A confirmation ends the other password sessions of the account and sends the mail `Mail::Totp { added: true }`. Write
its text in your `Hooks::send`, as for the other notices ([recovery](recovery.md)). If a password opened the caller's
session, that session ends too, and the answer is a new session with the method `password_totp`: the person just typed
a code. A page gets the new cookie, and `confirmTotp` of the TypeScript client adopts the new token.

## Sign in in two steps

```mermaid
sequenceDiagram
    participant C as Client
    participant S as Server
    C->>S: POST sign-in/password {identifier, password}
    S-->>C: {totp_required, state} (no session)
    C->>S: POST sign-in/totp {state, code}
    S-->>C: session, method password_totp
```

A wrong password answers `wrong_credentials` as before, with the same work for every account. The password flow
decides, not the adapter: `password::sign_in::finish` answers `Outcome::CodeNeeded` for an account with TOTP, which holds
no proof, and only the second step of `auth-chad-totp` turns it into a session. A state works for 5 minutes, for 3
codes, once, and only for the client that typed the password: the same key, or the same browser, by its state cookie. A
removal of TOTP and a new enrolment in the 5 minutes also end the state. The codes of an
account count 5 an hour, and those of a client address 30 an hour (`rate_limited`). A code works once: the server keeps
the step of the last accepted code, and refuses it and older ones. So a person who signs in twice in 30 seconds waits for
the next code. Of two uses of one code at once, the server decides the second again after the first: it gets
`wrong_totp`.

When the 3rd code of a state is wrong too, the server queues `Mail::TotpFailed`: somebody typed the right password but
not the code. So does a wrong code that fills the count of the account (5 an hour), so a client that sends 2 codes for
each state still warns. At most one goes to an account in an hour. Write its text in your `Hooks::send`, for example
"Your password was entered, then wrong codes. If this was not you, change your password." It also goes after a person's
own typos, so do not say that someone else did it.

## Need TOTP on a route

A session that a password alone opened has the method `password`; one with a code has `password_totp`. `GET session`
shows it. The extractor `SecondFactor` accepts a session that passed a second factor (`Authenticated::second_factor()`):
one of a passkey, one of a password with a code, or one in which a passkey was used since (a step-up). It refuses others
with `second_factor_required` (`403`):

```rust
use std::sync::Arc;

use auth_chad::axum::{Auth, Refused, SecondFactor};
use auth_chad::sqlite::SqliteStore;
use axum::Router;
use axum::routing::get;

async fn admin(who: SecondFactor) -> Result<String, Refused> {
    Ok(format!("admin page of {}", who.0.user()?))
}

fn app(auth: &Arc<Auth<SqliteStore>>) -> Router {
    auth.layer(Router::new().route("/admin", get(admin))).merge(auth.router())
}
```

The setting `Totp { required: true }` forces nothing in the library: a person without TOTP still signs in, and the
session has the method `password`. While it is on, such a session of an account without a confirmed TOTP is marked:
`GET session` answers `"totp_missing": true`, the TypeScript client's `session()` has `totpMissing: true`, and your
handlers see `Authenticated::totp_missing()`. Show the enrolment page then, and guard the routes that need TOTP with
`SecondFactor`. The mark costs one read of the TOTP row for each request of a password session.

## A lost device

There are two paths, and no recovery codes:

- The person signs in with an email link and sends an emailed proof of `remove_totp` to `DELETE me/totp`, then enrols
  again.
- The person recovers the account ([recovery](recovery.md), spec 06). A recovery deletes the password and its TOTP. A
  recovery key is no proof of `remove_totp`: it only starts a recovery.

A removal ends the other password sessions and sends `Mail::Totp { added: false }`.

The password takes TOTP along: removing the password, the first passkey that replaces it, a recovery and a deletion of
the account delete TOTP too.

## Moving users with TOTP

Secrets of another system can move in, so that their people keep their app. Only the fixed profile imports: HMAC-SHA1,
30 seconds, 6 digits. Give the base32 secret (16 to 64 bytes) and, if the old system kept it, the last step it accepted.
The base32 is strict RFC 4648: `A`–`Z` and `2`–`7` in any case, spaces ignored, padding optional but only at the end and
of the right amount, and zero unused bits. Anything else is `invalid_request`.
The account needs a password first ([moving users with passwords](passwords.md#moving-users-with-passwords)).

For people who have no account in authchad yet, use [`import::person`](carry-over.md#1-accounts).

An import is server code: there is no route. It encrypts the secret at once and commits one account at a time. A second
run changes nothing:

```rust
use auth_chad::core::{Ctx, Draws, Error, Store, UserId};
use auth_chad::totp::import::import;

async fn move_in(ctx: &Ctx<'_>, store: &impl Store, draws: &mut impl Draws, rows: &[(UserId, String, Option<u64>)]) -> Result<(), Error> {
    for (user, base32, last_step) in rows {
        // No previous master keys here: the rows are new.
        let made = import(ctx, store, draws, &[], *user, base32, *last_step).await?;
        store.commit(made.writes).await?;
    }
    Ok(())
}
```

Delete the old secrets after the move. Recovery codes of the old system do not move: tell those people that the lost
device path is an emailed proof.

## A new master key

The key of the secrets comes from the master key. Give the old master key to the server as a previous one
(`with_previous_masters`, as for the [pepper](passwords.md#a-new-master-key)): old rows still decrypt, and the next
accepted code encrypts each again under the new key. A row whose key the server does not have answers `unavailable`:
that person removes TOTP with an emailed proof.

## What this shows you

TOTP is a second check after the password, not a new way in. Turn it on for an application that must keep passwords, and
check the method on the routes that need it. If phishing is the risk you care about, a passkey is the answer.
