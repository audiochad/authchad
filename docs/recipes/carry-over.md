# Carry over an old login

When you replace an existing login system, you can keep your users' accounts and passwords, keep them signed in and
preserve their connected apps. Read
[spec 21](../../spec/21-carry-over.md) and the [threats](../../THREATS.md#carrying-over-an-old-login) first: the library
believes what you say about the old login.

## 1. Accounts

Move each person in before you migrate sessions. An **import** makes a new account from what the person had in the old
login. Suppose Alice verified her email address in the old app, has a password with an authenticator app, and signs in with
Google too. One call decides all of it, and one commit stores it.

Turn on the crate feature `import`, and call it from server code, for example a task. There is no route.

```rust
use auth_chad::core::{Ctx, Draws, Error, Store};
use auth_chad::import::{CheckedPerson, Imported, OldIdentity, OldTotp, person};

struct OldAccount {
    id: String,
    verified_email: String,
    argon2_hash: Option<String>,
    totp_base32: Option<String>,
    google_sub: Option<String>,
}

async fn move_in(ctx: &Ctx<'_>, store: &impl Store, draws: &mut impl Draws, old: &OldAccount) -> Result<Imported, Error> {
    let google = old.google_sub.as_deref().map(|subject| OldIdentity {
        issuer: "https://accounts.google.com",
        subject,
        email: None,
    });
    let made = person(ctx, store, draws, CheckedPerson {
        id: old.id.as_bytes(),
        identifier: Some(&old.verified_email),
        password: old.argon2_hash.as_deref(),
        totp: old.totp_base32.as_deref().map(|base32| OldTotp { base32, last_step: None }),
        identities: google.as_slice(),
        ..CheckedPerson::default()
    }).await?;
    store.commit(made.writes).await?;   // add your own rows, such as the name, to this commit
    Ok(made.out)
}
```

- **Only give an address that the person verified.** If Alice merely typed it into her profile, somebody else can own that
  mailbox and open her account. Leave out disabled accounts too. The library cannot check either.
- The `Config` needs `with_carry_over()`, and the settings for each part: passwords, TOTP and the provider. Use the
  same prefix, master key and settings as the server. The task may set `with_carry_over()` alone if you move no sessions and no
  connected apps. An application with end-to-end encryption cannot import people.
- `Imported::Now` has the new account. `Imported::Before` means that an earlier run made it: nothing changes, also when
  Alice changed her password or deleted the account since. Keep `id` the same in every run.
- `taken` means that an account has the address, the ID or the Google login already. An import never adds a way in to it:
  count these and look at each. That person signs in and adds the rest.
- `conflict` means that something changed at the same moment. Decide again.
- Give `user` to keep your own account IDs, if they are UUIDs or 16 random bytes, and `created` to keep the date.
- `last_step` is the Unix time of the last accepted code divided by 30, and not the time itself.
- If Alice deletes her new account before her old one was imported, delete the old row too. Otherwise the next run makes
  an account for her again.
- If you [place data by user](directory.md), add the writes of `place::create` to the commit. A later run does not add them.
- Only Argon2 hashes move in. Leave out `password` for another scheme, and `totp` with it: that person resets by email.
  Declare the [parameters of the old hashes](passwords.md#moving-users-with-passwords) at the server.

An application without the feature `import` can create the `User` row itself. The function below converts a verified address
to the lookup key for the `identifier`.

```rust
use auth_chad::core::email;
use auth_chad::core::rows::User;
use auth_chad::{Code, Error, UnixTime, UserId, Write};

fn account(id: UserId, proved_address: &str, created: UnixTime) -> Result<Write, Error> {
    let identifier = Some(email::key(proved_address).ok_or(Code::InvalidRequest)?);
    Ok(Write::insert(User { id, identifier, created, disabled: false, hold_until: None, recovered_at: None }))
}
```

Here too, leave the identifier unset for an address that nobody verified.

## 2. Sessions, when a person comes back

Set `config.with_carry_over()` before the move starts, and keep it on until the last old session is over: while it is on,
disabling an account, a recovery, "log out everywhere" and a first passkey also end that account's old logins. The page or the native app calls your route once, with the old credential. The new
session goes to the same client: a cookie, or an access token for the key of the `DPoP` proof.

```rust
use std::sync::Arc;

use auth_chad::axum::{Auth, Refusal, carry_over_session};
use auth_chad::core::CommitError;
use auth_chad::session::CheckedOldSession;
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Code, UnixTime, UserId};
use axum::extract::State;
use axum::http::request::Parts;
use axum::response::Response;

struct Old {
    hash: [u8; 32],
    user: UserId,
    ends: UnixTime,
}

/// Your old check: the hash of the old cookie or token, and that the session is not over.
async fn old_session(_request: &Parts) -> Option<Old> {
    None
}

async fn carry_over(State(auth): State<Arc<Auth<SqliteStore>>>, request: Parts) -> Result<Response, Refusal> {
    let old = old_session(&request).await.ok_or(Code::Unauthenticated)?;
    let checked = CheckedOldSession { user: old.user, id: &old.hash, ends: old.ends };
    let next = carry_over_session(auth.as_ref(), &request, checked).await?;
    auth.store()
        .commit_with(next.writes, move |tx| {
            match tx.execute("DELETE FROM old_sessions WHERE hash = ?1", [old.hash]) {
                Ok(1) => Ok(()),
                Ok(_) => Err(CommitError::Stale("old_sessions")),   // ended at this moment
                Err(_) => Err(CommitError::Backend),
            }
        })
        .await?;
    Ok(next.out)
}
```

- Make it a `POST` route, below `auth.layer`. Add a `Set-Cookie` that deletes the old cookie to the answer.
- `ends` is in seconds. An end more than 365 days away is refused: use the smaller one of the two.
- The client calls the route again after `conflict`, with a new proof. If the answer was lost, the person signs in.
- Show these people a way to sign in again before the old session ends: a passkey, an email link or a provider.

## 3. Connected apps, once

Run this in a script or at the start, with `with_carry_over()` on. It can run again: a grant that was carried over before
is skipped, also if the person ended it since. Commit after each grant, and delete the old grant in the same commit
(`commit_with`, as for sessions).

```rust
use auth_chad::axum::{Auth, Service as _};
use auth_chad::provider::{self, Carried, OldGrant, Provider};
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Error, Store as _, Tenant};

/// `registration` is the metadata that the app registered, as JSON: at least `redirect_uris`, and no secret or keys.
async fn connected_app(
    auth: &Auth<SqliteStore>,
    offers: &Provider,
    registration: &str,
    old: OldGrant<'_>,
) -> Result<Carried, Error> {
    let p = auth.auth();
    let ctx = p.ctx(Tenant::ROOT, None);
    let client = provider::carry_over_client(&ctx, p.store, offers, old.client, registration).await?;
    p.store.commit(client.writes).await?;
    let grant = provider::carry_over(&ctx, p.store, &mut p.draws(), offers, old).await?;
    p.store.commit(grant.writes).await?;
    Ok(grant.out)
}
```

- Give `OldGrant::jkt` for a grant that was bound to a `DPoP` key. Without it, a thief of the refresh token can use it
  without the key.
- `OldToken::sha256` is the hash of the whole token. If your old table has another hash, the app must connect again.
- Stop the old token endpoint first. A refresh there during the import makes the copied hash useless.
- For a client whose ID is the URL of a metadata document, skip `carry_over_client`: fetch the document with your fetcher and
  insert the row of `provider::from_document` if the client is not there, then carry over the grant within a day.
- A client that had a secret is public here. One that sends `client_id` in the form goes on, and its secret is ignored.
  One that sends both only in `Authorization: Basic` is refused at its next refresh: it must register and connect again.
- The redirect URIs have the rules of a registration. Leave out those that are refused: the app keeps its access, and needs
  an allowed one to connect again.
- Count the refusals and look at each. Shorten an end that is too late: 90 days for a refresh token, one hour for an access token.

## 4. The end

- An account that was disabled, recovered or logged out everywhere since the start takes no old login. A member who was
  suspended or ended in a tenant takes none there. If you commit `session::end_everything` or `session::end_in_tenant` in
  your own code, commit `auth_chad::core::carry::close` with it.
- After the last old session is over, remove your route and then `with_carry_over()`. Removing the setting ends all
  sessions that were carried over.
