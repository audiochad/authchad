# Carry over an old login

When you replace an existing login system, you can keep users signed in and preserve their connected apps. Read
[spec 21](../../spec/21-carry-over.md) and the [threats](../../THREATS.md#carrying-over-an-old-login) first: the library
believes what you say about the old login.

## 1. Accounts

Create a `User` row for each person before migrating sessions. Suppose Alice verified her email address in the old app. The function below converts that address to a lookup key for her `identifier`.

```rust
use auth_chad::core::email;
use auth_chad::core::rows::User;
use auth_chad::{Code, Error, UnixTime, UserId, Write};

fn account(id: UserId, proved_address: &str, created: UnixTime) -> Result<Write, Error> {
    let identifier = Some(email::key(proved_address).ok_or(Code::InvalidRequest)?);
    Ok(Write::insert(User { id, identifier, created, disabled: false, hold_until: None, recovered_at: None }))
}
```

Only pass a verified address to `account`. If Alice merely typed an address into her profile, leave the identifier unset until she proves she controls that mailbox.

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
