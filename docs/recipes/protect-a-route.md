# Protect a route

Wrap your Axum routes with `Auth::layer`, then declare what each handler needs as an extractor argument. Your router keeps its own state type.

In this example, anyone can visit `/`, while `/notes` requires a signed-in user:

```rust
use std::sync::Arc;
use auth_chad::axum::{Auth, FirstParty, Refused};
use auth_chad::sqlite::SqliteStore;
use axum::Router;
use axum::routing::get;

async fn notes(who: FirstParty) -> Result<String, Refused> {
    let user = who.user()?;   // a UserId; a machine gives `forbidden`
    Ok(format!("notes of {user}"))
}

async fn home(who: Option<FirstParty>) -> &'static str {
    if who.is_some() { "welcome back" } else { "hello" }
}

fn app(auth: &Arc<Auth<SqliteStore>>) -> Router {
    let routes = Router::new().route("/notes", get(notes)).route("/", get(home));
    auth.layer(routes).merge(auth.router())
}
```

`Option<FirstParty>` lets anonymous visitors load `/`. Requiring `FirstParty` rejects unauthenticated requests automatically, and `who.user()?` returns `forbidden` if the caller is a machine key instead of a human user.

## Custom role extractors

You can build your own extractors (like `Admin`) on top of `Caller`:

```rust
use auth_chad::axum::{Caller, Refused};
use axum::extract::FromRequestParts;
use axum::http::request::Parts;

struct Admin(auth_chad::UserId);

impl<S: Sync> FromRequestParts<S> for Admin {
    type Rejection = Refused;

    async fn from_request_parts(parts: &mut Parts, _: &S) -> Result<Self, Refused> {
        let user = Caller::of(parts)?.first_party()?.user()?;
        // Ask your database: is this user an admin?
        Ok(Self(user))
    }
}
```

:::warning[Replace the placeholder check]
The snippet above accepts every first-party user until you add your database lookup and return `forbidden` for non-admins.
:::

## Good to know

- Both cookies and DPoP tokens work with these extractors. A cookie `POST` must originate from one of your `Config.origins`.
- `Auth::layer` runs once per request and doesn't reject anonymous requests on its own. Without the layer, extractors return `503`.
- The layer checks a proof header (`email-proof`, `password-proof`, `external-proof`) but doesn't use it up. `Confirmed<A>` or `Caller::action_proof()` commits its single-use mark before your handler runs. A request to a path without a route answers `404` and leaves the proof unused.
- Other middleware can read `Caller` (for example, to attach a user ID to request logs) as long as it runs inside `Auth::layer`.
- authchad tells you *who* called; your app decides *what* they're allowed to do.
