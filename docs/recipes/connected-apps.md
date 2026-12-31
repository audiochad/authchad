# Apps of others: OAuth and MCP

A connected app uses OAuth to request specific permissions from a user. Each permission is called a [scope](../guide/delegation.md).

Suppose Alice lets a tool read her notes through an MCP server. The tool requests `notes:read`. Register that scope and check it in the handler that serves the notes.

```rust,no_run
use std::sync::Arc;
use auth_chad::axum::{Auth, ConnectedApp, Refused};
use auth_chad::provider::{Provider, Scope};
use auth_chad::sqlite::SqliteStore;
use auth_chad::Code;

fn connect(auth: Auth<SqliteStore>) -> Arc<Auth<SqliteStore>> {
    let read = Scope { name: "notes:read".into(), description: "Read your notes".into(), connected: true, write: false };
    let provider = Provider {
        scopes: vec![read],
        audiences: vec!["https://app.example.com/mcp".into()],
        dynamic_registration: true,   // some MCP clients still need it
        ..Provider::default()
    };
    Arc::new(auth.with_provider(provider).with_pages("/consent", "/device"))
}

async fn mcp(app: ConnectedApp) -> Result<&'static str, Refused> {
    if app.0.has_scope("notes:read") { Ok("data") } else { Err(Code::Forbidden.into()) }
}
```

The handler returns `forbidden` if the grant lacks `notes:read`. When you replace the sample response with real notes, also check which notebooks Alice can read.

- Merge `auth.oauth_router()` at the root: metadata, authorize, token, revoke, register.
- **Consent page:** it gets `?request=<id>`. `GET /auth/consent/{id}` shows the client, its redirect host and the scopes;
  `POST {"allow": true}` answers `{"redirect": "…"}`. Show the host of `redirect_uri`: a name proves nothing. Let the
  person remove scopes: `{"allow": true, "scopes": ["notes:read"]}` grants some of them, never another one.
- **Your activity log:** `Hooks::commit_consent` gets each consent, on both pages, with the client, the audience and the
  granted scopes. Add your row to the same commit.
- **Your own terms of a consent,** for example a limit: see [below](#your-own-terms-for-an-app).
- **Client metadata documents:** implement `Hooks::fetch_client` with your HTTP client. Public addresses only, no
  redirects, 64 KiB, a timeout: the URL comes from a stranger.
- **MCP:** answer 401 with `WWW-Authenticate: Bearer resource_metadata="https://app.example.com/.well-known/oauth-protected-resource"`.
- **The user of the app:** `app.0.subject()` is `Subject::User(id)`. `app.0.user()` refuses every connected app, so that a handler
  for your own clients never serves one by mistake.
- **A page with the connected apps:** `GET /auth/apps` answers the ID of each grant, `client`, `client_name`, `scope`, `created` and
  `last_used`. `DELETE /auth/apps/{id}` ends one. The app chose its name, and it is `null` when the app has none or its
  registration is gone.
- A connected app never reaches a `FirstParty` handler.

## Your own terms for an app

Suppose Alice allows an app to spend at most 20 credits a month. The limit is yours, not the library's. Your consent page sends
it to a route of your own, and the app must get it with its tokens. The grant does not exist yet at the consent: it starts
when the app exchanges its code. The **consent ID** connects the two:

```rust
use auth_chad::axum::{By, Hooks, Refusal};
use auth_chad::provider::{Granted, NewGrant};
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Store as _, Write};

struct App;

impl Hooks<SqliteStore> for App {
    async fn commit_consent(
        &self,
        store: &SqliteStore,
        _by: By<'_>,
        granted: &Granted,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        // Your row, in the same transaction (commit_with): the limit, with this ID.
        let _id = granted.consent;
        Ok(store.commit(writes).await?)
    }

    async fn commit_grant(&self, store: &SqliteStore, new: &NewGrant, writes: Vec<Write>) -> Result<(), Refusal> {
        // The row of `new.consent` gets `new.grant.id`, in the same transaction.
        // No row, or no ID: refuse, or use your strictest limit.
        let _ids = (new.consent, new.grant.id);
        Ok(store.commit(writes).await?)
    }
}
```

At a request of the app, `Level::Connected { grant, .. }` has the ID of the grant: read the limit with it. **No row for the
grant is no permission: refuse, or use your strictest limit.** Grants from before you added the hook have none, and neither has a
grant that an older server made during an update.

- Never look for the consent by the person and the app. Alice can consent twice, and the codes can come back in any order.
- `consent` is `None` only for a code from before version 0.15, which works for 15 minutes at most after the update (`Limits::device_code`).
- A refusal commits nothing. The app gets `invalid_grant`, and no token. For a failure that passes, return
  `Code::Backend.into()`: the app can send its code again.
- Many consents never become a grant, because the app does not come back. Delete rows without a grant after an hour.
- `provider::carry_over` has no consent. Its answer `Carried::Now` has the ID of the grant.

## Apps without a browser

An agent on a server cannot open your consent page. Turn on RFC 8628 for connected apps:

```rust,no_run
use auth_chad::axum::Auth;
use auth_chad::provider::Provider;
use auth_chad::sqlite::SqliteStore;

fn with_codes(auth: Auth<SqliteStore>, provider: Provider) -> Auth<SqliteStore> {
    let provider = Provider { dynamic_registration: true, device_flow: true, ..provider };
    auth.with_provider(provider).with_app_device_page("/connect")
}
```

| Step | Who | Call |
|---|---|---|
| 1 | App | `POST /oauth/register` with `client_name`, and `grant_types` or `redirect_uris` |
| 2 | App | `POST /oauth/device_authorization` with `client_id`, `scope`, `resource` |
| 3 | App | Shows `user_code` and `verification_uri`, or sends `verification_uri_complete` |
| 4 | Page | `GET /auth/consent/device/{code}` |
| 5 | Page | `POST /auth/consent/device/{code}` with `{"allow": true}` or `false`: 204 |
| 6 | App | `POST /oauth/token` with `grant_type`, `client_id`, `device_code`, every 5 seconds |

The result is the same as after the consent page: a grant in `GET /auth/apps`, an access token and a refresh token.

**The page** is the only protection against a code that somebody else sent to the person:

- It gets `?user_code=<code>`, or the person types the code. Show `user_code` from the answer, and ask: "Does your app show
  this code? Did you start this yourself?" Do not consent without a click.
- Show `client_name` as text that the app chose, for example "An app that calls itself …". It can be empty. Nobody checked
  it, so show no logo and no host name for it.
- Show each scope, the time `created`, and `ip` if it is there. `client_created` is the time of the registration.
- `needs_fresh` is true for write scopes: ask for the passkey first. Without it, the answer is `step_up_required`. The
  body can have `scopes` too, as on the consent page. `needs_fresh` is for all of them: compute it again for fewer.
- `not_found`: the code is wrong, expired or used. `rate_limited`: too many wrong codes in this hour.

Good to know:

- An app that uses only codes registers with `"grant_types": ["urn:ietf:params:oauth:grant-type:device_code", "refresh_token"]` and
  without `redirect_uris`. It can then never use the consent page with a redirect.
- Only clients of `POST /oauth/register` can do this. A client with a metadata document uses the consent page.
- Starting is limited to 30 in an hour for one client address. Behind a proxy, set `with_proxies` or the address header, or
  all apps share this limit.
- An app that loses the answer of step 6 starts again at step 2: a second use of the device code ends the grant.
- Turned off again, the codes stop. The connected apps stay, and the people end them in the list of apps.

## People without a passkey

With [email links](email-links.md) or [sign-in with another provider](provider-sign-in.md), turn on `approve_access` for the
method. A person without a passkey then gives write scopes with a proof of exactly this consent:

```js
import { confirmConsent, proofHeaders } from "/auth/auth-chad.js";

const scopes = ["notes:read", "notes:write"];
const { state } = await confirmConsent({ request: requestId, scopes }); // { userCode, scopes } for a device code
// the person types the code of the mail
await fetch(`/auth/consent/${requestId}`, {
  method: "POST",
  headers: { "content-type": "application/json", ...proofHeaders({ state, code }) },
  body: JSON.stringify({ allow: true, scopes }),
});
```

In the first 5 minutes after a sign-in by that method, the sign-in approves the consent: the page gets `needs_fresh: false`
and sends the choice without a proof. If the choice gets `step_up_required`, the window ended: ask for the proof then.

The action names the request and the granted scopes, so the proof approves no other app and no other scopes. Your mailer gets
`Mail::Confirm` with `about: Some(About::ConnectApp { app, scopes })`: say in the mail which app gets which scopes. The app
chose its name: never make a link of it, and escape it so that it cannot end its quotes. In a plain text mail,
`format!("the app {app:?}")` quotes it and escapes `"` and `\`; in an HTML mail, escape `&`, `<`, `>` and `"` and put it in
an element of its own. For a new login at a provider, use
`consentAction(requestId, scopes)` or `deviceConsentAction(userCode, scopes)` as the action of `confirmWithProvider`.

