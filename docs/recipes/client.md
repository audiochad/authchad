# A Rust client: CLI or wasm in a browser

The Rust client calls the account API from a CLI or a browser. You provide the HTTP transport. The client signs requests with DPoP and renews its token. On a page served from the API’s own origin, it can use a session cookie. With end-to-end encryption enabled, it also seals and opens the identity key.

Suppose Alice runs your CLI on a new laptop. The CLI shows a link and code, then waits while she approves the laptop in her browser. For a JavaScript page, see [the TypeScript client](../guide/js-client.md). For a machine in Python, see [the Python client](devices.md#a-machine-in-python).

```rust
use auth_chad::client::{Client, Error, Http, Request, Response, Signup};
use auth_chad::core::{Clock, Draws, UnixTime};
use auth_chad::keys::SigningKey;

struct Net;   // your HTTP library: send the method, URL, headers and body, return status, `dpop-nonce` and body

impl Http for Net {
    async fn send(&self, _request: Request) -> Result<Response, Error> {
        Err(Error::Network)
    }
}

async fn device_login<C: Clock, D: Draws + Clone>(clock: C, draws: D, key: SigningKey) -> Result<(), Error> {
    let mut client = Client::new(Net, clock, draws, "https://api.example.com", "myapp/v1", key).mounted_at("/v1/auth");
    let waiting = client.request_device("laptop", "user", "").await?;
    println!("Open {} and enter {}", waiting.verification_uri, waiting.user_code);
    // every `waiting.interval` seconds, until it says Approved:
    client.poll(&waiting).await?;
    let _sessions: serde_json::Value = client.get("/sessions").await?;   // renews the token when needed
    Ok(())
}

fn keep(client: &Client<Net, impl Clock, impl Draws + Clone>) -> Option<(String, UnixTime)> {
    client.token().map(|(t, end)| (t.to_owned(), end))   // store it with the key; `resume` continues
}
```

Replace the `Net` stub with your HTTP library and poll at the supplied interval until Alice approves the laptop. The client can then call `/sessions`. Save the token with its key if you want to resume later.

In a browser, add the crate with the `browser` feature and build for `wasm32-unknown-unknown`. It gives `Fetch` (no
redirects), `WebClock`, `WebDraws`, `Passkey` (WebAuthn with the PRF extension) and `page_origin`. Call passkey methods
from a click.

A page on the server's own origin uses the server's cookie session: make the client with `Client::with_cookie`. The
binding is then `Binding::Cookie`. The server sets an `HttpOnly` cookie at signup, login, recovery and sign-in, and
`Fetch` sends the cookies of the page's origin with each request. The client keeps no token and no proof key, so the
session survives a reload, and server-rendered pages of the same origin see the same session.

```rust,ignore
use auth_chad_client::browser::{Fetch, Passkey, WebClock, WebDraws, page_origin};

let origin = page_origin().expect("a page");
let mut client = Client::with_cookie(Fetch, WebClock, WebDraws, &origin, "myapp/v1");
let (_session, keys) = client.signup(&Passkey, Signup { display_name: "Jane", ..Signup::default() }, true).await?;
let keys = keys.expect("a recovery key"); // show keys.recovery.display() once; keep keys.secret in memory only
let back = client.login(&Passkey, true).await?;   // back.secret: the identity secret, opened with the passkey
```

A page on another origin uses `Client::new` with a key, as a CLI does: the binding is `Binding::Dpop`, and `Fetch` sends
no cookies. The token and the key are in memory, so a reload needs a new login.

| | `Client::with_cookie` (`Binding::Cookie`) | `Client::new` (`Binding::Dpop`) |
|---|---|---|
| Where | A page on the server's origin | A page on another origin, a native application, a CLI |
| Session | The server's `HttpOnly` cookie | A token bound to the client's key |
| `key()`, `token()` | `None` | The key, and the token after a login |
| `renew` | Does nothing: the server keeps the cookie | Renews the token |
| A `401` | `unauthenticated` is `Error::LoggedOut`; `step_up_required` is `Error::StepUp` | One renewal, then `Error::LoggedOut` |
| Is there a session? | Ask the server, for example `get("/sessions")` | `token()` |
| Device requests, native provider sign-in | Not available | Available |

- **Where the API is:** `mounted_at` takes a path that starts with `/` and follows the server's `Auth::mounted_at`;
  the default is `/auth`.
- **The page on another host:** see [start](start.md): `Config` origins and `with_web_origins`.
- **Recovery key:** while the server's policy needs one (the default), `signup` makes a recovery key and returns it in
  `Keys::recovery`; show it once. `Keys::secret` is there only with end-to-end encryption.
- **End-to-end encryption:** `signup(.., true)` makes the identity secret and a recovery key. `login`, `recover`,
  `add_passkey(.., Some(&secret))` and `new_recovery_key` keep the envelopes. A passkey that gives no PRF output at
  creation is asked once more.
- **Without a passkey:** with [email links](email-links.md) on the server, `sign_in_by_email` and `sign_in_with_code` open
  a session: bound to the client's key, or in the cookie. `confirm_by_email` asks for the code of a sensitive action; send it with
  `call_with` in the header `email-proof`. With [Apple or Google](provider-sign-in.md#a-native-app), `provider_nonce`,
  `provider_token` and `sign_in_with_provider` do the same with the ID token of the system.
- **Your own routes:** `call` sends a request with the login to any path of the server; `call_with` adds headers, for
  example `If-Match`, and takes a body that is already JSON. A path starts with `/`: another path could name another
  host, so the client refuses it with `Error::Malformed` and sends nothing.
- **Data from the secret in the signup:** make the secret first and pass it in `Signup::secret`, for example to send
  public keys that come from it in `app`.
- **Errors:** `Error::StepUp` means: call `step_up` and try again. `Error::Refused` carries the status, the server's code and its `message`, if the answer has one. Show the message as plain text.
- **The text of a user in envelopes** is the user ID. An application with envelopes from before can set its own with
  `with_label`.
