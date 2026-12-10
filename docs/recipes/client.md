# A Rust client: CLI or wasm in a browser

For a browser page in TypeScript or JavaScript, use [the TypeScript client](../wiki/js-client.md) instead.

`auth_chad::client::Client` talks to the account API. It proves its own key with `DPoP` on each call, renews its token,
and with end-to-end encryption seals and opens the identity key. It sends requests through your `Http`, so the same
code runs in a CLI and in a browser.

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

In a browser, add the crate with the `browser` feature and build for `wasm32-unknown-unknown`. It gives `Fetch` (no
cookies, no redirects), `WebClock`, `WebDraws` and `Passkey` (WebAuthn with the PRF extension). Call passkey methods from
a click:

```rust,ignore
use auth_chad_client::browser::{Fetch, Passkey, WebClock, WebDraws};

let mut client = Client::new(Fetch, WebClock, WebDraws, "https://api.example.com", "myapp/v1", key);
let (_session, keys) = client.signup(&Passkey, Signup { display_name: "Jane", ..Signup::default() }, true).await?;
let keys = keys.expect("a recovery key"); // show keys.recovery.display() once; keep keys.secret in memory only
let back = client.login(&Passkey, true).await?;   // back.secret: the identity secret, opened with the passkey
```

- **Where the API is:** `mounted_at` follows the server's `Auth::mounted_at`; the default is `/auth`.
- **The page on another host:** see [start](start.md): `Config` origins and `with_web_origins`.
- **Recovery key:** while the server's policy needs one (the default), `signup` makes a recovery key and returns it in
  `Keys::recovery`; show it once. `Keys::secret` is there only with end-to-end encryption.
- **End-to-end encryption:** `signup(.., true)` makes the identity secret and a recovery key. `login`, `recover`,
  `add_passkey(.., Some(&secret))` and `new_recovery_key` keep the envelopes. A passkey that gives no PRF output at
  creation is asked once more.
- **Without a passkey:** with [email links](email-links.md) on the server, `sign_in_by_email` and `sign_in_with_code` open
  a session that is bound to the client's key. `confirm_by_email` asks for the code of a sensitive action; send it with
  `call_with` in the header `email-proof`. With [Apple or Google](provider-sign-in.md#a-native-app), `provider_nonce`,
  `provider_token` and `sign_in_with_provider` do the same with the ID token of the system.
- **Your own routes:** `call` sends a request with the login to any path; `call_with` adds headers, for example
  `If-Match`, and takes a body that is already JSON.
- **Data from the secret in the signup:** make the secret first and pass it in `Signup::secret`, for example to send
  public keys that come from it in `app`.
- **Errors:** `Error::StepUp` means: call `step_up` and try again. `Error::Refused` carries the status, the server's code and its `message`, if the answer has one. Show the message as plain text.
- **The text of a user in envelopes** is the user ID. An application with envelopes from before can set its own with
  `with_label`.
