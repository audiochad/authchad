# Sign in with Apple or Google

Choose this option if a successful sign-in at Apple or Google should open a linked account. You’re trusting the provider to identify the user. Read [the tradeoffs](../decisions/008-provider-sign-in.md) before enabling it.

For example, Alice already linked her Google identity to her account. When she returns, Google can confirm that identity and your app can open the linked account.

This method is incompatible with end-to-end encryption. If you want a company login followed by a passkey check, [verify a provider claim](external-login.md).

```rust
use std::sync::Arc;

use auth_chad::axum::{Auth, External, ExternalEvents, ExternalSignedIn, Hooks, Refusal, Tokens};
use auth_chad::core::ProviderSignIn;
use auth_chad::oidc::KeySet;
use auth_chad::oidc_http::ProviderHttp;
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Config, Error, Store as _, Write};
use axum::http::StatusCode;
use zeroize::Zeroizing;

struct App {
    http: ProviderHttp,
}

impl Hooks<SqliteStore> for App {
    async fn tokens(&self, p: &External, form: &[(&'static str, String)]) -> Option<Tokens> {
        self.http.tokens(&p.issuer, &p.token_endpoint, form).await
    }

    async fn provider_keys(&self, p: &External) -> Option<KeySet> {
        self.http.keys(&p.jwks_uri).await
    }

    async fn revoke_token(&self, p: &External, form: &[(&'static str, Zeroizing<String>)]) -> bool {
        match &p.revocation_endpoint {
            Some(endpoint) => self.http.revoke(&p.issuer, endpoint, form).await,
            None => true,
        }
    }

    async fn commit_external_sign_in(
        &self,
        store: &SqliteStore,
        signed_in: &ExternalSignedIn,
        app: &serde_json::Value,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        let _ = app; // the page's own data, for example an invite
        if signed_in.created {
            // Only an address that this provider is trusted for. `claimed_email` is what it said, trusted or not.
            let known = signed_in.identity.verified_email().is_some_and(|_address| false /* you have a user for it */);
            if known {
                // The person proves that account, then `linkExternal` links the same login to it.
                return Err(Refusal::App(StatusCode::CONFLICT, "prove_your_account"));
            }
            // Make your row for `signed_in.user.id` here, in the same transaction (commit_with).
        }
        Ok(store.commit(writes).await?)
    }
}

fn auth(
    config: Config,
    master: &[u8; 32],
    store: SqliteStore,
    http: ProviderHttp,
) -> Result<Arc<Auth<SqliteStore, App>>, Error> {
    let google = External { native_client_ids: vec!["<iOS client ID>".into()], ..External::google("<web client ID>") };
    let apple = External {
        native_client_ids: vec!["com.example.app".into()],
        events: ExternalEvents::Apple,
        ..External::apple("com.example.web")
    };
    let on = ProviderSignIn { new_accounts: true, delete_account: true, ..ProviderSignIn::default() };
    let config = config.with_provider_sign_in(&google.issuer, on).with_provider_sign_in(&apple.issuer, on);
    let auth = Auth::new(config, master, store)?.with_hooks(App { http });
    Ok(Arc::new(auth.with_external(vec![google, apple], "/welcome").with_account_deletion()))
}

/// Read the values from your secret store. The library keeps them in memory, and logs nothing.
fn http(google_secret: &str, team_id: &str, key_id: &str, p8: &str) -> Option<ProviderHttp> {
    ProviderHttp::new().with_secret("https://accounts.google.com", google_secret).with_apple(team_id, key_id, p8).ok()
}
```

The provider configuration handles the exchange with Google. The sign-in hook lets you save your own changes alongside the account changes.

It needs the features `axum` and `oidc-http`. `ProviderHttp` has a limit of 5 seconds and 64 KiB for each request, and
follows no redirect. You can write the three hooks with your own HTTP client instead. Run `auth_chad::axum::work` as always:
it also sends the revocations.

Another provider is an `External` with its own values. `with_provider_sign_in` needs the same `issuer` text.

## At Google

1. In the Google Cloud console, configure the consent screen with the scopes `openid`, `email` and `profile`.
2. Make an OAuth client of the type "Web application". Its redirect URI is `<issuer>/auth/external/google/callback`.
3. Give its ID to `External::google` and its secret to `with_secret`.
4. For iOS, make a client of the type "iOS". For Android, make one of the type "Android", and use the **web** client ID as the
   server client ID in the app. Put the audience of the tokens that you get, and their `azp`, into `native_client_ids`.

## At Apple

1. In the developer account, turn on "Sign in with Apple" for the App ID. Its bundle ID is a native client ID.
2. Make a Services ID and group it with the App ID. It is the web client ID. Register your domain and the return URL
   `<issuer>/auth/external/apple/callback`. Apple accepts no `localhost` and no IP address.
3. Make a key for "Sign in with Apple". Give the team ID, the key ID and the text of the `.p8` file to `with_apple`. It signs
   a new client secret for each request, so no secret ends after six months.
4. Register `<issuer>/auth/external/apple/events` as the server-to-server notification endpoint of the App ID, and set
   `events: ExternalEvents::Apple`.
5. To send mail to private relay addresses, register the domain of your sender.

## The page

`/welcome` is the page of `with_external`. `rust/examples/minimal/src/providers.html` is a whole page: run the example with
`MINIMAL_PROVIDERS=3001`, which starts two fake providers.

```js
import { confirmWithProvider, deleteAccount, finishSignIn, linkExternal, signInWithProvider } from "/auth/auth-chad.js";

await signInWithProvider("apple");        // comes back to /welcome?purpose=sign_in or /welcome?error=…

// on /welcome
const purpose = new URLSearchParams(location.search).get("purpose");
if (purpose === "sign_in") {
  try {
    await finishSignIn({ invite });       // `app` of your hook
  } catch (e) {
    if (e.code !== "prove_your_account") throw e;
    // Log in to the account that exists, for example with login(). Show which account of the provider will be linked,
    // for example the address that your hook saw, and ask. Then, within five minutes:
    await linkExternal();
  }
}
```

**Show the provider's account before a link, and let the person say no.** After a link, whoever has that account at the provider
can have a way in. In a shared browser, a login that waits can be of somebody else. A logout clears it. A link that a logged-in
person starts with `external("google", "link")` works only in that session: use `stepUp()` before it, not a new login.

The session cookie must be set on this origin: a page on another origin (`with_web_origins`) cannot use this flow. It uses a
[redirect with a key](#a-page-on-another-origin).

| Answer | Meaning |
|---|---|
| `signup_closed` | No account, and `new_accounts` is off |
| `passkey_required` | The account has a passkey: use `login()` |
| `external_identity_refused` | The provider's answer is not good, or the account is disabled |
| `access_denied` | The person cancelled at the provider |

## People who have an account already

A person who has an account by email and logs in at the provider for the first time finds no account: the library never
looks up an account by the address. With `ProviderSignIn { link_by_email: true, .. }` and email links on, one sign-in by
email link opens the account and links that login ([decision 011](../decisions/011-link-by-email.md)). The next sign-in
with the provider needs no mail.

The login waits in the browser after `signup_closed`, or after your hook refuses `created`. With `new_accounts` on,
refuse `created` until the person says "make a new account", for example with `app: { new: true }`; otherwise every
login makes an account.

```js
import { linkWarning, signInByEmail, signInWithCode, waitingLogin } from "/auth/auth-chad.js";

// on /welcome, after signup_closed or your own refusal
const waiting = await waitingLogin();     // null, or { provider, email, private_relay, link }
// Show: "Sign in with your email address. Then we link <provider> <email> to your account." Fill the address field
// with `waiting.email` (it can be a relay address: the person can type another one), and offer "make a new account".
const warning = linkWarning(waiting, address);
const { state } = await signInByEmail(address, { link: waiting.link });
localStorage.setItem("mail", JSON.stringify({ state, link: waiting.link, email: waiting.email, warning }));

// where the person types the code, or on the page of the link, after a button
const { link, email } = JSON.parse(localStorage.getItem("mail"));
// Ask again, in the same words: "Link <provider> <email> to this account?", with the warning, and "No, only sign in".
// Send `link` only for "yes".
const session = await signInWithCode({ state, code, link: agreed ? link : undefined });
if (session.link && session.link !== "linked") { /* say that it was not linked; the session is open */ }
```

**The provider's session in this browser can be of somebody else.** On a shared computer, the last person can still be
logged in at Google or Apple, and the provider can give their account without a question. If the person agrees to link it,
that other person can sign in to the account. So:

- With `link_by_email`, the sign-in asks the provider to show its account chooser: `confirm_prompt`, which is
  `prompt=select_account` for `External::google`. Apple documents no such parameter. Its page shows its own sign-in, and a
  browser that is logged in at Apple can pass with one click.
- Show the provider's address in both questions. `linkWarning(waiting, address)` says when to warn:
  - `other_address`: the address that the mail goes to is not the provider's. Say "This is the <provider> account of
    <email>, not of <address>. Link it only if it is yours."
  - `private_relay`: Apple hides the address, so nobody can see whose account it is. Say "Link only if you signed in to
    Apple yourself, on your own Apple Account, a moment ago."
  - `no_address`: the provider verified no address. Warn in the same way.
- Make "No, only sign in" as easy as "Yes".

| `link` in the answer | Meaning |
|---|---|
| `linked` | Linked. The account's owner gets the notice of a new identity |
| `ceremony_invalid` | This browser has no such login any more, or the mail was asked for without it. Nothing is linked |
| `taken` | Another account has this login |
| `step_up_required` | The account has a passkey: `stepUp()`, then `linkExternal(undefined, link)` while the mail would still work |
| none | The request did not send `link`: the person said no |
| another code | See [spec 20](../../spec/20-provider-sign-in.md#linking-with-the-first-email-link). Nothing is linked |

- **Show the provider's account twice, and send `link` only after "yes".** Somebody else can have left the login in this
  browser. The usual form without `link` takes it back, and so do a logout and every new session in the browser.
- A link that is opened in another browser or on the phone signs in there and links nothing. Tell the person to finish
  where they started, or to sign in with the provider again later.
- An account with a passkey and `with_passkey` off gets a mail without a link. `login()` takes the waiting login back:
  then `external(provider, "link")` and `linkExternal()` link it with a new login at the provider. No mail is needed.

In a native app, the `identity` of step 3 below is the login. Show the address of the ID token and the same warnings: the
`email` and `is_private_email` claims of the token that the app got are the ones that the server checked. Send `{ "address", "identity" }` to `sign-in/email` with
the DPoP proof, keep the `identity` of the answer, and send it with the code to `sign-in/email/finish` only after "yes".
The [Rust client](client.md) has `sign_in_by_email_to_link` and `sign_in_with_code_and_link`.

## A native app

1. `POST /auth/external/apple/nonce` with `{"purpose": "sign_in"}` and a DPoP proof. The answer is `{state, nonce}`.
2. Set `nonce` in `ASAuthorizationAppleIDRequest`, or in the request of Google's library, as it is. If your library hashes the
   nonce first, the server refuses the token: give it the value that comes back in the ID token.
3. `POST /auth/external/apple/token` with `{"state", "id_token", "name"}`. The answer is `{identity}`.
4. `POST /auth/sign-in/external` with `{"identity", "app"}`. The answer is a key-bound session.

All three requests have the same key. The [Rust client](client.md) has `provider_nonce`, `provider_token` and
`sign_in_with_provider`. **Drop Apple's authorization code at a sign-in.** The server needs one only for a deletion.

## A page on another origin

A page on another origin has a key and no cookie, so it signs in as a native app does, with a redirect in the same tab. The
provider answers with the ID token in the address of your page.

```ts
import { AuthClient, indexedDbStore } from "@auth-chad/client";

const auth = new AuthClient({ baseUrl: "https://api.example.com", store: indexedDbStore() });

// from a click
const { redirect } = await auth.providerRedirect("google", "sign_in", {
  endpoint: "https://accounts.google.com/o/oauth2/v2/auth",
  clientId: "<client ID of this page>",
  redirectUri: "https://app.example.com/welcome",
  params: { prompt: "select_account" },
});
location.assign(redirect);

// on /welcome, before your router reads the address
const back = await auth.providerReturn();   // null without an answer of a provider
if (back?.purpose === "sign_in") await auth.signInWithProvider({ identity: back.identity });
```

`providerRedirect` keeps the key in the store, because the server ties the login to it. `providerReturn` takes the token out
of the address, checks that this browser started the login, and lets the server check the token. The new session has the same key.

- **At the provider,** make a client of the type "Web application" for this page, with `redirectUri` as its redirect URI. Put
  its ID into `native_client_ids`, not into `client_id`.
- **The store must outlive the page.** Without `store`, the call fails with `unsupported`.
- **`ceremony_invalid`:** another browser or an older page started the login. Show the button again. `access_denied`: the
  person cancelled.
- **Load no script of others on `/welcome`,** and send no page address to analytics before `providerReturn` ran.
- The purposes `link` and `confirm` work too, in a session: use `back.identity` in `linkExternal`, or as the proof
  `{ external: back.identity }`. The library drops an authorization code, so this way revokes no permission at the provider.
- One redirect waits at a time. A second tab that starts one ends the first.

The tests use a fake provider. Before you ship, try each real one: it must answer `response_type=id_token` in the fragment.
Google lists this response type, but advises against OAuth's implicit flow for access tokens, which this never asks for.
Apple's published configuration lists only `code`, so do not expect this to work there. The cookie flow above works with Apple.

`js/examples/minimal/redirect.html` is a whole page.

## Addresses

- Never look up an account by the address, and never use it as the proof of one.
- `verified_email()` is an address that this provider is trusted for: `gmail.com` and the domain in `hd` for Google, the relay
  domain for Apple. `claimed_email()` has everything else, with `verified` and `private_relay`. Someone else can have such an
  address now.
- Connect a row that you had for an address only to a new account, only for `verified_email()`, and only if the row has no
  user: `UPDATE … SET user_id = ? WHERE email = ? AND user_id IS NULL`.
- Apple's name comes with the first login only, and nobody signed it. `untrusted_name()` is text for a field that the person
  can correct. Escape it as any text.
- The library has no mailbox of these people. Give an address to `Hooks::notice_address` so that they get notices.

## Sensitive actions

`Confirmed<A>` accepts a new login at the provider from a person who has no passkey and no address for an emailed
proof ([sensitive action](sensitive-action.md#people-without-a-passkey)).

```js
// The browser goes to the provider and comes back with ?purpose=confirm.
await confirmWithProvider("apple", "delete_account", { anyway: true });
// Then, on /welcome:
await deleteAccount({ confirm: "delete", proof: { external: true } });
```

Adding the first passkey (`add_passkey`), linking (`link_identity`) and unlinking (`unlink_identity`) work in the same way.
`ProviderSignIn::approve_access` lets the new login approve a new, rotated or renewed API key and a consent with write scopes. With
`Config::with_machine_proofs()` it also approves a [machine](devices.md#people-without-a-passkey). Changing the address and
approving a user device still need a passkey.

## The first passkey unlinks other providers

While `with_passkey` is off for one method, the first passkey unlinks the person's other providers that can sign in, with a
notice for each. The identity that opened the session and the one that confirmed the action stay.

**Show before the passkey which providers will be unlinked.** `confirmed` is the provider that you gave to
`confirmWithProvider`, if you used it:

```js
const here = (await (await fetch("/auth/sessions")).json()).find((s) => s.current);
const gone = (await externals()).filter((i) => i.signs_in && ![confirmed, here.provider].includes(i.provider));
```

Two things are not in these answers:

- Whether `with_passkey` is on for every method. Then nothing is unlinked. Your page knows your own setting.
- Which identity opened the session, if the person linked two of **one** provider. The list of sessions names the provider
  only. Tell such a person that one of the two can go.

**Offer to link them again at once.** After `addPasskey`, the session is fresh: `external("google", "link")`, then
`linkExternal()`. A sign-in with that provider then answers `passkey_required`, and the person uses the passkey.

Without this, a person who later signs in with an unlinked provider is not known. With `new_accounts` on, they get a **new,
empty account**. While it has that identity, a link to the first account is `taken`, and the new account cannot unlink its only
way in (`last_sign_in`). The way out:

1. In the new account, look that it has no data that the person needs. The library does not merge accounts.
2. Delete the new account. It needs `with_account_deletion` and `delete_account: true` for that provider.
3. Log in to the first account with the passkey, and link the provider.

Without the deletion, the person can add a passkey to the new account, unlink the provider there, and then do step 3. The
new account stays.

### Before you turn `with_passkey` on for every method

Each identity that is linked to an account with a passkey, and whose provider is on, then opens that account. This includes
identities that the first passkey did not unlink:

- the one that opened the session or confirmed the action;
- one of a provider that was **off** at that time, or that only proved a claim, and that you turn on later;
- one that the person linked after the passkey.

A thief can have linked one of the first two before the person had a passkey. Ask people to look at their list of providers first
(`externals()`), or unlink the identities that are older than the first passkey.

With `with_passkey` on for every method, `Config::with_long_passkey_sessions` can give web sessions with a passkey the same
limits: see [email links](email-links.md#the-session).

## Deleting the account

Apple needs an app with account creation to offer deletion and to revoke the person's tokens. The login that
confirms the deletion gives the token, and the worker revokes it after the commit. This is why `anyway` is there: with a
passkey or an address, the login proves nothing, and the deletion also needs `stepUp` or the code of a mail, but the token is
revoked. In a native app, start with `{"purpose": "confirm", "action": "delete_account"}`, send Apple's new `code` with the
ID token (your `tokens` hook must return the `id_token` of the exchange, or nothing is revoked), and put the `identity` into the header `external-proof` of `POST /auth/me/delete`.

If the person cannot log in at the provider any more, delete without it, and tell them how to remove the permission: at
Apple in the settings of the Apple Account, at Google in the account's third-party connections.

With your own deletion route, take `Caller` from the request extensions and add `caller.revocation()` with
`Revocation::queue` to your commit.

## Notifications of Apple

`consent-revoked` and `account-deleted` end the sessions of the identity. The account stays, and a new login at Apple opens
it again. Override `commit_external_event` to do more, for example to delete data after `account-deleted`, or to stop mail
after `email-disabled`. The address can be one that Apple said earlier: do not find a person by it.

## Turning it off

Remove `with_provider_sign_in`, and the sessions of that provider are refused at once. People without another way in cannot
come back, so let them add a passkey first. The connected apps stay: end them as in
[email links](email-links.md#turning-it-off).
