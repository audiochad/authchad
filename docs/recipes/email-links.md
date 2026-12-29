# Sign in with an email link

An email sign-in link lets someone open an account by proving access to its mailbox. This option requires [email identity](email-identity.md) and is incompatible with end-to-end encryption. Review [the security tradeoffs](../decisions/007-email-links.md) before enabling it.

Suppose you want people with an `example.com` address to join your app. For a new address, check the domain before sending the message.

```rust
use std::sync::Arc;

use auth_chad::axum::{Auth, Hooks, Mail, Refusal, SignedIn};
use auth_chad::core::EmailLinks;
use auth_chad::core::email::Address;
use auth_chad::sqlite::SqliteStore;
use auth_chad::{Config, Error, Store as _, Write};

struct App;

impl Hooks<SqliteStore> for App {
    // Before the mail, for an address without an account: is it one that may join?
    async fn may_join(&self, _store: &SqliteStore, address: &Address) -> bool {
        address.domain() == "example.com" // or: is there an old row or an invite for it?
    }

    // The person proved `signed_in.address`. Commit the writes, with your own rows in the same transaction.
    async fn commit_sign_in(
        &self,
        store: &SqliteStore,
        signed_in: &SignedIn,
        app: &serde_json::Value,
        writes: Vec<Write>,
    ) -> Result<(), Refusal> {
        if signed_in.created {
            // Find your row with `signed_in.address.key`, and store `signed_in.user.id` in it, only if it has no user ID:
            // `UPDATE … SET user_id = ? WHERE email = ? AND user_id IS NULL`, and refuse unless it changed one row. Never
            // replace a user ID. No row: make one, or refuse, for example without the right invite in `app`.
            let _ = app;
        }
        Ok(store.commit(writes).await?) // commit_with: your SQL in the same transaction
    }

    async fn send(&self, mail: Mail<'_>) -> bool {
        match mail {
            Mail::SignIn { to, token, code, minutes } => {
                let link = format!("https://app.example.com/sign-in#token={token}");
                let _text = format!("Sign in: {link}\nOr type this code where you asked for it: {code}\n{minutes} minutes");
                let _ = to;
                false // true when it is sent
            }
            // Say what `action` does, and that a person who did not ask should end the other sessions.
            Mail::Confirm { .. } => false,
            // The purpose `sign_in`: this account logs in with its passkey.
            Mail::Known { .. } => false,
            _ => false,
        }
    }
}

fn auth(config: Config, master: &[u8; 32], store: SqliteStore) -> Result<Arc<Auth<SqliteStore, App>>, Error> {
    let config = config.with_email_links(EmailLinks { new_accounts: true, ..EmailLinks::default() });
    Ok(Arc::new(Auth::new(config, master, store)?.with_hooks(App).with_email_identity()))
}
```

The domain check decides who may join. Redeeming the link proves access to that particular mailbox. If you link an existing profile, check that it has no user ID before assigning one.

| Route below `/auth` | Body | Answer |
|---|---|---|
| `POST sign-in/email` | `{"address"}` | `{"state", "minutes"}`, the same for every address |
| `POST sign-in/email/finish` | `{"token", "state"}`, `{"token", "address"}` or `{"state", "code"}`, and `app`. With `confirm_by_press`, also `{"token"}` | A session, as after a login |
| `POST sign-in/email/peek` | `{"token"}`, with `confirm_by_press` only | `{"address": "j•••@example.com"}`; it uses nothing |

## The pages

The script `/auth/auth-chad.js` and the [TypeScript client](../guide/js-client.md) have `signInByEmail`, `signInWithLink`,
`signInWithCode` and `confirmByEmail`. `rust/examples/minimal/src/sign-in.html` is a whole page: run the example with
`MINIMAL_LINKS=1`, and read the mails in the terminal.

1. The page with the address field keeps `state`, for example in `localStorage`, and shows a field for the code.
2. The page of the link reads the token after the `#`, removes it from the address bar, and shows a button. Do not send
   the token before the person presses the button: mail scanners open links.
3. With a `state` in the same browser, the button sends it with the token. Without one, or after `unconfirmed`, ask the
   person to type the address, and send that. Never fill the address in from the link: the typed address is what stops
   a link of somebody else's account.

With `EmailLinks { confirm_by_press: true, .. }`, step 3 has no field. Without a `state`, or after `unconfirmed`, the
page calls `peekLink(token)` when it opens, and shows "Sign in as j•••@example.com?", a "Sign in" button and the text
"Only continue if you asked to sign in." The button sends the token alone. The peek uses nothing up, so a mail scanner
that runs the page does no harm. Keep the typed address as the way back if the peek fails. The cost: a person who
presses the button of a link that somebody else mailed is signed in to that person's account (login CSRF, see
[THREATS](../../THREATS.md#sign-in-by-email-link)). A login at another provider that waits is never linked by such a
press: only the browser with the `state` links it.

A person who asked on a computer and reads the mail on a phone has two ways. The code signs in the computer. The link
signs in the phone. A native app uses the code, and its session is bound to its key.

Write in the mail: "Type this code only where you asked for it. Nobody from us asks for it." Leave the code out of the
mail if you accept the link only.

## The settings

- `new_accounts`: the policy must allow `SignupMode::App`. Without the hook `commit_sign_in`, a new account goes to your
  `commit_signup`, with an empty display name.
- `confirm_by_press`: off, another browser needs the typed address. On, it needs one press after the masked address
  of `sign-in/email/peek`, and login CSRF by a mailed link is possible. Turn it on when people often open the link in
  the browser of a mail app or on another device.
- `with_passkey`: off, an account with a passkey gets a mail that says so. Turn it on only if every identifier of your
  accounts is proved. An invite that names an address must go to that address alone: otherwise its receiver can make an
  account for an address of somebody else, who later signs in to it.
- `per_hour` and `per_domain_per_hour`, 500 each by default and at most 10 000: the requests for a link in an hour, for
  the whole server and for one domain. People with an account count too, so that the limit shows no account. After it,
  only addresses without an account get no mail. Set both above the sign-ins of your busiest hour: with a low value, your
  own people use it up, and new people wait. The values of `with_open_signup` do not apply here, but its domain lists do.
- One client address can ask for 30 links in an hour, so it can mail up to 30 addresses. Put a bot check in front of
  `sign-in/email` if this is too much for your sender.

## The session

`GET session` and `GET sessions` have `method`: `passkey`, `email_link`, or `null` for a device and a view;
`Authenticated::method` in a handler. A session without a passkey lasts 30 days without use and one year in all. `Limits::without_passkey_idle` and
`without_passkey_absolute` shorten this. `FreshLogin` refuses it with `step_up_required`.

A web session with a passkey ends earlier: 1 day without use, 7 days in all. If `with_passkey` is on for email links and for
each provider that signs in, call `Config::with_long_passkey_sessions()?` after them and after `with_policy`. Web sessions
with a passkey then have the limits above, and a stolen cookie works for longer too. `FreshLogin` asks for the passkey as
often as before. The call fails if a method or the policy does not fit ([spec 04](../../spec/04-sessions.md#long-passkey-sessions)).

While `policy.external` names a provider, these sessions also have the limits of a browser session.

## Turning it on

Turn the setting on only when every server runs a release with schema version 10 ([start](start.md#upgrading-to-schema-version-10)).

## Turning it off

Turn the setting off, and these sessions are refused at once. Turn only `with_passkey` off, and
the sessions by email link of accounts with a passkey end at their next renewal, after 5 to 15 minutes. Both leave the
connected apps, because their grants do not record a method. End them for each account that has no passkey, or for every
account that could sign in by mail. This ends the sessions, tokens, connected apps and API keys of one user:

```rust
use auth_chad::core::CommitError;
use auth_chad::{Store, UserId, session};

async fn end_all(store: &impl Store, user: UserId) -> Result<(), CommitError> {
    store.commit(session::end_everything(user).into()).await
}
```

`SELECT id FROM auth_users WHERE id NOT IN (SELECT "user" FROM auth_passkeys)` finds the accounts without a passkey.

## Sensitive actions

A person without a passkey confirms an action with a second mail. Name the actions that accept it, as in
[sensitive-action](sensitive-action.md#people-without-a-passkey). `EmailLinks::delete_account` does this for `me/delete`.

`EmailLinks::approve_access` lets the mail approve a new, rotated or renewed API key and a consent with write scopes, see
[connected-apps](connected-apps.md#people-without-a-passkey) and [api-keys](api-keys.md). With
`Config::with_machine_proofs()` it also approves a [machine](devices.md#people-without-a-passkey). Changing the address and
approving a user device still need a passkey. The person adds one first.

## The first passkey

1. `POST confirm/email` with `{"action": "add_passkey"}`. The person types the code of the mail.
2. `POST passkeys/start` with the header `email-proof: <state>:<code>`.
3. `POST passkeys`, as for any passkey. If the answer of step 2 has `recovery_key: true`, also send the
   `recovery_verifier` of a new recovery key, as at a signup, and show the key to the person. The answer is a new
   session with the passkey, as after a login. It replaces the session that asked, so use its cookie or access token.

Do this in a session of the realm: a session in a tenant is refused.

With `with_passkey` off, the email link then stops for this account. Its other sessions, connected apps, API keys and
waiting recoveries end: the person connects an app again. With `with_passkey` on, all of them stay, and the account is as strong as the mailbox.

## Accounts from before

People of an application with its own users table need no import. Let `may_join` accept the addresses in your table. At
the first sign-in, `commit_sign_in` gets `created: true` and the proved address: connect the row there. Use your stored
addresses only if their lower-case form is unique. Connect only a row that has no user ID, and never replace one: the
row of somebody else could get the new account. Check the identifiers of accounts that you have already
([email identity](email-identity.md#identifiers-from-before)): a mail finds an account only by its lookup key.
