# Flows

> **Summary:** how data moves through authchad: the check on every request, the decide-then-commit loop, and the main journeys (signup, login, device login, recovery, connected apps).\
> **Key terms:** request check, decide, commit, ceremony, DPoP, fresh login, approval without a passkey, action digest, granted scopes, device code, envelope, hold, outbox, worker.\
> **Related:** [Data](data.md) · [Concepts](concepts.md) · [spec 02](../../spec/02-flows.md)

A **request check** verifies the caller’s session. A **flow** decides what should happen when the caller asks to change an account.

When Alice opens a notebook, authchad checks her session before your handler runs. On a protected route, your handler receives an `Authenticated` value if the check succeeds.

If Alice changes her email address, a flow decides which rows to write. Your app saves the change and its audit event together. If the change requires an email, a worker picks it up from a queue called the **outbox** after the transaction succeeds.

## The check on every request

```mermaid
sequenceDiagram
    participant C as Client
    participant L as authchad layer
    participant DB as Users' database
    participant H as Your handler
    C->>L: request + cookie, or token + DPoP proof
    L->>DB: read the session or token, mark the proof as used
    alt valid
        L->>H: Authenticated (who, tenant, level, key, last passkey use)
        H-->>C: your response
    else invalid
        L-->>C: 401 or 403 with {"error": code}
    end
```

- The check runs on every request, and its result is never cached. A logout takes effect on the next request, in
  every process.
- If the database cannot answer, the request fails with `503`.

## Decide, then commit

```mermaid
flowchart LR
    R[Request] --> F["Flow<br/>(reads, decides)"]
    F --> D["Decision<br/>out + writes"]
    D --> A["+ your writes<br/>(hooks)"]
    A --> T[["One transaction<br/>all or nothing"]]
    T -->|ok| O[Use out: respond to the client]
    T -->|a condition failed| X[conflict: nothing changed]
```

A login in code: the passkey flow proves the person, the session flow opens a session, and one commit stores both.

```rust
use auth_chad::core::Draws;
use auth_chad::passkey::{self, Assertion};
use auth_chad::session::{self, Bind, Opened};
use auth_chad::{Ctx, Error, Store};

async fn log_in<S: Store>(
    ctx: &Ctx<'_>,
    store: &S,
    draws: &mut impl Draws,
    ceremony: &str,
    assertion: &Assertion,
    jkt: [u8; 32],
) -> Result<Opened, Error> {
    let proved = passkey::login_finish(ctx, store, draws, ceremony, assertion).await?;
    let opened = session::open(ctx, store, draws, &proved.out, Bind::Key { jkt, native: false }).await?;
    let opened = opened.and(proved.writes);
    store.commit(opened.writes).await?;
    Ok(opened.out)
}
```

The `axum` adapter's routes do this for you. Call flows directly only when you build your own routes.

## Signup

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    participant DB as Database
    B->>S: signup/start (invite, names)
    S-->>B: challenge, in a sealed ceremony token
    Note over B: the person creates a passkey
    B->>S: signup/finish (ceremony, new passkey, key proof)
    S->>S: check the passkey and the invite
    S->>DB: one commit: user, passkey, session, invite used, event, your rows (commit_signup)
    S-->>B: session
```

- A ceremony takes two requests. Its state travels in a sealed token, and the challenge is marked as used at the end,
  so each ceremony works once.
- Your `commit_signup` hook adds your own rows (a profile, a first project) to the same commit, or refuses the signup.
- By default the policy requires a recovery key at signup: the client makes it, sends its verifier with
  `signup/finish`, and shows the key once (`signup()` in the browser script answers `recovery_key`). Without it, the
  answer is `recovery_key_required`. Turn `Policy::recovery_key_required` off only with another way back.
- An invite can name the identifier of the new account, for example an address that the inviter vouches for. The
  signup then gets that identifier: it can leave it out, and a different one is refused.

## Email identity: a new address with a code

With `with_email_identity`, the identifier is an email address. A person changes it in two steps:
`me/identifier/start` mails a six-digit code and answers a sealed state; `me/identifier` takes the state and the code.

- Both steps need a passkey use in the last 15 minutes, and the old address gets a notice without a link.
- With email identity, a signup takes an identifier only from an invite that names it.
- A code works once, for 10 minutes. A wrong code uses its state up, so a guess costs a new mail.
- An address that another account has gets the same answer and a mail without a code. Every code for it is wrong.
- Limits count codes per account, per address and per address and client; five wrong codes block that client for the
  address for a day. A `+tag` counts as the address.
- Your `commit_identifier` hook adds your own rows (the address in a profile) to the commit.

## Open signup with a code

`with_open_signup(settings)` lets anyone sign up who proves an address: `signup/code/start` mails a code, and
`signup/code` answers the token of an invite for that address, valid for 30 minutes. The person then signs up with the
invite and a passkey, as with any invite.

- An address that has an account gets the same answer, the same limit marks, and a mail that says it has an account.
- Blocked and allowed domains, and limits per client, per server and per domain for each hour.
- `Hooks::open_invite_data` gives the invite your data, for example a mark that it came from an open signup.

## Sign-in by email link

`Config::with_email_links` with email identity lets a person sign in with a mail, without a passkey. It is off by
default.

```mermaid
sequenceDiagram
    participant A as Client that asks
    participant S as Server
    participant M as Mailbox
    participant B as Browser that opens the link
    A->>S: sign-in/email (address)
    S-->>A: sealed state, the same for every address
    Note over S: after the answer: limits, lookup, may_join, row
    S->>M: link (token) and code
    alt the code, typed where the person asked
        A->>S: sign-in/email/finish (state, code)
        S-->>A: session
    else the link, after a button
        opt another browser, with confirm_by_press
            B->>S: sign-in/email/peek (token)
            S-->>B: masked address, nothing used
        end
        B->>S: sign-in/email/finish (token, and the state or the typed address, or alone with confirm_by_press)
        S-->>B: session
    end
```

- The link and the code work once, for 10 minutes; one ends the other.
- The session opens in the client that sends the link or the code, and nowhere else.
- Another browser needs the typed address. With `EmailLinks::confirm_by_press`, it shows the masked address of
  `email::sign_in::peek` and needs one press: the person accepts a link of somebody else's account if they press it.
- `commit_sign_in` connects or makes your own row in the same commit, or refuses.
- The session has the method `email_link`, lasts 30 days without use and a year in all, and is never fresh.
- An account with a passkey gets a mail that says so, unless `EmailLinks::with_passkey` is on. With it on for every
  method, `Config::with_long_passkey_sessions` can give web sessions with a passkey the same limits.

A second mail confirms a sensitive action: `confirm/email` mails a code for one action of this session, and the request
for the action carries it. `Confirmed<A>` accepts it and uses it up before the handler runs; `FreshLogin` does not. The
middleware only checks it, so a request to a path without a route leaves it unused. It also starts the first passkey of the
account. The answer is a new session with that passkey. The passkey also replaces the email link, unless
`EmailLinks::with_passkey` is on: the other sessions and the connected apps of the account end in the same commit.

With `ProviderSignIn::link_by_email`, the request for the mail and the sign-in can name a provider login that waits in
the same client. The sign-in then links it in its commit ([decision 011](../decisions/011-link-by-email.md)).

See the [recipe](../recipes/email-links.md) and [spec 19](../../spec/19-email-links.md).

## Sign-in with another provider

`Config::with_provider_sign_in` lets people sign in with one provider, such as Apple or Google, without a passkey. It is off
by default.

```mermaid
sequenceDiagram
    participant B as Browser
    participant S as Server
    participant P as Provider
    B->>S: external/{id}/start (sign_in)
    S-->>B: address of the provider, ceremony cookie
    B->>P: login
    P-->>B: code and state
    B->>S: callback (redirect, or form post from the provider's page)
    S->>P: code and PKCE verifier
    P-->>S: ID token
    Note over S: signature, issuer, audience, time, nonce
    S-->>B: to the application's page, checked identity in a cookie
    B->>S: sign-in/external (from that page)
    S-->>B: session
```

- The account is found by issuer and subject, never by the address. `commit_external_sign_in` makes your row or refuses.
- A refused sign-in can be linked to an account that the person proves first.
- A native app asks for a nonce, gives it to the system's login, and sends the ID token. Its session is bound to its key.
- A new login at the provider confirms a sensitive action for a person who has no passkey and no address. A deletion also
  uses it to revoke the permission at the provider, through the outbox.
- A notification of Apple ends the sessions of the identity (`external/{id}/events`).
- The first passkey unlinks the other identities that could sign in, while "with passkey" is off. A logout clears a login that
  waits in the browser.
- The server keeps the provider's keys for an hour, and fetches at most once in a minute, in a task of its own.
- `work` sends the mails before the revocations. `deliver` sends only the mails.

See the [recipe](../recipes/provider-sign-in.md) and [spec 20](../../spec/20-provider-sign-in.md).

## Sign-in with a password

Off by default, behind the feature `password` and a setting, and not recommended. The flow does the same work for every
identifier, so that neither the answer nor its time shows if an account exists. Argon2id runs outside the flow, on a
blocking thread, with a bound of hashes at once.

```mermaid
sequenceDiagram
    participant P as Person's browser
    participant S as Server
    participant D as Database
    participant H as Hash thread
    P->>S: POST sign-in/password {identifier, password}, and a device token if it has one
    S->>D: count the try: client address (30/h), and identifier (10/h) or device and identifier (10/h)
    S->>D: read the account, its password, its passkeys (a user ID of nobody if unknown)
    S->>D: commit the counts
    S->>H: verify once: the stored hash, or the dummy hash
    H-->>S: right or wrong, and a rehash if the hash is old
    alt right, and the account may sign in this way
        S->>D: touch the account, require or replace the password, open the session
        S-->>P: session (method password) and a new device token
    else anything else
        S-->>P: wrong_credentials
    end
```

- An unknown identifier, an account without a password, a disabled account and an account with a passkey (while
  "with passkey" is off) verify the dummy hash: one Argon2id with the profile and the pepper.
- A hash with an older pepper, older costs or an imported scheme is rehashed in the commit of the session.
- A **device token** of an earlier good sign-in moves the count of the identifier to a count of that device. So a
  person who fills the count of an identifier blocks only new devices for that identifier.
- Without the client address the routes answer `unavailable` (`503`): every count needs it.
- A signup checks its permission and counts the client address before the hash.
- `confirm/password` gives a password proof of one action, for the header `password-proof`. `PUT me/password` and
  `DELETE me/password` need a fresh login or such a proof.
- The first passkey deletes the password and ends the other sessions, unless "with passkey" is on.

See the [recipe](../recipes/passwords.md) and [spec 22](../../spec/22-passwords.md).

## A TOTP code after a password

Off by default, behind the feature `totp` and a setting, and only after a password. A right password of an account with
a confirmed TOTP opens no session: the password flow answers `Outcome::CodeNeeded`, which holds no proof, and the
adapter answers a second-step state. The code with that state opens the session. A page's state works only with its
`HttpOnly` cookie. A wrong password answers as before, with the same work.

```mermaid
sequenceDiagram
    participant P as Person's browser
    participant S as Server
    participant D as Database
    P->>S: POST sign-in/password {identifier, password}
    S->>D: the password step, as above, and the event password_right
    S-->>P: {totp_required, state} and a device token, no session
    P->>S: POST sign-in/totp {state, code}
    S->>D: count the code: the state (3), the account (5/h), the client address (30/h)
    S->>D: read the account, the password, the TOTP row; decrypt the secret
    alt the code of a step in the window, after the last step
        S->>D: mark the state used, touch the account, require the password, replace the TOTP row (last step)
        S-->>P: session (method password_totp)
    else a wrong code
        S->>D: commit the counts, and a warning mail if this was the last code of the state (1/h)
        S-->>P: wrong_totp
    end
```

- The state lasts 5 minutes, takes 3 codes and works once, only for the client that typed the password.
- A code works once: the step of each accepted code becomes the last step. A conflict is decided again, so of two uses
  at once the second gets `wrong_totp`.
- While `Totp::required` is on, a password session of an account without TOTP is marked `totp_missing`.
- `POST me/totp` (with a confirmation of `set_totp`) answers a pending secret once; `PUT me/totp` with a right code
  confirms it. `DELETE me/totp` needs a confirmation of `remove_totp`; an emailed proof does, for a lost device.
- Adding and removing TOTP end the other password sessions and send `Mail::Totp`. A confirmation from a password
  session replaces it with a `password_totp` session. The password takes TOTP along.
- `totp::import::import` moves a base32 secret of another system in, from server code.

See the [recipe](../recipes/totp.md) and [spec 23](../../spec/23-totp.md).

## Deleting and exporting an account

With `with_account_deletion`, `me/delete` deletes the caller's account after a passkey use in the last 15 minutes and
the identifier typed (`{"confirm", "app"}`). One commit deletes the library's rows (sessions, tokens, user devices,
passkeys, envelopes and the recovery key where they exist, grants, API keys, open invites, events) and your rows from
`commit_delete`, which can also refuse. Machines that the user approved stay; the user's own place goes to `removing`.
With `with_account_export`, `me/export` answers the library's data of
the account (identifier, devices, passkey metadata, own events) and your part from `export_data`.

## Disabling an account

`account::set_access(ctx, store, draws, user, disable, revoke_machines)` decides a disable or an enable. A disable ends
sessions, tokens, grants and API keys, revokes the user devices (and the machines the user approved, if asked) and
deletes the user's invites. Add your own writes, commit, then run `account::leftovers` for a device approved in between.
Not committing is a dry run. Your application decides who may call it: authchad knows no administrators.

## Login and fresh login

1. `login/start` returns a challenge, and the person uses a passkey.
2. `login/finish` verifies it and opens a session, bound to the client's key (DPoP) or, for page loads, to a cookie.
3. A risky action requires a **fresh login**: a passkey use within the last few minutes. Without one, the response is
   `step_up_required`, and the client asks for the passkey again (`step-up`).
4. A person without a passkey has no fresh login. An action that the application names for it accepts a proof of that
   action instead: an emailed code or a new login at a linked provider. A new API key and a consent with write scopes
   accept one only with `approve_access`, and a machine with `with_machine_proofs()` too (see [Approval without a passkey](#approval-without-a-passkey)).

## API keys

1. The person sends `POST keys` with a name, scopes and a lifetime. `api_key::check` checks the policy, the name, the
   lifetime and the offered scopes, and `Hooks::may_create_key` decides who may.
2. The key needs a fresh login, or for a person without a passkey a proof of the key's action digest or a recent
   sign-in.
3. `Hooks::commit_api_key` commits the key, so that the application adds its activity row to the same transaction. The
   secret is in the answer once.

A key of a tenant has the same steps at `POST tenants/{name}/keys`, with `api_key::tenant`. The route reads the person's
membership, then asks `Hooks::may_manage_keys`, and the commit requires that membership unchanged. A request with the key
gives `Subject::Tenant`: `authenticate` reads the key and the row of its tenant, and no user.

A key of an account that only the application knows has the same steps at `POST owners/{owner}/keys`, with `api_key::owner`.
`Hooks::may_manage_owner_keys` decides who may, and `Hooks::commit_owner_key` commits. A request with the key gives
`Subject::Owner`. The library has no row of the account: the application commits `owner::end_all` when it closes one.

**A rotation** (`POST keys/{id}/rotate`) needs the approval of a new key, for the action `rotate_key`. One commit marks the
current row as replaced and shortens its end, and inserts a row with the new hash and the same ID. The version of the current
row makes one of two rotations fail. **A renewal** (`POST keys/{id}/renew`) replaces the end in the current row; an older
row that would end later gets the same end. Both call `Hooks::commit_key_change`. **The end of a key** deletes every row with the
ID. It and a rotation first insert and delete the same row in `used`, so one waits for the commit of the other: the delete then
sees each secret.

```mermaid
sequenceDiagram
    participant P as Person
    participant S as Server
    participant G as Program
    P->>S: POST keys/{id}/rotate, overlap 7 days
    S->>S: old row: replaced now, ends in 7 days. New row: same ID, new hash
    S-->>P: the new secret, once
    G->>S: a request with the old secret
    S-->>G: works, and the list shows its last use in older
    P->>G: the new secret
    Note over S: after 7 days the old secret is refused
```

**A request with a key** is counted after `authenticate` and before its writes: `Hooks::key_rate` gives the limit of a minute,
and the count is in the memory of the process. A call over the limit is `rate_limited` and writes nothing.

## A CAPTCHA before a stranger's request

`signup/start`, `signup/password`, `signup/code/start`, `sign-in/email` and `recovery/email` ask `Hooks::captcha` after
the limit of calls and before any read about the address or the identifier. `false` answers `captcha_failed`. See the
[recipe](../recipes/captcha.md).

## Approval without a passkey

A person who signed in with an email link, another provider or a password has no passkey, so has no fresh login. With
`EmailLinks::approve_access`, `ProviderSignIn::approve_access` or `PasswordSignIn::approve_access`, a proof without a passkey approves one new API key, one rotation or renewal of a key, or one
consent with write scopes ([spec 04](../../spec/04-sessions.md#approval-without-a-passkey)). The proof names an **action
digest**: the kind, `api_key`, `tenant_key`, `owner_key`, `rotate_key`, `renew_key`, `connect_app` or `approve_machine`, and a hash of the details. A proof for other details, another request or
another scope set is `step_up_required`. An account that has a passkey uses it.

```mermaid
sequenceDiagram
    participant P as Person's browser
    participant S as Server
    participant M as Mailbox
    P->>S: POST confirm/email with the details (a key, or a consent and its scopes)
    S->>S: check the details as the action will, compute the action digest
    S-->>P: state
    S->>M: mail: code, and what it approves (key name, or app name and scopes)
    M-->>P: the person types the code
    P->>S: POST keys, or POST consent/{id}, with the header email-proof
    S->>S: the proof names this action and this session, and the account has no passkey
    S-->>P: the key, or the redirect to the app
```

A **recent sign-in** is enough without a proof: `owner::signed_in` accepts a session that an email link or a provider
with `approve_access` opened at most 5 minutes ago (`SIGN_IN_APPROVES_SECS`, and at most `Limits::fresh`), for an
account without a passkey. A session in a tenant counts from its root session. `api_key::create` takes it as
`Approval::SignIn`, a consent uses it when the choice has no proof, and the consent page answers `needs_fresh: false`
for as long as it counts. So a person who signs in by mail inside an OAuth flow gives the app write scopes without a
second code.

With `Config::with_machine_proofs()`, the same proofs and the same recent sign-in approve a program as a **machine**
(`device::approve_machine`). The digest names the user code and the fingerprint of the program's key. A user device never takes one.
The first passkey and a recovery then revoke the machines (`owner::revoke_machines`), as they end the API keys.

A new login at a linked provider works in the same way: the client computes the action digest (`apiKeyAction`, `tenantKeyAction`, `ownerKeyAction`, `rotateKeyAction`, `renewKeyAction`,
`consentAction`, `deviceConsentAction`, `machineAction`) and uses it as the action of `confirmWithProvider`. The rules of the digest
(ASCII whitespace, UTF-8 order of scopes, the canonical user code) are in spec 04, and `client.json` has vectors for them.

## Device login (CLI, app, machine)

```mermaid
sequenceDiagram
    participant D as Device (CLI)
    participant S as Server
    participant P as Person's browser
    D->>S: device_authorization (name, scope, its public key, e2ee: its X-Wing key)
    S-->>D: device code + user code + link
    D->>P: shows the link and the code
    P->>S: opens the link, sees name, scope and address
    P->>S: approve (fresh login, your app data, e2ee: the identity secret sealed to the X-Wing key)
    S->>S: hooks: may_approve, device_kind, commit_approve
    loop until approved
        D->>S: token (device code, signed with its key)
    end
    S-->>D: key-bound token (e2ee: and the device envelope)
```

- A **user device** acts as the person. A **machine** acts as itself, with its own scopes.
- The device holds no copyable secret: it signs every token request with its own key.
- The approval needs a fresh login. A machine, and never a user device, can also take an
  [approval without a passkey](#approval-without-a-passkey), if the application turns on `with_machine_proofs()`.
- The person compares a fingerprint of the device keys: the signing key and, with e2ee, the encryption key.
- With e2ee, a user device that sent an encryption key gets the identity secret sealed to it with HPKE by the approving
  client, with the key's suite: `xwing` (X-Wing) for new devices, `x25519` for devices from before. The envelope is in
  the approval's commit and in each token answer; revoking the device deletes it. A machine never gets one. See
  [spec 12](../../spec/12-e2ee.md#user-devices).
- **Approving a device again:** an approved user device sends a new request with its `device_id`, a new encryption key
  and a DPoP proof of its own key (`device::request_again`). It moves the key only: another scope gets
  `invalid_scope`, and the name and data stay. The page shows `again`; the device's own user approves it,
  and the new envelope replaces the old one in the same commit. This moves an `x25519` device to `xwing`. The event
  is `device_approve_again`. It is no new device: an application sends no new-device notice for it.
- **Renaming a device:** the account renames its own device with `PATCH /devices/{id}` (`device::rename`), with the
  name rules of a request and without a fresh login. The hook `commit_rename` commits it. The event is `device_rename`.
- **End dates:** `Policy::x25519_requests_until` refuses new `x25519` requests; `Policy::x25519_envelopes_until` leaves
  `x25519` envelopes out of token answers.

## Recovery

| Method | Proof | Works with end-to-end encryption |
|---|---|---|
| Recovery key | The person presents a key they stored | Yes: the key also opens its envelope |
| Tenant owners | Owners approve | No |
| Email | A mailed link, after a waiting period | No |

After a recovery, the account is on **hold**: old passkeys cannot be removed for a while. During the hold, the real
owner can **undo** a recovery that a thief started. Undo removes everything added since the recovery: passkeys,
sessions, devices, connected-app grants and API keys.

The recovery key's verifier is a composite of ML-DSA-65 and Ed25519, so that a quantum computer cannot derive a
signing key from the stored verifier. A verifier of Ed25519 only, from an older client, becomes the composite when the
person types the key in a recovery, or with a fresh login on `recovery/key/upgrade/{start,finish}`. There the stored
Ed25519 key signs the server's challenge, which shows that the person typed the same key; the fresh login protects the
route. A composite verifier never goes back to Ed25519 only. After `Config::ed25519_verifier_until`, a verifier of
Ed25519 only is refused, except on the upgrade route.

## Connected apps (OAuth, MCP)

1. The app sends the person to the login origin with a pushed authorization request.
2. The person logs in and consents to named scopes, which creates a **grant**. The person can grant some of the scopes
   that the app asked for, at least one and never another one: the **granted scopes**. The token answer names them.
   Write scopes need a fresh login, or an [approval without a passkey](#approval-without-a-passkey).
   `Hooks::commit_consent` commits each consent, on both consent pages, with its **consent ID**. `Hooks::commit_grant`
   commits the grant with the same ID when the app exchanges its code (`provider::NewGrant`).
3. The app receives short-lived tokens for one audience. These tokens cannot change passkeys, sessions or recovery.

**An app without a browser,** for example an agent on a server, can connect with a code if `Provider::device_flow` is on
([spec 08](../../spec/08-provider.md#apps-without-a-browser)). It is off by default.

```mermaid
sequenceDiagram
    participant A as App (registered, no key)
    participant S as Server
    participant P as Person's browser
    A->>S: device_authorization (client_id, scope, resource)
    S-->>A: device code + user code + link to the connect page
    A->>P: shows the link and the code
    P->>S: GET consent/device/{code}: name, scopes, code
    P->>S: POST consent/device/{code}: granted scopes, and for write scopes a fresh login or a proof of the action
    loop until the choice
        A->>S: token (device code, client_id)
    end
    S-->>A: access token + refresh token of a new grant
```

| | The application's own device | A connected app |
|---|---|---|
| Crate | `auth-chad-device` | `auth-chad-provider` |
| Starts with | A `DPoP` proof | A `client_id` of a registered public client |
| Rows | `device_requests` | Two rows of `codes`: the polls change one, the choice changes the other |
| Page and routes | `Paths::device`, `device/{code}` | `Paths::app_device`, `consent/device/{code}` |
| Gets | A first-party token, or the token of a machine | A grant with scopes and one audience |

## Carrying over an old login

An application that moves to authchad can keep its people, sessions and connected apps. It has no route of the library.

- **A person:** a script gives `import::person` the proved address, the password hash, the TOTP secret and the linked
  providers. One commit makes the account. It can run again.
- **A session:** your route checks the old session, and `carry_over_session` decides a session with the method
  `carried_over` for the same client. You commit it with the end of the old one.
- **A connected app:** a script gives `provider::carry_over` the hash of each refresh token. It can run again.

The rules are in [spec 21](../../spec/21-carry-over.md), the code in the [recipe](../recipes/carry-over.md).

## After the commit: outbox and worker

`work(&auth)` runs every few seconds, in the web process or in a separate worker process. It:

- removes expired rows (limits, single-use marks, sessions, codes). An expired token whose session lives stays, so that an
  application that was not used for days can renew its session;
- sends mail from the outbox and retries failures: the library's own mail, and the entries that your application
  queues with `queue` in the commit of its change, which reach `Hooks::send` as `Mail::App`. `auth-chad-mail` renders
  a message from templates and sends it over SMTP (feature `smtp`), with a timeout below the lease;
- runs place work (`provision`, `remove`).

Each piece of work holds a **lease** in the database, so two processes never run it at the same time.

## Where the details are

- The exact contract of a flow (no clock, no randomness, protected reads): [spec 02](../../spec/02-flows.md).
- Every route and its codes: [spec 04](../../spec/04-sessions.md), [05](../../spec/05-signup.md),
  [06](../../spec/06-recovery.md), [07](../../spec/07-devices.md), [08](../../spec/08-provider.md).
- The hooks where your code joins a flow: [Interfaces](interfaces.md#hooks).
- Recipes: [devices](../recipes/devices.md), [recovery](../recipes/recovery.md),
  [sensitive-action](../recipes/sensitive-action.md), [connected-apps](../recipes/connected-apps.md).
