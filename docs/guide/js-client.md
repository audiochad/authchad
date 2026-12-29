# JavaScript client

> **Summary:** the TypeScript client `@auth-chad/client` for browser pages: install, configuration, cookie or DPoP sessions, every account flow, errors, and the optional end-to-end encryption entry point on WebAssembly.\
> **Key terms:** AuthClient, binding, cookie session, key-bound session, DPoP, AuthError, step-up, Identity, sealed data, wasm.\
> **Related:** [Keys](keys.md) · [Flows](flows.md) · [spec 04](../../spec/04-sessions.md) · [spec 12](../../spec/12-e2ee.md) · [Rust client](../recipes/client.md)

Use `@auth-chad/client` to call your account API from a browser. The client works with plain JavaScript and with frameworks. It ships as TypeScript-compatible ES modules and uses WebAuthn, WebCrypto and `fetch`.

If your app uses [end-to-end encryption](#end-to-end-encryption), import `@auth-chad/client/e2ee` separately. That module loads the same Rust encryption code through WebAssembly. The regular client skips this download.

## Install

Install the package from GitHub. Each release has the built tarball as an asset (`auth-chad-client-<version>.tgz`):

```sh
bun add https://github.com/audiochad/authchad/releases/download/v0.18.0/auth-chad-client-0.18.0.tgz
```

To build it from a release tag instead:

```sh
git clone --depth 1 --branch v0.18.0 https://github.com/audiochad/authchad
cd authchad/js/client
bun install --frozen-lockfile && bun run build && bun pm pack   # writes auth-chad-client-0.18.0.tgz
cd /path/to/app && bun add /path/to/auth-chad-client-0.18.0.tgz
```

The build needs Bun 1.4.5 or later, Node 22 or later (the build and the tests run in Node), the Rust toolchain of `rust/rust-toolchain.toml` with the `wasm32-unknown-unknown`
target, and the `wasm-bindgen` command of the version that `rust/wasm/Cargo.toml` pins
(`cargo install wasm-bindgen-cli --version 0.2.130`). `WASM_BINDGEN` names another path to the command.

| Entry point | Size with gzip, before minification | Loads |
|---|---|---|
| `@auth-chad/client` | 11 KB of JS | `@noble/post-quantum` (about 50 KB of JS with gzip), at the first recovery-key call |
| `@auth-chad/client/e2ee` | 8 KB of JS, and a 106 KB `.wasm` file (42 KB with gzip) | The `.wasm` file, at the first e2ee call |

The one runtime dependency is `@noble/post-quantum`, for the ML-DSA-65 key of the recovery key, which WebCrypto does
not have. It loads at the first recovery-key call. A page without a bundler maps `@noble/post-quantum/`,
`@noble/hashes/` and `@noble/curves/` with an import map (`js/examples/minimal/index.html`).

## Configure

Suppose the browser loads your app from `https://app.example.com` and the account API runs at `https://api.example.com/auth`. Give the client the API host and path separately.

```ts
import { createClient } from "@auth-chad/client";

export const auth = createClient({
  baseUrl: "https://api.example.com", // the server's origin; the default is the page's origin
  mount: "/auth",                     // where the server mounted the account API; the default
  namespace: "example/v1",            // the server's Config namespace; the e2ee entry point needs it
});
```

Here `baseUrl` identifies the server and `mount` tells the client where the account routes begin. Together they point to `https://api.example.com/auth`.

| Option | Default | Use |
|---|---|---|
| `baseUrl` | The page's origin | The server's origin |
| `mount` | `/auth` | The path of the account API |
| `binding` | `cookie` on the server's origin, else `dpop` | How the browser proves its session |
| `namespace` | None | The server's namespace: PRF input and envelope labels with e2ee |
| `store` | `memoryStore()` | Where a `dpop` session is kept. `indexedDbStore()` keeps it across page loads |
| `passkeys` | `browserPasskeys` | Makes and uses passkeys. Tests give their own |
| `fetch` | The global `fetch` | Sends requests |
| `label` | The user ID | The text of a user in the envelopes of the identity key |

## Cookie or DPoP

A browser page proves its session in one of two ways ([spec 04](../../spec/04-sessions.md)). The client picks one from
the page's origin, and `binding` sets it.

```mermaid
flowchart LR
    P[Page] -->|same origin as the server| C[cookie: the server sets an HttpOnly cookie]
    P -->|another origin| D[dpop: a key pair in the browser signs each request]
    C --> S[Account API and application routes]
    D --> S
```

- **`cookie`.** The server sets a `__Host-` cookie with `HttpOnly` and `SameSite=Strict` at login. Scripts cannot read
  it. Requests use `credentials: "same-origin"`. The page also loads server-rendered routes with the same session.
  This is the default for a page on the server's own origin, and the served script `/auth/auth-chad.js` does the same.
- **`dpop`.** The client makes an ES256 key pair with WebCrypto, non-extractable, and signs a DPoP proof (RFC 9449) for
  each request. The server binds the access token to the key's thumbprint. Requests use `credentials: "omit"`. A page
  on another origin needs this: add its origin to the `Config` origins (for WebAuthn) and to `Auth::with_web_origins`
  (for CORS). A server with the policy `key_bound` refuses cookie logins, so every page uses `dpop` there.

With `dpop`, the access token lives in memory and renews 30 seconds before it ends. With `indexedDbStore()`, the key
pair and the token survive a page load: the token is encrypted with a non-extractable AES-GCM key, as spec 04 asks.
Store keys name the server's origin and mount, so clients of two servers can share one store. The
first request gets the server's nonce and sends the proof again, as the Rust client does.

### Renewal in several tabs

The tabs of one origin share one `indexedDbStore()` session: one key pair and the last token. Each client renews one
token at a time, and requests that need a renewal wait for the one that runs. Before a renewal, and before it deletes the
session, a client reads the store again (spec 04):

| The store holds | The client |
|---|---|
| Its own token | Renews it |
| A newer token of the same account | Uses that token, without a renewal |
| A session of another account | Ends its session in this tab with `unauthenticated`, and leaves the store as it is |

After `conflict` (409), another renewal of the same session at the same moment, the client reads the store and asks
again once. A refused renewal (401) deletes the stored session only if the store holds no newer token of that session.

A renewal saves its token only if the store still holds the same session, or the value that the client read last. A
login of another account in a second tab while the renewal runs stays, and the first tab ends its session. The client
deletes a stored session only if the value did not change since it checked it. `indexedDbStore()` and `memoryStore()`
do the read and the write in one step with `update`; a `KeyValueStore` without `update` gets a read, then a write.
`logout()` and `logoutEverywhere()` end the tab's own session at the server with its own token, also when the store
holds another session.

## Flows

Call every flow that opens a passkey prompt from a click. A browser can refuse a prompt without a user gesture, and the
spec forbids two prompts from one gesture ([spec 03](../../spec/03-passkeys.md#client-rule)).

```ts
const { session, recoveryKey } = await auth.signup({ displayName: "Jane Doe", identifier: "jane", invite });
// recoveryKey: show it once; the server keeps only its verifier
await auth.login();
const me = await auth.session();           // the user, or null
await auth.logout();
```

| Task | Call |
|---|---|
| Sign up, with an invite or by open signup | `signup({ displayName, identifier?, invite?, external?, tenant?, app? })` |
| Log in, log out | `login()`, `logout()`, `logoutEverywhere()` |
| The current user | `session()`: `{ user, tenant, session, provedAt, method, view? }` or `null` |
| Sessions | `sessions()`, `endSession(id)` |
| A fresh login for one action | `stepUp(action)`, `withStepUp(action, f)` |
| Passkeys | `passkeyList()`, `addPasskey({ userName, displayName, proof? })` (with a `proof`, the client also takes over the new session), `removePasskey(id)` |
| A new recovery key | `newRecoveryKey()`: the text to show once |
| Make an older recovery key's verifier composite | `upgradeRecoveryKey(text)`: the person types the key once; ask when `recovery()` has `has_key` and not `key_composite`. Needs a fresh login |
| Recovery with the key | `recoverWithKey({ identifier, displayName, key })` |
| Recovery by email | `recoverByEmail(address)`, `recoverWithLink({ token, userName, displayName })`, `recovery()`, `cancelRecovery()`, `undoRecovery()` |
| Approve a device | `waitingDevice(userCode)`, then `approveDevice(userCode, { machine?, app? })` or `denyDevice(userCode)` |
| Approve a machine without a passkey (opt-in) | `waitingDevice(userCode, { machine: true })` has `kind` and `needsFresh`; `confirmMachine({ userCode, fingerprint })`, then `approveDevice(userCode, { machine: true, proof })`. With a provider or a password: `machineAction(userCode, fingerprint)` as the action ([recipe](../recipes/devices.md#people-without-a-passkey)) |
| Devices | `devices(kind?)`, `revokeDevice(id)`, `renameDevice(id, name)` |
| Email identity | `changeIdentifierStart(address)`, `changeIdentifier(state, code)`, `signupCodeStart(address)`, `signupCode(state, code)` |
| Sign-in by email link | `signInByEmail(address, { link?, identity? })`, then `signInWithCode({ state, code, app?, link?, identity? })` or `signInWithLink({ token, state?, address?, app?, link?, identity? })`. With `confirm_by_press`: `peekLink(token)`, the masked address for the page of the link in another browser |
| A provider login that waits for an email link | `waitingLogin()`: show it with the warning of `linkWarning(waiting, address)`, then `link` above only after the person agrees. The session's `link` says if it worked |
| Sign-in with another provider (cookie) | `externalStart(provider, "sign_in")`, go to `redirect`, then `signInWithProvider({ app? })` |
| Sign-in with another provider (native app, DPoP) | `providerNonce(provider, purpose, action?)`, `providerToken(provider, { state, idToken, name?, code? })`, then `signInWithProvider({ identity, app? })` |
| Sign-in with another provider (page on another origin, DPoP) | `providerRedirect(provider, purpose, { endpoint, clientId, redirectUri, params? }, action?)`, go to `redirect`, then `providerReturn()` on that page and `signInWithProvider({ identity, app? })`. It needs a `store` that outlives the page: a new key waits there, for 10 minutes ([recipe](../recipes/provider-sign-in.md#a-page-on-another-origin)) |
| Identities at other providers | `externals()`, `linkExternal({ identity?, proof?, link? })`, `unlinkExternal(issuer, subject, proof?)` |
| Confirm an action with another provider | `confirmWithProvider(provider, action)`, go to `redirect`, then the proof `{ external: true }` |
| Confirm an action without a passkey | `confirmByEmail(action)`, then `proofHeaders({ state, code })` in `fetch`, or `proof` in `addPasskey` and `deleteAccount` |
| Sign-in with a password (opt-in, not recommended) | `signInWithPassword({ identifier, password })`, `signUpWithPassword({ identifier?, displayName, password, invite?, tenant?, app? })`. Every refusal is `wrong_credentials`. With the binding `dpop`, the client keeps the device token of each identifier in its store, under the SHA-256 of the form of a lookup (an address trimmed and in lower case), and sends it back. A logout keeps them; `forgetDevice(identifier?)` drops one or all |
| A TOTP code after the password (opt-in) | `signInWithPassword` answers `{ totpRequired: true, state, expiresIn }` instead of a session for an account with TOTP; then `signInWithTotp(state, code)` opens it. `wrong_totp`: ask again with the same state; `ceremony_invalid`: the password again |
| The TOTP of the account | `session()` has `totpMissing: true` for a password session without TOTP while the server requires it. `totpStatus()`, `startTotp(proof?)` (a proof of `set_totp`) for `{ uri, secret }` once, `confirmTotp(code)` (adopts the `password_totp` session that replaces a password session), `removeTotp(proof?)` (a proof of `remove_totp`; an emailed one works without the device) |
| Confirm an action with the password | `confirmWithPassword(action, password)`: a `PasswordProof` for `proofHeaders` or a `proof` argument |
| The password of the account | `passwordStatus()`, `setPassword(password, proof?)`, `removePassword(proof?)`, which forgets the local session when the server ended it |
| Approve a key or a consent without a passkey | `confirmApiKey(ask)`, then `newApiKey(ask, proof)`; `confirmConsent({ request or userCode, scopes })`, then the proof in the consent's `fetch`. With a provider: `apiKeyAction(ask)`, `consentAction(request, scopes)` or `deviceConsentAction(userCode, scopes)` as the action of `confirmWithProvider` |
| Invites | `invites()`, `createInvite({ identifier?, data? })`, `checkInvite(token)`, `cancelInvite(id)` |
| The account | `deleteAccount(confirm, app?, proof?)`, `exportAccount()`, `events()` |
| Connected apps, API keys | `apps()`, `endApp(id)`, `apiKeys()`, `newApiKey({ name, scopes, days }, proof?)`, `endApiKey(id)`, `rotateApiKey(id, { overlapDays }, proof?)`, `renewApiKey(id, { days }, proof?)` |
| API keys of a tenant | `tenantKeys(tenant)`, `newTenantKey(tenant, { name, scopes, days }, proof?)`, `endTenantKey(tenant, id)`, `rotateTenantKey(tenant, id, { overlapDays }, proof?)`, `renewTenantKey(tenant, id, { days }, proof?)`. Without a passkey: `confirmTenantKey(tenant, ask)`, or `tenantKeyAction(tenantId, ask)` for `confirmWithProvider` |
| API keys of an account of the application | `ownerKeys(owner)`, `newOwnerKey(owner, { label, name, scopes, days }, proof?)`, `endOwnerKey(owner, id)`, `rotateOwnerKey(owner, id, { overlapDays }, proof?)`, `renewOwnerKey(owner, id, { days }, proof?)`. Without a passkey: `confirmOwnerKey(owner, ask)`, or `ownerKeyAction(owner, ask)` for `confirmWithProvider` |
| Rotate or renew a key without a passkey | `confirmKeyRotation({ id, overlapDays, tenant?, owner? })`, `confirmKeyRenewal({ id, days, tenant?, owner? })`: `tenant` is a name, and without both it is a key of the person. For `confirmWithProvider`: `rotateKeyAction(id, overlapSeconds(days))`, `renewKeyAction(id, days)`. An overlap can be a part of a day |
| A CAPTCHA of the application | `captcha` in `signup`, `signUpWithPassword` and `signInByEmail`, and the second argument of `signupCodeStart` and `recoverByEmail`. A refusal is `captcha_failed`: get a new answer from the widget |
| View as a user (cookie) | `viewAs(user)`, `endView()` |
| Any other account route | `call(method, path, body?, headers?)`, `publicCall(method, path, body?)` |

### Your own routes and a fresh login

`auth.fetch(input, init)` sends a request to the server with the session: the cookie, or the token and a proof. It
renews the token when needed and returns the `Response`. It refuses a URL on another origin (`other_origin`), so the
token and its proof go only to the server. A route that needs a fresh login answers `401` with
`step_up_required`. Use the passkey from the same click, then send again:

```ts
async function danger() {
  const res = await auth.fetch("/danger", { method: "POST" });
  if (res.status === 401 && (await res.clone().json()).error === "step_up_required") {
    await auth.stepUp("danger");
    return auth.fetch("/danger", { method: "POST" });
  }
  return res;
}
```

`withStepUp(action, f)` does the same for `f` that throws an `AuthError`, for example `auth.call(...)`. Adding a
passkey needs a fresh login and opens a prompt itself, so call `stepUp` from an earlier click.

### Device approval

A CLI shows a user code and the fingerprint of its keys. The page asks for the code, then shows the fingerprint:

```ts
const waiting = await auth.waitingDevice(code);   // fingerprint computed here, from the device's keys
// show waiting.name, waiting.scope and waiting.fingerprint; the person compares the fingerprint with the device
await auth.approveDevice(code);                     // after a fresh login
```

The client computes the fingerprint from the device's canonical JWK and its encryption key, of the suite that the
server names (`xwing`, or `x25519` for devices from before) ([spec 07](../../spec/07-devices.md)). The device key
can be ES256, Ed25519 or ML-DSA-44 (`kty` `AKP`, a 1,312-byte `pub`). `waiting.again` is
true for a device that asks to be approved again; `approveUserDevice` seals with `waiting.encSuite`.

A user device that opens its envelope with `openOnDevice(key, envelope, { namespace, user, device, suite })` names the
suite that its key was made with (`devicePublicKey(key, suite)`), and keeps it with the key. The suite never comes
from the server: an envelope of another suite, or one without a suite for an `xwing` key, gets `key`.
A server that sends a different fingerprint gets `fingerprint_mismatch`.

## Errors

Every failure is an `AuthError` with a stable `code`, the HTTP `status` if the server refused, and `serverMessage` if
the server sent text for a person. Show your own text for each code.

```ts
import { isAuthError } from "@auth-chad/client";

try {
  await auth.login();
} catch (e) {
  if (isAuthError(e, "cancelled")) return;
  throw e;
}
```

`SERVER_CODES` lists the server's codes (`rust/formats/core/src/error.rs`), for example `step_up_required`,
`unauthenticated`, `signup_closed`, `taken`, `last_passkey`, `on_hold` and `wrong_code`. An application's hooks can
refuse with their own codes. An answer without a code of the server becomes `not_found` for a `404`, for example a
route of a feature that is off, and `unavailable` from `500` up. `CLIENT_CODES` lists this client's codes:

| Code | Meaning |
|---|---|
| `network` | The request or its answer did not arrive |
| `malformed` | The server's answer has an unexpected shape |
| `cancelled` | The person cancelled the passkey prompt, or its time ran out |
| `already_registered` | The authenticator already has a passkey for this account |
| `passkey_failed` | The browser refused the prompt, for example for this address |
| `no_prf` | The passkey gave no PRF output, so it cannot unlock the identity key |
| `key` | A key does not open, or is not valid |
| `recovery_key_invalid` | The typed recovery key has a wrong length, character or checksum |
| `fingerprint_mismatch` | The server's device fingerprint is not the one of the device's keys |
| `other_origin` | `fetch` was asked to send the session to another origin than the server's |
| `unsupported` | The call needs end-to-end encryption, or a missing `namespace` |

## Any framework

The client is a plain object with async methods and no global state. Create one for the application and import it
where it is needed. Keep the user in your framework's state: read `session()` when the application starts, and set the
state again after `signup`, `login`, `recoverWithKey` and `logout`. Connect the flows to click handlers. Nothing in the
package renders or schedules work.

```ts
let user = await auth.session();                    // at start
button.onclick = async () => { await auth.login(); user = await auth.session(); };
```

## End-to-end encryption

`@auth-chad/client/e2ee` gives each user an identity key that the server cannot read ([spec 12](../../spec/12-e2ee.md)).
The server must run with `Auth::with_e2ee()`, and the client needs `namespace`. Its flows replace the default ones for
signup, login, adding a passkey, a new recovery key, recovery with the key, and approving a user device.

```ts
import * as e2ee from "@auth-chad/client/e2ee";

const { identity, recoveryKey } = await e2ee.signup(auth, { displayName: "Jane Doe", identifier: "jane" });
const { identity } = await e2ee.login(auth);        // one prompt logs in and unlocks the key (PRF)
const sealed = await identity.seal("notes", "a note", noteId);   // base64url text, for the server to store
const text = await identity.openText("notes", sealed, noteId);
```

| Task | Call |
|---|---|
| Sign up with a new identity key and recovery key | `signup(auth, ask)`: `{ session, identity, recoveryKey }` |
| Log in and unlock | `login(auth)`: `identity` is `null` for a passkey from before e2ee |
| Add a passkey with its envelope | `addPasskey(auth, identity, { userName, displayName })` |
| Replace the recovery key and its envelope | `newRecoveryKey(auth, identity)` |
| Recover: open the key with the recovery key | `recoverWithKey(auth, { identifier, displayName, key })` |
| Approve a user device and seal the key to it | `approveUserDevice(auth, userCode, waiting, identity, app?)` |
| Seal and open application data | `identity.seal(purpose, data, aad?)`, `identity.open(...)`, `identity.openText(...)` |
| Keep the identity for the session | `identity.save(auth, store?)`, `Identity.restore(auth, store?)`, `identity.forget(auth?)` |

- The WebAssembly module seals and opens. The TypeScript code runs the flows, the passkey prompts and the HTTP calls.
  The recovery key's verifier and signatures use WebCrypto Ed25519 and ML-DSA-65 from `@noble/post-quantum`
  (WebCrypto has no ML-DSA), and match the Rust vectors.
- While it is unlocked, the identity secret stays in the WebAssembly module's memory. `Identity` holds a handle to it,
  and JavaScript never gets its bytes. `forget()` zeroes it, and the garbage collector zeroes a lost handle later. The
  module also zeroes the PRF output, the recovery key and device keys that it receives. This does not protect against
  a script on the page's origin, which can call the methods ([THREATS.md](../../THREATS.md)).
- `save` takes the secret out of the module once: it encrypts it with a new non-extractable AES-GCM key, stores both,
  and zeroes the bytes. This protects a copy of the stored data that lacks that key, as spec 12 asks. A saved identity
  is bound to its session: `restore` asks the server for the session and deletes a copy of another session or user,
  and `auth.logout()` deletes it from the client's store.
- Sealed data is bound to the namespace, the user, a `purpose` and an optional `aad` such as a record ID
  ([spec 12, Application data](../../spec/12-e2ee.md#application-data)).
- An authenticator that gives no PRF output when it creates a passkey needs a second prompt to seal its envelope, as in
  the Rust client.
- `loadE2ee(source?)` loads the module; the flows call it themselves. The default URL is the `.wasm` file beside the
  package's module (`new URL(..., import.meta.url)`), which Vite, webpack and esbuild copy. Pass a URL when the
  application serves the file from another place.

## Tests and the example

- `bun run test` in `js/client` runs the flows in Node against a fake server and fake passkeys, and checks the client against the
  Rust vectors: `rust/client/tests/vectors/client.json` and `rust/flows/e2ee/tests/vectors/`.
- `js/examples/minimal/index.html` is the page of `example-minimal` on this client. Run
  `MINIMAL_JS=../js cargo run -p example-minimal` in `rust/` and open
  `http://localhost:3000/js/examples/minimal/index.html`; add `?binding=dpop`, and `?e2ee=1` with `MINIMAL_E2EE=1`.
- `node examples/minimal/e2e/run.mjs js` in `rust/` drives that page in headless Chromium with a virtual authenticator:
  signup, step-up, logout, login and recovery, with cookies, with DPoP, and both with end-to-end encryption.

## Not in this client

- The device side of the device flow (`request_device`, `poll`): a device is a CLI or an app, and the Rust client has it.
- Entering a tenant, and connected-app consent pages: the server renders those pages.
- View as a user with `dpop`.
