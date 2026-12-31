# Changelog

authchad follows [semantic versioning](https://semver.org) for the Rust crates, with the usual rule before 1.0: a minor
version (0.x) may change the API. The spec has its own draft number and profile (see `spec/README.md`). Each release is
a git tag `vX.Y.Z`. Depend on a tag:

```toml
auth-chad = { git = "https://github.com/audiochad/authchad", tag = "v0.18.0", features = ["axum", "sqlite"] }
```

## Unreleased

- `GET /auth/apps` has `client_name`, the name that each connected app gave itself. Before, a person saw only the ID of the client.
- **This repository started again on 2026-12-31 with new commit IDs.** The tags `v0.7.0`, `v0.8.2`, `v0.11.1`, `v0.17.0` and
  `v0.18.0` have the same code as before; older releases are gone. In `Cargo.lock`, run `cargo update -p auth-chad` once.
  Releases now come from the workflow `release`.

## 0.18.0 (2026-12-29)

A breaking minor release before 1.0, **with a migration**: the core goes to schema version 11, and the feature `tenant_keys` to
level 2 ([steps](docs/recipes/start.md#upgrading-to-schema-version-11)). **Each API key now has a limit of 120 calls in a
minute.** The rest is off until an application turns it on, except that a person can rotate and renew the keys that they may make.

- **Migration.** `api_keys` and `tenant_api_keys` get the optional column `replaced`, and their index on `id` is no longer
  unique. Nobody has to make a new key. `migrate` of SQLite and PostgreSQL, `SqliteStore::create` and `sea_orm::upgrade` do both,
  and now bring every feature that the database has to its newest level, also one that is not in the list. By hand:
  `auth-chad schema sqlite|postgres --from 10`, and with API keys of tenants
  `auth-chad feature sqlite|postgres tenant_keys --from 1`. **`check_tables` now refuses an older level of a feature, and
  not only missing tables.**
- **A limit of calls for each API key**, on by default for the keys of people, tenants and owners
  ([spec 13](spec/13-api-keys.md#rate-limit), [recipe](docs/recipes/api-keys.md#limit-the-calls-of-a-key)). One call over it is
  `rate_limited` (429) with `Retry-After`.
  - **To change it:** `Auth::with_key_rates(KeyRates { person, tenant, owner })`, or the hook `Hooks::key_rate` for one key, owner,
    label or scope. **To turn it off:** `with_key_rates(KeyRates::all(None))`, which is the behaviour of 0.17.0.
  - Each server process counts in its own memory: `n` processes allow up to `n` times the number.
- **API keys of the application's own accounts** ([spec 13](spec/13-api-keys.md#keys-of-an-owner),
  [recipe](docs/recipes/api-keys.md#keys-of-your-own-accounts), [decision 016](docs/decisions/016-owner-keys-and-rotation.md)),
  off by default: `Auth::with_owner_keys(OwnerKeys::new(&[("live", "shop_live_"), ("test", "shop_test_")], &scopes)?)`, with the
  table feature `owner_keys`. An owner is an ID of yours (`OwnerId`), and needs no tenant. Each label has a prefix of its own. A
  key lives at most 366 days.
  - `Hooks::may_manage_owner_keys` says who may: nobody by default. `Hooks::commit_owner_key` commits each new key. The extractor
    `OwnerKey` has the owner, the key's ID, the label and the maker.
  - **When you close an account, commit `api_key::owner::end_all`:** the library does not know the account.
  - `api_key::owner::add` adds a key by its hash, from server code, without an approval.
  - Routes: `GET` and `POST owners/{owner}/keys`, `DELETE owners/{owner}/keys/{id}`.
- **A key of any kind can get a new secret and a new end** ([spec 13](spec/13-api-keys.md#rotation),
  [recipe](docs/recipes/api-keys.md#rotate-and-renew)). Its ID stays. `POST …/keys/{id}/rotate` takes the seconds that the older
  secrets still work, 0 to 30 days. `POST …/keys/{id}/renew` takes the new lifetime, with the limit of a new key and without a
  limit on the count. Both need the approval of a new key, ask its hook with the scopes of the key, and commit with
  `Hooks::commit_key_change`.
  - **What a stolen session can now do:** where it can make a key, it can also read a new secret of a key that is there, and make
    that key last longer. See [THREATS](THREATS.md#attackers).
  - `ApiKeys::with_rotation(scope)` and `OwnerKeys::with_rotation(scope)`, off by default, let a key with that scope rotate the
    other keys of its owner at `POST keys/rotate`. Whoever has such a key can use every other key of that owner. A secret
    that a rotation replaced rotates no key.
  - The lists have one entry for each key, with `older` for the replaced secrets that still work.
  - `api_key::ending`, `tenant::ending` and `owner::ending` read the keys that end soon.
- **After a restore, the keys of owners can stay**, for a copy of a moment ago ([recipe](docs/recipes/directory.md)):
  `keep_owner_keys:true` of the Loco task, and `auth-chad after-restore` without `owner_keys` in `--with`. The default of the task
  ends them.
- **What breaks in Rust code:**
  - `Subject` has the new case `Owner`, and `recovery::About` the new cases `OwnerKey`, `RotateKey` and `RenewKey`: a `match`
    without `_` needs them. **Your mailer must send the text of the three new cases if you use `approve_access`.**
  - `Reader` has the new required method `between_raw`: a store of your own needs it.
  - `auth_chad_sea_orm::after_restore` takes `Restore { dry_run, keep_owner_keys }` in place of `dry_run`, and answers `Restored`
    with `ended` and `kept`. `auth_chad_loco::tasks::restore_text` takes `Restored`.
  - `Limits` has the new fields `owner_key` and `key_overlap`, and `rows::ApiKey` and `rows::TenantKey` the new field `replaced`.
  - `find_by::<ApiKey>("id", …)` and the same for `TenantKey` can answer more than one row: the current secret has `replaced: None`.
- New in the core: `store::Between`, `Reader::between`, `store::outdated` beside `store::missing`, `Sql::migrate_features`,
  `Sql::upgrade_feature`, `Authenticated::key_note`, `Authenticated::old_secret`, `proof::owner_key_action`, `proof::rotate_key_action`,
  `proof::renew_key_action`.
- TypeScript, and the bundled script with the same names: `ownerKeys`, `newOwnerKey`, `endOwnerKey`, `rotateApiKey`, `renewApiKey` and the same for keys of tenants and
  owners, `confirmOwnerKey`, `confirmKeyRotation`, `confirmKeyRenewal`, `ownerKeyAction`, `rotateKeyAction`, `renewKeyAction`,
  `overlapSeconds`. `POST confirm/email` takes `owner_key`, `rotate_key` and `renew_key`.
- **The TypeScript client is built with bun in place of npm.** `js/client` has `bun.lock` (it was `package-lock.json`),
  with the same version and integrity of every package. To build the tarball from a tag: `bun install
  --frozen-lockfile && bun run build && bun pm pack`; the tarball has the same files as `npm pack` made. The build
  and the tests still run in Node 22. `mldsa65.js` changes only in its banner.

## 0.17.0 (2026-12-27)

No migration. An application that changes nothing behaves as on 0.16.0.

- **A person without a passkey can approve a machine**, with the new option `Config::with_machine_proofs()`, off by default
  ([spec 07](spec/07-devices.md#approval-of-a-machine-without-a-passkey),
  [recipe](docs/recipes/devices.md#people-without-a-passkey)).
  - **Who can approve now:** without the option, only a person with a passkey used in the last 15 minutes, as before. With it,
    for a machine also a person without a passkey, with a proof or a sign-in in the last 5 minutes, by a method with
    `approve_access`. A user device, and an approval again, always need the passkey. A person with a passkey always uses it.
  - **What a stolen session and a stolen mailbox can approve with the option on:** a machine with the thief's key, for each
    scope that the hooks allow that person, never a user device. The machine works until it is revoked, also after a logout
    everywhere. See [THREATS](THREATS.md#approval-of-a-device).
  - A proof names the user code and the fingerprint of the program's key, and works once. The mail names the program, its scope,
    the code and the fingerprint. **`Hooks::send` gets it as `Mail::App`: ask `mail.machine_code()` first, and send its
    `text()` or your own.** If you do not, nobody gets the code, and no error says so. Its `machine.data` is what the program
    sent, and `text()` does not show it.
  - `GET device/{code}` answers `kind` and `needs_fresh`, and takes `?machine=true`. `POST confirm/email` takes
    `{"approve_machine": {"user_code": "…"}}`. `POST device/{code}/approve` takes the headers of the proofs.
  - **The first passkey stops the running machines of the person**, where it ends what the mailbox opened (`with_passkey` off
    for a method), and so does a recovery of an account that had no passkey. The person approves them again. If you keep
    rows of your own for machines, end them in the same commit: `commit_revoke` is not called for them.
    - The new hook `Hooks::commit_first_passkey` commits each first passkey, and gets the machines that it revokes. The default
      commits.
    - `Hooks::commit_recovery` commits each recovery, as before. `owner::revoked_devices(&writes)` names the machines.
  - The event of an approval says how: `device_approve` with a passkey, `device_approve_proof`, or `device_approve_sign_in`.
  - New: `device::approve_machine`, `Waiting::user_code`, `Waiting::machine_action`, `proof::machine_action`,
    `confirm::start_machine`, `owner::by_proof`, `owner::revoke_machines`, `owner::revoked_devices`.
    TypeScript and the bundled script: `machineAction`, `confirmMachine`; TypeScript also `waitingDevice(code, { machine })`
    and `approveDevice(code, { machine, proof })`.
- The device flow of connected apps does not change.

## 0.16.0 (2026-12-26)

No migration. `totp::import::import` now refuses a last step in the future (`invalid_request`): it would refuse every code of
the person.

- **An application can move a person of its old login in with one commit** ([spec 21](spec/21-carry-over.md#a-person),
  [recipe](docs/recipes/carry-over.md#1-accounts)). `import::person`, behind the new crate feature `import`, makes the account
  with a proved identifier, an Argon2 hash, a TOTP secret and the logins at other providers, and needs no invite. A second
  run answers `Before` and changes nothing. An account that exists never gets a new way in: `taken`. Server code only, and
  only with `with_carry_over()`.

## 0.15.0 (2026-12-26)

A breaking minor release before 1.0: the new field `provider::Granted::consent`, and `provider::exchange`, which now answers
`Exchanged` with the tokens in `tokens`. An application that uses the routes of the library changes nothing. No migration.

- **An application can connect its own terms of a consent to the grant** ([spec 08](spec/08-provider.md#both-levels),
  [recipe](docs/recipes/connected-apps.md#your-own-terms-for-an-app)). Each consent has a `ConsentId`.
  `Hooks::commit_consent` gets it in `Granted`, and the new `Hooks::commit_grant` gets it with the new grant, in the commit of
  the token exchange. Both work for consent pages and for device codes. A code from before the update gives a grant with
  `consent: None`, and a server that is not updated yet calls no `commit_grant`.
- **TypeScript: sign-in at a provider in the same tab, with a key-bound session**
  ([spec 20](spec/20-provider-sign-in.md#the-login-in-a-native-application),
  [recipe](docs/recipes/provider-sign-in.md#a-page-on-another-origin)). `providerRedirect` keeps the key in the client's store
  and answers the address of the provider; `providerReturn` takes the answer out of the address and checks it. Before, a page
  on another origin needed a pop-up window.
- **Fixed:** a page of `with_web_origins` could not send the header `external-proof`, so a new login at a provider confirmed
  no action there.

## 0.14.1 (2026-12-26)

- **Security: a suspended member can no longer manage the tenant.** The routes for members and invites of a tenant asked
  `Hooks::may_manage` and `Hooks::may_invite` also for a suspended member, whose root session stays open. With a hook that
  reads a role but not the state, as the tenants recipe showed, a suspended manager could end their own suspension. The
  library now refuses a suspended member (`not_found`) before the hook ([spec 14](spec/14-tenants.md#requests)). The guard of
  the manager's membership is read before the hook too, so a change during the hook stops the commit. Versions 0.14.0 and
  before: update, or check in both hooks that the membership is active.

## 0.14.0 (2026-12-26)

A breaking minor release before 1.0: new variants of public enums (`Subject::Tenant`, `Code::Captcha`,
`Feature::TenantKeys`, `About::TenantKey`), the new field `Limits::tenant_key`, and `after_restore` and
`after_restore_steps` of `Sql`, which now take the features of the database. A `match` on these enums needs the new
variants. A database needs a migration only for API keys of tenants.

- **API keys of a tenant, as an opt-in** ([decision 014](docs/decisions/014-tenant-keys-and-captcha.md),
  [spec 13](spec/13-api-keys.md#keys-of-a-tenant), [recipe](docs/recipes/api-keys.md#keys-of-a-tenant)). Such a key acts
  as the tenant (`Subject::Tenant`) and as no person, so it stays when the person who made it leaves. It lives at most
  366 days (`Limits::tenant_key`) and has no renewal.
  - `Auth::with_tenant_keys(ApiKeys)` turns them on, with a prefix of their own. They need the table features `tenants`
    and `tenant_keys` (table `tenant_api_keys`). The extractor is `TenantKey`.
  - The routes `GET` and `POST tenants/{name}/keys` and `DELETE tenants/{name}/keys/{id}`. `Hooks::may_manage_keys` says who
    may use them (nobody by default), and `Hooks::commit_tenant_key` commits a new key with the application's rows.
  - A new key needs the same approval as a key of a person. Its action is `tenant_key_action`; `confirm/email` takes
    `tenant_key`, and the mail gets `About::TenantKey`.
  - Removing a tenant deletes its keys. `auth-chad after-restore --with tenant_keys` ends them after a restore; the
    SeaORM and Loco function finds the feature itself.
  - TypeScript: `tenantKeys`, `newTenantKey`, `endTenantKey`, `confirmTenantKey` and `tenantKeyAction`.
- **A CAPTCHA hook** ([spec 05](spec/05-signup.md#captcha), [recipe](docs/recipes/captcha.md)). `Hooks::captcha` decides
  before a signup, a signup code, a sign-in link and a recovery link, and before any read about the address. `false`
  answers `403 captcha_failed`. The default asks for nothing. The browser clients send the answer as `captcha`, and the Rust
  client has `set_captcha`.
- **A Python client for devices and machines**, `auth-chad-client` in `python/client`
  ([recipe](docs/recipes/devices.md#a-machine-in-python)): approval in a browser, tokens from the device key, DPoP
  headers for the application's own requests, and parts for `httpx.Client`. `client.json` has vectors of an Ed25519 device
  key and of the action `tenant_key`.

## 0.13.0 (2026-12-23)

A breaking minor release before 1.0: new variants of public enums (`Method`,
`WithoutPasskey`, `Code`, `Mail`, `Feature`), the new fields `Config::totp` and `Export::totp`, `owner::forget_password`
that answers a list of writes, `password::sign_in::finish` that answers an `Outcome` (`SignedIn` or `CodeNeeded`), and
the TypeScript `signInWithPassword` that answers `Session | TotpRequired`. A `match` on these enums needs the new
variants.

- **TOTP, as an opt-in second factor after a password** ([decision 013](docs/decisions/013-totp.md),
  [spec 23](spec/23-totp.md), [recipe](docs/recipes/totp.md)). It amends decision 001: TOTP as a login alone and SMS
  codes stay refused. Passkeys stay the recommendation: TOTP adds little against phishing.
  - The crate feature `totp` (crate `auth-chad-totp`, with `sha1`) turns on `password`, is off by default and not in
    `axum`. `Config::with_totp(Totp { required })` turns it on while password sign-in is on; off, its routes are not
    mounted. The optional table feature `totp` has the table `totp`.
  - RFC 6238 with HMAC-SHA1, 30 seconds, 6 digits, one step either side, and the last accepted step of each account, so
    a code works once. The secret is 20 random bytes, encrypted with XChaCha20-Poly1305 under a key from the master key;
    `with_previous_masters` keeps old rows readable and the next code encrypts them again.
  - A right password of an account with TOTP answers `{"totp_required": true, "state"}` and no session;
    `POST sign-in/totp` with the state and the code opens a session with the new method `password_totp`. The password
    flow decides this: while TOTP is on, `password::sign_in::start` reads the TOTP row for every identifier, and
    `finish` answers `Outcome::CodeNeeded`, which holds no proof, for an account with a confirmed TOTP. `Auth::new`
    refuses `Config::with_totp` without the crate feature `totp` (`invalid_request`).
  - The state is bound to the client's key, or for a page to a nonce in the `HttpOnly`, `SameSite=Strict` cookie
    `__Secure-totp-state` (`totp-state` without TLS), and to the time of the TOTP's confirmation: without the cookie,
    or after a removal and a new enrolment, it is `ceremony_invalid`. Codes count 3 for a state, 5 an hour for the
    account and 30 an hour for a client address. A state that wrong codes use up, and a wrong code that fills the
    count of the account, queue the notice `Mail::TotpFailed` (kind `totp_failed`), at most one an hour for an
    account. A conflict is decided again, so a second use of one code is `wrong_totp`. The new codes `wrong_totp` and
    `second_factor_required`, and the extractor `SecondFactor`, which accepts a session of a passkey or of
    `password_totp`, or one with a passkey use since (`Authenticated::second_factor`).
  - With `Totp { required: true }`, a password session of an account without TOTP is marked:
    `Authenticated::totp_missing()`, `"totp_missing": true` in `GET session`, and `Me.totpMissing` in the TypeScript
    client.
  - `GET`, `POST`, `PUT` and `DELETE me/totp`, with the actions `set_totp` and `remove_totp`, the mail `Mail::Totp`, and
    `Export::totp`. `PUT me/totp` from a password session answers a new `password_totp` session in its place. An
    emailed proof removes TOTP from a lost device. The password takes TOTP along.
  - `totp::import::import` moves base32 secrets of another system in. Its base32 is strict RFC 4648.
  - The TypeScript client: `signInWithTotp`, `startTotp`, `confirmTotp` (which adopts a new session), `removeTotp`,
    `totpStatus`. `signInWithPassword` answers `Session | TotpRequired`.
- **The Loco example turns TOTP on** ([Loco](docs/loco.md#totp-after-the-password)), with the migration
  `m20261223_000006_auth_chad_totp` and a test of the two steps.
- **The Loco example turns passwords on** ([Loco](docs/loco.md#passwords-as-a-sign-in-method)): the migration
  `m20261223_000005_auth_chad_passwords` adds the `passwords` table, and a person who signed in by email can set a
  password with an emailed proof of `set_password`. Its test sends a password proof to unknown paths and then uses it
  at `POST /approve`.

## 0.12.0 (2026-12-23)

A breaking minor release before 1.0: new variants of public enums (`Method`, `WithoutPasskey`, `Code`, `Mail`,
`Confirmation`, `ActionProof`), the new field `Export::password`, and `async` `Caller::confirmed` and
`Caller::action_proof`. A `match` on these enums needs the new variants.

- The documentation now opens with [a guide to authentication](docs/guide/index.md). The Starlight site includes
  searchable guides, Markdown exports and an index at `/llms.txt`. The CLI also lists the specification and threat model.
- **Passwords, as an opt-in** ([decision 012](docs/decisions/012-passwords.md), [spec 22](spec/22-passwords.md),
  [recipe](docs/recipes/passwords.md)). Not recommended: passkeys stay the default.
  - The crate feature `password` (crate `auth-chad-password`, with `argon2` and `unicode-normalization`) is off by
    default and not in `axum`. `Config::with_password_sign_in` turns sign-in on; while it is off, the routes are not
    mounted.
  - Argon2id (m=19456 KiB, t=2, p=1) with a pepper from the master key. Older master keys verify and rehash
    (`Auth::with_previous_masters`); older costs keep equal work (`with_previous_password_costs`,
    `older_costs_remaining`).
  - Equal work and one code (`wrong_credentials`) for every identifier. Tries count before the hash: 30 an hour for a
    client address, 10 an hour for an identifier. A good sign-in gives a device token, bound to the account and the
    password's change time, so a full identifier count blocks only new devices. The routes need the client address
    (`unavailable` without it). A bound of hashes at once; a busy hasher answers `rate_limited` with `Retry-After: 5`.
  - A signup checks its permission and the new password, and counts (30 an hour for a client address), before its hash.
  - A password proof (`POST confirm/password`, header `password-proof`) confirms one named action. It counts 10 an hour
    for its account and requires the password row.
  - Imported Argon2 PHC hashes (`import::import`, `Auth::with_password_imports`, `imported_remaining`), rehashed at the
    next sign-in. `legacy::Legacy` checks an old hash with exactly one Argon2, also for a user without a hash.
  - New: the table feature `passwords`, the session method `password`, the codes `wrong_credentials` and
    `weak_password`, `Mail::Password`, `Hooks::password_allowed`, `Caller::ip`, `Export::password` (times and scheme),
    and the TypeScript calls `signInWithPassword`, `signUpWithPassword`, `confirmWithPassword`, `passwordStatus`,
    `setPassword`, `removePassword` and `forgetDevice`. The TypeScript client reads an empty `404` as `not_found`.
  - The Loco example's legacy check uses `legacy`: it no longer answers faster for a row without a password hash, refuses
    a long password before the read, and bounds its hashes.
- **A proof is used up only by a route that takes it** (fixes #82). Around the application's own routes (`Auth::layer`),
  in the Loco adapter and below `Auth::router`, a request to a path without a route used up the single-use mark of its
  `email-proof`, `external-proof` or `password-proof` header and then answered `404`. The middleware now checks the
  proofs and writes nothing for them; `Confirmed<A>` and `Caller::action_proof` commit the mark before the handler runs.
  Breaking: `Caller::confirmed` and `Caller::action_proof` are now `async`. The Loco example has the route `POST /approve`
  (`Confirmed<ApproveReport>`).

## 0.11.1 (2026-12-13)

- **The Rust client keeps each request on the server's origin**, as the TypeScript client does. A path that does not
  start with `/`, in `call`, `call_with` or `mounted_at`, could name another host (`.evil.com/x` after the origin) and
  send the token and a proof there. The client now refuses it with `Error::Malformed` and sends nothing.

## 0.11.0 (2026-12-13)

- **The Rust client uses the cookie session on a page of the server's own origin**, as the TypeScript client does
  with the binding `cookie`. `Client::with_cookie` makes a client without a key: signup, login, recovery, sign-in by
  code, step-up and every call use the server's `HttpOnly` cookie, and the client keeps no token and no proof key. The
  session survives a reload, and server-rendered pages of the origin share it. `browser::Fetch` sends the cookies of the
  page's origin for a request without a `DPoP` proof, and none for a request with one. End-to-end encryption works as
  before. `Client::new` keeps `DPoP` for another origin, a native application and a CLI. **API additions:**
  `Binding`, `Client::with_cookie`, `Client::binding`, `browser::page_origin`. **Breaking (minor version):**
  `Client::key` returns `Option<&SigningKey>`.

## 0.10.0 (2026-12-13)

- **A recent sign-in approves a key and write scopes** (spec 04, issue 73). With `approve_access` on, a person without a
  passkey who signed in by email link or at a provider in the last 5 minutes makes an API key, or gives an app write
  scopes, without a second code. The consent pages answer `needs_fresh: false` in that window. Later sessions still need
  the proof. **API additions:** `owner::signed_in`, `owner::SIGN_IN_APPROVES_SECS`. **Breaking (minor version):**
  `Approval` has the variant `SignIn`.

## 0.9.0 (2026-12-12)

- **Sign in with Apple and Google is checked with real accounts**, on the web and on an iPhone (issue 49). This
  release has the changes of 0.9.0-rc.1 below, and one more:

- **A link can sign in another browser with one press, as an opt-in** (spec 19): with `EmailLinks::confirm_by_press`,
  the page of a link without the `state` of its browser shows the masked address of the mail ("Sign in as
  j•••@example.com?") and a button, and `sign-in/email/finish` takes the token alone. `POST sign-in/email/peek` gives
  that address while the link is valid and uses nothing; an unknown, used or expired link is `ceremony_invalid`. A login
  at another provider that waits is never linked by such a press. The cost is login CSRF by a mailed link, which the
  typed address stops: see THREATS. **API additions:** `email::sign_in::peek` and `masked`, `peekLink` in both
  JavaScript clients. **Breaking (minor version):** a literal of `EmailLinks` needs `confirm_by_press`.

## 0.9.0-rc.1 (2026-12-10)

- **The clients renew a shared key-bound session safely** (spec 04, issue 54). The TypeScript client renews one token at
  a time, so two requests after a time without use no longer get `conflict`. Before a renewal, and before it deletes the
  session, it reads the store again: a tab with an old token takes the newer token that another tab saved, and a refused
  renewal no longer deletes the shared session of the other tabs. A stored session of another account ends the session
  in that tab with `unauthenticated`, and the tab does not switch to it. After `conflict`, the TypeScript client and the
  Rust client (`Client::renew`) ask again once. A renewal saves its token in one step with a read of the store, and does
  not save over a login of another account or another session that a second tab saved meanwhile; a deletion checks the
  same way. `logout()` and `logoutEverywhere()` end the tab's own session at the server with its own token. The stored
  session now names its user and session; a value from before that has neither, so a tab that loaded one ends its session
  after another tab renews it. **API addition:** `KeyValueStore.update`, optional: a read and a write in one step.
- **A person without a passkey can make an API key and give an app write scopes, as an opt-in** (spec 04, 08, 13, 19, 20):
  with `EmailLinks::approve_access` or `ProviderSignIn::approve_access`, an emailed proof or a new login at the provider
  approves exactly one key or one consent. The action names its details: `api_key::action`, `provider::consent_action`,
  `provider::device_consent_action` (every spelling of a user code gives one action), and `apiKeyAction`, `consentAction`,
  `deviceConsentAction` and `actionFor` in both JavaScript clients, and `proof::scope_list`, `proof::api_key_action`,
  `proof::consent_action` and `proof::device_consent_action` in the core. One rule for all of them (spec 04): ASCII
  whitespace only, scopes in UTF-8 byte order; shared vectors in `client.json` (`actions`). A typed user code now ignores
  only ASCII whitespace, and an API key's name loses only ASCII whitespace at its ends. Someone with a passkey still uses it.
  **API additions:** `Approval`, `proof::action_for`, `owner::approving`, `ActionProof::approves_access`,
  `Caller::action_proof`, `Caller` as an extractor. **Breaking (minor version):** `api_key::create` takes
  `impl Into<Approval>` (a `Fresh` still works), and a literal of `EmailLinks` or `ProviderSignIn` needs `approve_access`.
- **The mail of a key or a consent says what its code approves:** `POST /auth/confirm/email` takes `api_key` or
  `connect_app` details and computes the action; the server reads the app's name from its row. `Mail::Confirm` has
  `about: Option<About>` (the key, or the app and its scopes; names cleaned of control and invisible characters and cut
  at 100 characters; scopes never cut: a list that does not fit is `invalid_request`).
  `confirmApiKey` and `confirmConsent` in both JavaScript clients. **Breaking (minor version):** a match on
  `Mail::Confirm` or `Mailing::Confirm` needs `about`, `confirm::start` takes it, and an action `api_key_<digest>` or
  `connect_app_<digest>` without details is `invalid_request`. Details need `approve_access`, and the checks of the action
  (`api_key::check`, shared with `create`, and `provider::needs_fresh`), so a session thief cannot mail the owner text that
  no action accepts.
- **A person can grant some of the scopes that an app asked for**, on the consent page and for a device code: `"scopes"` in
  the body. Never more, and never none. The token answer names the granted scopes. **Breaking (minor version):**
  `provider::Choice` has the fields `scopes` and `proof` (`Choice::ALLOW` grants everything), `provider::decide` answers
  `Decided`, and `device_decide` answers the `Granted` scopes.
- **Hooks for an activity log:** `Hooks::commit_consent` commits each consent and `Hooks::commit_api_key` each new key, so
  that the application adds its own row to the same transaction. **API additions:** `NewKey`, `provider::Granted`.
- **A cleanup pass with nothing to delete reads a fixed number of rows** (spec 10, issue 53). It read every expired token
  of a living session in each pass: about 2.5 seconds with 500,000 sessions, with SQLite's write lock held. Now a session that
  expires goes with all its tokens, and the pass finds the expired tokens without a session by a new index. An expired token
  whose session is gone (for example after a race or an older server) goes when a batch reaches it, from a random point.
  Schema version 10 replaces the indexes of `tokens` on `session` and on `expires` with one index on both, and the migration
  deletes the tokens whose session is gone once, so that old ones do not wait for the random point. Writes wait while it
  runs: on PostgreSQL, about 1 s for a million tokens. **A database that ran an unreleased version 10** gets the index with
  `DROP INDEX auth_tokens_session; DROP INDEX auth_tokens_expires; CREATE INDEX auth_tokens_session_expires ON auth_tokens (session, expires);`
  and `DELETE FROM auth_tokens AS t WHERE t.session IS NOT NULL AND NOT EXISTS (SELECT 1 FROM auth_sessions s WHERE s.id = t.session);`,
  with your prefix (and schema). Without it, everything works, and the pass stays slow. **Breaking (minor version):**
  `Sql::prune` takes no table and gives every statement of a pass; `row::Index` has `columns` in place of `column`.
  PostgreSQL needs version 13 or newer (`gen_random_uuid`).
- **A registered client lives at least as long as its refresh tokens** (spec 08). A client of `POST oauth/register` could
  expire 45 days before its refresh token, and the app was then `invalid_client`. Each exchange of a code or a refresh token
  now keeps the client. One that never got a token is removed after 7 days, and not after 90.
- **A provider login that finds no account can be linked by the first email link, as an opt-in** (spec 20, decision 011,
  recipe `provider-sign-in`). With `ProviderSignIn::link_by_email`, the login waits in its browser or with the key of
  its native app. `POST sign-in/email` and `POST sign-in/email/finish` take `link` (its name from the new `GET
  external/waiting`) or `identity`, and the sign-in links it if the request for the mail, the client and the consent
  name the same login. Only the mailbox decides which account opens. The answer of the sign-in has `link`: `linked`,
  `taken`, `step_up_required` or `ceremony_invalid`. A request for a mail without it, a logout and every new session in
  the browser take a waiting login back. The sign-in at such a provider asks for the account chooser (`confirm_prompt`).
  No schema change. **API additions:** `ProviderSignIn::link_by_email`, `Config::links_by_email`,
  `auth_chad_oidc::by_email`, `Identity::waiting_name`, `SignedIn::link`, `ceremony::{start_until, is_used}`, the field
  `link` of `POST external/link`, `waitingLogin`, `linkWarning` and `link` in the script and the TypeScript client,
  `sign_in_by_email_to_link`, `sign_in_with_code_and_link`, `Session::link` and `CodeSent::identity` in the Rust client.
  **Breaking (minor version):** `email::sign_in::start` takes the name of a login, and a literal of `ProviderSignIn` or
  `SignedIn` needs the new field.
- **The device flow (RFC 8628) for connected apps without a key, as an opt-in** (spec 08, decision 009, recipe
  `connected-apps`): `Provider::device_flow` lets a registered public client, for example an agent without a browser, get the
  same grant as with the authorization code flow. Off by default. New routes: `GET` and `POST consent/device/{code}`. The page is
  `/connect`, or the one of `Auth::with_app_device_page`. No change of the schema: the codes are two new kinds in `codes`. The flow
  of the application's own devices does not change. **API additions:** `Provider::device_flow`, `device_start`,
  `device_consent`, `device_decide`, `is_device_code`, `DeviceAsk`, `DeviceStart`, `DeviceConsent`, `TokenRequest::Device`,
  `Paths::app_device`, `auth_chad_core::device_code`, `auth_chad_core::encoding::invisible`, `CodeKind::{DeviceCode, UserCode}`.
  A client that registers only for this flow needs no `redirect_uris`.
  **Breaking (minor version):** a literal of `Provider` needs `device_flow`, or `..Provider::default()`.
  `provider::register` takes the `Provider`.
- **The server metadata names the device flow only while `Provider::device_flow` is on.** It always had
  `device_authorization_endpoint` and the grant type, but a connected app could not use them. The endpoint
  for the application's own devices stays at `/oauth/device_authorization`. A device that reads the path from the metadata must
  use the fixed path.
- **The name of a connected app is stored without hidden characters** (format and separator characters), as the name of a
  device is checked.
- **No consent survives a logout everywhere at the same moment.** A consent or a new API key of a session that was read just before
  it could commit just after it. The same for a consent in a tenant while the membership ends. **Breaking (minor
  version):** `session::logout_everywhere` is async and takes the reader. Decide again after a conflict. An
  application that commits `session::end_everything` itself changes or touches the user in the same commit.
- **The end of a grant wins over a refresh at the same moment.** Reuse of an authorization code or of a refresh token answered
  `invalid_grant`, but a refresh at that moment kept the grant. A revocation failed with a conflict.
- **The consent page gets `openid` as a scope**, when an app asks for it and `Provider::id_token_keys` has a key. It was granted
  and not shown. The shape of the answer is the same. For your own text, add a `Scope` with the name `openid`.
- **A key-bound session renews after time without use** (spec 04 and 10). The cleanup deleted the expired access token, and
  the renewal needs it: an application that was idle for more than 15 minutes had to sign in again, although a native
  session lives for 90 days. An expired token now stays until its session ends, and only renews it. A renewal deletes the
  older ones. No schema change. **Your own `Store` must keep these rows in `prune`:** the new conformance test
  `pruning_keeps_what_renews_a_session` checks it.
- **Long passkey sessions, as an opt-in** (spec 04): `Config::with_long_passkey_sessions` gives web sessions with a passkey
  the limits of sessions without one (30 days without use, one year in all, and not 1 day and 7 days). It is refused unless
  every method without a passkey that is on has `with_passkey`. Off by default; fresh logins do not change. **API
  additions:** `Config::{long_passkey_sessions, passkey_sessions_are_long}`. **Breaking (minor version):** `ConfigError` has
  the variant `LongPasskeySessions`.
- **Carrying over an old login** (spec 21, decision 010, recipe `carry-over`), for an application that moves to authchad:
  `Config::with_carry_over` and `carry_over_session` open a session in exchange for a session that the application
  checked. It is never fresh, and ends when the old one would have. `provider::carry_over` takes over the grant of a connected app by the hash of its tokens,
  and `provider::carry_over_client` its registered client. **API additions:** `Method::CarriedOver`, `WithoutPasskey::CarriedOver`,
  `carried_end`, `core::carry`, `session::{carry_over, CheckedOldSession}`, `provider::{OldGrant, OldToken, Carried}`. `SessionMethod` of
  the TypeScript client has `carried_over`. While the setting is on, disabling, recovery, "log out everywhere" and a first
  passkey that replaces the other logins close the account for old logins, suspending and ending a membership close it in
  that tenant, and the marks of old rows never expire. `carry::close` takes the tenant.
- **A registered client from a release before schema version 10 lives as long as its refresh tokens.** The migration to
  version 10 sets its end to that of the last refresh token of its grants, and 30 days more. **A database that ran an
  unreleased version 10** runs this once, with your prefix (and schema):
  `UPDATE auth_clients SET expires = (SELECT MAX(t.expires) FROM auth_tokens t JOIN auth_grants g ON g.id = t."grant" WHERE g.client = auth_clients.id AND t.kind = 'refresh') + 2592000 WHERE kind = 'registered' AND expires < (SELECT MAX(t.expires) FROM auth_tokens t JOIN auth_grants g ON g.id = t."grant" WHERE g.client = auth_clients.id AND t.kind = 'refresh') + 2592000;`
- **The time of a request is one reading of the clock.** The seconds and the milliseconds came from two readings, so at the end of a
  second an event or an entry of the outbox could sort almost a second too late. A clock of `with_sources` now
  gives the milliseconds too, where the system clock did before. **API addition:** `Clock::now_millis`, with a default of 0
  milliseconds.
- **Sign-in with another provider, as an opt-in** (spec 20, decision 008, recipe `provider-sign-in`): `Config::with_provider_sign_in`
  turns it on for one issuer, for example Apple or Google. The account is found by issuer and subject, never by an address.
  The session has the method `external`, the limits of a session without a passkey, and is never fresh. Off by default,
  never with end-to-end encryption. New routes: `POST sign-in/external`, `POST external/{id}/nonce` and
  `POST external/{id}/token` for native apps, `POST external/{id}/callback` for a provider with a form post, and
  `POST external/{id}/events` for notifications of Apple. `external/{id}/start` has the purposes `sign_in` and `confirm`.
  **API additions:** `ProviderSignIn`, `Config::{signs_in, signed_in_by, first_passkey_replaces}`, `Method::External`,
  `WithoutPasskey::External`, `External::{google, apple}`, `ExternalEvents`, `ExternalSignedIn`, `ProviderEvent`, `Tokens`, `Hooks::{tokens,
  revoke_token, commit_external_sign_in, commit_external_event}`, `auth_chad_oidc::{sign_in, events, keys, apple}`, the codes
  `last_sign_in` and `passkey_required`.
- **A new login at a provider as the proof of one action**, for a person without a passkey and without an address: the header
  `external-proof`. `Confirmed<A>` accepts it. It adds the first passkey, links, unlinks, and deletes the account if
  `ProviderSignIn::delete_account` is on. The deletion then also revokes the permission at the provider. **API additions:** `ProviderProof`, `ActionProof`,
  `Caller::revocation`.
- **`deliver_pass` and `Pass` of `auth-chad-recovery`** send a part of the outbox, with limits. `auth_chad_axum::deliver` sends at most
  200 mails in one call, and `work` revokes at most 20 tokens of providers after them, in about 30 seconds. After a
  failure, it goes on with the next provider.
- **`DELETE sessions/{id}` clears the cookies** if the ID is the one of the caller's own session, as `DELETE session` does.
- **The end of a session clears the logins at other providers** that wait in the browser, and an identity for a link works only in the
  session that started it, if there was one. A link changes the version of the account.
- **The crate `auth-chad-oidc-http`** (feature `oidc-http`): the requests to other providers with limits, and Apple's client
  secret. `SigningKey::es256_pem` (feature `pem` of `auth-chad-keys`) reads Apple's key.
- **The library keeps the keys of other providers** for an hour, and calls `Hooks::provider_keys` at most once in a minute for each
  provider. A cache in that hook is not needed any more. The fetch runs in its own task, for at most 10 seconds, so a runtime that you build
  yourself needs Tokio's timer (`enable_all`).
- **Unlinking an identity ends the sessions that it opened**, and a link or unlink of a provider that signs people in
  queues `Mail::Identity`.
- **Provider sign-in in the clients:** the script has `signInWithProvider`, `finishSignIn` and `confirmWithProvider`, and a `proof` for
  `linkExternal` and `unlinkExternal`. The TypeScript client has the same and the native calls, and `SessionMethod` has `external`.
  The Rust client has `provider_nonce`, `provider_token` and `sign_in_with_provider`. The minimal example has two fake
  providers (`MINIMAL_PROVIDERS=<port>`).
- **Breaking (minor version), for other providers:** `External` and `ExternalProvider` have new fields, so end a literal with
  `..Default::default()`. `Mail`, `Confirmation` and `WithoutPasskey` have new variants. `oidc::carried` takes a `Carrier`
  and a list of purposes. `rows::ExternalIdentity` has `revoked`.
- **A database that ran an unreleased version 10** of the main branch has no column `identities.revoked`: add it by hand
  (a nullable integer, as in `schema/`), or restore a copy of version 9 and upgrade it. The releases are not affected.
- **Schema version 10, for every application:** the required column `sessions.method` (spec 10 and 19), and the optional
  column `identities.revoked` (spec 20). Existing sessions get `passkey`. Run the migration step before the new version starts; a server of an older release then refuses to
  start. Recipe `start`, section "Upgrading to schema version 10". With SeaORM or Loco, add a migration that calls
  `upgrade`. **Breaking (minor version):** a literal of `rows::Session` needs `method`, and one of `Config` needs
  `email_identity`.
- **With email identity, an invite for an address has the lookup key** (spec 05): an invite for
  `Jane@Example.com` makes the account `jane@example.com`, in the realm and in a tenant. Recovery with the key finds an
  address as typed. A signup is `taken` if an account from before has the address as written. Every application with
  email identity must check its stored identifiers once: recipe `email-identity`, "Identifiers from before". **API addition:**
  `Config::{email_identity, identifier}`.
- **Mails to an account go to its stored address** with email identity, and not to the spelling of the request: recovery by
  email (a second address that the application verified still gets its own mail), and the mails that say that an address has an account.
- **The limits of emailed codes hold for requests at the same moment** (spec 17): for one account and for one address. One
  of two such requests can be `conflict`. **API addition:** `auth_chad_core::shared::place`.
- **Email links in the clients:** the script `auth-chad.js` and the TypeScript client have `signInByEmail`,
  `signInWithLink`, `signInWithCode`, `confirmByEmail` and `proofHeaders`, and a `proof` for `addPasskey` and
  `deleteAccount` (new in the script). The Rust client has `sign_in_by_email`, `sign_in_with_code` and
  `confirm_by_email`. In TypeScript, `addPasskey` answers `{ recoveryKey? }`, and `Me` and `SessionRow` have `method` (`null`
  for a device, a view and a server from before). The
  minimal example has a page for it (`MINIMAL_LINKS=1`), and the Loco example connects rows from before.
- **A fresh proof by email, for people without a passkey** (spec 19): `POST confirm/email` mails a code for one named
  action of one session, and the request for the action carries it in the header `email-proof`. The extractor
  `Confirmed<A>` accepts it or a recent passkey use; `FreshLogin` never does. It adds the first passkey of an account
  through `passkeys/start` and `passkeys`, and deletes an account if `EmailLinks::delete_account` is on. The first
  passkey opens a new session with it. Unless `EmailLinks::with_passkey` is on, it also stops the email link for the
  account, and ends its other sessions, connected apps, API keys and waiting recoveries. **API additions:** `Action`,
  `Confirmed`, `Confirmation`, `Caller::confirmed`, `EmailProof`, `auth_chad_email::confirm`,
  `auth_chad_account::delete_confirmed`, `auth_chad_signup::{first_passkey_start, first_passkey_finish}`.
- **Sign-in by email link, as an opt-in** (spec 19, decision 007, recipe `email-links`): `Config::with_email_links` with
  email identity turns on `POST sign-in/email` and `POST sign-in/email/finish`. The mail has a link and a code, for 10
  minutes and one use. `EmailLinks::new_accounts` creates accounts, and `EmailLinks::with_passkey` lets an account with a
  passkey use it too. `per_hour` and `per_domain_per_hour` (500 each) limit mails to addresses without an account. The session has the method `email_link`, 30 days without use, one year in all, and is never fresh.
  Off by default, never with end-to-end encryption. **API additions:** `EmailLinks`, `Method`, `WithoutPasskey`,
  `Authenticated::method`, `Proved::without_passkey`, `Limits::{email_link, without_passkey_idle,
  without_passkey_absolute}`, `Hooks::{may_join, commit_sign_in}`, `SignedIn`, `auth_chad_email::sign_in`,
  `CodeKind::SignIn`. `GET session` and `GET sessions` have the field `method`. **Breaking (minor version):** `Mail` has
  the variants `SignIn` and `Confirm`, and `Mailing`, `Purpose` and `Claims` have new members: a full `match` or literal needs them.

## 0.8.2 (2026-12-10)

- **Security: a credential that is added at the same moment as the undo of a recovery does not survive** (spec 06). A
  passkey, a device or an external identity could stay in the account if its request and the undo ran at the same time.
  A request that was authenticated before the undo could also make an API key, set a recovery key or connect an app after
  it. Now one of the two requests is `conflict`, or the addition is `unauthenticated` because its session ended. A login at
  the same moment as an addition can be `conflict` too. Every application with recovery needs this version. **API
  additions:** `auth_chad_core::owner::{adding, acting}`.

## 0.8.1 (2026-12-09)

- **A device that polls while the person decides:** the poll and the decision change the same row. An approval or a
  denial at that moment was `conflict`, or the device got `invalid_grant` and its login failed. Now the routes decide
  again when only a poll changed the request, and the device gets `authorization_pending`. `Hooks::commit_approve` can
  be called again after a conflict. **API additions:** `auth_chad_device::Waiting::after_poll`,
  `auth_chad_testing::MemStore::race`.

## 0.8.0 (2026-12-07)

- **Extra header fields on mail:** `auth_chad_mail::Message` has a field `headers` (`Headers`), empty by default, for
  fields such as `List-Unsubscribe`, `List-Unsubscribe-Post` (RFC 8058), `X-SES-CONFIGURATION-SET` and `Message-ID`.
  `smtp::Smtp` puts them on the sent message. A name must be an RFC 5322 field name of at most 76 characters; a value
  must have no CR, LF or other control character except tab; the fields that the transport sets (`From`, `Sender`,
  `To`, `Cc`, `Bcc`, `Reply-To`, `Subject`, `Date`, `MIME-Version`, `Content-*`) and a second field of the same name are
  refused, in any case. **API additions:** `Message::{new, with_header}`, `Headers::{insert, get, iter, len,
  is_empty}`, `HeaderError`, `RESERVED_HEADERS`, `Default` for `Message`. **Breaking (minor version):** a struct
  literal of `Message` needs the new field: use `Message::new`, or add `..Default::default()`.

## 0.7.0 (2026-12-06)

- **Rename a device:** `PATCH /devices/{id}` with `{"name": ...}` renames a device of the signed-in account, with the
  name rules of a device request. It needs no fresh login, as for `DELETE /devices/{id}`; another account's or a
  revoked device is `not_found`. The event is `device_rename`.
- **Device names** (request and rename) are stored without the spaces around them, and refuse format characters
  (Unicode Cf: bidirectional controls, zero-width characters, the byte order mark, tags) and line and paragraph
  separators (Zl, Zp) besides blank names, control characters and more than 64 characters (`invalid_request`). A stored
  name from before stays, also in an approval again. **API additions:** `auth_chad_device::rename`, `Hooks::commit_rename` (default: commit),
  `Client::rename_device` (Rust), `AuthClient.renameDevice` (JS). Spec 07, section Names.
- **Upgrade guide from 0.4.0 to 0.6.0** (`docs/recipes/start.md`, `docs/loco.md`, the setup skill): the upgrade
  migration, the server before the clients, the clients' move, then the end dates. The Loco example has an upgrade
  migration that calls `auth_chad::sea_orm::upgrade`.
- `auth-chad schema sqlite|postgres --from <version>` prints the SQL that upgrades an older schema.
- **Counts of what has no post-quantum protection yet:** `auth-chad suites sqlite|postgres` prints a query, and
  `auth-chad suites sqlite --db <file>` runs it on a SQLite file (read-only). The Loco task `auth_chad:suites` runs it
  on the application's database. They count `x25519` device envelopes, `x25519` device requests and recovery key
  verifiers of Ed25519 only, with no rows. **API additions:** `Sql::{classical, classical_steps}`,
  `auth_chad_core::sql::Count`, `auth_chad_sqlite::classical`, `auth_chad_sea_orm::classical`,
  `auth_chad_loco::tasks::{suites, suites_text}`.
- Docs: X25519MLKEM768 and 8 KB headers for Caddy and nginx (`load-balancer`); the Loco page compiles in the recipe
  tests; `scripts/wiki.py check` needs every page of `docs/decisions`, `docs/recipes` and `spec` in `SUMMARY.md`.
- **The doctor connects with Happy Eyeballs** (RFC 8305): the TLS check of `auth-chad doctor` alternates the IPv6 and
  IPv4 addresses of the API, starts a new attempt each 250 ms and uses the first complete TLS handshake. A failed
  handshake starts the next address. A host with a slow or broken IPv6 path now gets a result in less than a second;
  before, each address could take 10 seconds and the check said "could not check".
- `example-minimal`: `MINIMAL_PORT=<port>` sets the port (default 3000). `examples/minimal/e2e/run.mjs` uses a free
  port, so two runs at the same time do not share a server, and it stops at once when its server stops.
- CI makes `rust/adapters/axum/js/mldsa65.js` again with `npm run vendor` (bun 1.4.5) and fails when a byte differs.
- **HPKE conformance of the device envelope** (spec 12, decision 006): tests run the private `seal` and `open` of
  `auth-chad-e2ee` on official vectors: RFC 9180 A.2.1 (`x25519`), draft-ietf-hpke-pq-05 A.5 and the
  draft-connolly-cfrg-xwing-kem-11 KEM vectors (`xwing`). The vectors are in
  `rust/flows/e2ee/tests/vectors/official/hpke.json` with their sources. Spec 12 has an "HPKE profile" section, and
  decision 006 a "Draft tracking" note. Known-answer tests pin `info`, the suite-to-KEM choice of the public
  functions and the refusal of a non-contributory X-Wing `enc`. No change to the API or the wire format.

## 0.6.0 (2026-12-03)

- **Composite recovery key verifier in the bundled browser script** (decision 006, spec 06): `/auth/auth-chad.js`
  sends the composite verifier of ML-DSA-65 and Ed25519 on signup and on `PUT recovery/key`, signs a recovery with both
  keys, and has `upgradeRecoveryKey(text)`. The key text, the derivation and the wire format are the ones of the
  TypeScript client. ML-DSA-65 comes from `@noble/post-quantum` 0.7.1, vendored as `/auth/mldsa65.js` (about 47 KB,
  MIT) and loaded at the first recovery-key call; `npm run vendor` in `js/client` makes it again. The script makes no
  device envelopes. `example-minimal` refuses
  verifiers of Ed25519 only.
- **An approval again is no new device** (spec 07): `Hooks::commit_approve` documents that an approval again
  (`device::request_again`) reaches it with the ID of an approved device and the event `device_approve_again`. An
  application that sends a new-device notice does not send it then. authchad sends no device notice itself.
- **Doctor: post-quantum TLS** (decision 006): `auth-chad doctor` and `auth_chad:doctor` make a TLS handshake with
  the API, with a verified certificate, and check that it negotiates X25519MLKEM768. Another group gives a `warn` line
  with a fix (a TLS terminator that supports it). A failed handshake on every address of the host (DNS, connection,
  certificate, 10-second timeouts) gives a `warn` line that says the doctor could not check. A warning does not fail
  the run. **JSON:** each check has `level` (`ok`, `warn` or `fail`); a check's `ok` is false only for `fail`, and the
  top-level `ok` is false when a check fails. **API changes:** `auth_chad_doctor::Check::{advice, level}`,
  `auth_chad_doctor::passed`.
- **ML-DSA-44 device keys** (decision 006, spec 00 and 07): a CLI, app or machine can use ML-DSA-44 (FIPS 204) for its
  device key, its assertions and the `DPoP` proofs of its tokens. JWK `kty` `AKP` (draft-ietf-cose-dilithium),
  thumbprint over `alg`, `kty`, `pub`. Sessions, passkeys, connected apps, client keys and ID tokens refuse it.
  Ed25519 stays the default; `auth_chad_client::new_key(Algorithm::MlDsa44, draws)` makes one, and signatures are
  hedged. The `DPoP` proof limit is now 8,192 bytes: proxies in front of the server must pass an 8 KB header.
  **API changes:** `Algorithm::MlDsa44`; `Algorithm::cose` returns `Option<i64>`; `Jwk::key` refuses ML-DSA-44 and
  `Jwk::device_key` accepts it; `from_canonical` accepts it; `Jwk::public` (`pub`); `SigningKey::{mldsa44, sign_with}`,
  `jose::sign_with`, `session::Bind::key`, `Proof::device_only`; `SigningKey::{sign, sign_der}` return a `Result`;
  `provider::configured` refuses a key set without a usable key; the `ml-dsa` feature of `auth-chad-keys` is gone
  (always on). The TypeScript client shows the fingerprint of an ML-DSA-44 device, so a person approves it from the
  browser; its own keys stay WebCrypto P-256.

## 0.5.0 (2026-12-03)

- **Device envelopes with the hybrid KEM X-Wing** (spec 12, decision 006): a new user device seals its identity key
  with HPKE and X-Wing (ML-KEM-768 and X25519, KEM `0x647a`, non-contributory results refused), so that a copy stays
  closed to a future quantum computer. The device request and the envelope name their suite (`enc_suite`, `suite`):
  `xwing`, or `x25519` for devices from before, which still work. A device moves by asking to be approved again
  (`device_id`); the new envelope replaces the old one. `Policy::x25519_requests_until` and
  `x25519_envelopes_until` set end dates. Schema version 8 adds `device_requests.enc_suite` and `envelopes.suite` and
  marks existing rows `x25519`: run the migration. `hpke` 0.15.2 with the `mlkem` feature. **API changes:**
  `DeviceKey::{generate, from_bytes}`, `seal_to_device` and `open_on_device` take the suite and the `DeviceKey`;
  `DeviceEnvelope` has `suite` and a `Vec<u8>` `enc`; `device::Request::enc_key` is an `EncKey`; the TypeScript
  `devicePublicKey` makes an `xwing` key by default. Update the server before the clients: an older server refuses an
  `xwing` key, and an older approving client refuses to seal to one.
- **Composite recovery key verifier** (decision 006): ML-DSA-65 and Ed25519, both signatures over the same message
  (spec 06). Schema version 9 adds `recovery_keys.mldsa` and `mldsa_added`. A verifier of Ed25519 only still works
  until `Config::ed25519_verifier_until` (no end date by default) and becomes the composite when the person types the
  key in a recovery or on the new fresh-login routes `recovery/key/upgrade/{start,finish}`, which also work after the
  end date. A composite verifier is never replaced by one of Ed25519 only. `signup::finish`, `recovery::set_key`,
  `first_key` and `key_finish` take the new `recovery::Verifier` and `MlDsaProof`. The TypeScript client depends on
  `@noble/post-quantum`.
- **Post-quantum TLS**: `auth-chad doctor` and the SMTP sender of `auth-chad-mail` (feature `smtp`) use rustls with
  `aws-lc-rs` in place of `ring`. They offer the hybrid key exchange X25519MLKEM768 first, with X25519 as fallback, so
  that a recorded session stays secret against a future quantum computer.

## 0.4.0 (2026-11-29)

- **TypeScript client `@auth-chad/client`** (`js/client`, not on npm yet; install from a tarball, see
  `docs/wiki/js-client.md`). ES modules, no runtime dependencies, any framework. Signup (invite and open), login,
  logout, session, step-up, passkeys, recovery key and links, device approval with a fingerprint computed from the
  device's keys, email identity, invites, account deletion and export, and an authorized `fetch`. A page on the
  server's origin uses the cookie session; a page on another origin uses a DPoP session with a non-extractable ES256
  key, optionally kept in IndexedDB. Typed errors: `AuthError` with the server's codes and the client's own.
- **`@auth-chad/client/e2ee`**: signup, login, adding a passkey, a new recovery key, recovery with the key and
  approving a user device with the identity key, on WebAssembly compiled from `auth-chad-e2ee` by the new crate
  `auth-chad-wasm` (`rust/wasm`, `wasm-bindgen` 0.2.130, profile `wasm`). The default entry point does not load it.
  The identity secret stays in the module's memory as a handle that is zeroed when freed.
- **Sealing application data with the identity secret** (spec 12, "Application data"): `auth-chad-e2ee` has
  `DataContext`, `seal_data`, `open_data`, `DATA_VERSION` and `DATA_MAX`. Vectors in
  `rust/flows/e2ee/tests/vectors/app-data.json`.
- **Vectors for clients** in `rust/client/tests/vectors/client.json`: the recovery key's text, verifier and signature,
  and device fingerprints.
- Spec 04: a script on the server's own origin may use the cookie session; a script on another origin uses a key-bound
  session.
- `example-minimal`: `MINIMAL_JS=<dir>` serves the TypeScript client's example page, and `MINIMAL_E2EE=1` turns on
  end-to-end encryption. `examples/minimal/e2e/run.mjs js` runs that page with cookies, DPoP and e2ee.
- **Loco task `auth_chad:after_restore [dry_run:true]`.** It runs the SQL of `auth-chad after-restore` on the
  application's database connection, in one transaction: it deletes every session, token, code and API key after a
  restore from a backup. `dry_run:true` prints the rows that it would delete in each table. It does not need the master
  key. `auth-chad-sea-orm`: `after_restore(db, sql, dry_run)`. `auth-chad-core`: `Sql::after_restore_steps` and
  `sql::Ending`.
- **Loco 1.3.** `auth-chad-loco` needs `loco-rs` 1.3 (was 1.1); the API that the adapter uses did not change.
  `docs/loco.md` has a section on applications from `loco new`: they replace the JWT recipe of the generated Loco skill
  and do not enable Loco's JWT authentication.

## 0.3.0 (2026-11-28)

- **Sealing the identity key to a user device** (spec 12, "User devices"). A device request may carry an X25519 key
  (`enc_key`, with `with_e2ee()` only); the fingerprint then covers both device keys (`device::fingerprint_of`). The
  approval of a user device that sent one must carry the identity secret sealed to it with HPKE (RFC 9180, base mode,
  DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305; `info` binds the namespace, the user and the device ID),
  and stores it in the approval's commit in `envelopes` (key ID `device:<id>`, method `device`). A machine never gets
  one. The token answer of a user device has `user` and, with e2ee, `envelope`. Revoking a device deletes its envelope
  (`device::revoke`, `device::sealed`), and so does ending a member in a tenant (`session::end_in_tenant`); undoing a
  recovery and replacing the identity key delete it as other envelopes.
  `auth-chad-e2ee`: `DeviceEnvelope`, `DeviceContext`, `attach_device`, `device_envelope`, and with its new `hpke`
  feature `DeviceKey`, `seal_to_device`, `open_on_device`. Vectors in `rust/flows/e2ee/tests/vectors/`.
  `auth-chad-client` (feature `e2ee`): `request_device_sealed`, `approve_user_device`, `device_secret`; without the
  feature: `waiting_device` (with a fingerprint computed from the keys) and `approve_device`.
- **Schema version 7:** `device_requests.enc_key` (nullable). The migration step adds the column from versions 4 and 6.
- **`e2ee` is a feature of `auth-chad-axum` and `auth-chad-client`.** `Auth::with_e2ee()` needs it, and the facade's
  `axum` feature no longer pulls end-to-end encryption: enable `e2ee` too. Without it, a request that carries an
  envelope or an encryption key is refused with `invalid_request`, and the client's identity key flows return
  `Error::Unsupported`. HPKE is compiled only with the client's `e2ee` feature.
- **Passkey change notices** (spec 03): adding or removing a passkey queues `Mail::Passkey` (outbox kind
  `passkey_changed`, no link) in the same commit, to the address of the new hook `Hooks::notice_address` (by default
  the identifier with email identity; `None` sends none). `passkey::add_finish` and `passkey::remove` take the address (`Option<&str>`).
  `auth_chad_core::outbox::queue` is the old `recovery::queue`, which stays as a re-export. Applications that match
  `Mail` handle the new variant.
- **A signature counter that went backwards writes an event** (`passkey_counter`, with the credential ID) in addition to
  the refusal. It commits alone with the ceremony's single-use mark, so a replay of a used ceremony writes nothing.
  `passkey::login_finish` and `step_up_finish` take a `Store` instead of a `Reader`.
- `recovery::link_finish` checks that the recovery's user is the ceremony's user (`ceremony_invalid` otherwise).
- Spec 00 lists the three derived server keys (`/ceremony`, `/dpop-nonce`, `/link`) and drops the cookie key, which
  never existed. Spec 03 states that removing a passkey keeps the session that removes it.
- `auth-chad new <dir> [--postgres]` writes a minimal axum application: `Cargo.toml` on the current tag, `src/main.rs`
  with a `migrate` step and the master key from `AUTH_CHAD_MASTER`, a page with signup and login, a `.gitignore` and a
  README. It refuses a directory that is not empty and never replaces a file.
- The skill `skills/auth-chad-setup` walks a coding agent through adding authchad to a new or existing axum or Loco
  application.
- The Loco adapter registers operator tasks with `tasks::register`: `auth_chad:invite`, `auth_chad:users`,
  `auth_chad:disable`, `auth_chad:enable` and `auth_chad:doctor`, next to `auth_work`. `Settings::signup_page`
  (default `/signup`) is the page of invite links.
- The checks of `auth-chad doctor` are in the crate `auth-chad-doctor`, which the CLI and the Loco adapter use.
- The Loco example (`rust/loco/example`) shows and tests email identity, account deletion and account export: the code
  mail goes through Loco's mailer, `commit_identifier` writes `users.email`, `commit_delete` deletes the user's rows in
  the same transaction, and `export_data` adds the user's notes. Its `verified_address` compares the lookup key of the
  address.

## 0.2.0 (2026-11-28)

- **Changed default for every application:** `Policy::recovery_key_required` is on by default (it combines with `or`).
  `signup::finish` takes the verifier of a recovery key and refuses a signup without one (`recovery_key_required`), so
  `signup/finish` must carry it: `recovery_verifier`, or in `e2ee` the recovery envelope and verifier. The answer of
  `signup/start` has `recovery_key` and `namespace`; the browser script's `signup()` and the Rust client make the key
  and return it to show once. Turn the policy off only with another way back into an account. With the policy off, an
  `e2ee` signup may leave out the recovery envelope.
- Rate limits count an IPv6 client by its /64 prefix (`shared::ip_bucket`), and `shared::address_bucket` folds a `+tag`
  for limits that count an email address. `Auth::with_client_ip_header` takes the client address from one header of the
  proxy; behind proxies or with that header, an unauthenticated request without an address is refused with
  `client_ip_missing` instead of sharing one limit.
- `auth-chad-mail` (feature `mail`): messages from templates with a plain-text and an HTML part, filled by an escaping
  placeholder function, with a neutral `Layout` and `Brand` that an application replaces with its own. Feature `smtp`:
  an SMTP `Transport` with implicit TLS or STARTTLS only, a send timeout below the outbox lease (`Bounded`), and the
  login from `username_file` and `password_file`. `auth_chad_core::email` checks email addresses (ASCII only) and gives
  their lookup key.
- `recovery::deliver` takes a clock and reads it for each entry, so a slow send no longer gives the next entry an
  expired lease that another sender can take.
- Email identity (`auth-chad-email`, `Auth::with_email_identity`): a person changes the identifier to a new address
  with an emailed six-digit code: single use, 10 minutes, a wrong code uses the state up, the code bound to the account,
  the address and a challenge by a MAC. Daily caps per account and per address, a block after five wrong codes per
  address and client, ASCII-only addresses. Routes `me/identifier/start` and `me/identifier`, the hook
  `commit_identifier`, the codes `wrong_code` and `too_many_codes`, and the mails `Mail::Code` and `Mail::Known`.
  `shared::mark` and `shared::counted` count events in a rolling window. Both steps need a fresh login (`Fresh`,
  `FreshLogin`), the old address gets `Mail::Changed`, and with email identity a signup takes an identifier only from an
  invite that names it.
- Open signup with an emailed code (`Auth::with_open_signup`, `OpenSignup`): a proved address gets a 30-minute invite
  for itself, then the usual invite signup with a passkey. An address with an account gets the same answer, the same
  limit marks and a mail that says so. Blocked and allowed domains, limits per client, per server and per domain.
  Routes `signup/code/start` and `signup/code`, the hook `open_invite_data`, the code `domain_refused`. The default
  `per_domain_per_hour` is 100; the spec states how a few clients can use up the limits of others.
- Account deletion and export (`auth-chad-account`): `account::delete` removes the library's rows of an account in one
  commit after a fresh passkey and the typed identifier (envelopes and the recovery key only where they exist);
  `account::export` gives its data without keys. `Auth::with_account_deletion` turns on `me/delete`, with the hook
  `commit_delete` for the application's writes or refusal; `Auth::with_account_export` (off by default, first-party and
  in person) turns on `me/export`, with the application's part from `export_data`. A deletion sends the user's own
  place to `removing`. The code `unconfirmed`.
- Disabling an account (`account::set_access`, `account::leftovers`): a disable also revokes the user devices (and
  the machines the user approved, if asked) and deletes the user's invites in one commit; a dry run is the decision
  without its commit; a second pass after the commit revokes a device approved in between.

## 0.1.0 (2026-11-28)

The first tagged release. No external security review has happened yet; values marked † in the spec need one.

- Passkey signup and login, sessions bound to a key (DPoP) or a secure cookie, and fresh-login checks for risky actions.
- Invite-only signup; an invite can name the identifier that the new account gets.
- Device login (RFC 8628) for CLIs, apps and machines, approved in the browser. The client slows down on a rate limit
  while it waits.
- Account recovery with a recovery key, by tenant owners, or by email (email and owners are refused with end-to-end
  encryption), with a hold that lets the owner undo a recovery.
- End-to-end encryption support: envelopes of an identity secret for each passkey (PRF) and the recovery key.
- An OAuth provider for connected apps (pushed authorization requests, consent, short scoped tokens), and outside
  identities as extra proof of identity.
- API keys (off by default), tenants and memberships, places.
- An outbox with leases and retries; applications can queue their own mail.
- Storage on SQLite and PostgreSQL, with an axum adapter, a Sea-ORM adapter and a Loco adapter.
