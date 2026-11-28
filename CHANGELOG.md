# Changelog

authchad follows [semantic versioning](https://semver.org) for the Rust crates, with the usual rule before 1.0: a minor
version (0.x) may change the API. The spec has its own draft number and profile (see `spec/README.md`). Each release is
a git tag `vX.Y.Z`. Depend on a tag:

```toml
auth-chad = { git = "https://github.com/audiochad/auth-chad", tag = "v0.2.0", features = ["axum", "sqlite"] }
```

## Unreleased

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
