# authchad wiki index

For coding agents and search. One line for each page: what it answers, and its key terms. Read the page you need, not
all of them. Exact rules are in `spec/`; task code is in `docs/recipes/`.

- [index.md](index.md): what authchad is, what it is for and not for, where to start. Terms: passkey, device key, authentication, authorization, status.
- [concepts.md](concepts.md): the mental model in seven ideas, and the glossary. Terms: flow, decision, write, commit, Authenticated, tenant, realm, policy, DPoP, ceremony, envelope, hold, X-Wing, ML-DSA, suite, composite verifier, approval without a passkey, action digest, granted scopes, email link, session method, provider sign-in, confirm by press.
- [passkeys.md](passkeys.md): how passkeys work, for everyone, then the WebAuthn ceremonies in authchad. Terms: key pair, challenge, user verification, RP ID, synced passkey, cross-device login, security key, signature counter, backup eligible, device_bound_passkeys, PRF.
- [keys.md](keys.md): every key and secret, who makes and holds it, what the server stores, what a leak gives, which key is used when. Terms: session key, DPoP proof, device key, master key, ceremony key, nonce key, link key, recovery key, verifier, composite verifier, identity secret, envelope, suite, X-Wing, ML-DSA, API key.
- [map.md](map.md): repository and crate layout, dependency rules, where to change things, code rules, tests. Terms: formats, flows, adapters, crate, feature, no_std.
- [data.md](data.md): every table, the request types, rows and versions, writes and their conditions. Terms: row, version, Stored, Write, Decision, Ctx, hash at rest, prefix.
- [flows.md](flows.md): the request check, decide-then-commit, signup, login, sign-in by email link, sign-in with another provider, device login, recovery, connected apps with and without a browser, API keys, approval without a passkey, outbox and worker. Terms: ceremony, fresh login, action digest, granted scopes, device code, grant, lease.
- [interfaces.md](interfaces.md): traits and extractors: Hooks, Refusal, By, Store, Reader, Clock, Draws, Placement, Mailer, Columns, Http, Passkeys, Service, Row, Field, Worker; FirstParty, InPerson, FreshLogin, Confirmed, Action, ConnectedApp, ApiKey, Member, Here, At, Caller.
- [scaling.md](scaling.md): from one process to many, and from one database to many; network assumptions; the worker; unsupported patterns. Terms: step, users' database, directory, place, with_proxies.
- [js-client.md](js-client.md): the TypeScript client for browsers: install, cookie or DPoP sessions, every flow, errors, the e2ee entry point on WebAssembly. Terms: AuthClient, binding, AuthError, Identity, sealed data, wasm.
- [recipes.md](recipes.md): the task index, with the feature each task needs.
- [../../skills/auth-chad-setup/SKILL.md](../../skills/auth-chad-setup/SKILL.md): the skill that adds authchad to a new or existing application, step by step, with `auth-chad new` and the Loco tasks. Terms: dependency, master key, migration, router, extractor, doctor.
- [../decisions/README.md](../decisions/README.md): decisions and their reasons.
- [../../spec/README.md](../../spec/README.md): the normative spec, by topic.
- [../../THREATS.md](../../THREATS.md): what the design protects against, and what it does not.

Build the site: `scripts/wiki.py build` (output in `rust/target/wiki`). Check it: `scripts/wiki.py check`.
From the CLI: `auth-chad docs`, `auth-chad docs <page>`, `auth-chad docs --open`.
