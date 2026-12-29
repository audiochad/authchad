# 10 Storage

## Schema

`schema/` has the reference schema for SQLite and PostgreSQL: the core (`sqlite.sql`, `postgres.sql`) and each feature
(`sqlite.tenants.sql`, …). An implementation in any language that uses these tables
can run on the same data. Column meanings are part of this specification. Indexes are not.

Secrets in rows are hashes, public keys, verifiers or ciphertexts. No row alone lets its reader act as a user, except an
unsent mail in the outbox.

## Outbox

The outbox holds work for after a commit: one entry has a kind, a recipient, data and a count of attempts. The library
queues its own kinds (`recovery_link`, `recovery_notice`). An application can queue entries of its own kinds in the
commit of its change; the sender gives them to the application unchanged. An entry is sent at least once: a sender
holds a lease of one minute on it, a failed entry waits a minute, and after five attempts it is removed. A sent entry
is removed, so its data can be a secret. A sender SHOULD end a send before the lease ends (the SMTP sender of the
library stops after 40 seconds); a send that takes longer can happen twice. Mail to a mail server uses TLS: implicit
TLS or STARTTLS that must succeed, never plaintext.

## Table prefix

Auth tables live in the application's database. Their prefix is configurable.

- Default `auth_`. Pattern `^([a-z][a-z0-9_]{0,14}_)?$`: empty, or at most 16 characters that end with `_`. A start with
  `sqlite_` or `pg_` is refused. A prefix goes into SQL text, so an implementation MUST check the pattern before it
  builds any SQL.
- The prefix applies to tables, indexes, constraints, sequences and triggers. Base names have at most 40 characters, so
  that a full name fits the 63 bytes of PostgreSQL.
- On PostgreSQL the schema (namespace) is configurable too, with the same pattern without the last `_`. SQL names it
  explicitly and does not use `search_path`.
- Two installations with different prefixes can share a database. They share nothing else: the prefix is not part of
  any key derivation, token or trace.
- Migrations run as an explicit step. Opening a store MUST NOT create tables. With a wrong prefix, opening fails with
  `schema_missing`. Otherwise a typing error would start an empty user database, with open bootstrap.
- `rename` changes the prefix of an installation in one transaction, while no server runs.

Application tables can refer to `<prefix>users`.

## Transactions

`commit(writes, app_writes)` ([02](02-flows.md)) runs both in one transaction, at an isolation level where the
preconditions hold until commit: SQLite with an immediate transaction; PostgreSQL with row locks for `require`,
`replace`, `delete` and `consume`, and unique keys for `insert`. Row locks are taken in key order.

`app_writes` can read and write application tables. If it fails, nothing is stored.

## Migrations

The version number of the core is in `<prefix>meta`. Migrations are append-only and apply in one transaction where the
database allows it. A server refuses a version that it does not know. Opening never migrates: the migration step does,
from version 4 on.

| Version | Adds |
|---|---|
| 6 | `limits`, `leases`, `features` |
| 7 | The nullable column `device_requests.enc_key` ([12](12-e2ee.md#user-devices)) |
| 8 | The nullable columns `device_requests.enc_suite` and `envelopes.suite`; existing device keys and device envelopes are marked `x25519` ([12](12-e2ee.md#user-devices)) |
| 9 | The nullable columns `recovery_keys.mldsa` and `recovery_keys.mldsa_added` ([06](06-recovery.md#verifier)) |
| 10 | The required column `sessions.method` ([19](19-email-links.md#the-session)); existing sessions get `passkey`. In an upgraded database this stays the default of the column, so that a server of version 9 that still runs can insert rows. The nullable column `identities.revoked`: the time of the last revocation by the provider ([20](20-provider-sign-in.md#events-of-the-provider)). The index of tokens by `session` and `expires` replaces the two indexes of these columns, and the tokens whose session is gone are deleted once ([retention](#retention)). A registered client lives as long as the last refresh token of its grants, and 30 days more ([08](08-provider.md#connected-apps)) |
| 11 | The nullable column `api_keys.replaced`: the time when a rotation replaced this secret ([13](13-api-keys.md#rotation)). The index on `api_keys.id` is no longer unique: each secret of a key is a row with its ID. A server of version 10 that still runs can read and insert rows, and it accepts an older secret until its end |

Version 5 existed only before a release, and has no migration.

## Features

Some tables exist only when the application uses them. The migration step adds the tables of the features that it is
given, and records each in `<prefix>features` with its level. It never removes a feature. It also brings each feature that
the database has to its newest level, whether or not it is given.

| Feature | Tables | Needed for |
|---|---|---|
| `tenants` | `tenants`, `memberships` | Tenants ([14](14-tenants.md)) |
| `places` | `places` | A separate directory ([15](15-places.md)) |
| `passwords` | `passwords` | Sign-in with a password ([22](22-passwords.md#storage)) |
| `totp` | `totp` | A TOTP code after a password ([23](23-totp.md#storage)) |
| `tenant_keys` | `tenant_api_keys` | API keys of a tenant ([13](13-api-keys.md#keys-of-a-tenant)). Needs `tenants` too. Level 2 adds the column `replaced` and makes the index on `id` not unique, as version 11 does for `api_keys` |
| `owner_keys` | `owner_api_keys` | API keys of an owner ([13](13-api-keys.md#keys-of-an-owner)) |

A server that is configured for a feature MUST refuse to start when the database does not have its tables, or has them at
an older level. Columns
named `tenant` in core tables exist in every database: without tenants they hold the root tenant.

## Shared state

Any number of server processes can use one store. State that a check needs is in the store, never in the memory of one
process, except the [rate limit of API keys](13-api-keys.md#rate-limit), which only bounds the load of a caller that is known:

- **Single-use marks** (`used`): the hash of each `DPoP` proof's key and `jti`, and of each client or device assertion's
  subject and `jti`, until the proof or assertion expires. A second use is refused. A ceremony's challenge is a mark too.
- **Call limits** (`limits`): one row for each counted call, under the hash of its key (a client address, or a user)
  and the minute. A refused call writes nothing, so a key has at most its limit of rows. Calls at the same moment can
  pass the limit by their number. The key is hashed, so the table holds no address.
- **Leases** (`leases`): a piece of background work runs in one process at a time. A lease has an end, so a process that
  stops does not hold it for ever. Work that takes longer than its lease can run twice.

The client address that limits count is the address of the connection. Behind `n` proxies it is the `n`-th entry from the
end of `X-Forwarded-For`, without a port: each proxy adds one, so a client cannot choose it. An application MAY name one
header that its proxy sets to the client address instead; the header MUST have exactly one value, and a list is never
trusted. The server must be reachable only through these proxies. An entry that is not an address gives no address.
Behind proxies or with a header, an unauthenticated request without an address is refused with `client_ip_missing`:
otherwise every such request would count against one shared key.

A limit counts an IPv4 address as it is and an IPv6 address by its /64 prefix, because one host often has a whole /64.
A limit that counts an email address counts it without a `+tag` in the local part (`jane+1@example.com` counts as
`jane@example.com`). This folding is for limits only: an identifier keeps the address as written.

## Retention

Expired rows (tokens, challenges, invites, single-use marks, limits and leases) are removed in small batches, by
background work that runs every few seconds. Audit events and client addresses have separate
retention times that the application sets. This background work reads the core tables only, because a database can lack the
tables of a feature. An expired secret of a tenant's or an owner's API key is refused, and deleted when that tenant or owner
gets its next key.

An expired access token of a session stays until the session expires or ends, because it can still renew the session
([04](04-sessions.md#key-bound-sessions)). A session that expires is removed with all its tokens. A flow that ends a session
deletes its tokens in the same commit. A token whose session is gone in another way (an orphan) is removed when it has expired
and a batch reaches it: each batch reads the first tokens by session and the tokens from a random session ID on.

With nothing to delete, a batch MUST read a number of rows that does not grow with the number of sessions and tokens. An
index of tokens by session, then expiry, lets the tokens without a session be found apart from the others.

## Ranges of time

A store can read the rows of a table with a time after one moment and up to another, in the order of that time. Its use is the
[list of keys that end soon](13-api-keys.md#list). Such a read has no limit of rows, and the column has an index.

## After a restore

A database that is restored from a copy has sessions, tokens and keys that were ended after the copy. An implementation MUST
offer a step that ends all sessions, tokens, codes and API keys of a restored database. The API keys of owners are the one
choice in it: the operator can keep them.

- Keep them only for a copy of a moment ago, such as a replica. A key that was revoked after the copy works again, and so does
  a secret that a rotation replaced: do the revocations and rotations of that time again.
- The default ends them. The step says in its answer what it kept.
