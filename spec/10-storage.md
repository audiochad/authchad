# 10 Storage

## Schema

`schema/` has the reference schema for SQLite and PostgreSQL. An implementation in any language that uses these tables
can run on the same data. Column meanings are part of this specification. Indexes are not.

Secrets in rows are hashes, public keys, verifiers or ciphertexts. No row alone lets its reader act as a user, except an
unsent mail in the outbox.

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

The version number is in `<prefix>meta`. Migrations are append-only and apply in one transaction where the database
allows it. A server refuses a version that it does not know. Opening never migrates: the migration step does, from
version 4 on.

| Version | Adds |
|---|---|
| 5 | `tenants`, `memberships`, `places` |

## Retention

Expired tokens, challenges and invites are removed in small batches. Audit events and client addresses have separate
retention times that the application sets.
