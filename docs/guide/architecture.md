# Architecture

This section is for developers who want to understand how authchad's Rust reference implementation works under the hood, review its security properties, or port the design to another language.

If you just want to add auth to an app, you can skip straight to [Build an app](recipes.md) and come back here when you want to see how the pieces are wired.

## How the codebase is layered

authchad separates pure business rules from I/O. Flows don't talk to a database, read the system clock, or call an RNG directly. They take inputs, read through a `Reader` trait, and return a `Decision` containing the output and a list of conditional writes. Your storage adapter commits those writes in one transaction.

```mermaid
flowchart LR
    H["HTTP / App layer<br/>(Axum, Loco, custom)"] --> F["Pure flows<br/>(passkey, session, recovery...)"]
    F --> D["Decision<br/>(output + conditional writes)"]
    D --> S["Store<br/>(SQLite, PostgreSQL, SeaORM, Memory)"]
```

Because flows are pure, every security check can be tested deterministically with an in-memory store and a fake clock, and the same rules work across SQLite, PostgreSQL and SeaORM.

## What's in this section

- **[Flows and decisions](concepts.md):** The seven core ideas behind the Rust design, including `Decision`, conditional writes and `Authenticated` proofs.
- **[Request flows](flows.md):** Sequence diagrams and walkthroughs for every request check, login, device flow, recovery and outbox job.
- **[Keys and secrets](keys.md):** A complete table of every key and secret in the system, who holds it, what the server stores, and what a leak exposes.
- **[Tables and writes](data.md):** The database schema, row versioning, and how conditional writes prevent race conditions.
- **[Rust interfaces](interfaces.md):** The traits, hooks and Axum extractors you plug into when integrating authchad.
- **[Repository map](map.md):** Where each crate, schema and test suite lives in the repo.
- **[Threat model](../../THREATS.md):** What attackers authchad defends against, what it assumes about your server, and where the boundaries are.

:::info[Want the formal contract?]
The [Specification](../../spec/README.md) defines the exact MUST/MUST NOT rules for every flow and table. The [Design decisions](../decisions/README.md) record why each rule was chosen and what alternatives were rejected.
:::
