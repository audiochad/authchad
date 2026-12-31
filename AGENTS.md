# Contributor guide

If the folder `.private` exists, read `.private/README.md` before you start.

Read [docs/guide/index.md](docs/guide/index.md) first, then the guide page and the part of `spec/` that you change. The
spec is the contract: change it in the same commit as the behavior.

Product name: authchad (no dash); the CLI binary is `auth-chad`.

## Documentation

Edit the Markdown in docs/guide, docs/recipes, docs/decisions, docs/loco.md, THREATS.md and spec/.
Starlight reads those sources during the build. The generated collection in docs/src/content/docs is disposable.
Use one page title, descriptive headings, plain English and relative Markdown links. Explain new terms in
[the glossary](docs/guide/glossary.md). Keep Rust examples covered by rust/recipes. Use Mermaid for diagrams.
In teaching sections, define the concept in plain language, then give a short example. Include code or a diagram
when it helps. Close by explaining what the example shows and how it affects the reader’s next decision.
Update the relevant guide when a concept, table, flow, interface or crate changes.

Use `cd docs && bun run dev` for live CSS/component iteration (includes a sample release selector; rerun `bun prepare.ts` after Markdown edits).
Run `cd docs && bun install --frozen-lockfile && bun run build` and `bun run preview` to test the full static site, search, links, and `.md` outputs.
Register new guides and recipes in docs/navigation.mjs. The build checks links and coverage.
The tokens and fonts in docs/src/brand are copies (docs/src/brand/SOURCE.txt): do not edit them.

## Where things are

| Task | Place |
|---|---|
| A table or column | `rust/formats/core/src/rows.rs`, then `AUTH_CHAD_BLESS=1 cargo test -p auth-chad-sqlite -p auth-chad-postgres` |
| A limit or a policy | `rust/formats/core/src/{config,policy}.rs` |
| A login, session or OAuth rule | `rust/flows/*` |
| An HTTP route or extractor | `rust/adapters/axum/src` |
| A refusal code | `rust/formats/core/src/error.rs` and `adapters/axum/src/error.rs` |

## Rules

- A flow decides and returns writes. It reads through `Reader`, takes time from `Ctx` and random bytes from `Draws`.
- Every read that a security decision depends on has a write with its version in the same commit (`require`, `replace`,
  `touch`), or cannot become harmful.
- `require` guards one row. It does not guard a list: an insert at the same moment changes no row that the list has. So
  a flow that adds a credential of a user reads the user with `owner::adding` and commits `touch`, and a flow that reads
  a list of credentials and decides changes or touches the user.
- Refusals that could show if an account exists have one code.
- No logging, no `unsafe`, no `unwrap` outside tests, no comments that repeat the code.
- Static dispatch. Borrow before own.
- A new dependency needs a reason in the pull request. Never write cryptography.
- The files of this repository are public, also when you work in a private copy. Never name an application, a client, a
  person or a server that uses authchad, or link to a private repository: not in a file, a commit message, a branch name, a
  pull request or an issue. Write "an application" and `example.com`. `scripts/check_public.py` finds personal folders and
  links to agent sessions.

## Checks

```sh
scripts/test.sh     # every test: Rust, doctests, PostgreSQL in a throwaway container, Loco, TypeScript, Python, browser
cd rust
cargo fmt --all && cargo clippy --workspace --all-targets --all-features -- -D warnings
cd loco && cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings
```

One crate: `cargo nextest run -p <crate> --all-features` in `rust`. The PostgreSQL tests check nothing without
`AUTH_CHAD_TEST_PG`. A new file in a `tests/all` directory needs its `mod` line in `tests/all/main.rs`.

## Docs gate

`scripts/docs_gate.py` lists the docs that a change usually needs and checks that they changed. Its rules are a table
at the top of the script: for example a flow expects `spec/`, a table `docs/guide/data.md`, a new crate `map.md`. The
workflow `docs-gate` runs it on each pull request, and again when you edit the body.

```sh
python3 scripts/docs_gate.py                 # the commits of this branch against origin/main
python3 scripts/docs_gate.py BASE HEAD       # another range
```

If an expected doc stays right, give the reason in a commit message or the pull request body, one line each:

```text
Docs-skip: spec/10-storage.md: the SQL text changes, the storage rules do not
Docs-skip: flow-rules: a refactor with the same behavior
Docs-skip: all: tests only
```

The key is a doc from the output, a rule name or `all`. A rule that is wrong often is a bug: change the table.

## Releases

Add a line to `CHANGELOG.md` for each change that a user of the crates or the spec notices. A release bumps the workspace version, moves the lines under a new heading with the date, and tags `vX.Y.Z` on main. The workflow `release` builds the TypeScript
client from the tag and makes the GitHub release. Never upload a file from your own computer.

The docs workflow publishes main to https://authchad.com on each push to main that changes the docs, and one
snapshot per minor release at https://authchad.com/<tag>/. Run it manually with `gh workflow run docs.yml` to republish.
