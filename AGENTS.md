# Contributor guide

Read [docs/wiki/INDEX.md](docs/wiki/INDEX.md) first, then the wiki page and the part of `spec/` that you change. The
spec is the contract: change it in the same commit as the behavior.

Product name: authchad (no dash); the CLI binary is `auth-chad`.

## The wiki

- A change to a concept, a table, a flow, an interface (trait, hook, extractor) or a crate updates the wiki page in
  the same pull request: `concepts`, `data`, `flows`, `interfaces` or `map`.
- Pages start with a header (summary, key terms, related), then a lead paragraph of at most five sentences that states
  what the page covers, then a picture where one helps. Sections have descriptive headings.
- Write plain technical English: short, direct sentences, precise terms, one term for one meaning. Avoid analogies,
  filler and contrast formulas ("not A but B", "A, not B"). New terms go in the glossary in `concepts.md`.
- Rust code on wiki and recipe pages compiles (`rust/recipes`). Pictures are Mermaid blocks.
- The site follows the design rules of `the design files of audiochad` (`DESIGN.md`): `docs/wiki/theme/tokens.css` and the fonts
  are copies (see `theme/SOURCE.txt`). Change design, then copy again; `wiki.css` maps the tokens onto mdBook.
- `scripts/wiki.py check` must pass: every crate in `map.md`, every public trait in `interfaces.md`, every page of
  `docs/wiki`, `docs/decisions`, `docs/recipes` and `spec` in `SUMMARY.md`, every link valid.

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

## Checks

```sh
scripts/test.sh     # every test: Rust, doctests, PostgreSQL in a throwaway container, Loco, TypeScript, browser
cd rust
cargo fmt --all && cargo clippy --workspace --all-targets --all-features -- -D warnings
cd loco && cargo fmt --all && cargo clippy --workspace --all-targets -- -D warnings
```

One crate: `cargo nextest run -p <crate> --all-features` in `rust`. The PostgreSQL tests check nothing without
`AUTH_CHAD_TEST_PG`. A new file in a `tests/all` directory needs its `mod` line in `tests/all/main.rs`.

## Docs gate

`scripts/docs_gate.py` lists the docs that a change usually needs and checks that they changed. Its rules are a table
at the top of the script: for example a flow expects `spec/`, a table `docs/wiki/data.md`, a new crate `map.md`. The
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

Add a line to `CHANGELOG.md` for each change that a user of the crates or the spec notices. A release bumps the workspace version, moves the lines under a new heading with the date, and tags `vX.Y.Z` on main.

Publish the release on GitHub: `.github/workflows/docs.yml` then publishes the wiki to https://docs.authchad.com
(`scripts/wiki.py site`: the newest release at `/`, the newest release of each minor version at `/vX.Y.Z/`, with the
theme of main). After each release, check that the run passed and that the version menu shows the new version. To
publish again by hand: `gh workflow run docs.yml`.
