# authchad

A specification of authentication patterns (passkey login, sessions, device login, connected apps and account
recovery), with guidance on when and how to use each one. The authentication code runs inside your application and
stores its data in your database. The Rust crates in `rust/` are the first implementation; other languages will follow
the same spec.

**Status: before a first release.** The Rust crates work and are tested. No external security review has happened yet.

**Start here: [the wiki](docs/wiki/index.md).** It covers what authchad is for and not for, the concepts, the
crates, the data, the flows and the interfaces, with code on each page.

| You want | Go to |
|---|---|
| To understand it | [Concepts](docs/wiki/concepts.md) |
| To add it to an application | [Recipes](docs/wiki/recipes.md) |
| To call it from a browser page in TypeScript | [JavaScript client](docs/wiki/js-client.md) |
| The exact rules | [spec/](spec/README.md) |
| To judge the security | [THREATS.md](THREATS.md) |
| The reasons for a decision | [docs/decisions/](docs/decisions/README.md) |
| To work on this repository (agents too) | [AGENTS.md](AGENTS.md) |
| To use it from a coding agent | [skills/auth-chad](skills/auth-chad/SKILL.md); to set it up, [skills/auth-chad-setup](skills/auth-chad-setup/SKILL.md) |

```sh
cd rust && cargo run -p example-minimal   # a whole application with passkeys, on http://localhost:3000
scripts/wiki.py build --open              # the wiki in your browser
```

MIT license.
