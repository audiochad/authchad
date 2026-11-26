# auth-chad

Passkey login, sessions, devices and recovery that an application runs itself, in its own database, without passwords
and without a login company in the middle. Strict about security, open about everything else.

**Status: before a first release.** The Rust crates work and are tested. There was no external security review yet.

**Start here: [the wiki](docs/wiki/index.md).** What it is for and not for, the concepts, the crates, the data, the
flows and the interfaces, each with a plain summary first and code after it.

| You want | Go to |
|---|---|
| To understand it | [Concepts](docs/wiki/concepts.md) |
| To add it to an application | [Recipes](docs/wiki/recipes.md) |
| The exact rules | [spec/](spec/README.md) |
| To judge the security | [THREATS.md](THREATS.md) |
| The reasons for a decision | [docs/decisions/](docs/decisions/README.md) |
| To work on this repository (agents too) | [AGENTS.md](AGENTS.md) |
| To use it from a coding agent | [skills/auth-chad](skills/auth-chad/SKILL.md) |

```sh
cd rust && cargo run -p example-minimal   # a whole application with passkeys, on http://localhost:3000
scripts/wiki.py build --open              # the wiki in your browser
```

MIT license.
