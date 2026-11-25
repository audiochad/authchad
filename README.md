# auth-chad

Authentication parts that an application can combine and run itself, without a third-party provider. Strict about
security, open about everything else.

**Status: before a first release.** The Rust crates work and are tested. There was no external security review yet, and
the specification has values that need one (†).

```sh
cargo run -p example-minimal   # in rust/: a whole application with passkeys, on http://localhost:3000
```

For coding agents: [AGENTS.md](AGENTS.md) to work on this repository, [skills/auth-chad](skills/auth-chad/SKILL.md) to use it
in an application.

| Document | Content |
|---|---|
| [THESIS.md](THESIS.md) | What we believe, what we refuse |
| [THREATS.md](THREATS.md) | What the design protects against, and what it does not |
| [LAYOUT.md](LAYOUT.md) | Repository, crates, dependency rules, budgets, order of work |
| [spec/](spec/README.md) | The normative specification |
| [docs/recipes/](docs/recipes/README.md) | How to add one thing |
| [docs/loco.md](docs/loco.md) | With Loco and SeaORM: wiring, examples, gaps |
| [docs/wiki/](docs/wiki/architectures.html) | Pages to open in a browser. Now: the four architectures and what to use when (1 and 2 work, 3 and 4 are a design) |
| [docs/extraction.md](docs/extraction.md) | How the first consumer moves its code here |

The specification and its test traces are the product. Each language is an implementation of them. Rust is the first.

MIT license.
