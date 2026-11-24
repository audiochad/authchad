# auth-chad

Authentication parts that an application can combine and run itself, without a third-party provider. Strict about
security, open about everything else.

**Status: design.** There is no code yet. The documents are drafts for review.

| Document | Content |
|---|---|
| [THESIS.md](THESIS.md) | What we believe, what we refuse |
| [THREATS.md](THREATS.md) | What the design protects against, and what it does not |
| [LAYOUT.md](LAYOUT.md) | Repository, crates, dependency rules, budgets, order of work |
| [spec/](spec/README.md) | The normative specification |
| [docs/extraction.md](docs/extraction.md) | How the first consumer moves its code here |

The specification and its test traces are the product. Each language is an implementation of them. Rust is the first.

MIT license.
