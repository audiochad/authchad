# authchad

authchad is a set of design principles, composable primitives, recipes, and a Rust reference implementation for building secure authentication directly into your own app.

Own your accounts, sessions and security rules in your own database without vendor lock-in. The Rust crates (`auth-chad`) plug into Axum, Loco, SQLite, PostgreSQL and SeaORM today, with more languages coming soon.

Every page on the docs site is agent-friendly: append `.md` to any URL to fetch Markdown, or use `/llms.txt`.

> The Rust crates have extensive automated tests, but an external security review is still pending. See [THREATS.md](THREATS.md).

[Start with the overview](docs/guide/index.md) or [try the local example](docs/guide/quickstart.md).

| What you want | Where to go |
|---|---|
| Understand the design | [Core principles](docs/guide/principles.md) and [Primitives](docs/guide/primitives.md) |
| Add it to a Rust app | [Build an app](docs/guide/recipes.md) |
| Call it from a browser in TypeScript | [Browser client](docs/guide/js-client.md) |
| Call it from a machine in Python | [Python client](docs/recipes/devices.md#a-machine-in-python) |
| Read the formal contract | [Specification](spec/README.md) |
| Review the security model | [THREATS.md](THREATS.md) |
| See why decisions were made | [Design decisions](docs/decisions/README.md) |
| Contribute (humans and agents) | [AGENTS.md](AGENTS.md) |
| Use with a coding agent | [skills/auth-chad](skills/auth-chad/SKILL.md) and [skills/auth-chad-setup](skills/auth-chad-setup/SKILL.md) |

```sh
(cd rust && cargo run -p example-minimal)   # local passkey app on http://localhost:3000
cd docs && bun install && bun run dev       # live dev server for styles/components (includes sample release selector)
cd docs && bun run build && bun run preview # full static build with search, link checks, and .md endpoints
```

## Contributors

Thanks to [@yanniskatsaros](https://github.com/yanniskatsaros) for contributions to authchad.

MIT license.
