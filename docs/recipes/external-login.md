# Another provider

It proves a claim. It never logs a user in: after it comes a passkey.

```rust,no_run
use auth_chad::oidc::{self, Callback, ExternalProvider, Identity};
use auth_chad::core::{Draws, store::settle};
use auth_chad::{Ctx, Error, Store};

const COMPANY: ExternalProvider<'static> = ExternalProvider {
    issuer: "https://login.company.example",
    client_id: "…",
    redirect_uri: "https://app.example.com/callback/company",
    authorization_endpoint: "https://login.company.example/authorize",
    token_endpoint: "https://login.company.example/token",
    sends_iss: true,
    authoritative_for: &["company.example"],
};

fn begin(ctx: &Ctx<'_>, draws: &mut impl Draws) -> Result<oidc::Redirect, Error> {
    oidc::start(ctx, draws, COMPANY, "signup")   // keep `ceremony` in a __Host- cookie, SameSite=Lax
}
```

In the callback: `oidc::callback` → send `exchange.form` to the token endpoint with your client authentication →
`oidc::verify` with the provider's keys (fetch them, keep them fresh) → commit. Then:

- **Sign up:** `Permission::External { issuer, subject, email }`.
- **Link:** `oidc::link` with a fresh login.
- **Company rule:** add the issuer to `Policy.external`, and call `oidc::refresh` after each company login.

Never look up an account by the email address.
