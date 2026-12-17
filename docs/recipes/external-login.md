# Verify a claim with a provider

Use a provider to verify a claim, such as membership in a company. The user still signs in with a passkey. To sign people in with Apple or Google alone, see
[sign in with Apple or Google](provider-sign-in.md).

```rust
use auth_chad::axum::{External, Hooks};
use auth_chad::oidc::KeySet;
use auth_chad::sqlite::SqliteStore;

fn company() -> External {
    External {
        id: "company".into(),
        issuer: "https://login.company.example".into(),
        client_id: "…".into(),
        authorization_endpoint: "https://login.company.example/authorize".into(),
        token_endpoint: "https://login.company.example/token".into(),
        jwks_uri: "https://login.company.example/keys".into(),
        sends_iss: true,
        authoritative_for: vec!["company.example".into()],
        ..External::default()
    }
}

struct App;

impl Hooks<SqliteStore> for App {
    async fn exchange(&self, provider: &External, form: &[(&'static str, String)]) -> Option<String> {
        // POST `form` to `provider.token_endpoint` with your client secret or key. Return `id_token`.
        None
    }

    async fn provider_keys(&self, provider: &External) -> Option<KeySet> {
        // GET `provider.jwks_uri`, with a timeout and a size limit. The library keeps the keys.
        None
    }
}
```

The sample hooks return `None` until you connect them to the provider. Once you connect them, authchad can check the provider’s signed claim. The passkey still proves access to the account.

Register the provider with `Auth::new(…)?.with_hooks(App).with_external(vec![company()], "/welcome")`. Register the redirect URI
`<issuer>/auth/external/company/callback` at the provider. In the browser:

```js
await external("company", "signup");   // comes back to /welcome?purpose=signup or /welcome?error=…
await signup({ displayName, external: true });

await external("company", "link");     // comes back to /welcome?purpose=link
await linkExternal();                  // from a click, with a recent passkey

await external("company", "refresh");  // for a company rule, when login() fails with external_identity_refused
await login();
```

- **Sign up:** allow `SignupMode::External` in the policy.
- **Company rule:** add the issuer to `Policy.external`. A login then needs a company login of the last 24 hours.
- **The requests:** the feature `oidc-http` has a ready client for both hooks ([example](provider-sign-in.md)).
- **A form post:** set `form_post: true` for a provider that answers with one.

Never look up an account by the email address.
