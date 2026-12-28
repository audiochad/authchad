# Test a login

Because authchad's flows take time, randomness and storage from traits, you can test any auth flow in milliseconds using `auth-chad-testing` — no database server, no sleeping for timeouts, and no real WebAuthn hardware.

For example, to test an expired login challenge, start the ceremony and jump the fake clock forward by 301 seconds instead of waiting five minutes:

```rust
use auth_chad_testing::{MemStore, World, block_on};
use auth_chad::{Store, passkey};

fn a_login_starts() {
    block_on(async {
        let w = World::default();   // memory store, fake clock, repeatable randomness
        let options = passkey::login_start(&w.ctx(), &mut w.draws()).unwrap();
        assert_eq!(options.rp_id, "login.example.com");
        w.clock.advance(301);       // the ceremony is over
        w.store.commit(vec![]).await.unwrap();
    });
}
```

From there, calling `login_finish` with that ceremony token returns an expiry refusal.

## Testing tools included

- **Software passkeys:** `World::passkey(1)` gives you a virtual passkey with `create` and `get`.
- **HTTP integration tests:** Build `Auth::new(config, &[1; 32], MemStore::default())?.with_sources(clock, draws)` and drive it with `router.oneshot(request)`. See `rust/adapters/axum/tests/http.rs` for full examples.
- **Browser end-to-end tests:** `rust/examples/minimal/e2e/run.mjs` drives headless Chromium with a virtual authenticator and zero npm dependencies.

:::warning[Keep real secrets out of tests]
Never paste a real token, private key or email address into a test fixture.
:::
