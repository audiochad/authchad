# End-to-end encryption

Each user has a 64-byte identity secret. The client makes it and seals it; the server stores envelopes.

```rust
use auth_chad::core::Draws;
use auth_chad::e2ee::{self, Context, Method, OpenError, RecoveryKey};

fn seal(draws: &mut impl Draws, prf: &[u8; 32], user: &str, kid: &str, secret: &[u8; 64]) -> Result<e2ee::Envelope, OpenError> {
    let context = Context { namespace: "myapp/v1", user, kid, method: Method::Prf };
    e2ee::seal(draws, prf, context, secret)
}

fn new_recovery_key(draws: &mut impl Draws) -> RecoveryKey {
    RecoveryKey::generate(draws)   // show `display()` once, seal with Method::Recovery
}
```

- Ask for the PRF extension with `e2ee::prf_input(namespace)` in `create` and `get`. Never send its output.
- **Signup:** add `e2ee::attach_passkey` and `attach_recovery` to the signup's commit.
- **Remove a passkey:** add `e2ee::detach`. **New identity:** `replace_identity`, with your own rewrapped data in the
  same commit.
- Losing every passkey, the recovery key and every device loses the data. Say so in the page.
