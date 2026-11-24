# CLIs and machines

Merge `auth.oauth_router()` at the root. A device makes a key, and sends it with a DPoP proof:

| Step | Who | Call |
|---|---|---|
| 1 | Device | `POST /oauth/device_authorization` with `device_name`, `scope`, `data` |
| 2 | Device | Shows `user_code`, the link, and **its fingerprint** (`device::fingerprint`) |
| 3 | Page | `GET /auth/device/{code}`: show the name, scope and fingerprint. The person compares |
| 4 | Page | `POST /auth/device/{code}/approve` with `{"machine": false}`. Needs a fresh login |
| 5 | Device | `POST /oauth/token` with the device code, every 5 seconds |
| 6 | Device | Later: `POST /oauth/token` with a signed assertion. There is no refresh token to lose |

`scope` and `data` mean what your application wants. Decide in the hook:

```rust
use auth_chad::{Authenticated, Store};
use auth_chad::axum::Hooks;

#[derive(Clone)]
struct App;

impl<S: Store> Hooks<S> for App {
    async fn may_approve(&self, _who: &Authenticated, scope: &str, _data: &str) -> bool {
        scope == "user"
    }
}
```

A user device acts as the user. A machine acts as itself (`Subject::Machine`). Neither is ever fresh.
