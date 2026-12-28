# Ask for a CAPTCHA

A CAPTCHA is a check that a person, and not a bot, sends a request. authchad has rate limits but no CAPTCHA of its own. It asks your app before a stranger can make an account or make your server send a mail.

Suppose a bot sends sign-in links to thousands of strangers from many addresses. Each address stays under the rate limit. Your page shows the widget of a CAPTCHA service, and your hook verifies its answer.

```rust
use auth_chad::Store;
use auth_chad::axum::{Captcha, CaptchaFor, Hooks};

struct App;

/// Asks the service of your widget. Give it your secret key, the answer and the address, with a short timeout.
async fn verify(answer: &str, address: Option<&str>) -> bool {
    todo!("POST {answer} and {address:?} to the service")
}

impl<S: Store> Hooks<S> for App {
    async fn captcha(&self, check: Captcha<'_>) -> bool {
        if check.request == CaptchaFor::Signup {
            return true;   // here, every signup needs an invite or a mailed code, which was checked already
        }
        let Some(answer) = check.answer.filter(|a| a.len() <= 4096) else { return false };
        verify(answer, check.ip).await
    }
}
```

A request without a right answer gets `403 captcha_failed`. Nothing was read, counted for the address or sent. The refusal is the same with and without an account.

| `check.request` | Route | In the browser |
|---|---|---|
| `Signup` | `POST signup/start` | `signup({ …, captcha })` |
| `PasswordSignup` | `POST signup/password` | `signUpWithPassword({ …, captcha })` |
| `SignupCode` | `POST signup/code/start` | `signupCodeStart(address, captcha)` |
| `EmailSignIn` | `POST sign-in/email` | `signInByEmail(address, { captcha })` |
| `EmailRecovery` | `POST recovery/email` | `recoverByEmail(address, captcha)` |

- **The [Rust client](client.md)** has `set_captcha(answer)`, for its next signup or sign-in by email.
- **One answer works once** at most services. A signup with a mailed code sends two of these requests: `signup/code/start`, then `signup/start` with the invite. Verify the first and let the second through, as above. In an app with open signup and no email identity, verify `Signup`.
- **If the service is down,** you decide. `false` stops new accounts and mails. `true` leaves only the rate limits.
- **New kinds can come:** `CaptchaFor` is non-exhaustive. Verify by default, and name the exceptions.
- **The address** is there also with `without_addresses`. Do not store it then. `check.headers` has the headers, for a service that needs one.
- **Your policy:** a widget loads a script of another company. Add its origin to your CSP, for the pages with the widget only.
- **Password sign-in has no hook.** Its counts bound the guesses, see [passwords](passwords.md).

A CAPTCHA costs every person some time, and a bot can buy answers. Start with the [rate limits](load-balancer.md) and add it when you see abuse. See [the rules](../../spec/05-signup.md#captcha) and [decision 014](../decisions/014-tenant-keys-and-captcha.md).
