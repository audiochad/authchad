# Mail from the outbox

The outbox sends mail after the commit of the change that it tells about. `Hooks::send` turns each entry into a
message; `auth-chad-mail` renders it from templates and, with the `smtp` feature, sends it over SMTP with TLS.

```rust
use auth_chad::UnixTime;
use auth_chad::axum::{Hooks, Mail};
use auth_chad::mail::smtp::{Bounded, Login, SEND_TIMEOUT, Smtp, SmtpConfig, Tls};
use auth_chad::mail::{Action, Brand, Content, Layout, Mailbox, Sender, Transport, render};
use auth_chad::sqlite::SqliteStore;

const LINK: &str = "Your sign-in link for {{host}}
---
Open your account again
---
Someone asked to open the {{product}} account of {{to}} with a new passkey.
---
Choose a new passkey
---
If you did not ask for this, cancel it on your account page.
";

struct App {
    smtp: Bounded<Smtp>,
}

fn smtp() -> Option<Bounded<Smtp>> {
    let from = Mailbox::parse("Example <app@example.com>")?;
    let config = SmtpConfig {
        host: "smtp.example.com",
        port: 465,
        tls: Tls::Implicit,
        from: &from,
        reply_to: None,
        hello: "app.example.com",
    };
    let login = Login::from_files("/run/secrets/smtp-user", "/run/secrets/smtp-password").ok()?;
    Some(Bounded::new(Smtp::new(&config, Some(login))?, SEND_TIMEOUT))
}

impl Hooks<SqliteStore> for App {
    async fn send(&self, mail: Mail<'_>) -> bool {
        let brand = Brand::neutral("Example");
        let sender = Sender { origin: "https://app.example.com", brand: &brand, layout: &Layout::NEUTRAL };
        match mail {
            Mail::Link { to, token } => {
                let link = format!("https://app.example.com/recover?token={token}");
                let content = Content { template: LINK, values: &[("to", to)], action: Action::Link(&link) };
                let message = render(&sender, to, UnixTime(0), &content);
                self.smtp.send(&message).await.is_ok()
            }
            _ => false,
        }
    }
}
```

- A content template has five parts between lines of `---`: subject, title, body, the label of the button, and the
  "not you" text. `{{name}}` takes a value; values are HTML-escaped in the HTML part.
- `Layout::NEUTRAL` with `Brand::neutral` is a plain look. Give your own `Layout` and `Brand` (name, font, named colors)
  for your design: the layout's placeholders name the colors of the brand.
- `Bounded` ends a send after `SEND_TIMEOUT`, before the outbox lease of a minute ends, so a slow server does not get a
  mail twice. A failed send returns `false`, and the worker tries again.
- The SMTP connection uses TLS from the first byte (`Tls::Implicit`, port 465) or must switch to TLS (`Tls::Starttls`,
  port 587). There is no plaintext mode. The user name and the password come from files that only their owner can read.
- The SMTP connection offers the hybrid key exchange X25519MLKEM768 first, with X25519 as fallback (rustls with
  `aws-lc-rs`).
- Run the worker in the web process or in a process of its own: `auth_chad::axum::work` sends what waits.
