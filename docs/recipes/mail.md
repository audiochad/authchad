# Mail from the outbox

The **outbox** is a queue of email waiting for delivery. Your app saves each entry in the same transaction as the account change that prompted it.

Suppose Alice requests a recovery link. A worker reads the queued message after the transaction succeeds. `Hooks::send` uses `auth-chad-mail` to fill in the template and, with the `smtp` feature, send it over SMTP with TLS.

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

If the transaction fails, the queue never gets the message. Alice won’t receive a link for a recovery request that the database failed to save.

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

## Extra header fields

A message can have header fields besides the ones that the transport sets, for example for a mailing list
(RFC 2369, RFC 8058) or for Amazon SES:

```rust
use auth_chad::mail::{HeaderError, Message};

fn newsletter(to: &str, unsubscribe: &str) -> Result<Message, HeaderError> {
    Message::new(to, "News from Example", "Plain text", "<p>HTML</p>")
        .with_header("List-Unsubscribe", &format!("<{unsubscribe}>"))?
        .with_header("List-Unsubscribe-Post", "List-Unsubscribe=One-Click")?
        .with_header("X-SES-CONFIGURATION-SET", "marketing")?
        .with_header("Message-ID", "<news-1@app.example.com>")
}
```

- `Message::headers` is empty by default, and `render` makes a message without extra fields. `with_header` and
  `Headers::insert` add a field; `smtp::Smtp` puts every field on the sent message.
- A name is an RFC 5322 field name: 1 to 76 printable US-ASCII characters (33 to 126) without `:`. Other names are
  `HeaderError::Name`.
- A value has no CR, LF or other control character except tab (`HeaderError::Value`), so a value cannot start a new
  field. The SMTP sender encodes non-ASCII text (RFC 2047).
- The transport sets `From`, `Sender`, `To`, `Cc`, `Bcc`, `Reply-To`, `Subject`, `Date`, `MIME-Version` and every
  `Content-` field. These names are `HeaderError::Reserved`, in any case (`RESERVED_HEADERS`).
- A name occurs once in a message: a second field with the same name, in any case, is `HeaderError::Duplicate`.
- Without a `Message-ID` field, the SMTP sender sends none; the first mail server usually adds one.
