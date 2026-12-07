//! Mail over SMTP with TLS: implicit TLS or STARTTLS, never plaintext.

use std::time::Duration;

use lettre::message::header::{HeaderName, HeaderValue};
use lettre::message::{Mailbox as Address, MultiPart};
use lettre::transport::smtp::authentication::Credentials;
use lettre::transport::smtp::client::{Tls as ClientTls, TlsParameters};
use lettre::transport::smtp::extension::ClientId;
use lettre::{AsyncSmtpTransport, AsyncTransport, Tokio1Executor};

use crate::{MailError, Mailbox, Message, Transport};

/// For each operation on the socket.
const TIMEOUT: Duration = Duration::from_secs(20);
/// For a whole send: shorter than the outbox lease of a minute, so that a slow server does not get a mail twice.
pub const SEND_TIMEOUT: Duration = Duration::from_secs(40);

/// How the connection to the SMTP server is encrypted. There is no plaintext mode.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Tls {
    /// TLS from the first byte, usually port 465.
    Implicit,
    /// A plain connection that must switch to TLS before anything else, usually port 587.
    Starttls,
}

/// Where and how to send.
#[derive(Clone, Copy, Debug)]
pub struct SmtpConfig<'a> {
    pub host: &'a str,
    pub port: u16,
    pub tls: Tls,
    pub from: &'a Mailbox,
    pub reply_to: Option<&'a Mailbox>,
    /// The name of this server in the greeting.
    pub hello: &'a str,
}

/// A user name and a password for the SMTP server, read from files with [`secret_file`].
pub struct Login {
    pub username: String,
    pub password: String,
}

impl core::fmt::Debug for Login {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Login")
    }
}

/// A file with a secret could not be used.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
pub enum FileError {
    #[error("cannot read the file")]
    Read,
    #[error("the file can be read by others: make it readable by its owner only")]
    Permissions,
    #[error("the file is not UTF-8 text")]
    Text,
}

/// The content of a file that holds a secret, without trailing line ends. On Unix the file must not be readable by the
/// group or others.
pub fn secret_file(path: &str) -> Result<Vec<u8>, FileError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let meta = std::fs::metadata(path).map_err(|_| FileError::Read)?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(FileError::Permissions);
        }
    }
    let mut bytes = std::fs::read(path).map_err(|_| FileError::Read)?;
    while bytes.last().is_some_and(|b| *b == b'\n' || *b == b'\r') {
        bytes.pop();
    }
    Ok(bytes)
}

impl Login {
    /// The login from `username_file` and `password_file`. A user name is a credential too, so it has a file as well.
    pub fn from_files(username_file: &str, password_file: &str) -> Result<Self, FileError> {
        let text = |path: &str| String::from_utf8(secret_file(path)?).map_err(|_| FileError::Text);
        Ok(Self { username: text(username_file)?, password: text(password_file)? })
    }
}

pub struct Smtp {
    transport: AsyncSmtpTransport<Tokio1Executor>,
    from: Address,
    reply_to: Option<Address>,
}

impl core::fmt::Debug for Smtp {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Smtp")
    }
}

fn address(mailbox: &Mailbox) -> Option<Address> {
    Some(Address::new(mailbox.name.clone(), mailbox.address.parse().ok()?))
}

impl Smtp {
    /// `None` when the host or an address is not valid.
    pub fn new(config: &SmtpConfig<'_>, login: Option<Login>) -> Option<Self> {
        let tls = TlsParameters::new(config.host.into()).ok()?;
        let client_tls = match config.tls {
            Tls::Implicit => ClientTls::Wrapper(tls),
            Tls::Starttls => ClientTls::Required(tls),
        };
        let mut builder = AsyncSmtpTransport::<Tokio1Executor>::builder_dangerous(config.host)
            .port(config.port)
            .tls(client_tls)
            .hello_name(ClientId::Domain(config.hello.into()))
            .timeout(Some(TIMEOUT));
        if let Some(login) = login {
            builder = builder.credentials(Credentials::new(login.username, login.password));
        }
        let from = address(config.from)?;
        let reply_to = match config.reply_to {
            Some(m) => Some(address(m)?),
            None => None,
        };
        Some(Self { transport: builder.build(), from, reply_to })
    }
}

/// The message in the format of the mail library: plain text and HTML as alternatives, and the extra header fields.
fn build(from: &Address, reply_to: Option<&Address>, message: &Message) -> Option<lettre::Message> {
    let to: Address = message.to.parse().ok()?;
    let mut builder = lettre::Message::builder().from(from.clone()).to(to).subject(message.subject.as_str());
    if let Some(reply_to) = reply_to {
        builder = builder.reply_to(reply_to.clone());
    }
    for (name, value) in message.headers.iter() {
        let name = HeaderName::new_from_ascii(name.to_owned()).ok()?;
        builder = builder.raw_header(HeaderValue::new(name, value.to_owned()));
    }
    let body = MultiPart::alternative_plain_html(message.text.clone(), message.html.clone());
    builder.multipart(body).ok()
}

impl Transport for Smtp {
    async fn send(&self, message: &Message) -> Result<(), MailError> {
        let built = build(&self.from, self.reply_to.as_ref(), message).ok_or(MailError)?;
        self.transport.send(built).await.map(|_| ()).map_err(|_| MailError)
    }
}

/// A transport whose sends end after `limit`, finished or not. Use [`SEND_TIMEOUT`] for the outbox.
#[derive(Debug)]
pub struct Bounded<T> {
    inner: T,
    limit: Duration,
}

impl<T: Transport> Bounded<T> {
    pub const fn new(inner: T, limit: Duration) -> Self {
        Self { inner, limit }
    }
}

impl<T: Transport> Transport for Bounded<T> {
    async fn send(&self, message: &Message) -> Result<(), MailError> {
        tokio::time::timeout(self.limit, self.inner.send(message)).await.map_err(|_| MailError)?
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn message(to: &str) -> Message {
        Message::new(to, "Test mail", "plain", "<p>html</p>")
    }

    #[test]
    fn builds_both_parts_without_sending() {
        let from = address(&Mailbox::parse("Example <app@example.com>").unwrap()).unwrap();
        let built = build(&from, Some(&from), &message("Alice@example.com")).unwrap();
        let raw = String::from_utf8(built.formatted()).unwrap();
        for part in [
            "From: Example <app@example.com>",
            "To: Alice@example.com",
            "Reply-To:",
            "multipart/alternative",
            "text/plain",
            "text/html",
        ] {
            assert!(raw.contains(part), "{part}: {raw}");
        }
        assert!(build(&from, None, &message("not an address")).is_none());
    }

    #[test]
    fn extra_headers_are_in_the_built_message() {
        let from = address(&Mailbox::parse("Example <app@example.com>").unwrap()).unwrap();
        let message = message("user@example.com")
            .with_header("List-Unsubscribe", "<https://app.example.com/unsubscribe/t0ken>")
            .and_then(|m| m.with_header("List-Unsubscribe-Post", "List-Unsubscribe=One-Click"))
            .and_then(|m| m.with_header("X-SES-CONFIGURATION-SET", "marketing"))
            .and_then(|m| m.with_header("Message-ID", "<1@app.example.com>"))
            .unwrap();
        let raw = String::from_utf8(build(&from, None, &message).unwrap().formatted()).unwrap();
        let head = raw.split("\r\n\r\n").next().unwrap();
        for line in [
            "List-Unsubscribe: <https://app.example.com/unsubscribe/t0ken>",
            "List-Unsubscribe-Post: List-Unsubscribe=One-Click",
            "X-SES-CONFIGURATION-SET: marketing",
            "Message-ID: <1@app.example.com>",
            "From: Example <app@example.com>",
            "To: user@example.com",
        ] {
            assert_eq!(head.lines().filter(|l| *l == line).count(), 1, "{line}: {head}");
        }
        assert_eq!(head.lines().filter(|l| l.to_ascii_lowercase().starts_with("message-id:")).count(), 1);
    }

    struct Hangs;

    impl Transport for Hangs {
        fn send(&self, _: &Message) -> impl Future<Output = Result<(), MailError>> + Send {
            std::future::pending()
        }
    }

    #[tokio::test(start_paused = true)]
    async fn a_send_ends_before_the_outbox_lease() {
        assert!(SEND_TIMEOUT.as_secs() < auth_chad_recovery::MAIL_LEASE_SECS);
        let bounded = Bounded::new(Hangs, SEND_TIMEOUT);
        let started = tokio::time::Instant::now();
        assert_eq!(bounded.send(&message("a@example.com")).await, Err(MailError));
        assert_eq!(started.elapsed(), SEND_TIMEOUT);
    }

    #[test]
    fn tls_offers_the_hybrid_key_exchange_first() {
        use rustls::NamedGroup;
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();
        assert_eq!(names[..2], [NamedGroup::X25519MLKEM768, NamedGroup::X25519]);
    }

    #[test]
    fn a_sender_needs_valid_addresses() {
        let from = Mailbox::parse("app@example.com").unwrap();
        let config = SmtpConfig {
            host: "smtp.example.com",
            port: 465,
            tls: Tls::Implicit,
            from: &from,
            reply_to: None,
            hello: "app.example.com",
        };
        assert!(Smtp::new(&config, None).is_some());
        let bad = Mailbox { name: None, address: "nobody".into() };
        assert!(Smtp::new(&SmtpConfig { from: &bad, ..config }, None).is_none());
        assert!(Smtp::new(&SmtpConfig { reply_to: Some(&bad), ..config }, None).is_none());
        let login = Login { username: "u".into(), password: "p".into() };
        assert!(Smtp::new(&SmtpConfig { tls: Tls::Starttls, port: 587, ..config }, Some(login)).is_some());
    }

    #[test]
    fn a_secret_file_is_private_and_loses_its_line_end() {
        let dir = std::env::temp_dir().join(format!("auth-chad-mail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("password");
        std::fs::write(&path, "s3cret\n").unwrap();
        let path = path.to_str().unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(secret_file(path), Err(FileError::Permissions));
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        assert_eq!(secret_file(path).unwrap(), b"s3cret");
        assert!(Login::from_files(path, path).is_ok());
        assert_eq!(secret_file("/nonexistent/auth-chad-password"), Err(FileError::Read));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
