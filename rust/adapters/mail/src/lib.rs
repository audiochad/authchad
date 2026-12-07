//! Mail for the outbox: messages from templates with a plain-text and an HTML part, a [`Transport`] that sends them, and
//! with the `smtp` feature an SMTP sender.
//!
//! Rendering is pure. A [`Layout`] has the frame of every mail, a [`Brand`] its name, font and colors, and a content
//! template the words of one mail. Placeholders are `{{name}}`; [`fill`] replaces them in one pass and escapes values
//! for HTML.

#[cfg(feature = "smtp")]
pub mod smtp;

use auth_chad_core::UnixTime;
use auth_chad_core::email;

/// A message to send: one recipient, a plain-text part and an HTML part.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Message {
    pub to: String,
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// The mail server did not take the message.
#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("the mail server did not take the message")]
pub struct MailError;

/// Sends one message.
pub trait Transport: Send + Sync {
    fn send(&self, message: &Message) -> impl Future<Output = Result<(), MailError>> + Send;
}

impl<T: Transport> Transport for &T {
    fn send(&self, message: &Message) -> impl Future<Output = Result<(), MailError>> + Send {
        (**self).send(message)
    }
}

impl<T: Transport> Transport for std::sync::Arc<T> {
    fn send(&self, message: &Message) -> impl Future<Output = Result<(), MailError>> + Send {
        (**self).send(message)
    }
}

/// A sender or reply address from a configuration: an optional display name and an address.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Mailbox {
    pub name: Option<String>,
    pub address: String,
}

impl Mailbox {
    /// `Name <address>`, `"Name" <address>` or an address alone. The address follows [`email::parse`].
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let (name, address) = match text.strip_suffix('>').and_then(|t| t.rsplit_once('<')) {
            Some((name, address)) => {
                (Some(name.trim().trim_matches('"').to_owned()).filter(|n| !n.is_empty()), address)
            }
            None => (None, text),
        };
        if name.as_deref().is_some_and(|n| n.chars().any(|c| c.is_control() || c == '"' || c == '<' || c == '>')) {
            return None;
        }
        let address = email::parse(address)?.display;
        Some(Self { name, address })
    }
}

/// How a mail looks: the product name, an optional dot after the wordmark, the font, and named colors that the layout
/// uses as placeholders.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Brand<'a> {
    pub name: &'a str,
    pub dot: bool,
    pub font: &'a str,
    pub colors: &'a [(&'a str, &'a str)],
}

/// Mail clients do not load web fonts reliably, so a stack of installed fonts.
pub const SANS: &str = "-apple-system, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif";

/// The colors of [`Layout::NEUTRAL`].
pub const NEUTRAL_COLORS: &[(&str, &str)] = &[
    ("ink", "#1f2328"),
    ("paper", "#ffffff"),
    ("page", "#f3f4f6"),
    ("soft", "#59636e"),
    ("line", "#d1d9e0"),
    ("accent", "#2f5bd3"),
];

impl<'a> Brand<'a> {
    /// A plain look for [`Layout::NEUTRAL`], with the application's name.
    pub const fn neutral(name: &'a str) -> Self {
        Self { name, dot: false, font: SANS, colors: NEUTRAL_COLORS }
    }
}

/// The frame of every mail: the HTML and plain-text pages, and the HTML of a paragraph, a button and a code.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Layout<'a> {
    pub html: &'a str,
    pub text: &'a str,
    pub paragraph: &'a str,
    pub button: &'a str,
    pub code: &'a str,
}

impl Layout<'static> {
    /// A plain layout for [`Brand::neutral`]. It needs the colors of [`NEUTRAL_COLORS`].
    pub const NEUTRAL: Self = Self {
        html: include_str!("../templates/layout.html"),
        text: include_str!("../templates/layout.txt"),
        paragraph: include_str!("../templates/paragraph.html"),
        button: include_str!("../templates/button.html"),
        code: include_str!("../templates/code.html"),
    };
}

/// Where the mail comes from: the origin that people know, for example `https://app.example.com`, and its look.
#[derive(Clone, Copy, Debug)]
pub struct Sender<'a> {
    pub origin: &'a str,
    pub brand: &'a Brand<'a>,
    pub layout: &'a Layout<'a>,
}

impl Sender<'_> {
    /// The host of the origin.
    pub fn host(&self) -> &str {
        let rest = self.origin.split_once("://").map_or(self.origin, |(_, r)| r);
        rest.split('/').next().unwrap_or(rest)
    }
}

/// What a mail asks the reader to do.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action<'a> {
    None,
    /// A button to this link, with the label of the template.
    Link(&'a str),
    /// A code to enter.
    Code(&'a str),
}

/// One mail. `template` has five parts, between lines of `---`: subject, title, body (paragraphs split by blank lines),
/// action label, and the "not you" text. `values` fill its placeholders.
#[derive(Clone, Copy, Debug)]
pub struct Content<'a> {
    pub template: &'a str,
    pub values: &'a [(&'a str, &'a str)],
    pub action: Action<'a>,
}

struct Parts<'a> {
    subject: &'a str,
    title: &'a str,
    body: &'a str,
    label: &'a str,
    not_you: &'a str,
}

fn parts(template: &str) -> Parts<'_> {
    let mut found = [""; 5];
    let (mut start, mut at, mut slot) = (0, 0, 0);
    let mut close = |slot: usize, from: usize, to: usize| {
        if let Some(part) = found.get_mut(slot) {
            *part = template.get(from..to).unwrap_or_default().trim();
        }
    };
    for line in template.split_inclusive('\n') {
        if line.trim_end() == "---" {
            close(slot, start, at);
            slot += 1;
            start = at + line.len();
        }
        at += line.len();
    }
    close(slot, start, template.len());
    let [subject, title, body, label, not_you] = found;
    Parts { subject, title, body, label, not_you }
}

/// HTML for text: `&`, `<`, `>`, `"` and `'` escaped.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Replaces each `{{name}}` of `template` in one pass: from `text`, HTML-escaped if `html`, or from `raw` as it is. A
/// value is never scanned again. An unknown name stays.
pub fn fill(template: &str, text: &[(&str, &str)], raw: &[(&str, &str)], html: bool) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find("{{") {
        let (before, after) = rest.split_at(start);
        out.push_str(before);
        let Some(end) = after.find("}}") else {
            out.push_str(after);
            return out;
        };
        let name = after.get(2..end).unwrap_or_default();
        let whole = after.get(..end + 2).unwrap_or_default();
        match (text.iter().find(|(k, _)| *k == name), raw.iter().find(|(k, _)| *k == name)) {
            (Some((_, v)), _) if html => out.push_str(&escape(v)),
            (Some((_, v)), _) | (None, Some((_, v))) => out.push_str(v),
            (None, None) => out.push_str(whole),
        }
        rest = after.get(end + 2..).unwrap_or_default();
    }
    out.push_str(rest);
    out
}

/// The civil date of a day count since 1970-01-01.
const fn civil(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + if month <= 2 { 1 } else { 0 };
    (year, month, day)
}

/// `2026-11-27 14:03 UTC`.
pub fn when(time: UnixTime) -> String {
    let (year, month, day) = civil(time.0 / 86_400);
    let minutes = time.0 % 86_400 / 60;
    format!("{year:04}-{month:02}-{day:02} {:02}:{:02} UTC", minutes / 60, minutes % 60)
}

fn with<'a>(vars: &[(&'a str, &'a str)], extra: &[(&'a str, &'a str)]) -> Vec<(&'a str, &'a str)> {
    vars.iter().chain(extra).copied().collect()
}

/// The message of `content` to `to`, about something at `time`. The layout gets `product`, `wordmark`, `dot`, `font`,
/// `host`, `origin`, `time`, the colors and the content's values, then `subject`, `title`, `not_you`, `paragraphs` and
/// `action`; the plain-text layout gets `body` and `action` as text.
pub fn render(sender: &Sender<'_>, to: &str, time: UnixTime, content: &Content<'_>) -> Message {
    let b = sender.brand;
    let host = sender.host();
    let at = when(time);
    let mut vars: Vec<(&str, &str)> = vec![
        ("product", b.name),
        ("wordmark", b.name),
        ("dot", if b.dot { "." } else { "" }),
        ("font", b.font),
        ("host", host),
        ("origin", sender.origin),
        ("time", &at),
    ];
    vars.extend(b.colors.iter().copied());
    vars.extend(content.values.iter().copied());
    let p = parts(content.template);
    let plain = |t: &str| fill(t, &vars, &[], false);
    let subject = plain(p.subject);
    let (title, body, label, not_you) = (plain(p.title), plain(p.body), plain(p.label), plain(p.not_you));
    let text_action = match content.action {
        Action::Link(link) => format!("\n{label}: {link}\n"),
        Action::Code(code) => format!("\nCode: {code}\n"),
        Action::None => String::new(),
    };
    let mut page = vars.clone();
    page.extend([("subject", subject.as_str()), ("title", title.as_str()), ("not_you", not_you.as_str())]);
    let layout = sender.layout;
    let paragraphs: String =
        body.split("\n\n").map(|t| fill(layout.paragraph, &with(&vars, &[("text", t.trim())]), &[], true)).collect();
    let html_action = match content.action {
        Action::Link(link) => fill(layout.button, &with(&vars, &[("link", link), ("label", &label)]), &[], true),
        Action::Code(code) => fill(layout.code, &with(&vars, &[("code", code)]), &[], true),
        Action::None => String::new(),
    };
    let html = fill(layout.html, &page, &[("paragraphs", &paragraphs), ("action", &html_action)], true);
    let mut text_vars = page.clone();
    text_vars.extend([("body", body.as_str()), ("action", text_action.as_str())]);
    let text = fill(layout.text, &text_vars, &[], false);
    Message { to: to.into(), subject, text, html }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    const BRAND: Brand<'static> = Brand::neutral("Example");
    const SENDER: Sender<'static> =
        Sender { origin: "https://app.example.com", brand: &BRAND, layout: &Layout::NEUTRAL };
    const CODE: &str = "Your code for {{host}}: {{code}}\n---\nConfirm {{address}}\n---\nEnter it.\n\nIt works for {{minutes}} minutes.\n---\n---\nIgnore this mail.\n";
    const INVITE: &str = "Join {{product}} on {{host}}\n---\n{{by}} invited you\n---\n{{by}} invited you.\n---\nCreate your account\n---\nIgnore it.\n";

    #[test]
    fn fills_once_and_escapes_html() {
        let t = "{{a}} {{b}} {{c}} {{";
        assert_eq!(fill(t, &[("a", "<{{b}}>")], &[("b", "<i>")], true), "&lt;{{b}}&gt; <i> {{c}} {{");
        assert_eq!(fill(t, &[("a", "<x>")], &[], false), "<x> {{b}} {{c}} {{");
        assert_eq!(escape("a&'\""), "a&amp;&#39;&quot;");
    }

    #[test]
    fn dates_are_civil_and_in_utc() {
        assert_eq!(when(UnixTime(0)), "1970-01-01 00:00 UTC");
        assert_eq!(when(UnixTime(1_795_788_180)), "2026-11-27 14:03 UTC");
        assert_eq!(when(UnixTime(951_782_400)), "2000-02-29 00:00 UTC");
        assert_eq!(when(UnixTime(4_107_542_399)), "2100-02-28 23:59 UTC");
    }

    #[test]
    fn a_neutral_mail_has_both_parts_and_no_placeholder_left() {
        let values = [("code", "123456"), ("address", "alice@example.com"), ("minutes", "10")];
        let content = Content { template: CODE, values: &values, action: Action::Code("123456") };
        let m = render(&SENDER, "alice@example.com", UnixTime(1_795_788_180), &content);
        for part in [&m.subject, &m.text, &m.html] {
            assert!(!part.contains("{{") && !part.contains("}}"), "{part}");
        }
        assert_eq!(m.subject, "Your code for app.example.com: 123456");
        assert!(m.text.contains("Code: 123456") && m.html.contains(">123456</td>"));
        assert!(m.text.contains("2026-11-27 14:03 UTC") && m.html.contains("It works for 10 minutes."));
        assert!(m.text.starts_with("Example  app.example.com") && m.html.contains("Not you?"));
        assert!(!m.html.contains("<img") && !m.html.contains("<script") && !m.html.contains("url("));
    }

    #[test]
    fn values_are_escaped_in_html_only_and_links_become_buttons() {
        let values = [("by", "Bob <b> & co")];
        let link = "https://app.example.com/signup?invite=t0ken";
        let content = Content { template: INVITE, values: &values, action: Action::Link(link) };
        let m = render(&SENDER, "a@example.com", UnixTime(0), &content);
        assert!(m.html.contains("Bob &lt;b&gt; &amp; co invited you") && !m.html.contains("<b>"));
        assert!(m.text.contains("Bob <b> & co invited you."));
        assert!(m.text.contains("Create your account: https://app.example.com/signup?invite=t0ken"));
        assert!(m.html.contains("href=\"https://app.example.com/signup?invite=t0ken\""));
        let plain = render(&SENDER, "a@example.com", UnixTime(0), &Content { action: Action::None, ..content });
        assert!(!plain.html.contains("href=\"https://app.example.com/signup") && !plain.text.contains("Code:"));
    }

    #[test]
    fn a_brand_changes_name_dot_font_and_colors() {
        let colors = [("ink", "#000000"), ("paper", "#fffff0"), ("page", "#eeeeee"), ("soft", "#555555")];
        let colors = [&colors[..], &[("line", "#cccccc"), ("accent", "#123456")]].concat();
        let brand = Brand { name: "Vault & Co", dot: true, font: "monospace", colors: &colors };
        let sender = Sender { brand: &brand, ..SENDER };
        let m = render(
            &sender,
            "a@example.com",
            UnixTime(0),
            &Content { template: INVITE, values: &[("by", "x")], action: Action::None },
        );
        assert_eq!(m.subject, "Join Vault & Co on app.example.com");
        assert!(m.html.contains(">Vault &amp; Co<span style=\"color:#123456;\">.</span></td>"));
        assert!(m.html.contains("font-family:monospace;") && !m.html.contains("#2f5bd3"));
    }

    #[test]
    fn mailboxes_have_an_optional_name_and_a_checked_address() {
        assert_eq!(
            Mailbox::parse("\"Example App\" <App@Example.COM>"),
            Some(Mailbox { name: Some("Example App".into()), address: "App@example.com".into() })
        );
        assert_eq!(Mailbox::parse("app@example.com").map(|m| m.name), Some(None));
        for bad in ["nobody", "Name <nobody>", "Na\"me <a@example.com>", "<a@example.com"] {
            assert_eq!(Mailbox::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_host_is_the_origin_without_scheme_and_path() {
        assert_eq!(SENDER.host(), "app.example.com");
        let other = Sender { origin: "http://localhost:3000/x", ..SENDER };
        assert_eq!(other.host(), "localhost:3000");
    }
}
