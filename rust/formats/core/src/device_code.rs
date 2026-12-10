//! What both device flows of RFC 8628 share: the one of the application's own devices, and the one of connected apps.

use alloc::format;
use alloc::string::String;

use crate::Draws;

pub const DEVICE_CODE_GRANT: &str = "urn:ietf:params:oauth:grant-type:device_code";
pub const POLL_INTERVAL_SECS: u64 = 5;
const ALPHABET: &[u8; 20] = b"BCDFGHJKLMNPQRSTVWXZ";
const CODE_LEN: usize = 8;

/// The canonical form of a typed code: without `-` and ASCII whitespace, `a`–`z` as `A`–`Z` (spec 04). Another character
/// makes it no code.
pub fn normalize(code: &str) -> Option<String> {
    let text: String = code
        .chars()
        .filter(|c| *c != '-' && !c.is_ascii_whitespace())
        .map(|c| c.to_ascii_uppercase())
        .take(CODE_LEN + 1)
        .collect();
    let ok = text.len() == CODE_LEN && text.bytes().all(|b| ALPHABET.contains(&b));
    ok.then_some(text)
}

/// A new user code in its canonical form.
pub fn user_code(draws: &mut impl Draws) -> String {
    let mut out = String::with_capacity(CODE_LEN);
    while out.len() < CODE_LEN {
        for b in draws.bytes::<16>("user_code") {
            if b < 240 && out.len() < CODE_LEN {
                out.extend(ALPHABET.get(usize::from(b % 20)).map(|c| char::from(*c)));
            }
        }
    }
    out
}

/// A canonical user code as a person reads it: `BCDF-GHJK`.
pub fn shown(code: &str) -> String {
    code.split_at_checked(CODE_LEN / 2).map_or_else(|| code.into(), |(head, tail)| format!("{head}-{tail}"))
}
