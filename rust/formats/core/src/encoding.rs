use alloc::string::String;
use alloc::vec::Vec;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::{Code, Error};

pub fn b64(input: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(input)
}

pub fn b64_into(input: &[u8], out: &mut String) {
    URL_SAFE_NO_PAD.encode_string(input, out);
}

pub fn unb64(input: &str) -> Result<Vec<u8>, Error> {
    URL_SAFE_NO_PAD.decode(input).map_err(|_| Code::InvalidRequest.into())
}

pub fn unb64_array<const N: usize>(input: &str) -> Result<[u8; N], Error> {
    let mut out = [0; N];
    if input.len() != (N * 4).div_ceil(3) {
        return Err(Code::InvalidRequest.into());
    }
    match URL_SAFE_NO_PAD.decode_slice(input, &mut out) {
        Ok(n) if n == N => Ok(out),
        _ => Err(Code::InvalidRequest.into()),
    }
}

pub fn labelled(label: &[&str], parts: &[&[u8]]) -> Vec<u8> {
    let size = label.iter().map(|l| l.len()).sum::<usize>() + parts.iter().map(|p| p.len() + 4).sum::<usize>();
    let mut out = Vec::with_capacity(size);
    for l in label {
        out.extend_from_slice(l.as_bytes());
    }
    for part in parts {
        out.extend_from_slice(&u32::try_from(part.len()).unwrap_or(u32::MAX).to_be_bytes());
        out.extend_from_slice(part);
    }
    out
}

/// Characters that change how the text around them shows without showing themselves. A name that a person reads before
/// a decision has none of them: the format characters (Unicode category Cf: bidirectional controls, zero-width
/// characters, tags) and the line and paragraph separators (Zl, Zp). The table is Cf of Unicode 16.0.
pub const fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{AD}'
            | '\u{600}'..='\u{605}'
            | '\u{61C}'
            | '\u{6DD}'
            | '\u{70F}'
            | '\u{890}'..='\u{891}'
            | '\u{8E2}'
            | '\u{180E}'
            | '\u{200B}'..='\u{200F}'
            | '\u{2028}'..='\u{202E}'
            | '\u{2060}'..='\u{2064}'
            | '\u{2066}'..='\u{206F}'
            | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}'
            | '\u{110BD}'
            | '\u{110CD}'
            | '\u{13430}'..='\u{1343F}'
            | '\u{1BCA0}'..='\u{1BCA3}'
            | '\u{1D173}'..='\u{1D17A}'
            | '\u{E0001}'
            | '\u{E0020}'..='\u{E007F}'
    )
}

pub mod serde_b64 {
    use alloc::borrow::Cow;
    use alloc::string::String;
    use alloc::vec::Vec;
    use serde::{Deserialize, Deserializer, Serializer, de::Error as _};

    pub fn serialize<S: Serializer>(v: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&super::b64(v))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        let text: Cow<'de, str> = Deserialize::deserialize(d)?;
        super::unb64(&text).map_err(|_| D::Error::custom("base64url"))
    }

    pub mod array {
        use super::{Cow, Deserialize, Deserializer, Serializer, String};
        use serde::de::Error as _;

        pub fn serialize<S: Serializer, const N: usize>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
            let mut out = String::new();
            super::super::b64_into(v, &mut out);
            s.serialize_str(&out)
        }

        pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<[u8; N], D::Error> {
            let text: Cow<'de, str> = Deserialize::deserialize(d)?;
            super::super::unb64_array(&text).map_err(|_| D::Error::custom("base64url"))
        }
    }

    /// An optional value of any length: absent or `null` is `None`.
    pub mod option {
        use super::{Cow, Deserialize, Deserializer, Serializer, Vec};
        use serde::de::Error as _;

        #[allow(clippy::ref_option)]
        pub fn serialize<S: Serializer>(v: &Option<Vec<u8>>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(v) => s.serialize_some(&super::super::b64(v)),
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Vec<u8>>, D::Error> {
            let text: Option<Cow<'de, str>> = Deserialize::deserialize(d)?;
            text.map(|t| super::super::unb64(&t).map_err(|_| D::Error::custom("base64url"))).transpose()
        }
    }

    /// An optional fixed-size value: absent or `null` is `None`.
    pub mod option_array {
        use super::{Cow, Deserialize, Deserializer, Serializer, String};
        use serde::de::Error as _;

        pub fn serialize<S: Serializer, const N: usize>(v: &Option<[u8; N]>, s: S) -> Result<S::Ok, S::Error> {
            match v {
                Some(v) => {
                    let mut out = String::new();
                    super::super::b64_into(v, &mut out);
                    s.serialize_some(&out)
                }
                None => s.serialize_none(),
            }
        }

        pub fn deserialize<'de, D: Deserializer<'de>, const N: usize>(d: D) -> Result<Option<[u8; N]>, D::Error> {
            let text: Option<Cow<'de, str>> = Deserialize::deserialize(d)?;
            text.map(|t| super::super::unb64_array(&t).map_err(|_| D::Error::custom("base64url"))).transpose()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn rejects_padding_other_alphabets_and_trailing_bits() {
        for bad in ["AA==", "+/8", "AB", "A"] {
            assert!(unb64(bad).is_err(), "{bad}");
        }
        assert!(unb64_array::<1>("AA").is_ok() && unb64_array::<1>("AB").is_err() && unb64_array::<2>("AA").is_err());
    }

    #[test]
    fn labels_are_unambiguous() {
        assert_ne!(labelled(&["a"], &[b"b", b"c"]), labelled(&["a"], &[b"bc", b""]));
        assert_eq!(labelled(&["n", "/p"], &[b"x"]), b"n/p\0\0\0\x01x");
    }

    proptest! {
        #[test]
        fn round_trip(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            prop_assert_eq!(unb64(&b64(&bytes)).unwrap(), bytes);
        }
    }
}
