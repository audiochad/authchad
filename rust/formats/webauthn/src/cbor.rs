use alloc::vec::Vec;

/// The CBOR that WebAuthn needs: definite lengths, no tags, no duplicate keys, a small depth.
#[derive(Clone, PartialEq, Debug)]
pub enum Item<'a> {
    Int(i64),
    Bytes(&'a [u8]),
    Text(&'a str),
    Array(Vec<Self>),
    Map(Vec<(Self, Self)>),
    Bool(bool),
    Null,
    /// A number that nothing here uses, for example a float or a large integer.
    Other(u8, u64),
}

const MAX_DEPTH: u8 = 4;

fn take<'a>(input: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (head, tail) = input.split_at_checked(n)?;
    *input = tail;
    Some(head)
}

fn argument(input: &mut &[u8], info: u8) -> Option<u64> {
    let size = match info {
        0..=23 => return Some(info.into()),
        24..=27 => 1usize << (info - 24),
        _ => return None,
    };
    let n = take(input, size)?.iter().fold(0u64, |acc, b| acc << 8 | u64::from(*b));
    let least = [24, 1 << 8, 1 << 16, 1 << 32].get(usize::from(info - 24)).copied()?;
    (n >= least).then_some(n)
}

fn float(input: &mut &[u8], info: u8) -> Option<u64> {
    Some(take(input, 1usize << (info - 24))?.iter().fold(0u64, |acc, b| acc << 8 | u64::from(*b)))
}

fn read<'a>(input: &mut &'a [u8], depth: u8) -> Option<Item<'a>> {
    let first = *take(input, 1)?.first()?;
    let (major, info) = (first >> 5, first & 0x1f);
    if major == 7 {
        return match info {
            20 | 21 => Some(Item::Bool(info == 21)),
            22 => Some(Item::Null),
            25..=27 => Some(Item::Other(first, float(input, info)?)),
            _ => None,
        };
    }
    let n = argument(input, info)?;
    let size = usize::try_from(n).ok();
    match major {
        0 => Some(i64::try_from(n).map_or(Item::Other(0, n), Item::Int)),
        1 => Some(i64::try_from(n).map_or(Item::Other(1, n), |n| Item::Int(-1 - n))),
        2 => take(input, size?).map(Item::Bytes),
        3 => core::str::from_utf8(take(input, size?)?).ok().map(Item::Text),
        4 | 5 if depth == 0 => None,
        4 => {
            let mut items = Vec::new();
            for _ in 0..n {
                items.push(read(input, depth - 1)?);
            }
            Some(Item::Array(items))
        }
        5 => {
            let mut items: Vec<(Item<'a>, Item<'a>)> = Vec::new();
            for _ in 0..n {
                let key = read(input, depth - 1)?;
                let simple = matches!(key, Item::Int(_) | Item::Text(_) | Item::Bytes(_));
                if !simple || items.iter().any(|(k, _)| *k == key) {
                    return None;
                }
                items.push((key, read(input, depth - 1)?));
            }
            Some(Item::Map(items))
        }
        _ => None,
    }
}

/// Reads one item and moves `input` behind it.
pub fn item<'a>(input: &mut &'a [u8]) -> Option<Item<'a>> {
    read(input, MAX_DEPTH)
}

impl<'a> Item<'a> {
    pub const fn int(&self) -> Option<i64> {
        match self {
            Self::Int(n) => Some(*n),
            _ => None,
        }
    }

    pub const fn bytes(&self) -> Option<&'a [u8]> {
        match self {
            Self::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub const fn text(&self) -> Option<&'a str> {
        match self {
            Self::Text(t) => Some(t),
            _ => None,
        }
    }

    pub fn map(&self) -> Option<&[(Self, Self)]> {
        match self {
            Self::Map(m) => Some(m),
            _ => None,
        }
    }
}

pub fn lookup<'m, 'a>(map: &'m [(Item<'a>, Item<'a>)], key: &Item<'_>) -> Option<&'m Item<'a>> {
    map.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

#[cfg(any(test, feature = "testing"))]
pub mod write {
    use super::Vec;

    fn head(out: &mut Vec<u8>, major: u8, n: u64) {
        let bytes = n.to_be_bytes();
        let (info, size) = match n {
            0..24 => return out.push(major << 5 | u8::try_from(n).unwrap_or(0)),
            24..0x100 => (24, 1),
            0x100..0x1_0000 => (25, 2),
            0x1_0000..0x1_0000_0000 => (26, 4),
            _ => (27, 8),
        };
        out.push(major << 5 | info);
        out.extend_from_slice(bytes.get(8 - size..).unwrap_or_default());
    }

    pub fn int(out: &mut Vec<u8>, n: i64) {
        let major = u8::from(n < 0);
        head(out, major, if n < 0 { (-1 - n).unsigned_abs() } else { n.unsigned_abs() });
    }

    pub fn bytes(out: &mut Vec<u8>, b: &[u8]) {
        head(out, 2, b.len() as u64);
        out.extend_from_slice(b);
    }

    pub fn text(out: &mut Vec<u8>, t: &str) {
        head(out, 3, t.len() as u64);
        out.extend_from_slice(t.as_bytes());
    }

    pub fn map(out: &mut Vec<u8>, entries: u64) {
        head(out, 5, entries);
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use ciborium::Value;
    use proptest::prelude::*;

    fn one(bytes: &[u8]) -> Option<Item<'_>> {
        let mut input = bytes;
        item(&mut input).filter(|_| input.is_empty())
    }

    // RFC 8949, appendix A.
    #[test]
    fn rfc_examples() {
        for (bytes, want) in [
            (&[0x00][..], Item::Int(0)),
            (&[0x17], Item::Int(23)),
            (&[0x18, 0x18], Item::Int(24)),
            (&[0x19, 0x03, 0xe8], Item::Int(1000)),
            (&[0x1a, 0x00, 0x0f, 0x42, 0x40], Item::Int(1_000_000)),
            (&[0x20], Item::Int(-1)),
            (&[0x39, 0x03, 0xe7], Item::Int(-1000)),
            (&[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], Item::Other(0, u64::MAX)),
            (&[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff], Item::Other(1, u64::MAX)),
            (&[0xf4], Item::Bool(false)),
            (&[0xf6], Item::Null),
            (&[0xf9, 0x3c, 0x00], Item::Other(0xf9, 0x3c00)),
            (&[0x44, 1, 2, 3, 4], Item::Bytes(&[1, 2, 3, 4])),
            (&[0x64, 0x49, 0x45, 0x54, 0x46], Item::Text("IETF")),
        ] {
            assert_eq!(one(bytes), Some(want), "{bytes:x?}");
        }
    }

    #[test]
    fn refused() {
        for bytes in [
            &[0x18, 0x17][..],
            &[0x19, 0x00, 0xff],
            &[0x1a, 0x00, 0x00, 0xff, 0xff],
            &[0x5f, 0x41, 0x01, 0xff],
            &[0x9f, 0xff],
            &[0xbf, 0xff],
            &[0xc0, 0x00],
            &[0xf7],
            &[0xf8, 0x20],
            &[0xa2, 0x01, 0x02, 0x01, 0x03],
            &[0xa1, 0x80, 0x00],
            &[0x62, 0xc3, 0x28],
            &[0x9b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x5b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[0x81, 0x81, 0x81, 0x81, 0x81, 0x00],
            &[0x1c],
            &[],
            &[0x00, 0x00],
        ] {
            assert_eq!(one(bytes), None, "{bytes:x?}");
        }
        assert!(one(&[0x81, 0x81, 0x81, 0x81, 0x00]).is_some());
    }

    fn values() -> impl Strategy<Value = Value> {
        let leaf = prop_oneof![
            any::<i64>().prop_map(|n| Value::Integer(n.into())),
            proptest::collection::vec(any::<u8>(), 0..300).prop_map(Value::Bytes),
            ".{0,40}".prop_map(Value::Text),
            any::<bool>().prop_map(Value::Bool),
        ];
        leaf.prop_recursive(3, 24, 6, |inner| {
            prop_oneof![
                proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
                proptest::collection::btree_map(".{0,6}", inner, 0..6)
                    .prop_map(|m| Value::Map(m.into_iter().map(|(k, v)| (Value::Text(k), v)).collect())),
            ]
        })
    }

    fn same(a: &Item<'_>, b: &Value) -> bool {
        match (a, b) {
            (Item::Int(n), Value::Integer(m)) => i128::from(*m) == i128::from(*n),
            (Item::Bytes(x), Value::Bytes(y)) => x == y,
            (Item::Text(x), Value::Text(y)) => x == y,
            (Item::Bool(x), Value::Bool(y)) => x == y,
            (Item::Array(x), Value::Array(y)) => x.len() == y.len() && x.iter().zip(y).all(|(a, b)| same(a, b)),
            (Item::Map(x), Value::Map(y)) => {
                x.len() == y.len() && x.iter().zip(y).all(|(a, b)| same(&a.0, &b.0) && same(&a.1, &b.1))
            }
            _ => false,
        }
    }

    proptest! {
        #[test]
        fn agrees_with_another_implementation(v in values()) {
            let mut bytes = Vec::new();
            ciborium::ser::into_writer(&v, &mut bytes).unwrap();
            prop_assert!(same(&one(&bytes).unwrap(), &v));
        }

        #[test]
        fn never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..200)) {
            let mut input = bytes.as_slice();
            item(&mut input);
        }

        #[test]
        fn integers_round_trip(n in any::<i64>()) {
            let mut out = Vec::new();
            write::int(&mut out, n);
            prop_assert_eq!(one(&out), Some(Item::Int(n)));
        }
    }
}
