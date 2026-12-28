#![allow(clippy::unwrap_used)]

use super::*;

const RFC_SECRET: &[u8] = b"12345678901234567890";

#[test]
fn hotp_has_the_values_of_rfc_4226_appendix_d() {
    let want = [755_224, 287_082, 359_152, 969_429, 338_314, 254_676, 287_922, 162_583, 399_871, 520_489];
    for (counter, value) in want.into_iter().enumerate() {
        assert_eq!(hotp(RFC_SECRET, counter as u64, 6).unwrap(), value, "counter {counter}");
    }
}

#[test]
fn totp_has_the_sha1_values_of_rfc_6238_appendix_b() {
    let want = [
        (59, 94_287_082, *b"287082"),
        (1_111_111_109, 7_081_804, *b"081804"),
        (1_111_111_111, 14_050_471, *b"050471"),
        (1_234_567_890, 89_005_924, *b"005924"),
        (2_000_000_000, 69_279_037, *b"279037"),
        (20_000_000_000, 65_353_130, *b"353130"),
    ];
    for (time, eight, six) in want {
        let at = step(UnixTime(time));
        assert_eq!(hotp(RFC_SECRET, at, 8).unwrap(), eight, "{time}");
        assert_eq!(code(RFC_SECRET, at).unwrap(), six, "{time}: the last 6 digits");
    }
}

fn text(at: u64) -> String {
    String::from_utf8(code(RFC_SECRET, at).unwrap().to_vec()).unwrap()
}

#[test]
fn one_step_either_side_is_accepted_and_two_are_not() {
    let now = UnixTime(1_234_567_890);
    let s = step(now);
    for at in [s - 1, s, s + 1] {
        assert_eq!(matching(RFC_SECRET, &text(at), now, None).unwrap(), Some(at), "{at}");
    }
    for at in [s - 2, s + 2] {
        assert_eq!(matching(RFC_SECRET, &text(at), now, None).unwrap(), None, "{at}");
    }
}

#[test]
fn a_step_at_or_before_the_last_one_is_refused() {
    let now = UnixTime(1_234_567_890);
    let s = step(now);
    assert_eq!(matching(RFC_SECRET, &text(s), now, Some(s)).unwrap(), None);
    assert_eq!(matching(RFC_SECRET, &text(s - 1), now, Some(s - 1)).unwrap(), None);
    assert_eq!(matching(RFC_SECRET, &text(s), now, Some(s - 1)).unwrap(), Some(s));
}

#[test]
fn only_six_digits_are_a_code() {
    let now = UnixTime(59);
    assert_eq!(matching(RFC_SECRET, "287 082", now, None).unwrap(), Some(1));
    for wrong in ["", "28708", "2870822", "28708a", "２８７０８２", "287082 x"] {
        assert_eq!(matching(RFC_SECRET, wrong, now, None).unwrap(), None, "{wrong}");
    }
}

#[test]
fn base32_has_the_values_of_rfc_4648() {
    for (bytes, text) in [
        (&b""[..], ""),
        (b"f", "MY"),
        (b"fo", "MZXQ"),
        (b"foo", "MZXW6"),
        (b"foob", "MZXW6YQ"),
        (b"fooba", "MZXW6YTB"),
        (b"foobar", "MZXW6YTBOI"),
    ] {
        assert_eq!(base32(bytes).as_str(), text);
        assert_eq!(unbase32(text).unwrap().as_slice(), bytes);
    }
    assert_eq!(unbase32("mzxw 6ytb oi======").unwrap().as_slice(), b"foobar");
    assert!(unbase32("MZXW1").is_none(), "1 is no base32 digit");
    assert!(unbase32(&"A".repeat(27)).is_none(), "27 digits: a remainder of 3");
    assert!(unbase32("MY").is_some() && unbase32("MZ").is_none(), "unused bits must be zero");
    assert!(unbase32("MZ=XW6===").is_none(), "padding only at the end");
    assert!(unbase32("MY=====").is_none() && unbase32("MY=======").is_none(), "the right amount of padding");
    assert_eq!(unbase32("MY======").unwrap().as_slice(), b"f");
    assert_eq!(unbase32("MY").unwrap().as_slice(), b"f", "padding is optional");
    assert!(unbase32("MZXW6===x").is_none(), "nothing after the padding");
}

#[test]
fn the_uri_has_the_fixed_profile_and_escapes_the_names() {
    let got = uri("Example Inc", "jane@example.com", RFC_SECRET);
    assert_eq!(
        got.as_str(),
        "otpauth://totp/Example%20Inc:jane%40example.com?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ\
         &issuer=Example%20Inc&algorithm=SHA1&digits=6&period=30"
    );
}
