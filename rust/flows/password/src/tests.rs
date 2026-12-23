#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::{Draws, Keys, PasswordSignIn};

use crate::hash::{Phc, Shape, new_hash, runs};
use crate::legacy::Legacy;
use crate::{Argon2id, Check, Hasher as _, IMPORTED, PROFILE, Password, Salt};

/// Made-up bytes: the tests need no real randomness.
struct Counting(u8);

impl Draws for Counting {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        self.0 = self.0.wrapping_add(1);
        out.fill(self.0);
    }
}

const RIGHT: &str = "correct horse battery staple";
const WRONG: &str = "correct horse battery stapler";

fn keys(seed: u8) -> Keys {
    Keys::new(&[seed; 32], "test/v1").unwrap()
}

fn hasher() -> Argon2id {
    Argon2id::new(&keys(1), &PasswordSignIn::default(), &mut Counting(0)).unwrap()
}

fn password(text: &str) -> Password {
    Password::new(text).unwrap()
}

/// An imported hash of the parameters of argon2-cffi, of a made-up password and salt.
fn imported(text: &str, salt: u8) -> String {
    let shape = Phc::parse(CFFI).unwrap();
    let made = new_hash(text.as_bytes(), &[salt; 16], &[], *shape.shape());
    // An empty secret is none: the import verifies without a pepper.
    made.unwrap().text()
}

/// The parameters of argon2-cffi, with a zero salt and output.
const CFFI: &str = "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

#[test]
fn the_profile_verifies_with_the_pepper_and_once_per_check() {
    let h = hasher();
    runs::take();
    let new = h.hash(&password(RIGHT), &Salt([9; 16])).unwrap();
    assert!(new.hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
    assert_eq!(new.pepper, keys(1).password_pepper_id());
    let check = Check::stored(PROFILE, &new.hash, Some(&new.pepper));
    let salt = Salt([3; 16]);
    let right = h.verify(&check, &password(RIGHT), &salt);
    assert!(right.is_right() && right.rehash.is_none());
    assert!(!h.verify(&check, &password(WRONG), &salt).is_right());
    assert!(!h.verify(&Check::DUMMY, &password(RIGHT), &salt).is_right());
    let foreign = Check::stored(PROFILE, &new.hash, Some("another"));
    assert!(!h.verify(&foreign, &password(RIGHT), &salt).is_right(), "an unknown pepper");
    assert!(!h.verify(&Check::stored(PROFILE, "garbage", None), &password(RIGHT), &salt).is_right());
    assert!(!h.verify(&Check::stored("bcrypt", &new.hash, None), &password(RIGHT), &salt).is_right());
    assert_eq!(runs::take(), 6, "one Argon2 run for each verify, a dummy for each refusal");
    let other = Argon2id::new(&keys(2), &PasswordSignIn::default(), &mut Counting(0)).unwrap();
    assert!(!other.verify(&check, &password(RIGHT), &salt).is_right(), "the pepper of another master key");
}

#[test]
fn a_rotated_pepper_still_verifies_and_rehashes() {
    let old = hasher();
    let new = old.hash(&password(RIGHT), &Salt([9; 16])).unwrap();
    let check = Check::stored(PROFILE, &new.hash, Some(&new.pepper));
    let rotated =
        Argon2id::new(&keys(2), &PasswordSignIn::default(), &mut Counting(0)).unwrap().with_previous(&keys(1));
    runs::take();
    let right = rotated.verify(&check, &password(RIGHT), &Salt([4; 16]));
    assert_eq!(runs::take(), 1, "one verify; the rehash is a new hash");
    let rehash = right.rehash.clone().unwrap();
    assert!(right.is_right());
    assert_eq!(rehash.pepper, keys(2).password_pepper_id());
    let again = Check::stored(PROFILE, &rehash.hash, Some(&rehash.pepper));
    assert!(rotated.verify(&again, &password(RIGHT), &Salt([4; 16])).rehash.is_none());
    assert!(!rotated.verify(&check, &password(WRONG), &Salt([4; 16])).is_right());
}

#[test]
fn stronger_costs_rehash_an_older_profile() {
    let h = hasher();
    let new = h.hash(&password(RIGHT), &Salt([9; 16])).unwrap();
    let check = Check::stored(PROFILE, &new.hash, Some(&new.pepper));
    let stronger = PasswordSignIn { passes: 3, ..PasswordSignIn::default() };
    let s = Argon2id::new(&keys(1), &stronger, &mut Counting(0)).unwrap();
    let right = s.verify(&check, &password(RIGHT), &Salt([4; 16]));
    assert!(right.rehash.unwrap().hash.contains("t=3"));
    let weaker = PasswordSignIn { memory_kib: 1024, passes: 1, ..PasswordSignIn::default() };
    let w = Argon2id::new(&keys(1), &weaker, &mut Counting(0)).unwrap();
    assert!(w.hash(&password(RIGHT), &Salt([1; 16])).unwrap().hash.contains("m=19456,t=2,p=1"), "never weaker");
}

#[test]
fn a_declared_older_cost_set_takes_the_time_of_every_check() {
    let older = PasswordSignIn { passes: 2, ..PasswordSignIn::default() };
    let before = Argon2id::new(&keys(1), &older, &mut Counting(0)).unwrap();
    let old = before.hash(&password(RIGHT), &Salt([9; 16])).unwrap();
    let raised = PasswordSignIn { passes: 3, ..PasswordSignIn::default() };
    let h = Argon2id::new(&keys(1), &raised, &mut Counting(0)).unwrap().with_previous_costs(19_456, 2).unwrap();
    let h = h.with_previous_costs(19_456, 2).unwrap().with_previous_costs(19_456, 3).unwrap();
    assert_eq!(h.runs(), 2, "a set declared twice, and the current costs, add nothing");
    let own = h.hash(&password(RIGHT), &Salt([8; 16])).unwrap();
    let salt = Salt([4; 16]);
    let checks = [
        (Check::DUMMY, false),
        (Check::stored(PROFILE, &own.hash, Some(&own.pepper)), true),
        (Check::stored(PROFILE, &old.hash, Some(&old.pepper)), true),
        (Check::stored(PROFILE, "not a hash", Some(&own.pepper)), false),
    ];
    for (check, right) in &checks {
        runs::shapes();
        assert!(!h.verify(check, &password(WRONG), &salt).is_right());
        assert_eq!(runs::shapes(), [(19_456, 3), (19_456, 2)], "the same runs in the same order");
        let got = h.verify(check, &password(RIGHT), &salt);
        assert_eq!(got.is_right(), *right);
        let mut shapes = runs::shapes();
        shapes.sort_unstable();
        assert_eq!(shapes, [(19_456, 2), (19_456, 3)]);
    }
    let rehash = h.verify(&checks[2].0, &password(RIGHT), &salt).rehash.unwrap();
    assert!(rehash.hash.contains("m=19456,t=3,p=1"), "the older costs move to the current ones");
    let undeclared = Argon2id::new(&keys(1), &raised, &mut Counting(0)).unwrap();
    runs::shapes();
    assert!(undeclared.verify(&checks[2].0, &password(RIGHT), &salt).is_right(), "an undeclared set still verifies");
    assert_eq!(runs::shapes(), [(19_456, 2)], "in the slot of the profile, with its own time");
}

#[test]
fn every_check_runs_the_same_argon2_with_a_declared_import() {
    let h = hasher().with_imports(&[CFFI]).unwrap();
    assert_eq!(h.runs(), 2);
    let own = h.hash(&password(RIGHT), &Salt([9; 16])).unwrap();
    let old = imported(RIGHT, 5);
    let salt = Salt([4; 16]);
    let checks = [
        (Check::DUMMY, false),
        (Check::stored(PROFILE, &own.hash, Some(&own.pepper)), true),
        (Check::stored(IMPORTED, &old, None), true),
        (Check::stored(IMPORTED, "not a hash", None), false),
    ];
    for (check, right) in &checks {
        runs::take();
        let wrong = h.verify(check, &password(WRONG), &salt);
        assert!(!wrong.is_right());
        assert_eq!(runs::take(), 2, "one run of the profile and one of the import");
        let got = h.verify(check, &password(RIGHT), &salt);
        assert_eq!(got.is_right(), *right);
    }
    let rehash = h.verify(&checks[2].0, &password(RIGHT), &salt).rehash.unwrap();
    assert!(rehash.hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "an import moves to the profile");
}

#[test]
fn an_import_verifies_the_password_as_typed() {
    let h = hasher().with_imports(&[CFFI]).unwrap();
    // U+FB01 (the ligature fi) becomes "fi" in NFKC. The old system did not normalize.
    let typed = "\u{fb01}ve boxing wizards jump";
    let old = imported(typed, 6);
    let check = Check::stored(IMPORTED, &old, None);
    assert!(h.verify(&check, &password(typed), &Salt([1; 16])).is_right());
    assert!(!h.verify(&check, &password("five boxing wizards jump"), &Salt([1; 16])).is_right());
}

#[test]
fn a_legacy_check_runs_one_argon2_every_time() {
    let legacy = Legacy::new(CFFI).unwrap();
    let stored = imported(RIGHT, 7);
    runs::take();
    let cases: [(Option<&str>, &str, bool); 5] = [
        (None, RIGHT, false),
        (Some("$2b$12$notargon2"), RIGHT, false),
        (Some(""), RIGHT, false),
        (Some(&stored), WRONG, false),
        (Some(&stored), RIGHT, true),
    ];
    for (old, typed, right) in cases {
        assert_eq!(legacy.verify(old, typed), Ok(right));
        assert_eq!(runs::take(), 1, "{old:?}");
    }
    let long: String = core::iter::repeat_n('a', 257).collect();
    assert!(legacy.verify(Some(&stored), &long).is_err());
    assert_eq!(runs::take(), 0, "a long password before any hash");
    assert!(Legacy::new("$2b$12$notargon2").is_err());
    assert_eq!(legacy.shape(), Phc::parse(CFFI).unwrap().shape());
}

#[test]
fn passwords_count_code_points_after_nfkc() {
    let settings = PasswordSignIn::default();
    let fifteen: String = core::iter::repeat_n('é', 15).collect();
    assert!(crate::check_new(&settings, &password(&fifteen)).is_ok());
    let spaces = "a b c d e f g h";
    assert!(crate::check_new(&settings, &password(spaces)).is_ok(), "spaces count");
    assert!(crate::check_new(&settings, &password("short one")).is_err());
    let max: String = core::iter::repeat_n('x', 256).collect();
    assert!(Password::new(&max).is_ok());
    assert!(Password::new(&(max + "x")).is_err());
    let raised = PasswordSignIn { min_length: 20, ..settings };
    assert!(crate::check_new(&raised.bounded(), &password(&fifteen)).is_err());
    let lowered = PasswordSignIn { min_length: 4, ..settings };
    assert!(crate::check_new(&lowered.bounded(), &password("four")).is_err(), "never below 15");
}

#[test]
fn import_parameters_have_a_floor() {
    let weak = "$argon2id$v=19$m=4096,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
    assert!(!Phc::parse(weak).unwrap().shape().importable());
    assert!(Phc::parse(CFFI).unwrap().shape().importable());
    let shapes: Vec<Shape> = [CFFI, CFFI].iter().map(|s| *Phc::parse(s).unwrap().shape()).collect();
    assert_eq!(shapes[0], shapes[1]);
    assert_eq!(hasher().with_imports(&[CFFI, CFFI]).unwrap().runs(), 2, "one sample for each set of parameters");
}
