#![allow(clippy::unwrap_used)]

use super::*;
use auth_chad_core::{Config, Tenant};
use core::cell::RefCell;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::string::ToString;
use std::vec::Vec;

const NOW: UnixTime = UnixTime(1_795_464_840);
const ISSUER: &str = "https://api.example.com";

struct Seq(u8);

impl Draws for Seq {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        for b in out {
            *b = self.0;
            self.0 = self.0.wrapping_add(1);
        }
    }
}

#[derive(Default)]
struct Seen(RefCell<HashMap<String, UnixTime>>);

impl Replay for Seen {
    fn first_use(&self, id: &str, now: UnixTime, until: UnixTime) -> bool {
        let mut seen = self.0.borrow_mut();
        let fresh = seen.get(id).is_none_or(|u| *u <= now);
        if fresh {
            seen.insert(id.into(), until);
        }
        fresh
    }
}

struct World {
    config: Config,
    keys: Keys,
    seen: Seen,
}

fn world() -> World {
    World {
        config: Config::new("t/v1", ISSUER, "example.com", "E", &["https://example.com"]).unwrap(),
        keys: Keys::new(&[9; 32], "t/v1").unwrap(),
        seen: Seen::default(),
    }
}

impl World {
    fn ctx(&self, now: UnixTime) -> Ctx<'_> {
        Ctx { now, millis: 0, tenant: Tenant::ROOT, config: &self.config, keys: &self.keys, ip: None, device: None }
    }

    fn check(&self, now: UnixTime, proof: &str, target: Target<'_>) -> Result<Proof, Error> {
        verify(&self.ctx(now), &self.seen, proof, target)
    }
}

const GET: Target<'static> = Target { method: "GET", path: "/v1/x", token: Some("tok") };

fn proof(w: &World, key: &SigningKey, seed: u8) -> String {
    let nonce = nonce(&w.keys, NOW).unwrap();
    prove(key, NOW, &mut Seq(seed), ISSUER, GET, Some(&nonce)).unwrap()
}

fn keys() -> [SigningKey; 2] {
    [SigningKey::ed25519(&[1; 32]), SigningKey::es256(&[1; 32]).unwrap()]
}

#[test]
fn both_algorithms_and_one_use() {
    let w = world();
    for key in keys() {
        let p = proof(&w, &key, 1);
        assert_eq!(w.check(NOW, &p, GET).unwrap().jkt, key.public().thumbprint());
        assert_eq!(w.check(NOW, &p, GET).err(), Some(Error(Code::DpopProof)), "second use");
    }
}

#[test]
fn every_part_of_the_target_counts() {
    let w = world();
    let key = SigningKey::ed25519(&[1; 32]);
    let p = proof(&w, &key, 1);
    for t in [
        Target { method: "POST", ..GET },
        Target { path: "/v1/y", ..GET },
        Target { path: "/v1/x/", ..GET },
        Target { token: Some("other"), ..GET },
        Target { token: None, ..GET },
    ] {
        assert_eq!(w.check(NOW, &p, t).err(), Some(Error(Code::DpopProof)), "{t:?}");
    }
    for (now, ok) in [(NOW.0 - 60, true), (NOW.0 - 61, false), (NOW.0 + 60, true), (NOW.0 + 61, false)] {
        let w = world();
        assert_eq!(w.check(UnixTime(now), &p, GET).is_ok(), ok, "{now}");
    }
}

#[test]
fn nonces_come_from_this_server_and_expire() {
    let w = world();
    let key = SigningKey::ed25519(&[1; 32]);
    let make = |nonce: Option<&str>, now| prove(&key, now, &mut Seq(1), ISSUER, GET, nonce).unwrap();
    let need = Some(Error(Code::DpopNonce));
    assert_eq!(w.check(NOW, &make(None, NOW), GET).err(), need);
    assert_eq!(w.check(NOW, &make(Some("AAAAAAAAAAAAAAAAAAAAAA"), NOW), GET).err(), need);
    let start = UnixTime(NOW.0 / 300 * 300);
    let old = nonce(&w.keys, start).unwrap();
    let last = UnixTime(start.0 + 599);
    assert!(w.check(last, &make(Some(&old), last), GET).is_ok());
    let late = UnixTime(start.0 + 600);
    assert_eq!(w.check(late, &make(Some(&old), late), GET).err(), need);
    let other = Keys::new(&[8; 32], "t/v1").unwrap();
    assert_eq!(w.check(NOW, &make(Some(&nonce(&other, NOW).unwrap()), NOW), GET).err(), need);
}

fn forge(key: &SigningKey, edit: impl Fn(&mut Value, &mut Value), w: &World) -> String {
    let mut header = json!({ "typ": "dpop+jwt", "alg": key.algorithm().jose(), "jwk": key.public().jwk() });
    let mut claims = json!({ "jti": "a", "htm": "GET", "htu": "https://api.example.com/v1/x", "iat": NOW.0,
        "ath": ath("tok"), "nonce": nonce(&w.keys, NOW).unwrap() });
    edit(&mut header, &mut claims);
    let input = format!("{}.{}", b64(header.to_string().as_bytes()), b64(claims.to_string().as_bytes()));
    format!("{input}.{}", b64(&key.sign(input.as_bytes())))
}

#[test]
fn forged_headers_and_claims() {
    let w = world();
    for key in keys() {
        assert!(w.check(NOW, &forge(&key, |_, _| (), &w), GET).is_ok());
        let edits: Vec<fn(&mut Value, &mut Value)> = std::vec![
            |h, _| h["typ"] = "JWT".into(),
            |h, _| h["alg"] = "none".into(),
            |h, _| h["alg"] = "HS256".into(),
            |h, _| h["kid"] = "x".into(),
            |h, _| h["jwk"]["d"] = "AA".into(),
            |h, _| h["jwk"]["x"] = "AA".into(),
            |h, _| *h = json!({ "typ": "dpop+jwt", "alg": h["alg"] }),
            |h, _| h["jwk"] = serde_json::to_value(SigningKey::ed25519(&[7; 32]).public().jwk()).unwrap(),
            |_, c| c["jti"] = "".into(),
            |_, c| c["jti"] = "x".repeat(65).into(),
            |_, c| c["htu"] = "https://evil.example.com/v1/x".into(),
            |_, c| c["htu"] = "https://api.example.com.evil/v1/x".into(),
            |_, c| c["iat"] = "now".into(),
        ];
        for (i, edit) in edits.iter().enumerate() {
            let got = w.check(NOW, &forge(&key, edit, &w), GET).err();
            assert_eq!(got, Some(Error(Code::DpopProof)), "edit {i}");
        }
    }
}

#[test]
fn assertions() {
    let w = world();
    let aud = "https://api.example.com/oauth/token";
    for key in keys() {
        let text = assertion(&key, NOW, &mut Seq(1), "dev", aud).unwrap();
        assert_eq!(assertion_subject(&text).unwrap(), "dev");
        let check = |text: &str, k: &SigningKey, sub: &str, aud: &str, now: UnixTime| {
            verify_assertion(&w.ctx(now), &Seen::default(), text, &k.public(), sub, aud).is_ok()
        };
        assert!(check(&text, &key, "dev", aud, NOW));
        assert!(check(&text, &key, "dev", aud, NOW.plus(299)) && !check(&text, &key, "dev", aud, NOW.plus(300)));
        assert!(!check(&text, &key, "other", aud, NOW) && !check(&text, &key, "dev", "x", NOW));
        assert!(!check(&text, &SigningKey::ed25519(&[2; 32]), "dev", aud, NOW));
        let seen = Seen::default();
        let once = || verify_assertion(&w.ctx(NOW), &seen, &text, &key.public(), "dev", aud);
        assert!(once().is_ok() && once().is_err(), "one use");
    }
}
