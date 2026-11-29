//! The application data vectors in `tests/vectors/app-data.json`. `AUTH_CHAD_BLESS=1` writes the file again.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use auth_chad_core::Draws;
use auth_chad_e2ee::{DataContext, SECRET_LEN, open_data, seal_data};
use serde_json::{Value, json};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/app-data.json");

struct Fixed([u8; 24]);

impl Draws for Fixed {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        for (o, b) in out.iter_mut().zip(self.0.iter().cycle()) {
            *o = *b;
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, b| {
        use std::fmt::Write as _;
        let _ = write!(out, "{b:02x}");
        out
    })
}

fn unhex(v: &Value) -> Vec<u8> {
    let text = v.as_str().unwrap();
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(u8::try_from(i % 256).unwrap()))
}

fn context(v: &Value) -> DataContext<'_> {
    DataContext {
        namespace: v["namespace"].as_str().unwrap(),
        user: v["user"].as_str().unwrap(),
        purpose: v["purpose"].as_str().unwrap(),
        aad: v["aad"].as_str().unwrap().as_bytes(),
    }
}

fn generated() -> Value {
    let secret: [u8; SECRET_LEN] = seq(0x00);
    let nonce: [u8; 24] = seq(0x60);
    let base = DataContext { namespace: "example/v1", user: "user-1", purpose: "notes", aad: b"note-1" };
    let plaintext = b"a note that only the user can read";
    let sealed = seal_data(&mut Fixed(nonce), &secret, base, plaintext).unwrap();
    let ctx = |c: DataContext<'_>| json!({ "namespace": c.namespace, "user": c.user, "purpose": c.purpose, "aad": std::str::from_utf8(c.aad).unwrap() });
    json!({
        "format": "version (1 byte, 1) || nonce (24) || ciphertext || tag (16); XChaCha20-Poly1305",
        "key": "HKDF-SHA256(ikm = identity secret, no salt, info = u32_be(len(namespace)) || namespace || labelled([\"/app-data-key\"], [user, purpose]))",
        "aad": "u32_be(len(namespace)) || namespace || labelled([\"/app-data\"], [user, purpose, aad])",
        "valid": {
            "context": ctx(base),
            "secret": hex(&secret),
            "nonce": hex(&nonce),
            "plaintext": hex(plaintext),
            "sealed": hex(&sealed),
        },
        "do_not_open": [
            ctx(DataContext { namespace: "other/v1", ..base }),
            ctx(DataContext { user: "user-2", ..base }),
            ctx(DataContext { purpose: "files", ..base }),
            ctx(DataContext { aad: b"note-2", ..base }),
        ],
        "wrong_secret": hex(&seq::<SECRET_LEN>(0x01)),
    })
}

#[test]
fn app_data_vectors() {
    let want = serde_json::to_string_pretty(&generated()).unwrap() + "\n";
    if std::env::var_os("AUTH_CHAD_BLESS").is_some() {
        std::fs::write(FILE, &want).unwrap();
    }
    let text = std::fs::read_to_string(FILE).unwrap_or_default();
    assert_eq!(text, want, "run with AUTH_CHAD_BLESS=1");

    let file: Value = serde_json::from_str(&text).unwrap();
    let v = &file["valid"];
    let secret: [u8; SECRET_LEN] = unhex(&v["secret"]).try_into().unwrap();
    let sealed = unhex(&v["sealed"]);
    let base = context(&v["context"]);
    let again = seal_data(&mut Fixed(unhex(&v["nonce"]).try_into().unwrap()), &secret, base, &unhex(&v["plaintext"]));
    assert_eq!(again.unwrap(), sealed);
    assert_eq!(*open_data(&secret, base, &sealed).unwrap(), unhex(&v["plaintext"]));
    for c in file["do_not_open"].as_array().unwrap() {
        assert!(open_data(&secret, context(c), &sealed).is_err(), "{c}");
    }
    let wrong: [u8; SECRET_LEN] = unhex(&file["wrong_secret"]).try_into().unwrap();
    assert!(open_data(&wrong, base, &sealed).is_err());
}
