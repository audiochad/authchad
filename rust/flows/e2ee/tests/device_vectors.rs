//! The device envelope's vectors in `tests/vectors/device-envelope.json`, one set for each suite. `AUTH_CHAD_BLESS=1`
//! writes the file again.
#![cfg(feature = "hpke")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use auth_chad_core::{DeviceId, Draws};
use auth_chad_e2ee::{
    DeviceContext, DeviceEnvelope, DeviceKey, DeviceSuite, SECRET_LEN, open_on_device, seal_to_device,
};
use serde_json::{Value, json};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/device-envelope.json");

/// Draws that give the same bytes each time: the ephemeral input of HPKE. X25519 takes 32 bytes, X-Wing 64.
struct Fixed(Vec<u8>);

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

fn unhex_vec(v: &Value) -> Vec<u8> {
    let text = v.as_str().unwrap();
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn unhex<const N: usize>(v: &Value) -> [u8; N] {
    unhex_vec(v).try_into().unwrap()
}

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(u8::try_from(i % 256).unwrap()))
}

const DEVICE: [u8; 16] =
    [0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e, 0x1f];

fn context() -> DeviceContext<'static> {
    DeviceContext { namespace: "example/v1", user: "user-1", device: DeviceId(DEVICE) }
}

fn suite_vectors(suite: DeviceSuite, text: &str, ikm: &[u8]) -> Value {
    let key = DeviceKey::from_bytes(suite, seq(0x40));
    let secret: [u8; SECRET_LEN] = seq(0x00);
    let context = context();
    let public = key.public().unwrap();
    let sealed = seal_to_device(&mut Fixed(ikm.to_vec()), suite, &public, context, &secret).unwrap();
    json!({
        "suite": text,
        "valid": {
            "namespace": context.namespace,
            "user": context.user,
            "device": hex(&context.device.0),
            "device_id": context.device.to_string(),
            "skRm": hex(key.as_bytes()),
            "pkRm": hex(&public),
            "ikmE": hex(ikm),
            "secret": hex(&secret),
            "info_bytes": hex(&context.info()),
            "enc": hex(&sealed.enc),
            "ciphertext": hex(&sealed.ciphertext),
            "tag": hex(&sealed.tag),
            "envelope_json": sealed,
        },
        "wrong_skRm": hex(&seq::<32>(0x41)),
    })
}

fn generated() -> Value {
    let wrong = |namespace: &str, user: &str, device: [u8; 16]| json!({ "namespace": namespace, "user": user, "device": hex(&device) });
    json!({
        "info": "labelled([namespace, \"/identity-to-device\"], [user, device]): the labels, then each part with its length as 4 bytes big-endian",
        "do_not_open": [
            wrong("other/v1", "user-1", DEVICE),
            wrong("example/v1", "user-2", DEVICE),
            wrong("example/v1", "user-1", seq(0x11)),
        ],
        "x25519": suite_vectors(
            DeviceSuite::X25519,
            "HPKE base mode: DHKEM(X25519, HKDF-SHA256) (0x0020), HKDF-SHA256, ChaCha20-Poly1305; empty aad",
            &seq::<32>(0x80),
        ),
        "xwing": suite_vectors(
            DeviceSuite::XWing,
            "HPKE base mode: X-Wing (0x647a, non-contributory X25519 results refused), HKDF-SHA256, ChaCha20-Poly1305; empty aad; skRm is the 32-byte seed",
            &seq::<64>(0x80),
        ),
    })
}

fn check(file: &Value, suite: DeviceSuite, name: &str) {
    let s = &file[name];
    let v = &s["valid"];
    let device = DeviceId(unhex(&v["device"]));
    let context =
        DeviceContext { namespace: v["namespace"].as_str().unwrap(), user: v["user"].as_str().unwrap(), device };
    assert_eq!(hex(&context.info()), v["info_bytes"].as_str().unwrap());
    let key = DeviceKey::from_bytes(suite, unhex(&v["skRm"]));
    assert_eq!(key.public().unwrap(), unhex_vec(&v["pkRm"]));
    assert_eq!(unhex_vec(&v["pkRm"]).len(), suite.key_len());
    let envelope =
        DeviceEnvelope { suite, enc: unhex_vec(&v["enc"]), ciphertext: unhex(&v["ciphertext"]), tag: unhex(&v["tag"]) };
    assert_eq!(serde_json::from_value::<DeviceEnvelope>(v["envelope_json"].clone()).unwrap(), envelope);
    let ikm = unhex_vec(&v["ikmE"]);
    let sealed = seal_to_device(&mut Fixed(ikm), suite, &key.public().unwrap(), context, &unhex(&v["secret"]));
    assert_eq!(sealed.unwrap(), envelope);
    assert_eq!(*open_on_device(&key, context, &envelope).unwrap(), unhex::<SECRET_LEN>(&v["secret"]));
    for c in file["do_not_open"].as_array().unwrap() {
        let other = DeviceContext {
            namespace: c["namespace"].as_str().unwrap(),
            user: c["user"].as_str().unwrap(),
            device: DeviceId(unhex(&c["device"])),
        };
        assert!(open_on_device(&key, other, &envelope).is_err(), "{c}");
    }
    let wrong = DeviceKey::from_bytes(suite, unhex(&s["wrong_skRm"]));
    assert!(open_on_device(&wrong, context, &envelope).is_err());
}

#[test]
fn device_envelope_vectors() {
    let want = serde_json::to_string_pretty(&generated()).unwrap() + "\n";
    if std::env::var_os("AUTH_CHAD_BLESS").is_some() {
        std::fs::write(FILE, &want).unwrap();
    }
    let text = std::fs::read_to_string(FILE).unwrap_or_default();
    assert_eq!(text, want, "run with AUTH_CHAD_BLESS=1");
    let file: Value = serde_json::from_str(&text).unwrap();
    check(&file, DeviceSuite::X25519, "x25519");
    check(&file, DeviceSuite::XWing, "xwing");
}
