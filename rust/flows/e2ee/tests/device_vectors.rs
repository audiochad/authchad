//! The device envelope's vectors in `tests/vectors/device-envelope.json`. `AUTH_CHAD_BLESS=1` writes the file again.
#![cfg(feature = "hpke")]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing)]

use auth_chad_core::{DeviceId, Draws};
use auth_chad_e2ee::{DeviceContext, DeviceEnvelope, DeviceKey, SECRET_LEN, open_on_device, seal_to_device};
use serde_json::{Value, json};

const FILE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/vectors/device-envelope.json");

/// Draws that give the same bytes each time: the ephemeral input of HPKE.
struct Fixed([u8; 32]);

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

fn unhex<const N: usize>(v: &Value) -> [u8; N] {
    let text = v.as_str().unwrap();
    let bytes: Vec<u8> = (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect();
    bytes.try_into().unwrap()
}

fn seq<const N: usize>(start: u8) -> [u8; N] {
    core::array::from_fn(|i| start.wrapping_add(u8::try_from(i % 256).unwrap()))
}

fn generated() -> Value {
    let key = DeviceKey::from_bytes(seq(0x40));
    let ikm: [u8; 32] = seq(0x80);
    let secret: [u8; SECRET_LEN] = seq(0x00);
    let device = DeviceId(seq(0x10));
    let context = DeviceContext { namespace: "example/v1", user: "user-1", device };
    let sealed = seal_to_device(&mut Fixed(ikm), &key.public().unwrap(), context, &secret).unwrap();
    let wrong = |namespace: &str, user: &str, device: [u8; 16]| json!({ "namespace": namespace, "user": user, "device": hex(&device) });
    json!({
        "suite": "HPKE base mode: DHKEM(X25519, HKDF-SHA256), HKDF-SHA256, ChaCha20-Poly1305; empty aad",
        "info": "labelled([namespace, \"/identity-to-device\"], [user, device]): the labels, then each part with its length as 4 bytes big-endian",
        "valid": {
            "namespace": context.namespace,
            "user": context.user,
            "device": hex(&device.0),
            "device_id": device.to_string(),
            "skRm": hex(key.as_bytes()),
            "pkRm": hex(&key.public().unwrap()),
            "ikmE": hex(&ikm),
            "secret": hex(&secret),
            "info_bytes": hex(&context.info()),
            "enc": hex(&sealed.enc),
            "ciphertext": hex(&sealed.ciphertext),
            "tag": hex(&sealed.tag),
            "envelope_json": sealed,
        },
        "do_not_open": [
            wrong("other/v1", "user-1", device.0),
            wrong("example/v1", "user-2", device.0),
            wrong("example/v1", "user-1", seq(0x11)),
        ],
        "wrong_skRm": hex(&seq::<32>(0x41)),
    })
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
    let v = &file["valid"];
    let device = DeviceId(unhex(&v["device"]));
    let context =
        DeviceContext { namespace: v["namespace"].as_str().unwrap(), user: v["user"].as_str().unwrap(), device };
    assert_eq!(hex(&context.info()), v["info_bytes"].as_str().unwrap());
    let key = DeviceKey::from_bytes(unhex(&v["skRm"]));
    assert_eq!(key.public().unwrap(), unhex::<32>(&v["pkRm"]));
    let envelope = DeviceEnvelope { enc: unhex(&v["enc"]), ciphertext: unhex(&v["ciphertext"]), tag: unhex(&v["tag"]) };
    assert_eq!(serde_json::from_value::<DeviceEnvelope>(v["envelope_json"].clone()).unwrap(), envelope);
    let sealed = seal_to_device(&mut Fixed(unhex(&v["ikmE"])), &key.public().unwrap(), context, &unhex(&v["secret"]));
    assert_eq!(sealed.unwrap(), envelope);
    assert_eq!(*open_on_device(key.as_bytes(), context, &envelope).unwrap(), unhex::<SECRET_LEN>(&v["secret"]));
    for c in file["do_not_open"].as_array().unwrap() {
        let other = DeviceContext {
            namespace: c["namespace"].as_str().unwrap(),
            user: c["user"].as_str().unwrap(),
            device: DeviceId(unhex(&c["device"])),
        };
        assert!(open_on_device(key.as_bytes(), other, &envelope).is_err(), "{c}");
    }
    assert!(open_on_device(&unhex(&file["wrong_skRm"]), context, &envelope).is_err());
}
