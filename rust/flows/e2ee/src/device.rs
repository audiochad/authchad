//! The identity key, sealed to a user device by the client that approves it. HPKE (RFC 9180), base mode, HKDF-SHA256
//! and ChaCha20-Poly1305, with one of two KEMs ([`DeviceSuite`]): `xwing` (X-Wing, ML-KEM-768 with X25519, which
//! refuses non-contributory X25519 results) for new devices, and `x25519` (DHKEM(X25519, HKDF-SHA256)) for devices
//! from before. The server stores the envelope and cannot open it.

use alloc::vec::Vec;

use auth_chad_core::encoding::labelled;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{DeviceSuite, Envelope as Row};
use auth_chad_core::{Ctx, DeviceId, Error, Reader, UserId, Write};
use serde::{Deserialize, Serialize};

use crate::SECRET_LEN;

/// The method of a device envelope's row.
pub const DEVICE_METHOD: &str = "device";

/// The identity secret, sealed to the encryption key of one user device. `enc` has the length of its suite.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(try_from = "Wire")]
pub struct DeviceEnvelope {
    pub suite: DeviceSuite,
    /// The encapsulated key of HPKE.
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    pub enc: Vec<u8>,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub ciphertext: [u8; SECRET_LEN],
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub tag: [u8; 16],
}

/// The JSON form. A client from before the suites sends none: its envelope is `x25519`.
#[derive(Deserialize)]
struct Wire {
    #[serde(default = "old_suite")]
    suite: DeviceSuite,
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    enc: Vec<u8>,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    ciphertext: [u8; SECRET_LEN],
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    tag: [u8; 16],
}

const fn old_suite() -> DeviceSuite {
    DeviceSuite::X25519
}

impl TryFrom<Wire> for DeviceEnvelope {
    type Error = &'static str;

    fn try_from(w: Wire) -> Result<Self, Self::Error> {
        if w.enc.len() != w.suite.enc_len() {
            return Err("enc does not fit the suite");
        }
        Ok(Self { suite: w.suite, enc: w.enc, ciphertext: w.ciphertext, tag: w.tag })
    }
}

impl DeviceEnvelope {
    /// `enc`, the ciphertext and the tag. The suite is stored beside them.
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.enc[..], &self.ciphertext, &self.tag].concat()
    }

    pub fn from_bytes(suite: DeviceSuite, bytes: &[u8]) -> Option<Self> {
        if bytes.len() != suite.enc_len() + SECRET_LEN + 16 {
            return None;
        }
        let (enc, rest) = bytes.split_at_checked(suite.enc_len())?;
        let (ciphertext, rest) = rest.split_first_chunk()?;
        Some(Self { suite, enc: enc.into(), ciphertext: *ciphertext, tag: rest.try_into().ok()? })
    }
}

/// What a device envelope is bound to: the realm's namespace, the user (the application's text form, as in
/// [`Context`](crate::Context)) and the device.
#[derive(Clone, Copy, Debug)]
pub struct DeviceContext<'a> {
    pub namespace: &'a str,
    pub user: &'a str,
    pub device: DeviceId,
}

impl DeviceContext<'_> {
    /// The `info` of HPKE. It is the same for both suites.
    pub fn info(&self) -> Vec<u8> {
        labelled(&[self.namespace, "/identity-to-device"], &[self.user.as_bytes(), &self.device.0])
    }
}

fn row(ctx: &Ctx<'_>, user: UserId, device: DeviceId, envelope: &DeviceEnvelope) -> Row {
    Row {
        user,
        kid: Row::device_kid(device),
        method: DEVICE_METHOD.into(),
        envelope: envelope.to_bytes(),
        created: ctx.now,
        suite: Some(envelope.suite),
    }
}

/// The write that stores a device's envelope. It belongs to the commit that approves the device.
pub fn attach_device(ctx: &Ctx<'_>, user: UserId, device: DeviceId, envelope: &DeviceEnvelope) -> Write {
    Write::insert(row(ctx, user, device, envelope))
}

/// The write that stores a device's envelope, in place of the one it has: the old envelope is gone in the same commit.
/// For an approval of an existing device with a new encryption key.
pub async fn store_device(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    user: UserId,
    device: DeviceId,
    envelope: &DeviceEnvelope,
) -> Result<Write, Error> {
    let key = [user.store(), Row::device_kid(device).store()];
    Ok(match reader.get::<Row>(&key).await? {
        Some(old) => old.replace(row(ctx, user, device, envelope)),
        None => attach_device(ctx, user, device, envelope),
    })
}

/// The envelope that was sealed to a user device, if it has one.
pub async fn device_envelope(
    reader: &impl Reader,
    user: UserId,
    device: DeviceId,
) -> Result<Option<DeviceEnvelope>, Error> {
    let key = [user.store(), Row::device_kid(device).store()];
    let Some(found) = reader.get::<Row>(&key).await? else { return Ok(None) };
    let suite = DeviceSuite::or_old(found.row.suite);
    DeviceEnvelope::from_bytes(suite, &found.row.envelope).map(Some).ok_or_else(|| auth_chad_core::Code::Backend.into())
}

#[cfg(feature = "hpke")]
pub use sealing::{DeviceKey, open_on_device, seal_to_device};

#[cfg(feature = "hpke")]
mod sealing {
    use alloc::vec::Vec;
    use core::convert::Infallible;

    use auth_chad_core::Draws;
    use auth_chad_core::rows::DeviceSuite;
    use hpke::kem::{X25519HkdfSha256, XWingRejectNonContrib};
    use hpke::{Deserializable, Kem, OpModeR, OpModeS, Serializable};
    use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

    use super::{DeviceContext, DeviceEnvelope};
    use crate::{OpenError, SECRET_LEN};

    /// The KEM of the suite `xwing`: X-Wing that refuses non-contributory X25519 results.
    type XWingKem = XWingRejectNonContrib;
    type Kdf = hpke::kdf::HkdfSha256;
    type Aead = hpke::aead::ChaCha20Poly1305;

    /// The random source of HPKE: the caller's draws.
    struct Rng<'a, D>(&'a mut D);

    impl<D: Draws> rand_core::TryRng for Rng<'_, D> {
        type Error = Infallible;

        fn try_next_u32(&mut self) -> Result<u32, Infallible> {
            Ok(u32::from_le_bytes(self.0.bytes("hpke")))
        }

        fn try_next_u64(&mut self) -> Result<u64, Infallible> {
            Ok(u64::from_le_bytes(self.0.bytes("hpke")))
        }

        fn try_fill_bytes(&mut self, out: &mut [u8]) -> Result<(), Infallible> {
            self.0.fill("hpke", out);
            Ok(())
        }
    }

    impl<D: Draws> rand_core::TryCryptoRng for Rng<'_, D> {}

    /// A device's private encryption key: 32 bytes for both suites (an X25519 scalar, or the seed of an X-Wing key
    /// pair). It never leaves the device.
    #[derive(Clone, Zeroize, ZeroizeOnDrop)]
    pub struct DeviceKey {
        #[zeroize(skip)]
        suite: DeviceSuite,
        secret: [u8; 32],
    }

    impl DeviceKey {
        /// A new key. New devices use [`DeviceSuite::XWing`].
        pub fn generate(draws: &mut impl Draws, suite: DeviceSuite) -> Self {
            Self { suite, secret: draws.bytes("device_enc_key") }
        }

        pub const fn from_bytes(suite: DeviceSuite, secret: [u8; 32]) -> Self {
            Self { suite, secret }
        }

        pub const fn suite(&self) -> DeviceSuite {
            self.suite
        }

        pub const fn as_bytes(&self) -> &[u8; 32] {
            &self.secret
        }

        /// The public key, for the device request: 32 bytes for `x25519`, 1,216 for `xwing`.
        pub fn public(&self) -> Result<Vec<u8>, OpenError> {
            match self.suite {
                DeviceSuite::X25519 => public::<X25519HkdfSha256>(&self.secret),
                DeviceSuite::XWing => public::<XWingKem>(&self.secret),
            }
        }
    }

    impl core::fmt::Debug for DeviceKey {
        fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
            write!(f, "DeviceKey({}, ..)", self.suite.as_str())
        }
    }

    fn public<K: Kem>(secret: &[u8; 32]) -> Result<Vec<u8>, OpenError> {
        let secret = K::PrivateKey::from_bytes(secret).map_err(|_| OpenError)?;
        Ok(K::sk_to_pk(&secret).to_bytes().to_vec())
    }

    /// HPKE base mode, single shot: seals `buffer` in place with `aad` and returns `enc` and the tag.
    fn seal<K: Kem>(
        draws: &mut impl Draws,
        recipient: &[u8],
        info: &[u8],
        aad: &[u8],
        buffer: &mut [u8],
    ) -> Result<(Vec<u8>, [u8; 16]), OpenError> {
        let key = K::PublicKey::from_bytes(recipient).map_err(|_| OpenError)?;
        let (encapped, tag) = hpke::single_shot_seal_inout_detached_with_rng::<Aead, Kdf, K>(
            &OpModeS::Base,
            &key,
            info,
            buffer.into(),
            aad,
            &mut Rng(draws),
        )
        .map_err(|_| OpenError)?;
        let mut tag_bytes = [0; 16];
        tag_bytes.copy_from_slice(&tag.to_bytes());
        Ok((encapped.to_bytes().to_vec(), tag_bytes))
    }

    /// HPKE base mode, single shot: opens `buffer` in place with `aad`.
    fn open<K: Kem>(
        key: &[u8; 32],
        info: &[u8],
        aad: &[u8],
        enc: &[u8],
        tag: &[u8; 16],
        buffer: &mut [u8],
    ) -> Result<(), OpenError> {
        let secret = K::PrivateKey::from_bytes(key).map_err(|_| OpenError)?;
        let encapped = K::EncappedKey::from_bytes(enc).map_err(|_| OpenError)?;
        let tag = hpke::aead::AeadTag::<Aead>::from_bytes(tag).map_err(|_| OpenError)?;
        hpke::single_shot_open_inout_detached::<Aead, Kdf, K>(
            &OpModeR::Base,
            &secret,
            &encapped,
            info,
            buffer.into(),
            aad,
            &tag,
        )
        .map_err(|_| OpenError)
    }

    /// Seals the identity secret to a device's public key of `suite`. The approving client does this after the person
    /// compared the fingerprint of both device keys.
    pub fn seal_to_device(
        draws: &mut impl Draws,
        suite: DeviceSuite,
        recipient: &[u8],
        context: DeviceContext<'_>,
        secret: &[u8; SECRET_LEN],
    ) -> Result<DeviceEnvelope, OpenError> {
        let mut ciphertext = *secret;
        let info = context.info();
        let sealed = match suite {
            DeviceSuite::X25519 => seal::<X25519HkdfSha256>(draws, recipient, &info, &[], &mut ciphertext),
            DeviceSuite::XWing => seal::<XWingKem>(draws, recipient, &info, &[], &mut ciphertext),
        };
        let Ok((enc, tag)) = sealed else {
            ciphertext.zeroize();
            return Err(OpenError);
        };
        Ok(DeviceEnvelope { suite, enc, ciphertext, tag })
    }

    /// Opens a device's envelope with the device's private key. The key and the envelope have the same suite.
    pub fn open_on_device(
        key: &DeviceKey,
        context: DeviceContext<'_>,
        envelope: &DeviceEnvelope,
    ) -> Result<Zeroizing<[u8; SECRET_LEN]>, OpenError> {
        if key.suite != envelope.suite {
            return Err(OpenError);
        }
        let mut out = Zeroizing::new(envelope.ciphertext);
        let info = context.info();
        let (enc, tag) = (&envelope.enc, &envelope.tag);
        match envelope.suite {
            DeviceSuite::X25519 => open::<X25519HkdfSha256>(&key.secret, &info, &[], enc, tag, out.as_mut_slice())?,
            DeviceSuite::XWing => open::<XWingKem>(&key.secret, &info, &[], enc, tag, out.as_mut_slice())?,
        }
        Ok(out)
    }

    /// The official vectors (`tests/vectors/official/hpke.json`) on the private `seal` and `open` that the public
    /// functions call, with the vectors' ephemeral input as the draws.
    #[cfg(test)]
    mod conformance {
        #![allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]

        use alloc::vec::Vec;

        use auth_chad_core::Draws;
        use hpke::aead::Aead as _;
        use hpke::kdf::Kdf as _;
        use hpke::kem::X25519HkdfSha256;
        use hpke::{Deserializable, Kem};
        use serde_json::Value;

        use auth_chad_core::DeviceId;
        use auth_chad_core::rows::DeviceSuite;
        use hpke::kem::XWing;
        use sha2::{Digest, Sha256};

        use super::super::{DeviceContext, DeviceEnvelope};
        use super::{Aead, DeviceKey, Kdf, SECRET_LEN, XWingKem, open, open_on_device, public, seal, seal_to_device};

        const FILE: &str = include_str!("../tests/vectors/official/hpke.json");

        /// Gives the vector's bytes in order, once. A draw past the end or a byte left over fails the test.
        struct Exact(Vec<u8>, usize);

        impl Exact {
            fn new(bytes: Vec<u8>) -> Self {
                Self(bytes, 0)
            }

            fn used_all(&self) -> bool {
                self.1 == self.0.len()
            }
        }

        impl Draws for Exact {
            fn fill(&mut self, _: &'static str, out: &mut [u8]) {
                let end = self.1 + out.len();
                out.copy_from_slice(self.0.get(self.1..end).expect("more draws than the vector has"));
                self.1 = end;
            }
        }

        fn unhex(v: &Value) -> Vec<u8> {
            let text = v.as_str().unwrap();
            (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
        }

        fn file() -> Value {
            serde_json::from_str(FILE).unwrap()
        }

        /// One HPKE vector of base mode, encryption 0: the recipient's public key, the sealed bytes from the
        /// vector's `ikmE`, and opening them. Both with the vector's `aad`.
        fn hpke_vector<K: Kem>(v: &Value) {
            assert_eq!(v["mode"], 0);
            assert_eq!(v["kem_id"], K::KEM_ID);
            assert_eq!(v["kdf_id"], Kdf::KDF_ID);
            assert_eq!(v["aead_id"], Aead::AEAD_ID);
            let sk: [u8; 32] = unhex(&v["skRm"]).try_into().unwrap();
            let (pk, info, enc) = (unhex(&v["pkRm"]), unhex(&v["info"]), unhex(&v["enc"]));
            assert_eq!(public::<K>(&sk).unwrap(), pk);
            let e = &v["encryptions"][0];
            let (aad, pt, ct) = (unhex(&e["aad"]), unhex(&e["pt"]), unhex(&e["ct"]));
            let (body, tag) = ct.split_at(ct.len() - 16);
            let tag: [u8; 16] = tag.try_into().unwrap();

            let mut draws = Exact::new(unhex(&v["ikmE"]));
            let mut buffer = pt.clone();
            let (sealed_enc, sealed_tag) = seal::<K>(&mut draws, &pk, &info, &aad, &mut buffer).unwrap();
            assert!(draws.used_all(), "ikmE is the whole ephemeral input");
            assert_eq!(sealed_enc, enc);
            assert_eq!(buffer, body);
            assert_eq!(sealed_tag, tag);

            let mut buffer = body.to_vec();
            open::<K>(&sk, &info, &aad, &enc, &tag, &mut buffer).unwrap();
            assert_eq!(buffer, pt);
            let mut buffer = body.to_vec();
            assert!(open::<K>(&sk, &info, &[], &enc, &tag, &mut buffer).is_err(), "the aad is bound");
        }

        #[test]
        fn rfc9180_a_2_1_x25519() {
            let f = file();
            assert_eq!(f["rfc9180"]["vector"]["kem_id"], 0x0020);
            hpke_vector::<X25519HkdfSha256>(&f["rfc9180"]["vector"]);
        }

        #[test]
        fn hpke_pq_a_5_xwing() {
            let f = file();
            assert_eq!(f["hpke_pq"]["vector"]["kem_id"], 0x647a);
            hpke_vector::<XWingKem>(&f["hpke_pq"]["vector"]);
        }

        /// X-Wing draft 11: key generation from the seed (`public`), encapsulation from `eseed` (the `enc` of `seal`)
        /// and decapsulation by the same KEM type.
        #[test]
        fn xwing_kem() {
            type K = XWingKem;
            let f = file();
            let vectors = f["xwing_kem"]["vectors"].as_array().unwrap();
            assert_eq!(vectors.len(), 3);
            for v in vectors {
                let sk: [u8; 32] = unhex(&v["sk"]).try_into().unwrap();
                assert_eq!(unhex(&v["seed"]), sk);
                let (pk, ct) = (unhex(&v["pk"]), unhex(&v["ct"]));
                assert_eq!(public::<K>(&sk).unwrap(), pk);

                let mut draws = Exact::new(unhex(&v["eseed"]));
                let (enc, _) = seal::<K>(&mut draws, &pk, &[], &[], &mut []).unwrap();
                assert!(draws.used_all(), "eseed is the whole ephemeral input");
                assert_eq!(enc, ct);

                let secret = <K as Kem>::PrivateKey::from_bytes(&sk).unwrap();
                let encapped = <K as Kem>::EncappedKey::from_bytes(&ct).unwrap();
                let shared = K::decap(&secret, None, &encapped).unwrap();
                assert_eq!(shared.0.as_slice(), unhex(&v["ss"]).as_slice());
            }
        }

        fn unhex_str(text: &str) -> Vec<u8> {
            unhex(&Value::from(text))
        }

        const DEVICE: [u8; 16] = [16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31];
        const KEY: &str = "404142434445464748494a4b4c4d4e4f505152535455565758595a5b5c5d5e5f";
        const SECRET: &str = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f\
                              202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";
        const IKM_E: &str = "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f\
                             a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";

        fn context() -> DeviceContext<'static> {
            DeviceContext { namespace: "example/v1", user: "user-1", device: DeviceId(DEVICE) }
        }

        fn key(suite: DeviceSuite) -> DeviceKey {
            DeviceKey::from_bytes(suite, unhex_str(KEY).try_into().unwrap())
        }

        /// The envelope of `suite` from the public `seal_to_device`, with `ikm_len` bytes of `IKM_E` as the draws.
        fn sealed(suite: DeviceSuite, ikm_len: usize) -> DeviceEnvelope {
            let mut draws = Exact::new(unhex_str(IKM_E)[..ikm_len].to_vec());
            let secret: [u8; SECRET_LEN] = unhex_str(SECRET).try_into().unwrap();
            let public = key(suite).public().unwrap();
            let e = seal_to_device(&mut draws, suite, &public, context(), &secret).unwrap();
            assert!(draws.used_all());
            e
        }

        /// The `info` of the spec 12 profile, written out: namespace, label, then each part with its length.
        #[test]
        fn info_is_the_profile() {
            let spelled =
                [&b"example/v1"[..], b"/identity-to-device", &[0, 0, 0, 6], b"user-1", &[0, 0, 0, 16], &DEVICE]
                    .concat();
            assert_eq!(context().info(), spelled);
            assert_eq!(
                spelled,
                unhex_str(
                    "6578616d706c652f76312f6964656e746974792d746f2d646576696365\
                     00000006757365722d3100000010101112131415161718191a1b1c1d1e1f"
                )
            );
        }

        /// Known answers of the public functions for both suites, and the KEM that each suite uses: the private
        /// `open` with that KEM and the profile's `info` opens the envelope, the other suite's KEM does not.
        #[test]
        fn public_functions_known_answers() {
            let secret = unhex_str(SECRET);
            let info = context().info();
            let x = sealed(DeviceSuite::X25519, 32);
            assert_eq!(x.enc, unhex_str("7af03df159e2d75751c1a88eb5a9e87988f138dce7596ebda3ad7f0bb04a8734"));
            assert_eq!(
                x.ciphertext.to_vec(),
                unhex_str(
                    "f2d446c57dded7d6f07c3128403779a253fbe756792ab69d6ebfb4567844e928\
                     bbbc2c0f9f54306223bbe800f21915a19bbf968b7bea6045f9dcb22b25489a67"
                )
            );
            assert_eq!(x.tag.to_vec(), unhex_str("363a02c0249166f750f1ffaf75053e1c"));

            let w = sealed(DeviceSuite::XWing, 64);
            assert_eq!(
                Sha256::digest(&w.enc).to_vec(),
                unhex_str("baebb646becdf855b22c4aefdc7ac346067ea1a61a600ee44768c2b5014d77cd")
            );
            assert_eq!(
                w.ciphertext.to_vec(),
                unhex_str(
                    "53420f0c420f6337e7c604ac1ffbf9e014f1082234bca548ba65b30ea1345872\
                     7f630055e256186557fa4d1f3335504814f5e40e1146b695336c6991d7c1c549"
                )
            );
            assert_eq!(w.tag.to_vec(), unhex_str("cfc8313cf08c45f0f374e62abc77cd6a"));

            for (suite, e) in [(DeviceSuite::X25519, &x), (DeviceSuite::XWing, &w)] {
                assert_eq!(open_on_device(&key(suite), context(), e).unwrap().to_vec(), secret);
            }
            let sk: [u8; 32] = unhex_str(KEY).try_into().unwrap();
            let try_open = |e: &DeviceEnvelope, xwing: bool| {
                let mut buffer = e.ciphertext.to_vec();
                let opened = if xwing {
                    open::<XWingKem>(&sk, &info, &[], &e.enc, &e.tag, &mut buffer)
                } else {
                    open::<X25519HkdfSha256>(&sk, &info, &[], &e.enc, &e.tag, &mut buffer)
                };
                opened.is_ok() && buffer == secret
            };
            assert!(try_open(&x, false));
            assert!(!try_open(&x, true), "an x25519 envelope does not open with the X-Wing KEM");
            assert!(try_open(&w, true));
            assert!(!try_open(&w, false), "an xwing envelope does not open with the X25519 KEM");
        }

        /// The low-order X25519 u-coordinates 0, 1 and p - 1: with any clamped scalar, the shared secret is all zeros.
        fn low_order() -> [[u8; 32]; 3] {
            let mut minus_one = [0xff; 32];
            minus_one[0] = 0xec;
            minus_one[31] = 0x7f;
            let mut one = [0; 32];
            one[0] = 1;
            [[0; 32], one, minus_one]
        }

        /// `XWingKem` refuses at decapsulation an `enc` whose X25519 part (its last 32 bytes) gives an
        /// all-zero X25519 shared secret. Plain `XWing` accepts it. The sender does not check the public key.
        #[test]
        fn xwing_refuses_non_contributory_enc() {
            let honest = sealed(DeviceSuite::XWing, 64);
            let sk: [u8; 32] = unhex_str(KEY).try_into().unwrap();
            let ml_kem_len = honest.enc.len() - 32;
            for point in low_order() {
                let enc = [&honest.enc[..ml_kem_len], &point].concat();
                let encapped = <XWing as Kem>::EncappedKey::from_bytes(&enc).unwrap();
                let plain = <XWing as Kem>::PrivateKey::from_bytes(&sk).unwrap();
                assert!(XWing::decap(&plain, None, &encapped).is_ok(), "plain X-Wing accepts it");
                let strict = <XWingKem as Kem>::PrivateKey::from_bytes(&sk).unwrap();
                assert!(XWingKem::decap(&strict, None, &encapped).is_err());
                let changed = DeviceEnvelope { enc, ..honest.clone() };
                assert!(open_on_device(&key(DeviceSuite::XWing), context(), &changed).is_err());
            }

            let public = key(DeviceSuite::XWing).public().unwrap();
            let ml_kem_key_len = public.len() - 32;
            let secret: [u8; SECRET_LEN] = unhex_str(SECRET).try_into().unwrap();
            for point in low_order() {
                let weak = [&public[..ml_kem_key_len], &point].concat();
                let mut draws = Exact::new(unhex_str(IKM_E));
                assert!(
                    seal_to_device(&mut draws, DeviceSuite::XWing, &weak, context(), &secret).is_ok(),
                    "the sender does not check the X25519 part of the key"
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use auth_chad_testing::{World, block_on};

    fn sample(suite: DeviceSuite) -> DeviceEnvelope {
        DeviceEnvelope { suite, enc: alloc::vec![1; suite.enc_len()], ciphertext: [2; SECRET_LEN], tag: [3; 16] }
    }

    #[test]
    fn bytes_round_trip() {
        for suite in DeviceSuite::ALL {
            let e = sample(suite);
            assert_eq!(DeviceEnvelope::from_bytes(suite, &e.to_bytes()), Some(e.clone()));
            assert_eq!(DeviceEnvelope::from_bytes(suite, e.to_bytes().get(1..).unwrap()), None);
        }
        assert_eq!(DeviceEnvelope::from_bytes(DeviceSuite::XWing, &sample(DeviceSuite::X25519).to_bytes()), None);
        let a = DeviceContext { namespace: "t/v1", user: "u", device: DeviceId([4; 16]) };
        for other in [
            DeviceContext { namespace: "x/v1", ..a },
            DeviceContext { user: "v", ..a },
            DeviceContext { device: DeviceId([5; 16]), ..a },
        ] {
            assert_ne!(other.info(), a.info());
        }
    }

    #[test]
    fn json_names_the_suite_and_an_old_one_is_x25519() {
        let x = sample(DeviceSuite::X25519);
        let mut json = serde_json::to_value(&x).unwrap();
        assert_eq!(json["suite"], "x25519");
        assert_eq!(serde_json::from_value::<DeviceEnvelope>(json.clone()).unwrap(), x);
        json.as_object_mut().unwrap().remove("suite");
        assert_eq!(serde_json::from_value::<DeviceEnvelope>(json.clone()).unwrap(), x, "a client from before");
        json["suite"] = "xwing".into();
        assert!(serde_json::from_value::<DeviceEnvelope>(json.clone()).is_err(), "enc too short for xwing");
        json["suite"] = "kyber".into();
        assert!(serde_json::from_value::<DeviceEnvelope>(json).is_err());
        let w = sample(DeviceSuite::XWing);
        assert_eq!(serde_json::from_value::<DeviceEnvelope>(serde_json::to_value(&w).unwrap()).unwrap(), w);
    }

    #[test]
    fn rows() {
        use auth_chad_core::Store;
        block_on(async {
            let w = World::default();
            let (ctx, user, device) = (w.ctx(), UserId([1; 16]), DeviceId([2; 16]));
            let e = sample(DeviceSuite::X25519);
            assert_eq!(device_envelope(&w.store, user, device).await, Ok(None));
            w.store.commit([attach_device(&ctx, user, device, &e)].into()).await.unwrap();
            assert_eq!(device_envelope(&w.store, user, device).await, Ok(Some(e)));
            assert_eq!(device_envelope(&w.store, UserId([9; 16]), device).await, Ok(None));
            let next = sample(DeviceSuite::XWing);
            let write = store_device(&ctx, &w.store, user, device, &next).await.unwrap();
            w.store.commit([write].into()).await.unwrap();
            assert_eq!(device_envelope(&w.store, user, device).await, Ok(Some(next)), "the old envelope is gone");
        });
    }

    #[test]
    fn a_row_without_a_suite_is_x25519() {
        use auth_chad_core::Store;
        block_on(async {
            let w = World::default();
            let (ctx, user, device) = (w.ctx(), UserId([1; 16]), DeviceId([2; 16]));
            let e = sample(DeviceSuite::X25519);
            let old = Row { suite: None, ..row(&ctx, user, device, &e) };
            w.store.commit([Write::insert(old)].into()).await.unwrap();
            assert_eq!(device_envelope(&w.store, user, device).await, Ok(Some(e)));
        });
    }

    #[cfg(feature = "hpke")]
    #[test]
    fn seal_open_and_binding() {
        use auth_chad_testing::SeqDraws;
        for suite in DeviceSuite::ALL {
            let mut draws = SeqDraws::default();
            let key = DeviceKey::generate(&mut draws, suite);
            let public = key.public().unwrap();
            assert_eq!(public.len(), suite.key_len());
            let context = DeviceContext { namespace: "t/v1", user: "u", device: DeviceId([4; 16]) };
            let e = seal_to_device(&mut draws, suite, &public, context, &[7; SECRET_LEN]).unwrap();
            assert_eq!((e.suite, e.enc.len()), (suite, suite.enc_len()));
            assert_eq!(*open_on_device(&key, context, &e).unwrap(), [7; SECRET_LEN]);
            assert_ne!(e.ciphertext, [7; SECRET_LEN]);
            let other = DeviceKey::generate(&mut draws, suite);
            assert!(open_on_device(&other, context, &e).is_err());
            let crossed = DeviceKey::from_bytes(
                if suite == DeviceSuite::XWing { DeviceSuite::X25519 } else { DeviceSuite::XWing },
                *key.as_bytes(),
            );
            assert!(open_on_device(&crossed, context, &e).is_err(), "{suite:?}");
            for c in [
                DeviceContext { namespace: "x/v1", ..context },
                DeviceContext { user: "v", ..context },
                DeviceContext { device: DeviceId([5; 16]), ..context },
            ] {
                assert!(open_on_device(&key, c, &e).is_err(), "{c:?}");
            }
            for i in 0..e.to_bytes().len() {
                let mut bytes = e.to_bytes();
                *bytes.get_mut(i).unwrap() ^= 1;
                let changed = DeviceEnvelope::from_bytes(suite, &bytes).unwrap();
                assert!(open_on_device(&key, context, &changed).is_err(), "{suite:?} byte {i}");
            }
            let wrong_length = seal_to_device(&mut draws, suite, &public[1..], context, &[7; SECRET_LEN]);
            assert!(wrong_length.is_err());
            assert_eq!(std::format!("{key:?}"), std::format!("DeviceKey({}, ..)", suite.as_str()));
        }
    }
}
