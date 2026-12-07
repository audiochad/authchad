use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::b64;
use auth_chad_keys::SigningKey;

use crate::cbor::write;

/// A passkey in software, for tests.
#[derive(Debug)]
pub struct SoftAuthenticator {
    key: SigningKey,
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub origin: String,
}

#[derive(Clone, Debug)]
pub struct Created {
    pub client_data_json: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct Asserted {
    pub client_data_json: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

impl SoftAuthenticator {
    pub fn new(seed: u8, rp_id: &str, origin: &str) -> Option<Self> {
        Some(Self {
            key: SigningKey::es256(&[seed.max(1); 32]).ok()?,
            credential_id: vec![seed; 16],
            rp_id: rp_id.into(),
            origin: origin.into(),
        })
    }

    fn client_data(&self, kind: &str, challenge: &[u8]) -> Vec<u8> {
        format!(r#"{{"type":"{kind}","challenge":"{}","origin":"{}"}}"#, b64(challenge), self.origin).into_bytes()
    }

    pub fn auth_data(&self, flags: u8, count: u32, tail: &[u8]) -> Vec<u8> {
        let mut out = sha256(self.rp_id.as_bytes()).to_vec();
        out.push(flags);
        out.extend_from_slice(&count.to_be_bytes());
        out.extend_from_slice(tail);
        out
    }

    pub fn cose(&self) -> Vec<u8> {
        let jwk = self.key.public().jwk();
        let part = |v: Option<String>| v.and_then(|v| auth_chad_core::encoding::unb64(&v).ok()).unwrap_or_default();
        let mut out = Vec::new();
        write::map(&mut out, 5);
        for (k, v) in [(1, 2), (3, -7), (-1, 1)] {
            write::int(&mut out, k);
            write::int(&mut out, v);
        }
        write::int(&mut out, -2);
        write::bytes(&mut out, &part(jwk.x));
        write::int(&mut out, -3);
        write::bytes(&mut out, &part(jwk.y));
        out
    }

    pub fn attested_data(&self) -> Vec<u8> {
        let mut tail = vec![0; 16];
        tail.extend_from_slice(&u16::try_from(self.credential_id.len()).unwrap_or(0).to_be_bytes());
        tail.extend_from_slice(&self.credential_id);
        tail.extend_from_slice(&self.cose());
        tail
    }

    pub fn create(&self, challenge: &[u8]) -> Created {
        self.create_counted(challenge, 0)
    }

    pub fn create_counted(&self, challenge: &[u8], count: u32) -> Created {
        let auth = self.auth_data(0x45, count, &self.attested_data());
        let mut attestation_object = Vec::new();
        write::map(&mut attestation_object, 3);
        write::text(&mut attestation_object, "fmt");
        write::text(&mut attestation_object, "none");
        write::text(&mut attestation_object, "attStmt");
        write::map(&mut attestation_object, 0);
        write::text(&mut attestation_object, "authData");
        write::bytes(&mut attestation_object, &auth);
        Created { client_data_json: self.client_data("webauthn.create", challenge), attestation_object }
    }

    /// The soft authenticator's key is ES256, which always signs.
    pub fn sign_assertion(&self, client_data_json: &[u8], flags: u8, count: u32, tail: &[u8]) -> Asserted {
        let authenticator_data = self.auth_data(flags, count, tail);
        let mut msg = authenticator_data.clone();
        msg.extend_from_slice(&sha256(client_data_json));
        Asserted {
            client_data_json: client_data_json.to_vec(),
            authenticator_data,
            signature: self.key.sign_der(&msg).unwrap_or_default(),
        }
    }

    pub fn get(&self, challenge: &[u8], count: u32) -> Asserted {
        self.sign_assertion(&self.client_data("webauthn.get", challenge), 0x05, count, &[])
    }
}

impl Asserted {
    pub fn input(&self) -> crate::AssertionInput<'_> {
        crate::AssertionInput {
            client_data_json: &self.client_data_json,
            authenticator_data: &self.authenticator_data,
            signature: &self.signature,
        }
    }
}
