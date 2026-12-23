//! Argon2 through the `argon2` crate of `RustCrypto`: a PHC string within bounds, one verify, and a new hash.

use alloc::string::{String, ToString as _};

use argon2::password_hash::phc::{Output, Salt as PhcSalt};
use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher as _, PasswordVerifier, Version};
use auth_chad_core::config::{PASSWORD_MEMORY_MAX_KIB, PASSWORD_PASSES_MAX};
use auth_chad_core::{Code, Error};

/// The most lanes of a hash that the server runs.
const LANES_MAX: u32 = 16;
/// A longer text is no PHC string of a hash that the server runs.
const TEXT_MAX: usize = 512;
/// The length of a new hash.
pub(crate) const OUTPUT_LEN: usize = 32;

/// The lowest memory of an imported hash, in KiB: 8 MiB.
pub const IMPORT_MEMORY_MIN_KIB: u32 = 8 * 1024;
/// The fewest passes of an imported hash.
pub const IMPORT_PASSES_MIN: u32 = 1;

/// What decides the work of a verify: the variant, the version and the parameters, and the lengths.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Shape {
    algorithm: Algorithm,
    version: Version,
    memory: u32,
    passes: u32,
    lanes: u32,
    salt: usize,
    output: usize,
}

impl Shape {
    pub(crate) const fn memory(&self) -> u32 {
        self.memory
    }

    pub(crate) const fn passes(&self) -> u32 {
        self.passes
    }

    /// The shape of a new hash with these costs.
    pub(crate) const fn profile(memory: u32, passes: u32) -> Self {
        Self {
            algorithm: Algorithm::Argon2id,
            version: Version::V0x13,
            memory,
            passes,
            lanes: 1,
            salt: crate::SALT_LEN,
            output: OUTPUT_LEN,
        }
    }

    /// An imported hash must cost at least this much.
    pub(crate) const fn importable(&self) -> bool {
        self.memory >= IMPORT_MEMORY_MIN_KIB && self.passes >= IMPORT_PASSES_MIN && self.output >= 16
    }
}

/// A parsed Argon2 PHC string whose work has an upper bound, so that no row can stop the server.
#[derive(Clone, Debug)]
pub(crate) struct Phc {
    hash: PasswordHash,
    shape: Shape,
}

impl Phc {
    /// `argon2id`, `argon2i` or `argon2d` with a version, parameters, a salt and an output. Every other text is `None`.
    pub(crate) fn parse(text: &str) -> Option<Self> {
        if text.len() > TEXT_MAX {
            return None;
        }
        let hash = PasswordHash::new(text).ok()?;
        let algorithm = Algorithm::try_from(hash.algorithm.as_str()).ok()?;
        let version = Version::try_from(hash.version?).ok()?;
        let params = Params::try_from(&hash).ok()?;
        let (salt, output) = (hash.salt?.len(), hash.hash?.len());
        let shape = Shape {
            algorithm,
            version,
            memory: params.m_cost(),
            passes: params.t_cost(),
            lanes: params.p_cost(),
            salt,
            output,
        };
        let bounded = shape.memory <= PASSWORD_MEMORY_MAX_KIB && shape.passes <= PASSWORD_PASSES_MAX;
        (bounded && shape.lanes <= LANES_MAX).then_some(Self { hash, shape })
    }

    pub(crate) const fn shape(&self) -> &Shape {
        &self.shape
    }

    /// A hash of the same shape that no password opens: a zero salt and a zero output. A verify against it does the same
    /// work as against a real one, and keeps no secret of a person.
    pub(crate) fn dummy(&self) -> Result<Self, Error> {
        let zeros = [0; 64];
        let mut hash = self.hash.clone();
        let salt = zeros.get(..self.shape.salt).ok_or(Code::Backend)?;
        let output = zeros.get(..self.shape.output).ok_or(Code::Backend)?;
        hash.salt = Some(PhcSalt::new(salt).map_err(|_| Code::Backend)?);
        hash.hash = Some(Output::new(output).map_err(|_| Code::Backend)?);
        Ok(Self { hash, shape: self.shape })
    }

    /// One Argon2 run. The `argon2` crate compares the output in constant time.
    pub(crate) fn verify(&self, password: &[u8], secret: Option<&[u8]>) -> bool {
        #[cfg(test)]
        runs::add(&self.shape);
        let argon = match secret {
            Some(secret) => Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, Params::DEFAULT),
            None => Ok(Argon2::default()),
        };
        argon.is_ok_and(|a| PasswordVerifier::<PasswordHash>::verify_password(&a, password, &self.hash).is_ok())
    }

    pub(crate) fn text(&self) -> String {
        self.hash.to_string()
    }
}

/// A new Argon2id hash with the pepper `secret`, as a PHC string.
pub(crate) fn new_hash(password: &[u8], salt: &[u8], secret: &[u8], shape: Shape) -> Result<Phc, Error> {
    let params = Params::new(shape.memory, shape.passes, shape.lanes, Some(shape.output)).map_err(|_| Code::Backend)?;
    let argon = Argon2::new_with_secret(secret, shape.algorithm, shape.version, params).map_err(|_| Code::Backend)?;
    let hash = argon.hash_password_with_salt(password, salt).map_err(|_| Code::Backend)?;
    Ok(Phc { hash, shape })
}

/// Records the Argon2 runs of this thread with their memory and passes, for the tests of equal work.
#[cfg(test)]
pub(crate) mod runs {
    use alloc::vec::Vec;
    use core::cell::RefCell;

    std::thread_local! {
        static RUNS: RefCell<Vec<(u32, u32)>> = const { RefCell::new(Vec::new()) };
    }

    pub(crate) fn add(shape: &super::Shape) {
        RUNS.with(|r| r.borrow_mut().push((shape.memory, shape.passes)));
    }

    /// The runs since the last call.
    pub(crate) fn take() -> usize {
        shapes().len()
    }

    /// The memory and passes of the runs since the last call, in their order.
    pub(crate) fn shapes() -> Vec<(u32, u32)> {
        RUNS.with(|r| core::mem::take(&mut *r.borrow_mut()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_bounded_argon2_strings_parse() {
        let ok = "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let parsed = Phc::parse(ok).unwrap();
        assert_eq!((parsed.shape.memory, parsed.shape.passes, parsed.shape.lanes), (65_536, 3, 4));
        assert!(parsed.shape.importable());
        for bad in [
            "",
            "plain",
            "$argon2id$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=2097152,t=3,p=4$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=65536,t=99,p=4$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHRzb21lc2FsdA",
            "$scrypt$ln=16,r=8,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert!(Phc::parse(bad).is_none(), "{bad}");
        }
        let weak = "$argon2id$v=19$m=4096,t=3,p=1$c29tZXNhbHRzb21lc2FsdA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        assert!(!Phc::parse(weak).unwrap().shape.importable());
    }

    #[test]
    fn a_dummy_has_the_shape_and_opens_nothing() {
        let shape = Shape::profile(8, 1);
        let real = new_hash(b"correct horse battery staple", &[1; 16], &[2; 32], shape).unwrap();
        assert!(real.verify(b"correct horse battery staple", Some(&[2; 32])));
        assert!(!real.verify(b"correct horse battery staple", Some(&[3; 32])), "another pepper");
        assert!(!real.verify(b"correct horse battery staple", None));
        let dummy = real.dummy().unwrap();
        assert_eq!(dummy.shape, real.shape);
        assert!(!dummy.verify(b"correct horse battery staple", Some(&[2; 32])));
        assert_eq!(Phc::parse(&real.text()).unwrap().shape, shape);
    }
}
