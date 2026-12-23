//! Sign-in with an identifier and a password, as an opt-in (spec 22, decision 012). Passkeys stay the recommendation: a
//! password can be phished, guessed and reused.
//!
//! A hash is Argon2id with one profile and a pepper ([`Keys::password_pepper`]) that the database never has. Argon2 takes
//! tens of milliseconds and megabytes, so a flow does not run it: it decides what to verify ([`Pending`]), the adapter runs
//! [`Hasher::verify`] on a blocking thread, and the flow decides with the result. Up to the answer, a sign-in reads, writes
//! and hashes the same for every identifier: an unknown one verifies against a dummy hash.
//!
//! [`legacy`] checks a hash of the application's old login once, and [`import`] moves such hashes into the table.
#![no_std]

extern crate alloc;
#[cfg(test)]
extern crate std;

pub mod device;
mod hash;
pub mod import;
pub mod legacy;
pub mod manage;
pub mod proof;
pub mod sign_in;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::config::PASSWORD_MAX;
use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::b64;
use auth_chad_core::rows::Password as Row;
use auth_chad_core::shared::{ip_bucket, place};
use auth_chad_core::{Code, Ctx, Error, Keys, PasswordSignIn, Reader, UnixTime, Write};
use unicode_normalization::UnicodeNormalization as _;
use zeroize::Zeroizing;

pub use hash::{IMPORT_MEMORY_MIN_KIB, IMPORT_PASSES_MIN};
use hash::{Phc, Shape};

/// The scheme of a hash of the profile, with a pepper.
pub const PROFILE: &str = "argon2id";
/// The scheme of an imported Argon2 hash, without a pepper, until the next sign-in rehashes it.
pub const IMPORTED: &str = "imported-argon2";
/// The length of a salt, in bytes.
pub const SALT_LEN: usize = 16;
/// Tries of one client address in an hour, for all identifiers together.
pub const PER_CLIENT_PER_HOUR: usize = 30;
/// Tries for one identifier in an hour, from all clients together without a device token of it. The count frees itself
/// after the hour, and a device token of the identifier counts apart ([`device`]).
pub const PER_IDENTIFIER_PER_HOUR: usize = 10;
/// Tries for one identifier from one device in an hour: the client sent a device token of the identifier.
pub const PER_DEVICE_PER_HOUR: usize = 10;
/// Signups with a password of one client address in an hour.
pub const SIGNUPS_PER_CLIENT_PER_HOUR: usize = 30;
pub use auth_chad_core::outbox::PASSWORD_CHANGED;

pub(crate) const HOUR: u64 = 60 * 60;

/// The settings, or `not_found` while sign-in with a password is off.
pub fn settings(ctx: &Ctx<'_>) -> Result<PasswordSignIn, Error> {
    ctx.config.passwords().ok_or_else(|| Code::NotFound.into())
}

/// The client address, which every count of passwords needs. Without one the server is set up wrong (no `ConnectInfo`, or
/// no proxy settings): `backend`, before any write or hash and for every identifier alike.
pub fn client(client: Option<&str>) -> Result<&str, Error> {
    client.filter(|c| c.parse::<core::net::IpAddr>().is_ok()).ok_or_else(|| Code::Backend.into())
}

/// A password that a person typed, as typed and in NFKC. The memory is wiped when it goes.
#[derive(Clone)]
pub struct Password {
    typed: Zeroizing<String>,
    normal: Zeroizing<String>,
}

impl core::fmt::Debug for Password {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Password(..)")
    }
}

impl Password {
    /// More than [`PASSWORD_MAX`] code points is `invalid_request`, before any hash and for every account alike.
    pub fn new(text: &str) -> Result<Self, Error> {
        if text.len() > PASSWORD_MAX * 4 || text.chars().count() > PASSWORD_MAX {
            return Err(Code::InvalidRequest.into());
        }
        let normal = Zeroizing::new(text.nfkc().collect());
        Ok(Self { typed: Zeroizing::new(text.into()), normal })
    }

    /// The code points after NFKC, which the rule of the shortest password counts.
    pub fn length(&self) -> usize {
        self.normal.chars().count()
    }

    /// The text after NFKC, for a check of the application such as a list of breached passwords.
    pub fn text(&self) -> &str {
        &self.normal
    }

    /// The input of a hash of this library. An imported hash takes the password as typed: the old system did not
    /// normalize it.
    fn input(&self, scheme: Scheme) -> &[u8] {
        match scheme {
            Scheme::Profile => self.normal.as_bytes(),
            Scheme::Imported => self.typed.as_bytes(),
        }
    }
}

/// A new password must have [`PasswordSignIn::min_length`] code points after NFKC (`weak_password`). There are no rules of
/// composition. The application can refuse more, for example a breached password, before it calls the flow.
pub fn check_new(settings: &PasswordSignIn, password: &Password) -> Result<(), Error> {
    if password.length() < settings.min_length { Err(Code::WeakPassword.into()) } else { Ok(()) }
}

/// The salt of a hash that a flow may need: drawn by the flow, used by the hasher.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Salt(pub(crate) [u8; SALT_LEN]);

impl Salt {
    /// Random bytes from [`Draws`](auth_chad_core::Draws), for [`Hasher::hash`].
    pub const fn new(bytes: [u8; SALT_LEN]) -> Self {
        Self(bytes)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Scheme {
    Profile,
    Imported,
}

/// What the hasher verifies: a stored hash, or nothing, which is a dummy of the same work.
#[derive(Clone, PartialEq, Eq)]
pub struct Check(Option<Stored>);

#[derive(Clone, PartialEq, Eq)]
struct Stored {
    scheme: String,
    hash: String,
    pepper: Option<String>,
}

impl core::fmt::Debug for Check {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Check(..)")
    }
}

impl Check {
    /// No account to check: the hasher does the same work and answers wrong.
    pub const DUMMY: Self = Self(None);

    pub(crate) fn of(row: &Row) -> Self {
        Self(Some(Stored { scheme: row.scheme.clone(), hash: row.hash.clone(), pepper: row.pepper.clone() }))
    }

    /// For tests of a hasher: a check of a hash of this scheme.
    #[doc(hidden)]
    pub fn stored(scheme: &str, hash: &str, pepper: Option<&str>) -> Self {
        Self(Some(Stored { scheme: scheme.into(), hash: hash.into(), pepper: pepper.map(Into::into) }))
    }

    /// Is there a hash to check? A test hasher answers with it; [`Argon2id`] does not branch on it before its work.
    #[doc(hidden)]
    pub const fn is_dummy(&self) -> bool {
        self.0.is_none()
    }
}

/// A new hash of the profile and the name of its pepper.
#[derive(Clone, PartialEq, Eq)]
pub struct NewHash {
    pub(crate) hash: String,
    pub(crate) pepper: String,
}

impl core::fmt::Debug for NewHash {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("NewHash(..)")
    }
}

impl NewHash {
    /// For tests of a hasher.
    #[doc(hidden)]
    pub fn assert(hash: &str, pepper: &str) -> Self {
        Self { hash: hash.into(), pepper: pepper.into() }
    }

    pub(crate) fn row(&self, user: auth_chad_core::UserId, created: UnixTime, now: UnixTime) -> Row {
        Row {
            user,
            scheme: PROFILE.into(),
            hash: self.hash.clone(),
            pepper: Some(self.pepper.clone()),
            created,
            changed: now,
        }
    }
}

/// The result of [`Hasher::verify`]. `rehash` is a new hash of the profile for a right password whose hash has an older
/// pepper, older costs or another scheme.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Verified {
    right: bool,
    rehash: Option<NewHash>,
}

impl Verified {
    /// For a hasher. A flow takes it only from [`Hasher::verify`].
    #[doc(hidden)]
    pub const fn right(rehash: Option<NewHash>) -> Self {
        Self { right: true, rehash }
    }

    #[doc(hidden)]
    pub const fn wrong() -> Self {
        Self { right: false, rehash: None }
    }

    pub const fn is_right(&self) -> bool {
        self.right
    }
}

/// Runs Argon2. Its methods take tens of milliseconds and megabytes: call them on a blocking thread, with a bound on how
/// many run at once.
pub trait Hasher: Send + Sync {
    /// Verifies `password` against `check`, and makes the hash of a rehash with `salt`. The work is the same for every
    /// check, a dummy included: [`Hasher::runs`] Argon2 runs.
    fn verify(&self, check: &Check, password: &Password, salt: &Salt) -> Verified;

    /// A new hash of the profile with the current pepper.
    fn hash(&self, password: &Password, salt: &Salt) -> Result<NewHash, Error>;

    /// Argon2 runs of each [`Hasher::verify`].
    fn runs(&self) -> usize;
}

/// The pepper of a server: [`Keys::password_pepper`] and its name.
#[derive(Clone)]
pub struct Pepper {
    id: String,
    key: Zeroizing<[u8; 32]>,
}

impl core::fmt::Debug for Pepper {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Pepper({})", self.id)
    }
}

impl Pepper {
    pub fn of(keys: &Keys) -> Self {
        Self { id: keys.password_pepper_id(), key: Zeroizing::new(*keys.password_pepper()) }
    }

    pub fn id(&self) -> &str {
        &self.id
    }
}

/// The hasher of the library: Argon2id with one profile and a pepper, older peppers that still verify, and the import
/// schemes that the application still has ([`Argon2id::with_imports`]).
///
/// Each verify runs one Argon2id of the profile, one Argon2 for each declared import and one Argon2id for each declared
/// older cost set ([`Argon2id::with_previous_costs`]): the real hash in its slot, a dummy in the others. So an unknown
/// identifier, an account of the profile, an account of older costs and an imported account do the same work. A hash of
/// older costs that are not declared verifies in the slot of the profile, and takes another time.
#[derive(Clone)]
pub struct Argon2id {
    shape: Shape,
    peppers: Vec<Pepper>,
    dummy: Phc,
    imports: Vec<legacy::Legacy>,
    older: Vec<Phc>,
}

impl core::fmt::Debug for Argon2id {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (m, t) = (self.shape.memory(), self.shape.passes());
        write!(f, "Argon2id(m={m}, t={t}, imports={}, older={})", self.imports.len(), self.older.len())
    }
}

impl Argon2id {
    /// The hasher of the current master key. It makes its dummy hash now, with a random password and salt: one Argon2id.
    pub fn new(keys: &Keys, settings: &PasswordSignIn, draws: &mut impl auth_chad_core::Draws) -> Result<Self, Error> {
        let settings = settings.bounded();
        let shape = Shape::profile(settings.memory_kib, settings.passes);
        let pepper = Pepper::of(keys);
        let secret: [u8; 32] = draws.bytes("password_dummy");
        let salt: [u8; SALT_LEN] = draws.bytes("password_dummy_salt");
        let dummy = hash::new_hash(b64(&secret).as_bytes(), &salt, pepper.key.as_ref(), shape)?;
        Ok(Self { shape, peppers: Vec::from([pepper]), dummy, imports: Vec::new(), older: Vec::new() })
    }

    /// A pepper of an older master key: its hashes still verify, and the next good sign-in rehashes them with the current
    /// pepper.
    #[must_use]
    pub fn with_previous(mut self, keys: &Keys) -> Self {
        let pepper = Pepper::of(keys);
        if self.peppers.iter().all(|p| p.id != pepper.id) {
            self.peppers.push(pepper);
        }
        self
    }

    /// The import schemes that the table still has: one sample hash for each distinct set of parameters
    /// ([`import::import`]). Each verify then runs one Argon2 more for each. Remove a sample when
    /// [`import::imported_remaining`] finds no hash of it. A sample that is no Argon2 PHC string is `invalid_request`.
    pub fn with_imports(mut self, samples: &[&str]) -> Result<Self, Error> {
        for sample in samples {
            let found = legacy::Legacy::new(sample)?;
            if self.imports.iter().all(|i| i.shape() != found.shape()) {
                self.imports.push(found);
            }
        }
        Ok(self)
    }

    /// Costs of the profile that the table still has after a raise of [`PasswordSignIn::memory_kib`] or
    /// [`PasswordSignIn::passes`]: their hashes get a slot of their own, so they take the time of every other sign-in. Each
    /// verify then runs one Argon2id more. Declare every older cost set until [`import::older_costs_remaining`] is 0. The numbers
    /// are bounded as the settings are; the current costs, or a set declared before, change nothing. One Argon2id now, for
    /// the dummy.
    pub fn with_previous_costs(mut self, memory_kib: u32, passes: u32) -> Result<Self, Error> {
        let bounded = PasswordSignIn { memory_kib, passes, ..PasswordSignIn::default() }.bounded();
        let shape = Shape::profile(bounded.memory_kib, bounded.passes);
        if shape == self.shape || self.older.iter().any(|o| *o.shape() == shape) {
            return Ok(self);
        }
        let pepper = self.peppers.first().ok_or(Code::Backend)?;
        let dummy = hash::new_hash(&[], &[0; SALT_LEN], pepper.key.as_ref(), shape)?.dummy()?;
        self.older.push(dummy);
        Ok(self)
    }

    /// The largest memory of one verify, in KiB. A verify runs its hashes one after the other.
    pub fn memory_kib(&self) -> u32 {
        let imports = self.imports.iter().map(|i| i.shape().memory());
        let older = self.older.iter().map(|o| o.shape().memory());
        imports.chain(older).fold(self.shape.memory(), u32::max)
    }

    /// The slot and the parsed hash of a check, with its pepper. `None` for a check that verifies nothing.
    fn real(&self, check: &Check) -> Option<(usize, Phc, Option<&Pepper>)> {
        let stored = check.0.as_ref()?;
        let phc = Phc::parse(&stored.hash)?;
        match stored.scheme.as_str() {
            PROFILE => {
                let pepper = self.peppers.iter().find(|p| Some(p.id.as_str()) == stored.pepper.as_deref())?;
                let older = self.older.iter().position(|o| o.shape() == phc.shape());
                Some((older.map_or(0, |at| 1 + self.imports.len() + at), phc, Some(pepper)))
            }
            IMPORTED => {
                let same = self.imports.iter().position(|i| i.shape() == phc.shape());
                Some((same.map_or(0, |at| at + 1), phc, None))
            }
            _ => None,
        }
    }

    /// The dummy of a slot: 0 is the profile, then the imports, then the older costs.
    fn dummy_of(&self, slot: usize) -> (&Phc, Scheme) {
        let Some(after) = slot.checked_sub(1) else { return (&self.dummy, Scheme::Profile) };
        match self.imports.get(after) {
            Some(import) => (import.dummy(), Scheme::Imported),
            None => (
                after.checked_sub(self.imports.len()).and_then(|i| self.older.get(i)).unwrap_or(&self.dummy),
                Scheme::Profile,
            ),
        }
    }

    fn stale(&self, check: &Check, phc: &Phc, pepper: Option<&Pepper>) -> bool {
        let current = self.peppers.first().map(|p| p.id.as_str());
        let scheme = check.0.as_ref().map(|s| s.scheme.as_str());
        scheme != Some(PROFILE) || pepper.map(|p| p.id.as_str()) != current || *phc.shape() != self.shape
    }
}

impl Hasher for Argon2id {
    fn verify(&self, check: &Check, password: &Password, salt: &Salt) -> Verified {
        let real = self.real(check);
        let current = self.peppers.first().map(|p| p.key.as_slice());
        let mut right = false;
        for slot in 0..self.runs() {
            match &real {
                Some((at, phc, pepper)) if *at == slot => {
                    let scheme = if pepper.is_some() { Scheme::Profile } else { Scheme::Imported };
                    right = phc.verify(password.input(scheme), pepper.map(|p| p.key.as_slice()));
                }
                _ => match self.dummy_of(slot) {
                    (dummy, Scheme::Imported) => {
                        dummy.verify(password.input(Scheme::Imported), None);
                    }
                    (dummy, Scheme::Profile) => {
                        dummy.verify(password.input(Scheme::Profile), current);
                    }
                },
            }
        }
        match real {
            Some((_, phc, pepper)) if right => {
                let rehash = self.stale(check, &phc, pepper).then(|| self.hash(password, salt).ok()).flatten();
                Verified::right(rehash)
            }
            _ => Verified::wrong(),
        }
    }

    fn hash(&self, password: &Password, salt: &Salt) -> Result<NewHash, Error> {
        let pepper = self.peppers.first().ok_or(Code::Backend)?;
        let phc = hash::new_hash(password.input(Scheme::Profile), &salt.0, pepper.key.as_ref(), self.shape)?;
        Ok(NewHash { hash: phc.text(), pepper: pepper.id.clone() })
    }

    fn runs(&self) -> usize {
        1 + self.imports.len() + self.older.len()
    }
}

/// Room for one more try of `client` and of `place` in their hours, else `rate_limited` for every identifier alike.
/// `name` keeps the counts of sign-in and of the legacy check apart; `place` is [`identifier_place`] or a place of
/// [`device`]. Commit the writes before the hash.
pub(crate) async fn tries(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    name: &str,
    client: &str,
    place_key: &str,
    max: usize,
) -> Result<[Write; 2], Error> {
    let by_client = format!("{name}_ip.{}", ip_bucket(Some(client)));
    let by_client = place(reader, &by_client, ctx.now, HOUR, PER_CLIENT_PER_HOUR).await?.ok_or(Code::RateLimited)?;
    let by_place = place(reader, place_key, ctx.now, HOUR, max).await?.ok_or(Code::RateLimited)?;
    Ok([by_client, by_place])
}

/// The place of the count of one identifier, from all clients without a device token of it.
pub(crate) fn identifier_place(name: &str, key: &str) -> String {
    format!("{name}_id.{}", b64(&sha256(key.as_bytes())))
}

/// The lookup key of an identifier that a person typed: at most 254 bytes, without control characters. Otherwise
/// `invalid_request`, for every account alike.
pub(crate) fn lookup_key(ctx: &Ctx<'_>, identifier: &str) -> Result<String, Error> {
    let ok = !identifier.trim().is_empty() && identifier.len() <= 254 && !identifier.chars().any(char::is_control);
    if ok { Ok(ctx.config.identifier(identifier)) } else { Err(Code::InvalidRequest.into()) }
}

/// Something that waits for a hash: verify [`Pending::check`] with a [`Hasher`], then give the result back to the flow.
#[derive(Debug)]
pub struct Pending<T> {
    check: Check,
    salt: Salt,
    then: T,
}

impl<T> Pending<T> {
    pub const fn check(&self) -> &Check {
        &self.check
    }

    pub const fn salt(&self) -> &Salt {
        &self.salt
    }
}

#[cfg(test)]
mod tests;
