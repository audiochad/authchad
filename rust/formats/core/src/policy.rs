use alloc::boxed::Box;
use alloc::vec::Vec;

use crate::SignupMode;
use crate::time::UnixTime;

/// Requirements. Policies combine to the strictest with [`Policy::and`].
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Policy {
    pub signup: Vec<SignupMode>,
    /// Oldest passkey assertion that a session may have, in seconds.
    pub max_proof_age: u64,
    /// Passkeys must not be able to sync.
    pub device_bound_passkeys: bool,
    /// A valid login at each of these issuers is needed, in addition to the passkey.
    pub external: Vec<Box<str>>,
    /// Sessions must be bound to a key: no cookie sessions.
    pub key_bound: bool,
    /// A signup stores a recovery key in its commit. With end-to-end encryption the key also seals its envelope.
    pub recovery_key_required: bool,
    /// With end-to-end encryption: from then on, a device request with an `x25519` encryption key is refused. Its
    /// envelope stays open to a quantum computer (spec 12).
    pub x25519_requests_until: Option<UnixTime>,
    /// From then on, a token answer leaves out an `x25519` device envelope. The person approves the device again.
    pub x25519_envelopes_until: Option<UnixTime>,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            signup: [SignupMode::Open, SignupMode::Invite, SignupMode::External, SignupMode::App].into(),
            max_proof_age: u64::MAX,
            device_bound_passkeys: false,
            external: Vec::new(),
            key_bound: false,
            recovery_key_required: true,
            x25519_requests_until: None,
            x25519_envelopes_until: None,
        }
    }
}

impl Policy {
    pub fn invite_only() -> Self {
        Self { signup: [SignupMode::Invite].into(), ..Self::default() }
    }

    #[must_use]
    pub fn and(mut self, other: &Self) -> Self {
        self.signup.retain(|m| other.signup.contains(m));
        self.max_proof_age = self.max_proof_age.min(other.max_proof_age);
        self.device_bound_passkeys |= other.device_bound_passkeys;
        self.key_bound |= other.key_bound;
        self.recovery_key_required |= other.recovery_key_required;
        self.external.extend(other.external.iter().cloned());
        self.external.sort_unstable();
        self.external.dedup();
        self.x25519_requests_until = earlier(self.x25519_requests_until, other.x25519_requests_until);
        self.x25519_envelopes_until = earlier(self.x25519_envelopes_until, other.x25519_envelopes_until);
        self
    }

    /// Whether a new device request may name an `x25519` key at `now`.
    pub fn allows_x25519_request(&self, now: UnixTime) -> bool {
        self.x25519_requests_until.is_none_or(|end| now < end)
    }

    /// Whether a token answer may carry an `x25519` device envelope at `now`.
    pub fn allows_x25519_envelope(&self, now: UnixTime) -> bool {
        self.x25519_envelopes_until.is_none_or(|end| now < end)
    }

    pub fn allows(&self, mode: SignupMode) -> bool {
        self.signup.contains(&mode)
    }
}

fn earlier(a: Option<UnixTime>, b: Option<UnixTime>) -> Option<UnixTime> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::redundant_clone)]

    use super::*;
    use proptest::prelude::*;

    fn policies() -> impl Strategy<Value = Policy> {
        let modes = [SignupMode::Open, SignupMode::Invite, SignupMode::External, SignupMode::App];
        (
            proptest::sample::subsequence(modes.to_vec(), 0..=4),
            any::<u64>(),
            any::<bool>(),
            any::<bool>(),
            proptest::sample::subsequence(std::vec!["a", "b", "c"], 0..=3),
            any::<bool>(),
            (proptest::option::of(any::<u64>()), proptest::option::of(any::<u64>())),
        )
            .prop_map(
                |(signup, max_proof_age, device_bound_passkeys, key_bound, external, recovery_key_required, ends)| {
                    Policy {
                        signup,
                        max_proof_age,
                        device_bound_passkeys,
                        external: external.into_iter().map(Into::into).collect(),
                        key_bound,
                        recovery_key_required,
                        x25519_requests_until: ends.0.map(UnixTime),
                        x25519_envelopes_until: ends.1.map(UnixTime),
                    }
                },
            )
    }

    proptest! {
        #[test]
        fn combining_is_a_semilattice(a in policies(), b in policies(), c in policies()) {
            prop_assert_eq!(a.clone().and(&b), b.clone().and(&a));
            prop_assert_eq!(a.clone().and(&a), a.clone());
            let neutral = Policy { recovery_key_required: false, ..Policy::default() };
            prop_assert_eq!(a.clone().and(&neutral), a.clone());
            prop_assert_eq!(a.clone().and(&b).and(&c), a.and(&b.and(&c)));
        }

        #[test]
        fn nothing_gets_looser(a in policies(), b in policies()) {
            let both = a.clone().and(&b);
            prop_assert!(both.signup.iter().all(|m| a.allows(*m) && b.allows(*m)));
            prop_assert!(both.max_proof_age <= a.max_proof_age.min(b.max_proof_age));
            prop_assert_eq!(both.device_bound_passkeys, a.device_bound_passkeys || b.device_bound_passkeys);
            prop_assert_eq!(both.recovery_key_required, a.recovery_key_required || b.recovery_key_required);
            prop_assert!(a.external.iter().all(|i| both.external.contains(i)));
            for now in [0, 1, u64::MAX / 2].map(UnixTime) {
                prop_assert!(!both.allows_x25519_request(now) || a.allows_x25519_request(now));
                prop_assert!(!both.allows_x25519_envelope(now) || a.allows_x25519_envelope(now));
            }
        }
    }

    #[test]
    fn x25519_ends_at_its_date() {
        let p = Policy { x25519_requests_until: Some(UnixTime(10)), ..Policy::default() };
        assert!(p.allows_x25519_request(UnixTime(9)) && !p.allows_x25519_request(UnixTime(10)));
        assert!(p.allows_x25519_envelope(UnixTime(u64::MAX)));
    }

    #[test]
    fn an_empty_signup_set_closes_signup() {
        let closed = Policy::invite_only().and(&Policy { signup: [SignupMode::Open].into(), ..Policy::default() });
        assert_eq!(closed.signup, []);
    }
}
