use crate::store::{CommitError, StoreError};

macro_rules! codes {
    ($($(#[$m:meta])* $name:ident => $text:literal),* $(,)?) => {
        /// Stable refusal codes. The text for a person belongs to the application.
        #[derive(Clone, Copy, PartialEq, Eq, Debug)]
        pub enum Code { $($(#[$m])* $name),* }

        impl Code {
            pub const ALL: &'static [Self] = &[$(Self::$name),*];

            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$name => $text),* }
            }
        }
    };
}

codes! {
    InvalidRequest => "invalid_request",
    /// The ceremony is unknown, expired, used, or for something else.
    Ceremony => "ceremony_invalid",
    /// The passkey answer was refused. Deliberately not more precise.
    Passkey => "passkey_refused",
    /// The session or token is missing, unknown or ended.
    Unauthenticated => "unauthenticated",
    Forbidden => "forbidden",
    NotFound => "not_found",
    /// A fresh passkey assertion is required first.
    StepUp => "step_up_required",
    /// Someone else changed the same thing. Run the flow again.
    Conflict => "conflict",
    /// The identifier is taken.
    Taken => "taken",
    SignupClosed => "signup_closed",
    LastPasskey => "last_passkey",
    /// The account would have no way to sign in.
    LastSignIn => "last_sign_in",
    /// The account has a passkey, and the person must use it to sign in.
    PasskeyRequired => "passkey_required",
    /// The account was recovered a short time ago.
    OnHold => "on_hold",
    /// A person who views as another user may not do this.
    Viewing => "not_while_viewing",
    /// The time to view as another user is over, or someone ended it.
    ViewEnded => "view_ended",
    DpopProof => "invalid_dpop_proof",
    DpopNonce => "use_dpop_nonce",
    InvalidClient => "invalid_client",
    InvalidGrant => "invalid_grant",
    InvalidScope => "invalid_scope",
    InvalidTarget => "invalid_target",
    UnsupportedGrant => "unsupported_grant_type",
    Pending => "authorization_pending",
    SlowDown => "slow_down",
    AccessDenied => "access_denied",
    Expired => "expired_token",
    /// Another provider's answer was refused.
    External => "external_identity_refused",
    RateLimited => "rate_limited",
    /// The code is not the mailed one. The code's state is used up: ask for a new code.
    WrongCode => "wrong_code",
    /// Too many codes for this address or account today. Try again tomorrow.
    TooManyCodes => "too_many_codes",
    /// The policy needs a recovery key in the signup.
    RecoveryKeyRequired => "recovery_key_required",
    /// The typed confirmation is not the account's identifier.
    Unconfirmed => "unconfirmed",
    /// The domain of this address cannot sign up here.
    DomainRefused => "domain_refused",
    /// The server takes the client address from a header or from proxies, and the request has none.
    ClientIpMissing => "client_ip_missing",
    /// The data of this tenant or user is not ready yet. Try again soon.
    NotReady => "not_ready",
    /// The data of this tenant or user moves now. Try again soon.
    Moving => "moving",
    /// The identifier or the password is wrong, or the account cannot sign in with a password. Deliberately one code.
    WrongCredentials => "wrong_credentials",
    /// A new password is too short, or the application refused it, for example because it is in a list of breached
    /// passwords.
    WeakPassword => "weak_password",
    /// The application refused the answer of the CAPTCHA, or there was none.
    Captcha => "captcha_failed",
    /// The TOTP code is not right for the account, or its time step was used (spec 23). The sign-in state stays for a few
    /// more codes.
    WrongTotp => "wrong_totp",
    /// The route needs a second factor: a session that a passkey or a password with a TOTP code opened (spec 23).
    SecondFactor => "second_factor_required",
    Backend => "unavailable",
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, thiserror::Error)]
#[error("{}", .0.as_str())]
pub struct Error(pub Code);

impl Error {
    pub const fn code(self) -> Code {
        self.0
    }
}

impl From<Code> for Error {
    fn from(code: Code) -> Self {
        Self(code)
    }
}

impl From<StoreError> for Error {
    fn from(_: StoreError) -> Self {
        Self(Code::Backend)
    }
}

impl From<CommitError> for Error {
    fn from(e: CommitError) -> Self {
        Self(match e {
            CommitError::Duplicate(_) | CommitError::Stale(_) => Code::Conflict,
            CommitError::Backend => Code::Backend,
        })
    }
}
