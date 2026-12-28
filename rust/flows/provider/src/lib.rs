//! An OAuth 2.1 authorization server with two fixed levels: first-party apps and connected apps.
#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

mod authorize;
mod carry;
mod client;
mod device;
mod metadata;
mod token;

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_keys::SigningKey;

pub use authorize::{
    AuthorizeError, Choice, Consent, Decided, Granted, Parameters, authorize, consent, consent_action, decide,
    needs_fresh, push, resume,
};
pub use carry::{Carried, OldGrant, OldToken, carry_over, carry_over_client};
pub use client::{check_client, client, configured, from_document, redirect_ok, register};
pub use device::{
    DeviceAsk, DeviceConsent, DeviceStart, device_consent, device_consent_action, device_decide, device_start,
    is_device_code,
};
pub use metadata::{authorization_server, protected_resource};
pub use token::{
    ClientAuth, Exchange, Exchanged, NewGrant, TokenRequest, TokenResponse, exchange, grants, revoke, revoke_grant,
};

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Scope {
    pub name: String,
    /// What the consent page says.
    pub description: String,
    /// Connected apps may ask for it.
    pub connected: bool,
    /// Consent needs a fresh login.
    pub write: bool,
}

pub struct IdTokenKey {
    pub kid: String,
    pub key: SigningKey,
}

impl core::fmt::Debug for IdTokenKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "IdTokenKey({})", self.kid)
    }
}

/// What the application offers.
#[derive(Debug, Default)]
pub struct Provider {
    pub scopes: Vec<Scope>,
    /// APIs that tokens can be for, as URLs. The `resource` of a request is one of them.
    pub audiences: Vec<String>,
    /// For `openid` requests. The first key signs; all keys are published. The consent pages show `openid` with a text of the
    /// library, or with the description of a scope of that name in `scopes`.
    pub id_token_keys: Vec<IdTokenKey>,
    /// RFC 7591, for protocols whose clients need it.
    pub dynamic_registration: bool,
    /// RFC 8628 for connected apps without a browser and without a key, for example an agent on a server. A registered
    /// public client starts it, so it needs `dynamic_registration`. Off by default: a person can be tricked into
    /// approving the code of somebody else (spec 08).
    pub device_flow: bool,
}

impl Provider {
    pub fn scope(&self, name: &str) -> Option<&Scope> {
        self.scopes.iter().find(|s| s.name == name)
    }
}
