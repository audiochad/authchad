//! Authentication parts that an application can combine and run itself.
//!
//! Each feature is one part. `axum` has a whole HTTP API; the others work without a web framework.
//!
//! | Feature | Part |
//! |---|---|
//! | `passkey` | Register passkeys, log in, add and remove |
//! | `session` | Cookie and key-bound sessions, fresh login, signed links |
//! | `signup` | Open, invite-only and external signup |
//! | `tenant` | Tenants and memberships |
//! | `place` | Where the data of each tenant or user is, with a separate directory |
//! | `recovery` | Email, recovery key, owners |
//! | `device` | CLIs and machines |
//! | `api-key` | Secrets for programs that cannot hold a key. Not recommended |
//! | `provider` | `OAuth` for first-party and connected apps |
//! | `rs256-sign` | RS256 ID tokens |
//! | `oidc` | Identity proof from another provider, and sign-in with it |
//! | `oidc-http` | The requests to other providers: tokens, keys and revocation |
//! | `e2ee` | Identity keys that the server cannot read. With `axum`: `with_e2ee`. With `client`: the identity key flows and sealing it to a user device (HPKE) |
//! | `account` | Deleting and exporting an account, disabling it |
//! | `email` | Email addresses as identifiers, emailed codes |
//! | `password` | Sign-in with a password, as an opt-in, and the check of old password hashes. Not recommended. With `axum`: its routes |
//! | `totp` | `password`, and TOTP as a second factor after it, as an opt-in. With `axum`: its routes and `SecondFactor` |
//! | `import` | People of another login, moved into new accounts with their password hash, TOTP secret and providers. Server code only |
//! | `mail` | Branded mail from templates, for the outbox |
//! | `smtp` | `mail`, and an SMTP sender with TLS |
//! | `sqlite`, `postgres`, `sea-orm` | Storage |
//! | `axum` | HTTP API, extractors, browser code |
#![no_std]

pub use auth_chad_core as core;
pub use auth_chad_core::schema::Feature;
pub use auth_chad_core::{
    Authenticated, Code, Config, Ctx, Decision, Error, Fresh, Keys, Limits, OwnerId, Prefix, Reader, Store, Tenant,
    UnixTime, UserId, Write,
};
pub use auth_chad_keys as keys;

#[cfg(feature = "account")]
pub use auth_chad_account as account;
#[cfg(feature = "api-key")]
pub use auth_chad_api_key as api_key;
#[cfg(feature = "axum")]
pub use auth_chad_axum as axum;
#[cfg(feature = "client")]
pub use auth_chad_client as client;
#[cfg(feature = "device")]
pub use auth_chad_device as device;
#[cfg(feature = "session")]
pub use auth_chad_dpop as dpop;
#[cfg(feature = "e2ee")]
pub use auth_chad_e2ee as e2ee;
#[cfg(feature = "email")]
pub use auth_chad_email as email;
#[cfg(feature = "import")]
pub use auth_chad_import as import;
#[cfg(feature = "mail")]
pub use auth_chad_mail as mail;
#[cfg(feature = "oidc")]
pub use auth_chad_oidc as oidc;
#[cfg(feature = "oidc-http")]
pub use auth_chad_oidc_http as oidc_http;
#[cfg(feature = "passkey")]
pub use auth_chad_passkey as passkey;
#[cfg(feature = "password")]
pub use auth_chad_password as password;
#[cfg(feature = "place")]
pub use auth_chad_place as place;
#[cfg(feature = "postgres")]
pub use auth_chad_postgres as postgres;
#[cfg(feature = "provider")]
pub use auth_chad_provider as provider;
#[cfg(feature = "recovery")]
pub use auth_chad_recovery as recovery;
#[cfg(feature = "sea-orm")]
pub use auth_chad_sea_orm as sea_orm;
#[cfg(feature = "session")]
pub use auth_chad_session as session;
#[cfg(feature = "signup")]
pub use auth_chad_signup as signup;
#[cfg(feature = "sqlite")]
pub use auth_chad_sqlite as sqlite;
#[cfg(feature = "tenant")]
pub use auth_chad_tenant as tenant;
#[cfg(feature = "totp")]
pub use auth_chad_totp as totp;
