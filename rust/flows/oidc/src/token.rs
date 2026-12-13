//! A token of a provider, kept only until it is revoked: encrypted in the cookie of the login, then in the outbox.

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::encoding::{b64, b64_into, labelled, unb64, unb64_array};
use auth_chad_core::outbox::queue;
use auth_chad_core::{Code, Ctx, Draws, Error, Keys, Write};
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use serde::Deserialize;
use zeroize::Zeroizing;

use crate::Identity;

/// The kind of the outbox entry of a token to revoke. Its `to` is the issuer, and its `data` is encrypted.
pub const EXTERNAL_REVOKE: &str = "external_revoke";
/// The longest token that is kept. A cookie must hold it.
pub const MAX_TOKEN: usize = 1024;
const TAG: usize = 16;

/// The answer of a token endpoint.
pub struct Tokens {
    pub id_token: Option<String>,
    /// The refresh token, or the access token if there is none. It is used for nothing but its own revocation.
    pub revocable: Option<Zeroizing<String>>,
}

impl core::fmt::Debug for Tokens {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Tokens(..)")
    }
}

#[derive(Deserialize)]
#[allow(clippy::struct_field_names)]
struct TokenAnswer {
    id_token: Option<String>,
    refresh_token: Option<String>,
    access_token: Option<String>,
}

impl Tokens {
    /// Reads the JSON of a good answer.
    pub fn from_json(body: &[u8]) -> Option<Self> {
        let read: TokenAnswer = serde_json::from_slice(body).ok()?;
        let (refresh, access) = (read.refresh_token.map(Zeroizing::new), read.access_token.map(Zeroizing::new));
        Some(Self { id_token: read.id_token, revocable: refresh.or(access) })
    }
}

fn cipher(keys: &Keys) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(keys.external_token().into())
}

fn aad(namespace: &str, issuer: &str) -> Vec<u8> {
    labelled(&[namespace, "/external-token"], &[issuer.as_bytes()])
}

pub(crate) fn seal(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    issuer: &str,
    client_id: &str,
    token: &str,
) -> Result<String, Error> {
    let nonce: [u8; 24] = draws.bytes("external_token");
    // Reserved, so that the plain text stays in one buffer, which is wiped.
    let mut text = Zeroizing::new(Vec::with_capacity(client_id.len() + 1 + token.len()));
    text.extend_from_slice(client_id.as_bytes());
    text.push(b'\n');
    text.extend_from_slice(token.as_bytes());
    let tag = cipher(ctx.keys)
        .encrypt_inout_detached(&XNonce::from(nonce), &aad(&ctx.config.namespace, issuer), text.as_mut_slice().into())
        .map_err(|_| Code::Backend)?;
    text.extend_from_slice(&tag);
    let mut out = b64(&nonce);
    out.push('.');
    b64_into(&text, &mut out);
    Ok(out)
}

/// The form for the revocation endpoint (RFC 7009), from the `to` and the `data` of an [`EXTERNAL_REVOKE`] entry. `None` if this server
/// did not make the entry. The application adds its client secret.
pub fn open_revocation(
    keys: &Keys,
    namespace: &str,
    issuer: &str,
    data: &str,
) -> Option<[(&'static str, Zeroizing<String>); 2]> {
    let (nonce, rest) = data.split_once('.')?;
    let nonce: [u8; 24] = unb64_array(nonce).ok()?;
    let mut text = Zeroizing::new(unb64(rest).ok()?);
    let end = text.len().checked_sub(TAG)?;
    let (body, tag) = text.split_at_mut(end);
    let tag = <[u8; TAG]>::try_from(&*tag).ok()?;
    cipher(keys)
        .decrypt_inout_detached(&XNonce::from(nonce), &aad(namespace, issuer), body.into(), (&tag).into())
        .ok()?;
    let (client_id, token) = core::str::from_utf8(body).ok()?.split_once('\n')?;
    Some([("client_id", Zeroizing::new(client_id.into())), ("token", Zeroizing::new(token.into()))])
}

/// A token to revoke when the confirmed action happens.
#[derive(Clone, PartialEq, Eq)]
pub struct Revocation {
    issuer: String,
    subject: String,
    action: String,
    sealed: String,
}

impl core::fmt::Debug for Revocation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Revocation").field("issuer", &self.issuer).finish_non_exhaustive()
    }
}

impl Revocation {
    pub(crate) fn new(identity: &Identity, action: &str, sealed: &str) -> Self {
        Self {
            issuer: identity.issuer().into(),
            subject: identity.subject().into(),
            action: action.into(),
            sealed: sealed.into(),
        }
    }

    /// Is the token of this identity?
    pub fn is_of(&self, issuer: &str, subject: &str) -> bool {
        self.issuer == issuer && self.subject == subject
    }

    /// The outbox entry, for the commit of `action`. `None` for another action than the login confirmed.
    pub fn queue(&self, ctx: &Ctx<'_>, draws: &mut impl Draws, action: &str) -> Option<Write> {
        (self.action == action).then(|| queue(ctx, draws, EXTERNAL_REVOKE, &self.issuer, self.sealed.clone()))
    }
}
