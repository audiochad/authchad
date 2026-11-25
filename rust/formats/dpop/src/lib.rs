#![no_std]

extern crate alloc;

#[cfg(test)]
extern crate std;

use alloc::format;
use alloc::string::String;

use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::b64;
use auth_chad_core::{Code, Ctx, Draws, Error, Keys, Replay, UnixTime};
use auth_chad_jose::{Audience, Header, Unverified, check_time, sign};
use auth_chad_keys::{PublicKey, SigningKey};
use serde::{Deserialize, Serialize};

pub const SKEW_SECS: u64 = 60;
pub const NONCE_WINDOW_SECS: u64 = 300;
pub const ASSERTION_MAX_SECS: u64 = 300;
const MAX_JTI: usize = 64;
const MAX_PROOF: usize = 4096;

#[derive(Serialize, Deserialize)]
struct Claims {
    jti: String,
    htm: String,
    htu: String,
    iat: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ath: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    nonce: Option<String>,
}

#[derive(Clone, Copy, Debug)]
pub struct Target<'a> {
    pub method: &'a str,
    /// The path of the request. The server adds its issuer.
    pub path: &'a str,
    pub token: Option<&'a str>,
}

/// A checked proof.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Proof {
    pub key: PublicKey,
    pub jkt: [u8; 32],
}

pub fn ath(token: &str) -> String {
    b64(&sha256(token.as_bytes()))
}

/// Makes a proof, on the client.
pub fn prove(
    key: &SigningKey,
    now: UnixTime,
    draws: &mut impl Draws,
    issuer: &str,
    target: Target<'_>,
    nonce: Option<&str>,
) -> Result<String, Error> {
    let claims = Claims {
        jti: b64(&draws.bytes::<16>("jti")),
        htm: target.method.into(),
        htu: format!("{issuer}{}", target.path),
        iat: now.0,
        ath: target.token.map(ath),
        nonce: nonce.map(Into::into),
    };
    let header = Header::new(key, "dpop+jwt").with_jwk(&key.public());
    sign(key, &header, &claims).map_err(|_| Code::Backend.into())
}

fn nonce_at(keys: &Keys, window: u64) -> Result<String, Error> {
    let mac = keys.nonce_mac(&[&window.to_be_bytes()])?;
    Ok(b64(mac.get(..16).unwrap_or_default()))
}

/// The nonce to send in the `DPoP-Nonce` header.
pub fn nonce(keys: &Keys, now: UnixTime) -> Result<String, Error> {
    nonce_at(keys, now.0 / NONCE_WINDOW_SECS)
}

fn checked(ctx: &Ctx<'_>, base: &str, proof: &str, target: Target<'_>) -> Result<(Proof, Claims), Error> {
    let bad = |_| Error(Code::DpopProof);
    let ensure = |ok: bool| if ok { Ok(()) } else { Err(Error(Code::DpopProof)) };
    ensure(proof.len() <= MAX_PROOF)?;
    let jws = Unverified::parse(proof).map_err(bad)?;
    ensure(jws.header().typ.as_deref() == Some("dpop+jwt") && jws.header().kid.is_none())?;
    let jwk = jws.header().jwk.as_ref().ok_or(Code::DpopProof)?;
    ensure(jwk.kty != "RSA")?;
    let key = jwk.key().map_err(|_| Code::DpopProof)?;
    let claims: Claims = jws.verify(&key).map_err(bad)?;
    ensure(!claims.jti.is_empty() && claims.jti.len() <= MAX_JTI)?;
    ensure(claims.htm == target.method)?;
    ensure(claims.htu.strip_prefix(base) == Some(target.path))?;
    ensure(claims.iat.abs_diff(ctx.now.0) <= SKEW_SECS)?;
    ensure(claims.ath == target.token.map(ath))?;
    Ok((Proof { jkt: key.thumbprint(), key }, claims))
}

/// Checks a proof: signature, target, time, token, server nonce, first use.
pub fn verify(ctx: &Ctx<'_>, replay: &impl Replay, proof: &str, target: Target<'_>) -> Result<Proof, Error> {
    verify_at(ctx, replay, &ctx.config.issuer, proof, target)
}

/// [`verify`] for a request to another origin of the same server, for example a tenant's own host.
pub fn verify_at(
    ctx: &Ctx<'_>,
    replay: &impl Replay,
    origin: &str,
    proof: &str,
    target: Target<'_>,
) -> Result<Proof, Error> {
    let (proof, claims) = checked(ctx, origin, proof, target)?;
    let window = ctx.now.0 / NONCE_WINDOW_SECS;
    let current = nonce_at(ctx.keys, window)?;
    let given = claims.nonce.ok_or(Code::DpopNonce)?;
    if given != current && given != nonce_at(ctx.keys, window.saturating_sub(1))? {
        return Err(Code::DpopNonce.into());
    }
    let id = format!("{}.{}", b64(&proof.jkt), claims.jti);
    if replay.first_use(&id, ctx.now, ctx.now.plus(2 * NONCE_WINDOW_SECS)) {
        Ok(proof)
    } else {
        Err(Code::DpopProof.into())
    }
}

#[derive(Serialize, Deserialize)]
struct AssertionClaims {
    iss: String,
    sub: String,
    aud: Audience,
    iat: u64,
    exp: u64,
    jti: String,
}

/// A client or device proves its key to the token endpoint (RFC 7523).
pub fn assertion(
    key: &SigningKey,
    now: UnixTime,
    draws: &mut impl Draws,
    subject: &str,
    audience: &str,
) -> Result<String, Error> {
    let claims = AssertionClaims {
        iss: subject.into(),
        sub: subject.into(),
        aud: Audience::One(audience.into()),
        iat: now.0,
        exp: now.plus(ASSERTION_MAX_SECS).0,
        jti: b64(&draws.bytes::<16>("jti")),
    };
    sign(key, &Header::new(key, "JWT"), &claims).map_err(|_| Code::Backend.into())
}

/// Who an assertion claims to be from. Not verified.
pub fn assertion_subject(text: &str) -> Result<String, Error> {
    let claims: AssertionClaims =
        Unverified::parse(text).and_then(|j| j.peek()).map_err(|_| Error(Code::InvalidGrant))?;
    Ok(claims.iss)
}

pub fn verify_assertion(
    ctx: &Ctx<'_>,
    replay: &impl Replay,
    text: &str,
    key: &PublicKey,
    subject: &str,
    audience: &str,
) -> Result<(), Error> {
    let refused = Error(Code::InvalidGrant);
    let jws = Unverified::parse(text).map_err(|_| refused)?;
    let typed = jws.header().typ.as_deref().is_none_or(|t| t == "JWT");
    let plain = jws.header().jwk.is_none();
    let claims: AssertionClaims = jws.verify(key).map_err(|_| refused)?;
    let who = claims.iss == subject && claims.sub == subject;
    let whom = claims.aud.is_single() && claims.aud.contains(audience);
    let id_ok = !claims.jti.is_empty() && claims.jti.len() <= MAX_JTI;
    check_time(ctx.now, claims.iat, claims.exp, ASSERTION_MAX_SECS).map_err(|_| refused)?;
    let id = format!("a.{subject}.{}", claims.jti);
    let ok = typed && plain && who && whom && id_ok && replay.first_use(&id, ctx.now, UnixTime(claims.exp));
    if ok { Ok(()) } else { Err(refused) }
}

#[cfg(test)]
mod tests;
