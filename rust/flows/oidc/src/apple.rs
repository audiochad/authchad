//! What only Apple does: the client secret, the name in the form post, and the notifications. Everything else about Apple is
//! configuration of [`ExternalProvider`].

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::{Code, Ctx, Error, UnixTime};
use auth_chad_jose::{Audience, Header, SKEW_SECS, Unverified, sign};
use auth_chad_keys::SigningKey;
use serde::{Deserialize, Serialize};

use crate::events::{EventKind, MAX_EVENT_AGE_SECS, ProviderEvent};
use crate::{ExternalProvider, Flag, KeySet, says};

pub const ISSUER: &str = "https://appleid.apple.com";
/// The domain of the addresses of Hide My Email, which Apple hosts.
pub const RELAY_DOMAIN: &str = "privaterelay.appleid.com";
/// How long a client secret works. Apple allows 15,777,000 seconds; this one is for one request.
pub const SECRET_SECS: u64 = 300;

#[derive(Serialize)]
struct SecretClaims<'a> {
    iss: &'a str,
    iat: u64,
    exp: u64,
    aud: &'a str,
    sub: &'a str,
}

/// The client secret of one request: a JWT that the key of the developer account signs with ES256. Make a new one for
/// each request, and store none. `client_id` is the one in the same form: the Services ID, or the bundle ID of an app.
pub fn client_secret(
    key: &SigningKey,
    key_id: &str,
    team_id: &str,
    client_id: &str,
    now: UnixTime,
) -> Result<String, Error> {
    let claims = SecretClaims { iss: team_id, iat: now.0, exp: now.plus(SECRET_SECS).0, aud: ISSUER, sub: client_id };
    let header = Header::new(key, "JWT").with_kid(key_id);
    if header.alg != "ES256" {
        return Err(Code::Backend.into());
    }
    sign(key, &header, &claims).map_err(|_| Code::Backend.into())
}

#[derive(Deserialize)]
struct FormUser {
    name: Option<FormName>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FormName {
    first_name: Option<String>,
    last_name: Option<String>,
}

/// The name in the `user` field of the form post. Apple sends it with the first login only, and does not sign it: use it
/// as the suggestion of a name, with [`Identity::with_untrusted_name`](crate::Identity::with_untrusted_name). The address
/// beside it is ignored, because the ID token has it.
pub fn name(user: &str) -> Option<String> {
    let name = serde_json::from_str::<FormUser>(user).ok()?.name?;
    let parts: Vec<String> = [name.first_name, name.last_name].into_iter().flatten().collect();
    Some(parts.join(" "))
}

#[derive(Deserialize)]
struct Notification {
    iss: String,
    aud: Audience,
    iat: u64,
    jti: String,
    events: Events,
}

/// The claim is an object, or a text with one.
#[derive(Deserialize)]
#[serde(untagged)]
enum Events {
    Object(Event),
    Text(String),
}

#[derive(Deserialize)]
struct Event {
    #[serde(rename = "type")]
    kind: String,
    sub: String,
    #[serde(rename = "event_time")]
    time: u64,
    #[serde(default)]
    email: Option<String>,
    #[serde(default)]
    is_private_email: Option<Flag>,
}

#[derive(Deserialize)]
struct Body {
    payload: String,
}

/// The signed text in the body of a notification, for the key lookup and for [`notification`].
pub fn payload(body: &[u8]) -> Result<String, Error> {
    serde_json::from_slice::<Body>(body).map(|b| b.payload).map_err(|_| Code::InvalidRequest.into())
}

/// A time later than the year 5000 in seconds is in milliseconds.
const fn seconds(time: u64) -> u64 {
    if time > 100_000_000_000 { time / 1000 } else { time }
}

/// Checks a server-to-server notification: the signature, the issuer, the audience and the time. `None` for a type that
/// this code does not know. Then [`events::apply`](crate::events::apply) does what it says.
pub fn notification(
    ctx: &Ctx<'_>,
    provider: ExternalProvider<'_>,
    keys: &KeySet,
    payload: &str,
) -> Result<Option<ProviderEvent>, Error> {
    let refused = Error(Code::External);
    let jws = Unverified::parse(payload).map_err(|_| refused)?;
    let key = keys.find(jws.header().kid.as_deref(), &jws.header().alg).ok_or(refused)?;
    let claims: Notification = jws.verify(&key).map_err(|_| refused)?;
    let mut clients = provider.native_client_ids.iter().copied().chain([provider.client_id]);
    let ours = claims.aud.is_single() && clients.any(|c| claims.aud.contains(c));
    let time_ok = claims.iat <= ctx.now.plus(SKEW_SECS).0 && claims.iat.saturating_add(MAX_EVENT_AGE_SECS) > ctx.now.0;
    if claims.iss != provider.issuer || !ours || !time_ok || claims.jti.is_empty() {
        return Err(refused);
    }
    let event = match claims.events {
        Events::Object(e) => e,
        Events::Text(t) => serde_json::from_str(&t).map_err(|_| refused)?,
    };
    let kind = match event.kind.as_str() {
        "consent-revoked" => EventKind::ConsentRevoked,
        "account-deleted" | "account-delete" => EventKind::AccountDeleted,
        "email-disabled" => EventKind::EmailDisabled,
        "email-enabled" => EventKind::EmailEnabled,
        _ => return Ok(None),
    };
    // Not later than the signature: a time in the future would end the logins that come after it.
    let at = UnixTime(seconds(event.time).min(claims.iat));
    Ok(Some(ProviderEvent::new(
        claims.iss,
        event.sub,
        kind,
        at,
        claims.jti,
        event.email,
        says(event.is_private_email.as_ref()),
    )))
}

#[cfg(test)]
mod tests {
    use auth_chad_core::encoding::unb64;

    use super::*;

    #[test]
    fn a_client_secret_is_short_and_for_one_client() {
        let key = SigningKey::es256(&[7; 32]).unwrap();
        let text = client_secret(&key, "KEY1234567", "TEAM123456", "com.example.web", UnixTime(1000)).unwrap();
        let header = unb64(text.split('.').next().unwrap()).unwrap();
        assert_eq!(header, br#"{"alg":"ES256","typ":"JWT","kid":"KEY1234567"}"#);
        let claims: serde_json::Value = Unverified::parse(&text).unwrap().verify(&key.public()).unwrap();
        let wanted = serde_json::json!({ "iss": "TEAM123456", "iat": 1000, "exp": 1300, "aud": ISSUER,
            "sub": "com.example.web" });
        assert_eq!(claims, wanted);
        let other = SigningKey::ed25519(&[7; 32]);
        assert!(client_secret(&other, "k", "t", "c", UnixTime(0)).is_err(), "ES256 only");
    }

    #[test]
    fn the_name_comes_from_the_form() {
        let user = r#"{"name":{"firstName":"Jane","lastName":"Doe"},"email":"eve@example.org"}"#;
        assert_eq!(name(user).as_deref(), Some("Jane Doe"));
        assert_eq!(name(r#"{"name":{"lastName":"Doe"}}"#).as_deref(), Some("Doe"));
        for none in ["", "{}", "[]", r#"{"email":"a@example.org"}"#] {
            assert_eq!(name(none), None, "{none}");
        }
    }
}
