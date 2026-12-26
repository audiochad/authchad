use std::sync::Arc;

use auth_chad_core::{Code, CommitError, Error, StoreError};
use axum::Json;
use axum::http::{HeaderValue, StatusCode, header};
use axum::response::{IntoResponse, Response};

/// A refusal: a status, and `{"error": "<code>"}`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refused(pub Code);

impl From<Error> for Refused {
    fn from(e: Error) -> Self {
        Self(e.code())
    }
}

impl From<Code> for Refused {
    fn from(code: Code) -> Self {
        Self(code)
    }
}

impl From<CommitError> for Refused {
    fn from(e: CommitError) -> Self {
        Self(Error::from(e).code())
    }
}

impl From<StoreError> for Refused {
    fn from(_: StoreError) -> Self {
        Self(Code::Backend)
    }
}

pub const fn status(code: Code) -> StatusCode {
    match code {
        Code::Unauthenticated | Code::StepUp | Code::DpopProof | Code::DpopNonce | Code::InvalidClient => {
            StatusCode::UNAUTHORIZED
        }
        Code::Forbidden
        | Code::SignupClosed
        | Code::DomainRefused
        | Code::Captcha
        | Code::OnHold
        | Code::PasskeyRequired
        | Code::Viewing
        | Code::ViewEnded
        | Code::AccessDenied
        | Code::SecondFactor => StatusCode::FORBIDDEN,
        Code::NotFound => StatusCode::NOT_FOUND,
        Code::Conflict | Code::Taken | Code::LastPasskey | Code::LastSignIn => StatusCode::CONFLICT,
        Code::RateLimited | Code::TooManyCodes => StatusCode::TOO_MANY_REQUESTS,
        Code::Backend | Code::NotReady | Code::Moving => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    }
}

impl IntoResponse for Refused {
    fn into_response(self) -> Response {
        let body = Json(serde_json::json!({ "error": self.0.as_str() }));
        let mut res = (status(self.0), body).into_response();
        let challenge = match self.0 {
            Code::DpopNonce => Some(r#"DPoP error="use_dpop_nonce", algs="ES256 EdDSA""#),
            Code::DpopProof => Some(r#"DPoP error="invalid_dpop_proof", algs="ES256 EdDSA""#),
            Code::StepUp => Some(r#"DPoP error="insufficient_user_authentication""#),
            Code::Unauthenticated => Some(r#"DPoP algs="ES256 EdDSA""#),
            _ => None,
        };
        if let Some(text) = challenge {
            res.headers_mut().insert(header::WWW_AUTHENTICATE, HeaderValue::from_static(text));
        }
        if matches!(self.0, Code::NotReady | Code::Moving) {
            res.headers_mut().insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
        }
        res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        res
    }
}

/// A refusal by a hook: one of the library's codes, or the application's own status and code, as
/// `{"error": "<code>"}`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    Auth(Code),
    App(StatusCode, &'static str),
}

impl From<Code> for Refusal {
    fn from(code: Code) -> Self {
        Self::Auth(code)
    }
}

impl From<Error> for Refusal {
    fn from(e: Error) -> Self {
        Self::Auth(e.code())
    }
}

impl From<Refused> for Refusal {
    fn from(r: Refused) -> Self {
        Self::Auth(r.0)
    }
}

impl From<CommitError> for Refusal {
    fn from(e: CommitError) -> Self {
        Self::Auth(Error::from(e).code())
    }
}

impl From<StoreError> for Refusal {
    fn from(_: StoreError) -> Self {
        Self::Auth(Code::Backend)
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        match self {
            Self::Auth(code) => Refused(code).into_response(),
            Self::App(status, code) => {
                let mut res = (status, Json(serde_json::json!({ "error": code }))).into_response();
                res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
                res
            }
        }
    }
}

/// A refusal of a bearer token. For a connected app, it says where the app can ask for access (RFC 9728), as MCP clients
/// need.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct RefusedApp {
    pub refused: Refused,
    pub(crate) audience: Arc<str>,
}

fn metadata(audience: &str) -> Option<String> {
    let (scheme, rest) = audience.split_once("://")?;
    let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
    let end = if path.is_empty() { String::new() } else { format!("/{path}") };
    Some(format!("{scheme}://{host}/.well-known/oauth-protected-resource{end}"))
}

impl IntoResponse for RefusedApp {
    fn into_response(self) -> Response {
        let mut res = self.refused.into_response();
        let code = self.refused.0;
        if matches!(code, Code::Unauthenticated | Code::Forbidden) {
            let error = if code == Code::Forbidden { r#"error="insufficient_scope""# } else { "" };
            let place = metadata(&self.audience).map_or_default(|url| format!(r#"resource_metadata="{url}""#));
            let comma = if error.is_empty() || place.is_empty() { "" } else { ", " };
            let text = format!("Bearer {error}{comma}{place}");
            if let Ok(value) = HeaderValue::from_str(text.trim_end()) {
                res.headers_mut().insert(header::WWW_AUTHENTICATE, value);
            }
        }
        res
    }
}
