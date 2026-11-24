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
        Code::Forbidden | Code::SignupClosed | Code::OnHold | Code::AccessDenied => StatusCode::FORBIDDEN,
        Code::NotFound => StatusCode::NOT_FOUND,
        Code::Conflict | Code::Taken | Code::LastPasskey => StatusCode::CONFLICT,
        Code::RateLimited => StatusCode::TOO_MANY_REQUESTS,
        Code::Backend => StatusCode::SERVICE_UNAVAILABLE,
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
        res.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        res
    }
}
