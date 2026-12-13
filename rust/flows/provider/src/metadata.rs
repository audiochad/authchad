use alloc::format;
use alloc::vec::Vec;

use auth_chad_core::Ctx;
use auth_chad_core::device_code::DEVICE_CODE_GRANT;
use serde_json::{Value, json};

use crate::Provider;

/// RFC 8414. Endpoints are below `base`, for example `https://api.example.com/oauth`. A stranger reads this, so the
/// device flow is here only when connected apps can use it. The application's own devices know their endpoint.
pub fn authorization_server(ctx: &Ctx<'_>, provider: &Provider, base: &str) -> Value {
    let scopes: Vec<&str> = provider.scopes.iter().filter(|s| s.connected).map(|s| s.name.as_str()).collect();
    let mut grants = Vec::from(["authorization_code", "refresh_token", "urn:ietf:params:oauth:grant-type:jwt-bearer"]);
    if provider.device_flow {
        grants.push(DEVICE_CODE_GRANT);
    }
    let mut out = json!({
        "issuer": ctx.config.issuer,
        "authorization_endpoint": format!("{base}/authorize"),
        "token_endpoint": format!("{base}/token"),
        "revocation_endpoint": format!("{base}/revoke"),
        "pushed_authorization_request_endpoint": format!("{base}/par"),
        "response_types_supported": ["code"],
        "response_modes_supported": ["query"],
        "grant_types_supported": grants,
        "code_challenge_methods_supported": ["S256"],
        "token_endpoint_auth_methods_supported": ["none", "private_key_jwt"],
        "token_endpoint_auth_signing_alg_values_supported": ["ES256", "EdDSA", "RS256"],
        "dpop_signing_alg_values_supported": ["ES256", "EdDSA"],
        "authorization_response_iss_parameter_supported": true,
        "client_id_metadata_document_supported": true,
        "scopes_supported": scopes,
    });
    if let Some(map) = out.as_object_mut() {
        if provider.device_flow {
            map.insert("device_authorization_endpoint".into(), format!("{base}/device_authorization").into());
        }
        if provider.dynamic_registration {
            map.insert("registration_endpoint".into(), format!("{base}/register").into());
        }
        if !provider.id_token_keys.is_empty() {
            let algorithms: Vec<&str> = provider.id_token_keys.iter().map(|k| k.key.algorithm().jose()).collect();
            map.insert("jwks_uri".into(), format!("{base}/jwks").into());
            map.insert("subject_types_supported".into(), json!(["public"]));
            map.insert("id_token_signing_alg_values_supported".into(), json!(algorithms));
        }
    }
    out
}

/// RFC 9728, for one API.
pub fn protected_resource(ctx: &Ctx<'_>, provider: &Provider, audience: &str) -> Value {
    let scopes: Vec<&str> = provider.scopes.iter().filter(|s| s.connected).map(|s| s.name.as_str()).collect();
    json!({
        "resource": audience,
        "authorization_servers": [ctx.config.issuer],
        "scopes_supported": scopes,
        "bearer_methods_supported": ["header"],
        "dpop_signing_alg_values_supported": ["ES256", "EdDSA"],
    })
}
