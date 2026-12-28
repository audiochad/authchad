//! A program that asks to be approved, for the tests of each way to approve it.

use auth_chad_core::{Draws as _, UnixTime};
use auth_chad_dpop::{Target, prove};
use auth_chad_keys::SigningKey;
use auth_chad_testing::{ISSUER, SeqDraws};
use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use tower::ServiceExt;

/// The user code of a new request with the name `render box` the scope `jobs` and the data `queue=a`, from a program with the key of `seed`.
pub async fn ask(oauth: &Router, now: UnixTime, seed: u8) -> String {
    let path = "/oauth/device_authorization";
    let jwks = oauth.clone().oneshot(Request::get("/oauth/jwks").body(Body::empty()).unwrap()).await.unwrap();
    let nonce = jwks.headers()["dpop-nonce"].to_str().unwrap().to_owned();
    let target = Target { method: "POST", path, token: None };
    let mut draws = SeqDraws::default();
    for _ in 0..seed {
        // The ID of a proof comes from the draws and works once.
        draws.fill("skip", &mut [0; 16]);
    }
    let proof = prove(&SigningKey::ed25519(&[seed; 32]), now, &mut draws, ISSUER, target, Some(&nonce)).unwrap();
    let req = Request::post(path)
        .header("content-type", "application/x-www-form-urlencoded")
        .header("dpop", proof)
        .body(Body::from("device_name=render%20box&scope=jobs&data=queue%3Da"))
        .unwrap();
    let res = oauth.clone().oneshot(req).await.unwrap();
    let bytes = res.into_body().collect().await.unwrap().to_bytes();
    let body: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    body["user_code"].as_str().unwrap().to_owned()
}
