#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::io::{Read as _, Write as _};
use std::net::TcpListener;
use std::sync::mpsc::{Receiver, channel};

use auth_chad_core::encoding::unb64;
use base64::Engine as _;
use serde_json::{Value, json};

use super::*;

/// Answers each request with the same bytes, and gives the requests.
fn server(answer: impl Into<Vec<u8>>) -> (String, Receiver<String>) {
    let (listener, (sender, seen)) = (TcpListener::bind("127.0.0.1:0").unwrap(), channel());
    let (url, answer) = (format!("http://{}", listener.local_addr().unwrap()), answer.into());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let (mut stream, mut text, mut part) = (stream.unwrap(), String::new(), [0; 4096]);
            loop {
                let n = stream.read(&mut part).unwrap_or(0);
                text.push_str(&String::from_utf8_lossy(&part[..n]));
                let length = text
                    .to_lowercase()
                    .split("content-length: ")
                    .nth(1)
                    .map_or(0, |rest| rest.split("\r\n").next().unwrap().parse().unwrap());
                if n == 0 || text.split_once("\r\n\r\n").is_some_and(|(_, body)| body.len() >= length) {
                    break;
                }
            }
            sender.send(text).ok();
            stream.write_all(&answer).ok();
        }
    });
    (url, seen)
}

fn http(status: &str, body: &str) -> String {
    format!(
        "HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    )
}

fn field(request: &str, name: &str) -> Option<String> {
    let body = request.split_once("\r\n\r\n")?.1;
    body.split('&').find_map(|p| p.strip_prefix(&format!("{name}="))).map(Into::into)
}

/// A made-up key in the form of Apple's file.
fn p8(seed: &[u8; 32]) -> String {
    let mut der = vec![0x30, 0x41, 2, 1, 0, 0x30, 0x13, 6, 7, 0x2a, 0x86, 0x48, 0xce, 0x3d, 2, 1];
    der.extend([6, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 3, 1, 7, 4, 0x27, 0x30, 0x25, 2, 1, 1, 4, 0x20]);
    der.extend(seed);
    let text = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = text.as_bytes().chunks(64).map(|l| std::str::from_utf8(l).unwrap()).collect();
    let kind = ["PRIVATE", "KEY"].join(" ");
    format!("-----BEGIN {kind}-----\n{}\n-----END {kind}-----\n", lines.join("\n"))
}

#[tokio::test]
async fn a_request_has_the_secret_of_its_provider_only() {
    let (url, seen) = server(http("200 OK", r#"{"id_token":"a.b.c","access_token":"x","refresh_token":"y"}"#));
    let client = ProviderHttp::new().with_secret("https://one.example", "s3cret");
    let form = [("client_id", "web".to_owned()), ("code", "c&d".to_owned())];
    let tokens = client.tokens("https://one.example", &url, &form).await.unwrap();
    assert_eq!((tokens.id_token.as_deref(), tokens.revocable.unwrap().as_str()), (Some("a.b.c"), "y"));
    let sent = seen.recv().unwrap();
    assert_eq!(
        (field(&sent, "client_secret").as_deref(), field(&sent, "code").as_deref()),
        (Some("s3cret"), Some("c%26d"))
    );
    client.tokens("https://two.example", &url, &form).await.unwrap();
    assert_eq!(field(&seen.recv().unwrap(), "client_secret"), None);
    assert!(!format!("{client:?}").contains("s3cret"));
}

#[tokio::test]
async fn apple_gets_a_new_signed_secret_for_the_client_of_the_form() {
    let (url, seen) = server(http("200 OK", ""));
    let client = ProviderHttp::new().with_apple("TEAM", "KEY", &p8(&[3; 32])).unwrap();
    for client_id in ["com.example.web", "com.example.app"] {
        let form = [("client_id", Zeroizing::new(client_id.to_owned())), ("token", Zeroizing::new("t".to_owned()))];
        assert!(client.revoke(apple::ISSUER, &url, &form).await);
        let secret = field(&seen.recv().unwrap(), "client_secret").unwrap();
        let (signed, signature) = secret.rsplit_once('.').unwrap();
        let key = SigningKey::es256(&[3; 32]).unwrap().public();
        key.verify(signed.as_bytes(), &unb64(signature).unwrap()).unwrap();
        let part =
            |n: usize| serde_json::from_slice::<Value>(&unb64(secret.split('.').nth(n).unwrap()).unwrap()).unwrap();
        assert_eq!((&part(0)["kid"], &part(0)["alg"]), (&json!("KEY"), &json!("ES256")));
        let claims = part(1);
        assert_eq!(
            (&claims["iss"], &claims["sub"], &claims["aud"]),
            (&json!("TEAM"), &json!(client_id), &json!(apple::ISSUER))
        );
        assert_eq!(claims["exp"].as_u64().unwrap() - claims["iat"].as_u64().unwrap(), apple::SECRET_SECS);
    }
    assert_eq!(ProviderHttp::new().with_apple("TEAM", "KEY", "no key").unwrap_err(), BadKey);
}

#[tokio::test]
async fn redirects_large_answers_and_errors_are_refused() {
    let (inside, seen) = server(http("200 OK", r#"{"keys":[]}"#));
    let moved = format!("HTTP/1.1 302 Found\r\nlocation: {inside}\r\ncontent-length: 0\r\nconnection: close\r\n\r\n");
    let client = ProviderHttp::new();
    assert!(client.keys(&inside).await.is_some());
    seen.recv().unwrap();
    assert!(client.keys(&server(moved).0).await.is_none());
    assert!(seen.try_recv().is_err(), "no redirect");
    let large = format!(r#"{{"keys":[],"x":"{}"}}"#, "x".repeat(65 * 1024));
    assert!(client.keys(&server(http("200 OK", &large)).0).await.is_none());
    assert!(client.keys(&server(http("500 Oops", r#"{"keys":[]}"#)).0).await.is_none());
    for (status, body, done) in [
        ("200 OK", "", true),
        ("400 Bad", r#"{"error":"invalid_token"}"#, true),
        ("400 Bad", r#"{"error":"invalid_client"}"#, false),
        ("503 Busy", "", false),
    ] {
        assert_eq!(
            client.revoke("https://one.example", &server(http(status, body)).0, &[]).await,
            done,
            "{status} {body}"
        );
    }
}

#[tokio::test]
async fn a_provider_that_does_not_answer_ends_after_the_limit() {
    let silent = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = ProviderHttp::new().with_timeout(Duration::from_millis(50));
    let start = std::time::Instant::now();
    assert!(client.keys(&format!("http://{}", silent.local_addr().unwrap())).await.is_none());
    assert!(start.elapsed() < Duration::from_secs(4));
}

#[test]
fn only_https_leaves_this_computer() {
    for ok in ["https://a.example/keys", "http://localhost:3000/x", "http://127.0.0.1/x"] {
        assert_eq!(allowed(ok), Some(ok));
    }
    for bad in [
        "http://a.example",
        "http://localhost.a.example",
        "http://localhost@a.example/",
        "http://127.0.0.1:80@a.example",
        "ftp://localhost",
        "/x",
    ] {
        assert_eq!(allowed(bad), None, "{bad}");
    }
}
