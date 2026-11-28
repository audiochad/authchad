#![allow(clippy::unwrap_used, clippy::unused_async_trait_impl)]

use std::sync::{Arc, Mutex};

use auth_chad_axum::Auth;
use auth_chad_client::{
    Assertion, Client, Created, CreationOptions, Error, Http, NewCredential, Passkeys, Poll, Prf, Request,
    RequestOptions, Response, Signup, Used,
};
use auth_chad_core::Config;
use auth_chad_core::crypto::sha256;
use auth_chad_keys::SigningKey;
use auth_chad_testing::{FakeClock, ISSUER, MemStore, ORIGIN, RP_ID, SeqDraws};
use auth_chad_webauthn::testing::SoftAuthenticator;
use axum::Router;
use axum::body::Body;
use http_body_util::BodyExt;
use tower::ServiceExt;
use zeroize::Zeroizing;

const NAMESPACE: &str = "test/v1";

#[derive(Clone)]
struct Local(Router);

impl Http for Local {
    async fn send(&self, r: Request) -> Result<Response, Error> {
        let path = r.url.strip_prefix(ISSUER).unwrap().to_owned();
        let mut req = axum::http::Request::builder().method(r.method).uri(path);
        for (k, v) in &r.headers {
            req = req.header(*k, v);
        }
        let res = self.0.clone().oneshot(req.body(Body::from(r.body)).unwrap()).await.map_err(|_| Error::Network)?;
        let status = res.status().as_u16();
        let dpop_nonce = res.headers().get("dpop-nonce").map(|v| v.to_str().unwrap().to_owned());
        let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        Ok(Response { status, dpop_nonce, body })
    }
}

/// Software passkeys. The PRF output is a hash of the credential and the input, as an authenticator's secret would be.
#[derive(Default)]
struct Soft {
    made: Mutex<Vec<(u8, Vec<u8>)>>,
    next: Mutex<u8>,
    use_seed: Mutex<Option<u8>>,
}

fn prf(credential: &[u8], input: &[u8]) -> Prf {
    Zeroizing::new(sha256(&[credential, input].concat()))
}

fn soft(seed: u8) -> SoftAuthenticator {
    SoftAuthenticator::new(seed, RP_ID, ORIGIN).unwrap()
}

impl Passkeys for Soft {
    async fn create(&self, o: &CreationOptions, input: Option<&[u8]>) -> Result<Created, Error> {
        let seed = {
            let mut next = self.next.lock().unwrap();
            *next += 1;
            *next
        };
        let a = soft(seed);
        let made = a.create(&o.challenge);
        self.made.lock().unwrap().push((seed, o.user_id.0.to_vec()));
        let credential = NewCredential {
            id: a.credential_id.clone(),
            client_data_json: made.client_data_json,
            attestation_object: made.attestation_object,
        };
        let prf = input.filter(|_| seed % 2 == 1).map(|i| prf(&a.credential_id, i));
        Ok(Created { credential, prf })
    }

    async fn get(&self, o: &RequestOptions, input: Option<&[u8]>) -> Result<Used, Error> {
        let seed = self.use_seed.lock().unwrap().unwrap_or(1);
        let user = self.made.lock().unwrap().iter().find(|(s, _)| *s == seed).unwrap().1.clone();
        let a = soft(seed);
        let got = a.get(&o.challenge, 1);
        let credential = Assertion {
            id: a.credential_id.clone(),
            user_handle: user,
            client_data_json: got.client_data_json,
            authenticator_data: got.authenticator_data,
            signature: got.signature,
        };
        Ok(Used { credential, prf: input.map(|i| prf(&a.credential_id, i)) })
    }

    async fn prf(&self, credential: &[u8], input: &[u8]) -> Result<Prf, Error> {
        Ok(prf(credential, input))
    }
}

fn server(store: &MemStore, clock: &FakeClock) -> Router {
    server_with_limit(store, clock, None)
}

fn server_with_limit(store: &MemStore, clock: &FakeClock, per_minute: Option<u32>) -> Router {
    let config = Config::new(NAMESPACE, ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let auth = Auth::new(config, &[1; 32], store.clone()).unwrap().with_sources(clock.clone(), SeqDraws::default());
    let auth = Arc::new(auth.with_e2ee().with_limit(per_minute));
    auth.router::<()>().merge(auth.oauth_router())
}

#[tokio::test]
async fn a_rate_limit_while_waiting_for_approval_means_slow_down() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server_with_limit(&store, &clock, Some(2));
    let mut laptop = client(&router, &clock, 5);
    let waiting = laptop.request_device("laptop", "user", "").await.unwrap();
    for _ in 0..6 {
        clock.advance(waiting.interval.max(1));
        assert!(matches!(laptop.poll(&waiting).await, Ok(Poll::Pending | Poll::SlowDown)));
    }
}

fn client(router: &Router, clock: &FakeClock, seed: u8) -> Client<Local, FakeClock, SeqDraws> {
    let draws = SeqDraws::default();
    for _ in 0..u32::from(seed) * 100 {
        auth_chad_core::Draws::bytes::<1>(&mut draws.clone(), "skip");
    }
    Client::new(Local(router.clone()), clock.clone(), draws, ISSUER, NAMESPACE, SigningKey::ed25519(&[seed; 32]))
}

#[tokio::test]
async fn an_encrypted_account_signs_up_logs_in_adds_a_passkey_recovers_and_approves_a_device() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server(&store, &clock);
    let keys = Soft::default();
    let mut jane = client(&router, &clock, 1);
    let ask = Signup { identifier: Some("jane"), display_name: "Jane", ..Signup::default() };
    let (session, made) = jane.signup(&keys, ask, true).await.unwrap();
    let made = made.unwrap();
    let secret = made.secret.clone().unwrap();
    assert!(jane.token().is_some());

    let mut again = client(&router, &clock, 2);
    let back = again.login(&keys, true).await.unwrap();
    assert_eq!(back.session.user, session.user);
    assert_eq!(*back.secret.unwrap(), *secret, "the envelope opens with the passkey");

    jane.add_passkey(&keys, "jane", "Jane", Some(&secret)).await.unwrap();
    *keys.use_seed.lock().unwrap() = Some(2);
    let second = client(&router, &clock, 3).login(&keys, true).await.unwrap();
    assert_eq!(*second.secret.unwrap(), *secret, "the new passkey (no PRF at creation) opens it too");

    let mut lost = client(&router, &clock, 4);
    let wrong = auth_chad_e2ee::RecoveryKey::from_bytes([7; 32]);
    assert_eq!(lost.recover(&keys, "jane", "Jane", &wrong).await.err(), Some(Error::Key), "a wrong key opens nothing");
    let recovered = lost.recover(&keys, "jane", "Jane", &made.recovery).await.unwrap();
    assert_eq!(recovered.session.user, session.user);
    assert_eq!(*recovered.secret.unwrap(), *secret);
    assert_eq!(jane.get::<serde_json::Value>("/sessions").await.err(), Some(Error::LoggedOut), "recovery ended it");

    let mut laptop = client(&router, &clock, 5);
    let waiting = laptop.request_device("laptop", "user", "").await.unwrap();
    assert_eq!(laptop.poll(&waiting).await.unwrap(), Poll::Pending);
    let path = format!("/auth/device/{}/approve", waiting.user_code);
    lost.call("POST", &path, Some(&serde_json::json!({}))).await.unwrap();
    clock.advance(6);
    assert_eq!(laptop.poll(&waiting).await.unwrap(), Poll::Approved);
    let devices: serde_json::Value = lost.get("/devices").await.unwrap();
    assert_eq!(devices.as_array().unwrap().len(), 1);
    clock.advance(3600);
    laptop.renew().await.unwrap();
    assert!(laptop.token().is_some(), "a device renews with its key");
    lost.logout().await.unwrap();
    assert!(lost.token().is_none());
}

#[tokio::test]
async fn a_signup_seals_the_secret_it_is_given_and_a_call_sends_more_headers() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server(&store, &clock);
    let keys = Soft::default();
    let mine: auth_chad_client::Secret = Zeroizing::new([9; 64]);
    let mut kim = client(&router, &clock, 1);
    let ask = Signup { display_name: "Kim", secret: Some(&mine), ..Signup::default() };
    assert!(!format!("{ask:?}").contains("9, 9"), "no secret in Debug");
    let (_, made) = kim.signup(&keys, ask, true).await.unwrap();
    assert_eq!(*made.unwrap().secret.unwrap(), [9; 64]);
    let back = client(&router, &clock, 2).login(&keys, true).await.unwrap();
    assert_eq!(*back.secret.unwrap(), [9; 64], "the server keeps the envelope of that secret");
    let headers = [("if-match", "\"x\"".to_owned())];
    let res = kim.call_with("GET", "/auth/sessions", &headers, None).await.unwrap();
    assert_eq!(serde_json::from_slice::<serde_json::Value>(&res.body).unwrap().as_array().unwrap().len(), 2);
    let started = kim.call_with("POST", "/auth/step-up/start", &headers, Some(br#"{"action":"x"}"#)).await.unwrap();
    assert!(serde_json::from_slice::<RequestOptions>(&started.body).is_ok(), "the JSON body arrived");
}

#[tokio::test]
async fn the_client_follows_the_mount_path() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let config = Config::new(NAMESPACE, ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let auth = Auth::new(config, &[1; 32], store).unwrap().with_sources(clock.clone(), SeqDraws::default());
    let auth = Arc::new(auth.mounted_at("/v1/auth").with_limit(None));
    let router: Router = auth.router();
    let keys = Soft::default();
    let mut c = client(&router, &clock, 1).mounted_at("/v1/auth");
    let ask = Signup { identifier: Some("kim"), display_name: "Kim", ..Signup::default() };
    let (session, made) = c.signup(&keys, ask, false).await.unwrap();
    let made = made.unwrap();
    assert!(made.secret.is_none(), "without e2ee, the policy's recovery key alone");
    let mut lost = client(&router, &clock, 2).mounted_at("/v1/auth");
    let recovered = lost.recover(&keys, "kim", "Kim", &made.recovery).await.unwrap();
    assert_eq!((recovered.session.user, recovered.secret.is_none()), (session.user, true));
    let mut c = client(&router, &clock, 3).mounted_at("/v1/auth");
    c.login(&keys, false).await.unwrap();
    let rows: serde_json::Value = c.get("/sessions").await.unwrap();
    assert_eq!(rows.as_array().unwrap().len(), 2, "the recovered session and this one");
}
