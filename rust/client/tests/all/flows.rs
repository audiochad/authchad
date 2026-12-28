#![allow(clippy::unwrap_used, clippy::unused_async_trait_impl)]

use std::sync::{Arc, Mutex};

use auth_chad_axum::Auth;
use auth_chad_client::{
    Algorithm, Assertion, Binding, Client, Created, CreationOptions, Error, Http, NewCredential, Passkeys, Poll, Prf,
    Request, RequestOptions, Response, Signup, Used,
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

/// A page on the server's origin: the browser adds `origin` and `sec-fetch-site`, and keeps the cookies that the server
/// sets. It records every request, to check that none has a proof or a token.
#[derive(Clone, Default)]
struct Page {
    router: Option<Router>,
    jar: Arc<Mutex<Vec<(String, String)>>>,
    sent: Arc<Mutex<Vec<Request>>>,
}

impl Http for Page {
    async fn send(&self, r: Request) -> Result<Response, Error> {
        self.sent.lock().unwrap().push(r.clone());
        let path = r.url.strip_prefix(ISSUER).unwrap().to_owned();
        let mut req = axum::http::Request::builder().method(r.method).uri(path);
        for (k, v) in &r.headers {
            req = req.header(*k, v);
        }
        req = req.header("origin", ORIGIN).header("sec-fetch-site", "same-origin");
        let jar = self.jar.lock().unwrap().iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("; ");
        if !jar.is_empty() {
            req = req.header("cookie", jar);
        }
        let router = self.router.clone().unwrap();
        let res = router.oneshot(req.body(Body::from(r.body)).unwrap()).await.map_err(|_| Error::Network)?;
        for set in res.headers().get_all("set-cookie") {
            let text = set.to_str().unwrap();
            let (pair, attributes) = text.split_once(';').unwrap_or((text, ""));
            let (name, value) = pair.split_once('=').unwrap();
            let mut jar = self.jar.lock().unwrap();
            jar.retain(|(k, _)| k != name);
            if !attributes.contains("Max-Age=0") {
                jar.push((name.to_owned(), value.to_owned()));
            }
        }
        let status = res.status().as_u16();
        let body = res.into_body().collect().await.unwrap().to_bytes().to_vec();
        Ok(Response { status, dpop_nonce: None, body })
    }
}

fn page(router: &Router, clock: &FakeClock) -> (Page, Client<Page, FakeClock, SeqDraws>) {
    let http = Page { router: Some(router.clone()), ..Page::default() };
    (http.clone(), Client::with_cookie(http, clock.clone(), SeqDraws::default(), ISSUER, NAMESPACE))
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

#[cfg(feature = "e2ee")]
fn server(store: &MemStore, clock: &FakeClock) -> Router {
    server_with(store, clock, true, None)
}

fn server_with(store: &MemStore, clock: &FakeClock, e2ee: bool, per_minute: Option<u32>) -> Router {
    let config = Config::new(NAMESPACE, ISSUER, RP_ID, "Example", &[ORIGIN]).unwrap();
    let auth = Auth::new(config, &[1; 32], store.clone()).unwrap().with_sources(clock.clone(), SeqDraws::default());
    let auth = if e2ee { auth.with_e2ee() } else { auth };
    let auth = Arc::new(auth.with_limit(per_minute));
    auth.router::<()>().merge(auth.oauth_router())
}

#[tokio::test]
async fn a_rate_limit_while_waiting_for_approval_means_slow_down() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server_with(&store, &clock, false, Some(2));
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

#[cfg(feature = "e2ee")]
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

#[cfg(feature = "e2ee")]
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

#[cfg(feature = "e2ee")]
#[tokio::test]
async fn a_page_on_the_servers_origin_uses_the_cookie_session_and_keeps_no_key() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server(&store, &clock);
    let keys = Soft::default();
    let (http, mut jane) = page(&router, &clock);
    assert_eq!(jane.binding(), Binding::Cookie);
    assert!(jane.key().is_none());
    let ask = Signup { identifier: Some("jane"), display_name: "Jane", ..Signup::default() };
    let (session, made) = jane.signup(&keys, ask, true).await.unwrap();
    let made = made.unwrap();
    let secret = made.secret.clone().unwrap();
    assert!(jane.token().is_none(), "the session is in the cookie");
    assert_eq!(http.jar.lock().unwrap().len(), 1);
    let sessions: serde_json::Value = jane.get("/sessions").await.unwrap();
    assert_eq!(sessions.as_array().unwrap().len(), 1);

    jane.add_passkey(&keys, "jane", "Jane", Some(&secret)).await.unwrap();
    jane.new_recovery_key(Some((session.user, &secret))).await.unwrap();
    jane.step_up(&keys, "x").await.unwrap();

    *keys.use_seed.lock().unwrap() = Some(2);
    let (_, mut reload) = page(&router, &clock);
    let back = reload.login(&keys, true).await.unwrap();
    assert_eq!(back.session.user, session.user);
    assert_eq!(*back.secret.unwrap(), *secret, "login with the added passkey opens its envelope");

    jane.logout().await.unwrap();
    assert!(http.jar.lock().unwrap().is_empty(), "the server deleted the cookie");
    assert_eq!(jane.get::<serde_json::Value>("/sessions").await.err(), Some(Error::LoggedOut));
    assert_eq!(jane.renew().await, Ok(()), "the server keeps the cookie");

    let sent = http.sent.lock().unwrap();
    assert!(sent.len() > 5);
    assert!(sent.iter().all(|r| r.headers.iter().all(|(k, _)| *k != "dpop" && *k != "authorization")));
}

#[tokio::test]
async fn a_dpop_client_keeps_its_key_and_token() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server_with(&store, &clock, false, None);
    let jane = client(&router, &clock, 1);
    assert_eq!(jane.binding(), Binding::Dpop);
    assert!(jane.key().is_some());
}

#[tokio::test]
async fn a_path_that_leaves_the_origin_is_refused_and_nothing_is_sent() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server_with(&store, &clock, false, None);
    let http = Page { router: Some(router), ..Page::default() };
    let key = SigningKey::ed25519(&[1; 32]);
    let mut jane = Client::new(http.clone(), clock.clone(), SeqDraws::default(), ISSUER, NAMESPACE, key);
    jane.resume("token".into(), auth_chad_core::UnixTime(u64::MAX / 2));
    for path in [".evil.com/x", "@evil.com/x", ":8443/x", "", "x"] {
        assert_eq!(jane.call("GET", path, None).await.err(), Some(Error::Malformed), "{path}");
        assert_eq!(jane.call_with("GET", path, &[], None).await.err(), Some(Error::Malformed), "{path}");
    }
    let (_, mut page) = page(&http.router.clone().unwrap(), &clock);
    assert_eq!(page.call("GET", "@evil.com/x", None).await.err(), Some(Error::Malformed));
    let mut wrong = client(http.router.as_ref().unwrap(), &clock, 2).mounted_at("auth");
    assert_eq!(wrong.sign_in_by_email("jane@example.com").await.err(), Some(Error::Malformed), "a mount without /");
    assert!(http.sent.lock().unwrap().is_empty());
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

#[tokio::test]
async fn a_device_is_approved_with_the_fingerprint_of_its_keys() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server_with(&store, &clock, false, None);
    let keys = Soft::default();
    let mut jane = client(&router, &clock, 1);
    let ask = Signup { identifier: Some("jane"), display_name: "Jane", ..Signup::default() };
    jane.signup(&keys, ask, false).await.unwrap();
    let mut laptop = client(&router, &clock, 5);
    let waiting = laptop.request_device("laptop", "user", "").await.unwrap();
    let seen = jane.waiting_device(&waiting.user_code).await.unwrap();
    assert_eq!((seen.device, seen.enc_key), (waiting.device_id, None));
    assert_eq!(seen.fingerprint, auth_chad_device::fingerprint(&laptop.key().unwrap().public()), "from the keys");
    jane.approve_device(&waiting.user_code, false, &serde_json::Value::Null).await.unwrap();
    clock.advance(6);
    assert_eq!(laptop.poll(&waiting).await.unwrap(), Poll::Approved);
}

#[tokio::test]
async fn an_ml_dsa_44_device_key_works_for_a_device_only() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server_with(&store, &clock, false, None);
    let keys = Soft::default();
    let mut jane = client(&router, &clock, 1);
    let ask = Signup { identifier: Some("jane"), display_name: "Jane", ..Signup::default() };
    jane.signup(&keys, ask, false).await.unwrap();
    let mut draws = SeqDraws::default();
    let key = auth_chad_client::new_key(Algorithm::MlDsa44, &mut draws).unwrap();
    assert_eq!(key.algorithm(), Algorithm::MlDsa44);
    assert_eq!(auth_chad_client::new_key(Algorithm::Rs256, &mut draws).err(), Some(Error::Key));
    let mut ci = Client::new(Local(router.clone()), clock.clone(), draws.clone(), ISSUER, NAMESPACE, key);
    let waiting = ci.request_device("ci", "user", "").await.unwrap();
    let seen = jane.waiting_device(&waiting.user_code).await.unwrap();
    assert_eq!(seen.fingerprint, auth_chad_device::fingerprint(&ci.key().unwrap().public()), "from the keys");
    assert!(seen.public_key.starts_with(r#"{"alg":"ML-DSA-44","kty":"AKP""#));
    jane.approve_device(&waiting.user_code, false, &serde_json::Value::Null).await.unwrap();
    clock.advance(6);
    assert_eq!(ci.poll(&waiting).await.unwrap(), Poll::Approved, "a DPoP header of about 6 KB");
    clock.advance(3600);
    ci.renew().await.unwrap();
    assert!(ci.token().is_some(), "an ML-DSA-44 assertion");
    let devices: serde_json::Value = ci.get("/devices").await.unwrap();
    assert_eq!(devices.as_array().unwrap().len(), 1, "a call with the device token");
    jane.rename_device(waiting.device_id, "build runner").await.unwrap();
    let devices: serde_json::Value = ci.get("/devices").await.unwrap();
    assert_eq!(devices[0]["name"], "build runner");
    let Err(Error::Refused { code, .. }) = ci.rename_device(waiting.device_id, " ").await else {
        panic!("a blank name")
    };
    assert_eq!(code, "invalid_request");

    let key = auth_chad_client::new_key(Algorithm::MlDsa44, &mut draws).unwrap();
    let mut browser = Client::new(Local(router.clone()), clock.clone(), draws, ISSUER, NAMESPACE, key);
    let Err(Error::Refused { code, .. }) = browser.login(&keys, false).await else { panic!("a session") };
    assert_eq!(code, "invalid_dpop_proof");
}

#[cfg(not(feature = "e2ee"))]
#[tokio::test]
async fn without_the_feature_the_identity_key_flows_are_refused() {
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server_with(&store, &clock, false, None);
    let keys = Soft::default();
    let mut jane = client(&router, &clock, 1);
    let ask = Signup { display_name: "Jane", ..Signup::default() };
    assert_eq!(jane.signup(&keys, ask, true).await.err(), Some(Error::Unsupported));
    assert_eq!(jane.login(&keys, true).await.err(), Some(Error::Unsupported));
}

#[cfg(feature = "e2ee")]
#[tokio::test]
async fn an_approved_user_device_opens_the_identity_key_after_each_token() {
    use auth_chad_client::{DeviceKey, DeviceSuite};
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server(&store, &clock);
    let keys = Soft::default();
    let mut jane = client(&router, &clock, 1);
    let ask = Signup { identifier: Some("jane"), display_name: "Jane", ..Signup::default() };
    let (session, made) = jane.signup(&keys, ask, true).await.unwrap();
    let secret = made.unwrap().secret.unwrap();

    let mut laptop = client(&router, &clock, 5);
    let enc = DeviceKey::from_bytes(DeviceSuite::XWing, [21; 32]);
    let waiting = laptop.request_device_sealed("laptop", "user", "", &enc).await.unwrap();
    let seen = jane.waiting_device(&waiting.user_code).await.unwrap();
    assert_eq!((seen.enc_key.clone(), seen.enc_suite), (Some(enc.public().unwrap()), Some(DeviceSuite::XWing)));
    let both = auth_chad_device::fingerprint_of(&laptop.key().unwrap().public(), Some(&enc.public().unwrap()));
    assert_eq!(seen.fingerprint, both, "the person compares both keys");
    let plain = jane.approve_device(&waiting.user_code, false, &serde_json::Value::Null).await;
    assert_eq!(plain.err().and_then(|e| e.code().map(str::to_owned)).as_deref(), Some("invalid_request"));
    jane.approve_user_device(&waiting.user_code, &seen, session.user, &secret, &serde_json::Value::Null).await.unwrap();
    clock.advance(6);
    assert_eq!(laptop.poll(&waiting).await.unwrap(), Poll::Approved);
    assert_eq!(*laptop.device_secret(&enc).await.unwrap().unwrap(), *secret, "the device opens it");
    let wrong = DeviceKey::from_bytes(DeviceSuite::XWing, [22; 32]);
    assert_eq!(laptop.device_secret(&wrong).await.err(), Some(Error::Key));
    let x25519 = DeviceKey::from_bytes(DeviceSuite::X25519, [21; 32]);
    assert_eq!(laptop.device_secret(&x25519).await.err(), Some(Error::Key), "the suite of the envelope");

    let draws = SeqDraws::default();
    for _ in 0..1000 {
        auth_chad_core::Draws::bytes::<1>(&mut draws.clone(), "skip");
    }
    let key = SigningKey::ed25519(&[5; 32]);
    let mut later = Client::new(Local(router.clone()), clock.clone(), draws, ISSUER, NAMESPACE, key);
    later.set_device(waiting.device_id);
    assert_eq!(*later.device_secret(&enc).await.unwrap().unwrap(), *secret, "a new run gets it with a new token");

    let mut ci = client(&router, &clock, 6);
    let waiting = ci.request_device("ci", "user", "").await.unwrap();
    jane.approve_device(&waiting.user_code, false, &serde_json::Value::Null).await.unwrap();
    clock.advance(6);
    assert_eq!(ci.poll(&waiting).await.unwrap(), Poll::Approved);
    assert!(ci.device_secret(&enc).await.unwrap().is_none(), "a device without an encryption key gets none");
}

#[cfg(feature = "e2ee")]
#[tokio::test]
async fn an_x25519_device_is_approved_again_and_moves_to_xwing() {
    use auth_chad_client::{DeviceKey, DeviceSuite};
    let (store, clock) = (MemStore::default(), FakeClock::default());
    let router = server(&store, &clock);
    let keys = Soft::default();
    let mut jane = client(&router, &clock, 1);
    let ask = Signup { identifier: Some("jane"), display_name: "Jane", ..Signup::default() };
    let (session, made) = jane.signup(&keys, ask, true).await.unwrap();
    let secret = made.unwrap().secret.unwrap();
    let mut laptop = client(&router, &clock, 5);
    let old = DeviceKey::from_bytes(DeviceSuite::X25519, [31; 32]);
    let waiting = laptop.request_device_sealed("laptop", "user", "", &old).await.unwrap();
    let seen = jane.waiting_device(&waiting.user_code).await.unwrap();
    assert_eq!((seen.enc_suite, seen.again), (Some(DeviceSuite::X25519), false));
    jane.approve_user_device(&waiting.user_code, &seen, session.user, &secret, &serde_json::Value::Null).await.unwrap();
    clock.advance(6);
    assert_eq!(laptop.poll(&waiting).await.unwrap(), Poll::Approved);
    assert_eq!(*laptop.device_secret(&old).await.unwrap().unwrap(), *secret);

    let new = DeviceKey::from_bytes(DeviceSuite::XWing, [32; 32]);
    let again = laptop.request_device_again("laptop", "user", "", &new).await.unwrap();
    assert_eq!(again.device_id, waiting.device_id, "the same device");
    let seen = jane.waiting_device(&again.user_code).await.unwrap();
    assert_eq!((seen.enc_suite, seen.again), (Some(DeviceSuite::XWing), true));
    let both = auth_chad_device::fingerprint_of(&laptop.key().unwrap().public(), Some(&new.public().unwrap()));
    assert_eq!(seen.fingerprint, both);
    jane.approve_user_device(&again.user_code, &seen, session.user, &secret, &serde_json::Value::Null).await.unwrap();
    clock.advance(6);
    assert_eq!(laptop.poll(&again).await.unwrap(), Poll::Approved);
    assert_eq!(*laptop.device_secret(&new).await.unwrap().unwrap(), *secret, "the new key opens it");
    assert_eq!(laptop.device_secret(&old).await.err(), Some(Error::Key), "the old envelope is gone");
}

/// Keeps the mailed codes.
#[derive(Clone, Default)]
struct Mails(Arc<Mutex<Vec<String>>>);

impl auth_chad_axum::Hooks<MemStore> for Mails {
    async fn send(&self, mail: auth_chad_axum::Mail<'_>) -> bool {
        use auth_chad_axum::Mail;
        if let Mail::SignIn { code, .. } | Mail::Confirm { code, .. } = mail {
            self.0.lock().unwrap().push(code.to_owned());
        }
        true
    }

    async fn captcha(&self, check: auth_chad_axum::Captcha<'_>) -> bool {
        check.answer != Some("wrong")
    }
}

#[tokio::test]
async fn a_native_client_signs_in_with_a_mailed_code_and_confirms_an_action() {
    let links = auth_chad_core::EmailLinks { new_accounts: true, delete_account: true, ..Default::default() };
    let mut config = Config::new(NAMESPACE, ISSUER, RP_ID, "Test", &[ORIGIN]).unwrap().with_email_links(links);
    config.policy.signup = vec![auth_chad_core::config::SignupMode::App];
    let (clock, mails) = (FakeClock::default(), Mails::default());
    let auth = Auth::new(config, &[1; 32], MemStore::default()).unwrap().with_hooks(mails.clone());
    let auth = auth.with_email_identity().with_account_deletion().with_sources(clock.clone(), SeqDraws::default());
    let auth = Arc::new(auth);
    let key = SigningKey::ed25519(&[7; 32]);
    let mut client = Client::new(Local(auth.router()), clock, SeqDraws::default(), ISSUER, NAMESPACE, key);
    client.set_captcha("wrong");
    let refused = client.sign_in_by_email("jane@example.com").await.err();
    assert!(matches!(refused, Some(Error::Refused { status: 403, code, .. }) if code == "captcha_failed"));
    let sent = client.sign_in_by_email("jane@example.com").await.expect("an answer goes with one request");
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    auth_chad_axum::work(auth.as_ref()).await.unwrap();
    let code = mails.0.lock().unwrap().pop().unwrap();
    client.sign_in_with_code(&sent.state, &code, serde_json::Value::Null).await.unwrap();
    assert!(client.token().is_some(), "bound to the key of the client");
    let body = br#"{"confirm":"jane@example.com"}"#;
    let refused = client.call_with("POST", "/auth/me/delete", &[], Some(body)).await;
    assert!(matches!(refused, Err(Error::StepUp)));
    let sent = client.confirm_by_email("delete_account").await.unwrap();
    auth_chad_axum::work(auth.as_ref()).await.unwrap();
    let code = mails.0.lock().unwrap().pop().unwrap();
    let proof = [("email-proof", format!("{}:{code}", sent.state))];
    assert_eq!(client.call_with("POST", "/auth/me/delete", &proof, Some(body)).await.unwrap().status, 204);
}

/// A provider that is a key in this file.
struct Idp;

fn idp() -> SigningKey {
    SigningKey::es256(&[3; 32]).unwrap()
}

impl auth_chad_axum::Hooks<MemStore> for Idp {
    async fn provider_keys(&self, _: &auth_chad_axum::External) -> Option<auth_chad_jose::KeySet> {
        Some(auth_chad_jose::KeySet { keys: vec![idp().public().jwk().named("k")] })
    }
}

#[tokio::test]
async fn a_native_client_signs_in_with_another_provider_and_confirms_an_action() {
    use auth_chad_client::ProviderToken;
    const IDP: &str = "https://idp.example";
    let on = auth_chad_core::ProviderSignIn { new_accounts: true, delete_account: true, ..Default::default() };
    let config = Config::new(NAMESPACE, ISSUER, RP_ID, "Test", &[ORIGIN]).unwrap().with_provider_sign_in(IDP, on);
    let provider = auth_chad_axum::External {
        id: "idp".into(),
        issuer: IDP.into(),
        native_client_ids: vec!["com.example.app".into()],
        ..Default::default()
    };
    let clock = FakeClock::default();
    let auth = Auth::new(config, &[1; 32], MemStore::default()).unwrap().with_hooks(Idp).with_account_deletion();
    let auth = auth.with_external(vec![provider], "/").with_sources(clock.clone(), SeqDraws::default());
    let key = SigningKey::ed25519(&[7; 32]);
    let router = Arc::new(auth).router();
    let mut client = Client::new(Local(router), clock.clone(), SeqDraws::default(), ISSUER, NAMESPACE, key);
    let token = |nonce: &str| {
        let now = auth_chad_core::Clock::now(&clock).0;
        let claims = serde_json::json!({ "iss": IDP, "sub": "1", "aud": "com.example.app", "iat": now, "exp": now + 60,
            "nonce": nonce });
        auth_chad_jose::sign(&idp(), &auth_chad_jose::Header::new(&idp(), "JWT").with_kid("k"), &claims).unwrap()
    };
    assert!(client.provider_nonce("idp", "link", None).await.is_err(), "a link belongs to a session");
    let login = client.provider_nonce("idp", "sign_in", None).await.unwrap();
    let id_token = token(&login.nonce);
    let given = ProviderToken { id_token: &id_token, name: Some("Jane Doe"), code: None };
    let identity = client.provider_token("idp", &login.state, given).await.unwrap();
    client.sign_in_with_provider(&identity, serde_json::Value::Null).await.unwrap();
    assert!(client.token().is_some(), "bound to the key of the client");
    let login = client.provider_nonce("idp", "confirm", Some("delete_account")).await.unwrap();
    assert!(login.proves);
    let id_token = token(&login.nonce);
    let given = ProviderToken { id_token: &id_token, ..Default::default() };
    let proof = [("external-proof", client.provider_token("idp", &login.state, given).await.unwrap())];
    let body = br#"{"confirm":"delete"}"#;
    assert_eq!(client.call_with("POST", "/auth/me/delete", &proof, Some(body)).await.unwrap().status, 204);
}

/// Mails and a provider.
#[derive(Clone, Default)]
struct Both(Mails);

impl auth_chad_axum::Hooks<MemStore> for Both {
    async fn send(&self, mail: auth_chad_axum::Mail<'_>) -> bool {
        self.0.send(mail).await
    }

    async fn provider_keys(&self, p: &auth_chad_axum::External) -> Option<auth_chad_jose::KeySet> {
        Idp.provider_keys(p).await
    }
}

const IDP: &str = "https://idp.example";

/// The checked identity of a sign-in at the provider of this file, for the key of the client.
async fn native_login(client: &mut Client<Local, FakeClock, SeqDraws>, clock: &FakeClock) -> String {
    let login = client.provider_nonce("idp", "sign_in", None).await.unwrap();
    let now = auth_chad_core::Clock::now(clock).0;
    let claims = serde_json::json!({ "iss": IDP, "sub": "1", "aud": "com.example.app", "iat": now, "exp": now + 60,
        "nonce": login.nonce });
    let id_token = auth_chad_jose::sign(&idp(), &auth_chad_jose::Header::new(&idp(), "JWT").with_kid("k"), &claims);
    let given = auth_chad_client::ProviderToken { id_token: &id_token.unwrap(), ..Default::default() };
    client.provider_token("idp", &login.state, given).await.unwrap()
}

#[tokio::test]
async fn a_native_client_links_a_provider_login_with_the_code_of_one_mail() {
    let on = auth_chad_core::ProviderSignIn { link_by_email: true, ..Default::default() };
    let links = auth_chad_core::EmailLinks { new_accounts: true, ..Default::default() };
    let mut config = Config::new(NAMESPACE, ISSUER, RP_ID, "Test", &[ORIGIN]).unwrap();
    config = config.with_email_links(links).with_provider_sign_in(IDP, on);
    config.policy.signup = vec![auth_chad_core::config::SignupMode::App];
    let provider = auth_chad_axum::External {
        id: "idp".into(),
        issuer: IDP.into(),
        native_client_ids: vec!["com.example.app".into()],
        ..Default::default()
    };
    let (clock, hooks) = (FakeClock::default(), Both::default());
    let auth =
        Auth::new(config, &[1; 32], MemStore::default()).unwrap().with_hooks(hooks.clone()).with_email_identity();
    let auth = Arc::new(auth.with_external(vec![provider], "/").with_sources(clock.clone(), SeqDraws::default()));
    let key = SigningKey::ed25519(&[7; 32]);
    let mut client = Client::new(Local(auth.router()), clock.clone(), SeqDraws::default(), ISSUER, NAMESPACE, key);
    let first = native_login(&mut client, &clock).await;
    let refused = client.sign_in_with_provider(&first, serde_json::Value::Null).await;
    assert_eq!(refused.err().unwrap().code(), Some("signup_closed"));
    let sent = client.sign_in_by_email_to_link("jane@example.com", &first).await.unwrap();
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    auth_chad_axum::work(auth.as_ref()).await.unwrap();
    let code = hooks.0.0.lock().unwrap().pop().unwrap();
    let waits = sent.identity.as_deref();
    let session = client.sign_in_with_code_and_link(&sent.state, &code, waits, serde_json::Value::Null).await.unwrap();
    assert_eq!(session.link.as_deref(), Some("linked"));
    let second = native_login(&mut client, &clock).await;
    let again = client.sign_in_with_provider(&second, serde_json::Value::Null).await.unwrap();
    assert_eq!(again.user, session.user, "no mail the next time");
}

/// A server that answers each renewal with the next answer of its list, and keeps the tokens that asked.
#[derive(Clone, Default)]
struct Renewals {
    answers: Arc<Mutex<Vec<Response>>>,
    asked: Arc<Mutex<Vec<String>>>,
}

impl Http for Renewals {
    async fn send(&self, r: Request) -> Result<Response, Error> {
        assert_eq!((r.method, r.url.as_str()), ("POST", format!("{ISSUER}/auth/session").as_str()));
        let token = r.headers.iter().find(|(k, _)| *k == "authorization").unwrap().1.clone();
        self.asked.lock().unwrap().push(token);
        Ok(self.answers.lock().unwrap().remove(0))
    }
}

fn answer(status: u16, body: &str) -> Response {
    Response { status, dpop_nonce: None, body: body.as_bytes().to_vec() }
}

#[tokio::test]
async fn a_renewal_asks_once_more_after_conflict_and_only_once() {
    let conflict = || answer(409, r#"{"error":"conflict"}"#);
    let renewed = answer(
        200,
        r#"{"user":"AQEBAQEBAQEBAQEBAQEBAQ","session":"AgICAgICAgICAgICAgICAg","access_token":"t2","expires_in":900}"#,
    );
    let server = Renewals::default();
    *server.answers.lock().unwrap() = vec![conflict(), renewed, conflict(), conflict()];
    let key = SigningKey::ed25519(&[7; 32]);
    let mut client = Client::new(server.clone(), FakeClock::default(), SeqDraws::default(), ISSUER, NAMESPACE, key);
    client.resume("t1".into(), auth_chad_core::UnixTime(0));
    client.renew().await.unwrap();
    assert_eq!(client.token().unwrap().0, "t2");
    assert_eq!(*server.asked.lock().unwrap(), ["DPoP t1", "DPoP t1"], "the same token again");

    server.asked.lock().unwrap().clear();
    let refused = client.renew().await.unwrap_err();
    assert_eq!(refused.code(), Some("conflict"));
    assert_eq!(*server.asked.lock().unwrap(), ["DPoP t2", "DPoP t2"], "one retry, no more");
    assert_eq!(client.token().unwrap().0, "t2", "conflict keeps the token");
}
