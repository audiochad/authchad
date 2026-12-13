//! The client in a browser, compiled to wasm: `fetch`, WebAuthn with the PRF extension, the clock and randomness.

use auth_chad_core::encoding::unb64;
use auth_chad_core::{Clock, Draws, UnixTime};
use js_sys::{Array, Function, Object, Promise, Reflect, Uint8Array};
use wasm_bindgen::{JsCast, JsValue};
use wasm_bindgen_futures::JsFuture;
use web_sys::{Headers, RequestCredentials, RequestInit, RequestMode, RequestRedirect};
use zeroize::Zeroizing;

use crate::{
    Assertion, Created, CreationOptions, Error, Http, NewCredential, Passkeys, Prf, Request, RequestOptions, Response,
    Used,
};

fn get(target: &JsValue, key: &str) -> Option<JsValue> {
    Reflect::get(target, &key.into()).ok().filter(|v| !v.is_undefined() && !v.is_null())
}

fn path(target: &JsValue, keys: &[&str]) -> Option<JsValue> {
    keys.iter().try_fold(target.clone(), |v, k| get(&v, k))
}

fn object(entries: &[(&str, JsValue)]) -> JsValue {
    let o = Object::new();
    for (k, v) in entries {
        Reflect::set(&o, &(*k).into(), v).ok();
    }
    o.into()
}

fn array(items: &[JsValue]) -> JsValue {
    items.iter().collect::<Array>().into()
}

fn buffer(bytes: &[u8]) -> JsValue {
    Uint8Array::from(bytes).into()
}

fn bytes(value: &JsValue) -> Vec<u8> {
    Uint8Array::new(value).to_vec()
}

/// The clock of the browser.
#[derive(Clone, Copy, Debug, Default)]
pub struct WebClock;

impl Clock for WebClock {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    fn now(&self) -> UnixTime {
        UnixTime((js_sys::Date::now() / 1000.0) as u64)
    }
}

/// The random source of the browser (`crypto.getRandomValues`).
#[derive(Clone, Copy, Debug, Default)]
pub struct WebDraws;

impl Draws for WebDraws {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        if getrandom::fill(out).is_err() {
            std::process::abort();
        }
    }
}

/// The origin of this page, for example `https://example.com`: the `origin` of [`crate::Client::with_cookie`].
pub fn page_origin() -> Option<String> {
    web_sys::window()?.location().origin().ok()
}

/// `fetch` without redirects. A request with a `DPoP` proof goes without cookies: the token and its proof are in the
/// headers. A request without one ([`crate::Binding::Cookie`]) sends the cookies of the page's own origin only.
#[derive(Clone, Copy, Debug, Default)]
pub struct Fetch;

async fn fetch(r: &Request) -> Option<Response> {
    let headers = Headers::new().ok()?;
    for (k, v) in &r.headers {
        headers.set(k, v).ok()?;
    }
    let proven = r.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("dpop"));
    let init = RequestInit::new();
    init.set_method(r.method);
    init.set_headers(&headers);
    init.set_mode(RequestMode::Cors);
    init.set_credentials(if proven { RequestCredentials::Omit } else { RequestCredentials::SameOrigin });
    init.set_redirect(RequestRedirect::Error);
    if !r.body.is_empty() {
        init.set_body(&buffer(&r.body));
    }
    let promise = web_sys::window()?.fetch_with_str_and_init(&r.url, &init);
    let res: web_sys::Response = JsFuture::from(promise).await.ok()?.dyn_into().ok()?;
    let dpop_nonce = res.headers().get("dpop-nonce").ok().flatten();
    let body = JsFuture::from(res.array_buffer().ok()?).await.ok()?;
    Some(Response { status: res.status(), dpop_nonce, body: bytes(&body) })
}

impl Http for Fetch {
    async fn send(&self, request: Request) -> Result<Response, Error> {
        fetch(&request).await.ok_or(Error::Network)
    }
}

/// The browser's passkeys (`navigator.credentials`). Call its methods from a click.
#[derive(Clone, Copy, Debug, Default)]
pub struct Passkey;

fn explain(error: &JsValue) -> Error {
    match get(error, "name").and_then(|n| n.as_string()).as_deref() {
        Some("NotAllowedError" | "AbortError") => Error::Passkey("cancelled, or the time ran out"),
        Some("InvalidStateError") => Error::Passkey("this provider already has a passkey for the account"),
        Some("SecurityError") => Error::Passkey("the browser refused it for this address"),
        _ => Error::Passkey("the browser could not use it"),
    }
}

async fn ask(method: &str, public_key: JsValue) -> Result<JsValue, Error> {
    let failed = Error::Passkey("the browser could not use it");
    let credentials = path(&js_sys::global(), &["navigator", "credentials"]).ok_or(failed.clone())?;
    let f: Function = get(&credentials, method).and_then(|f| f.dyn_into().ok()).ok_or(failed.clone())?;
    let promise: Promise = f
        .call1(&credentials, &object(&[("publicKey", public_key)]))
        .map_err(|e| explain(&e))?
        .dyn_into()
        .map_err(|_| failed.clone())?;
    let found = JsFuture::from(promise).await.map_err(|e| explain(&e))?;
    if found.is_null() || found.is_undefined() { Err(failed) } else { Ok(found) }
}

fn prf_extension(input: Option<&[u8]>) -> Vec<(&'static str, JsValue)> {
    input.map_or_else(Vec::new, |i| {
        vec![("extensions", object(&[("prf", object(&[("eval", object(&[("first", buffer(i))]))]))]))]
    })
}

fn prf_output(credential: &JsValue) -> Option<Prf> {
    let f: Function = get(credential, "getClientExtensionResults")?.dyn_into().ok()?;
    let results = f.call0(credential).ok()?;
    let raw = Zeroizing::new(bytes(&path(&results, &["prf", "results", "first"])?));
    <[u8; 32]>::try_from(raw.as_slice()).ok().map(Zeroizing::new)
}

fn descriptor(id: &[u8]) -> JsValue {
    object(&[("type", "public-key".into()), ("id", buffer(id))])
}

async fn assert(
    challenge: &[u8],
    rp_id: Option<&str>,
    only: Option<&[u8]>,
    prf: Option<&[u8]>,
) -> Result<JsValue, Error> {
    let mut options = vec![("challenge", buffer(challenge)), ("userVerification", "required".into())];
    if let Some(rp) = rp_id {
        options.push(("rpId", rp.into()));
    }
    if let Some(id) = only {
        options.push(("allowCredentials", array(&[descriptor(id)])));
    }
    options.extend(prf_extension(prf));
    ask("get", object(&options)).await
}

impl Passkeys for Passkey {
    async fn create(&self, o: &CreationOptions, prf: Option<&[u8]>) -> Result<Created, Error> {
        let failed = Error::Passkey("the browser could not use it");
        let params: Vec<JsValue> = o
            .algorithms
            .iter()
            .map(|alg| {
                object(&[("type", "public-key".into()), ("alg", i32::try_from(*alg).unwrap_or_default().into())])
            })
            .collect();
        let exclude: Vec<JsValue> =
            o.exclude.iter().filter_map(|id| unb64(id).ok()).map(|id| descriptor(&id)).collect();
        let mut options = vec![
            ("challenge", buffer(&o.challenge)),
            ("rp", object(&[("id", o.rp_id.as_str().into()), ("name", o.rp_name.as_str().into())])),
            (
                "user",
                object(&[
                    ("id", buffer(&o.user_id.0)),
                    ("name", o.user_name.as_str().into()),
                    ("displayName", o.display_name.as_str().into()),
                ]),
            ),
            ("pubKeyCredParams", array(&params)),
            ("excludeCredentials", array(&exclude)),
            ("attestation", "none".into()),
            (
                "authenticatorSelection",
                object(&[
                    ("residentKey", "required".into()),
                    ("requireResidentKey", true.into()),
                    ("userVerification", "required".into()),
                ]),
            ),
        ];
        options.extend(prf_extension(prf));
        let c = ask("create", object(&options)).await?;
        let credential = NewCredential {
            id: bytes(&get(&c, "rawId").ok_or(failed.clone())?),
            client_data_json: bytes(&path(&c, &["response", "clientDataJSON"]).ok_or(failed.clone())?),
            attestation_object: bytes(&path(&c, &["response", "attestationObject"]).ok_or(failed)?),
        };
        Ok(Created { credential, prf: prf.and_then(|_| prf_output(&c)) })
    }

    async fn get(&self, o: &RequestOptions, prf: Option<&[u8]>) -> Result<Used, Error> {
        let failed = Error::Passkey("the browser could not use it");
        let c = assert(&o.challenge, Some(&o.rp_id), None, prf).await?;
        let r = get(&c, "response").ok_or(failed.clone())?;
        let credential = Assertion {
            id: bytes(&get(&c, "rawId").ok_or(failed.clone())?),
            user_handle: bytes(&get(&r, "userHandle").ok_or(failed.clone())?),
            client_data_json: bytes(&get(&r, "clientDataJSON").ok_or(failed.clone())?),
            authenticator_data: bytes(&get(&r, "authenticatorData").ok_or(failed.clone())?),
            signature: bytes(&get(&r, "signature").ok_or(failed)?),
        };
        Ok(Used { credential, prf: prf.and_then(|_| prf_output(&c)) })
    }

    async fn prf(&self, credential: &[u8], prf: &[u8]) -> Result<Prf, Error> {
        let mut challenge = [0; 32];
        getrandom::fill(&mut challenge).map_err(|_| Error::Passkey("no random source"))?;
        prf_output(&assert(&challenge, None, Some(credential), Some(prf)).await?).ok_or(Error::NoPrf)
    }
}
