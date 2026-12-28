use std::sync::Arc;

use auth_chad_core::encoding::{serde_b64, unb64, unb64_array};
use auth_chad_core::row::Field as _;
use auth_chad_core::rows::User;
use auth_chad_core::{Code, Decision, Proved, Reader as _, Store, Tenant, UserId};
use auth_chad_passkey::{CreationOptions, Names, NewCredential};
use auth_chad_recovery::{self as recovery, Account, Challenge, MlDsaProof, Status};
use auth_chad_session as session;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};

use crate::e2ee;
use crate::e2ee::Envelope;
use crate::extract::{FreshLogin, InPerson, MaybeProof, Public, Seen};
use crate::routes::{Finish, SENSITIVE, opened, page};
use crate::{By, CaptchaFor, Hooks, Parts, Refusal, Refused, Service, deliver};

type St<A> = State<Arc<A>>;
type Result<T> = core::result::Result<T, Refused>;

/// Recovery by email, link or owner gives a passkey without the identity key, so end-to-end encryption refuses it.
fn without_e2ee<A: Service>(p: &Parts<'_, A>) -> Result<()> {
    if p.e2ee { Err(Refused(Code::Forbidden)) } else { Ok(()) }
}

pub(crate) fn routes<A: Service>(router: Router<Arc<A>>) -> Router<Arc<A>> {
    router
        .route("/recovery", get(status::<A>))
        .route("/recovery/email", post(email::<A>))
        .route("/recovery/link/start", post(link_start::<A>))
        .route("/recovery/link/finish", post(link_finish::<A>))
        .route("/recovery/key", put(set_key::<A>))
        .route("/recovery/key/start", post(key_start::<A>))
        .route("/recovery/key/finish", post(key_finish::<A>))
        .route("/recovery/key/upgrade/start", post(upgrade_start::<A>))
        .route("/recovery/key/upgrade/finish", post(upgrade_finish::<A>))
        .route("/recovery/owner", post(owner::<A>))
        .route("/recovery/cancel", post(cancel::<A>))
        .route("/recovery/undo", post(undo::<A>))
}

#[derive(Serialize)]
struct StatusBody {
    #[serde(flatten)]
    status: Status,
    namespace: Box<str>,
}

async fn status<A: Service>(who: InPerson, State(auth): St<A>) -> Result<Json<StatusBody>> {
    let p = auth.auth();
    let status = recovery::status(&p.ctx(who.0.tenant(), None), p.store, &who.0).await?;
    Ok(Json(StatusBody { status, namespace: p.config.namespace.clone() }))
}

#[derive(Deserialize)]
struct Address {
    address: String,
    /// For [`Hooks::captcha`].
    #[serde(default)]
    captcha: Option<String>,
}

async fn start_email<A: Service>(auth: &A, ip: Option<&str>, address: &str) -> Result<()> {
    let p = auth.auth();
    let user = p.hooks.verified_address(p.store, address).await;
    let stored = match user {
        Some(user) if p.config.email_identity => {
            let found = p.store.get::<User>(&[user.store()]).await?;
            found.and_then(|u| u.row.identifier).and_then(|i| auth_chad_core::email::parse(&i))
        }
        _ => None,
    };
    // Another verified address of the person gets the mail itself: the mailbox of the identifier can be the one they lost.
    // Text that is no simple address never does, because a loose comparison can take it for the address of another person.
    let second = auth_chad_core::email::key(address).filter(|key| stored.as_ref().is_some_and(|s| s.key != *key));
    let address = match (&stored, second) {
        (Some(stored), None) => stored.display.as_str(),
        _ => address,
    };
    let account = user.map(|user| Account { user, address });
    let ctx = p.ctx(Tenant::ROOT, ip);
    let decided = recovery::email_start(&ctx, p.store, &mut p.draws(), account).await?;
    p.store.commit(decided.writes).await?;
    deliver(auth).await?;
    Ok(())
}

/// Answers before the work, so that neither the answer nor its time shows if there is an account.
async fn email<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    headers: HeaderMap,
    Json(b): Json<Address>,
) -> Result<StatusCode> {
    let p = auth.auth();
    if !p.config.email_recovery || p.e2ee {
        return Err(Refused(Code::Forbidden));
    }
    p.captcha(CaptchaFor::EmailRecovery, b.captcha.as_deref(), ip.as_deref(), &headers).await?;
    let worker = Arc::clone(&auth);
    tokio::spawn(async move { start_email(worker.as_ref(), ip.as_deref(), &b.address).await.ok() });
    Ok(StatusCode::ACCEPTED)
}

async fn finish<A: Service>(
    p: &Parts<'_, A>,
    ip: Option<&str>,
    bind: session::Bind,
    done: Decision<Proved>,
) -> Result<Response> {
    let ctx = p.ctx(Tenant::ROOT, ip);
    let user = done.out.user();
    let next = session::open(&ctx, p.store, &mut p.draws(), &done.out, bind).await?;
    // First the recovery: it ends every session of the user.
    let mut writes = done.writes;
    writes.extend(next.writes);
    p.hooks.commit_recovery(p.store, user, writes).await?;
    Ok(opened(p, user, next.out, bind, None))
}

#[derive(Deserialize)]
struct LinkStart {
    token: String,
    user_name: String,
    display_name: String,
}

async fn link_start<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Json(b): Json<LinkStart>,
) -> Result<Json<CreationOptions>> {
    let p = auth.auth();
    without_e2ee(&p)?;
    if !p.hooks.valid_names(Some(&b.user_name), &b.display_name) {
        return Err(Refused(Code::InvalidRequest));
    }
    let names = Names { user_name: &b.user_name, display_name: &b.display_name };
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    Ok(Json(recovery::link_start(&ctx, p.store, &mut p.draws(), &b.token, names).await?))
}

async fn link_finish<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<Finish<NewCredential>>,
) -> Result<Response> {
    let p = auth.auth();
    without_e2ee(&p)?;
    let bind = page(&p, &headers, &proof)?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let done = recovery::link_finish(&ctx, p.store, &mut p.draws(), &b.ceremony, &b.credential).await?;
    finish(&p, ip.as_deref(), bind, done).await
}

/// A recovery key's verifier from its base64url parts. The ML-DSA-65 key is absent in an older client's verifier.
pub(crate) fn verifier(ed25519: [u8; 32], mldsa: Option<&str>) -> Result<recovery::Verifier> {
    let mldsa = mldsa.map(unb64).transpose().map_err(|_| Code::InvalidRequest)?;
    Ok(recovery::Verifier { ed25519, mldsa })
}

#[derive(Deserialize)]
struct NewKey {
    verifier: String,
    /// The ML-DSA-65 public key of the composite verifier.
    #[serde(default)]
    verifier_mldsa: Option<String>,
    /// With end-to-end encryption: the identity key, sealed with the new recovery key.
    #[serde(default)]
    envelope: Option<Envelope>,
}

async fn set_key<A: Service>(
    seen: Seen,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<NewKey>,
) -> Result<StatusCode> {
    let p = auth.auth();
    e2ee::expect(p.e2ee, b.envelope.as_ref())?;
    let ed25519 = unb64_array(&b.verifier).map_err(|_| Code::InvalidRequest)?;
    let verifier = verifier(ed25519, b.verifier_mldsa.as_deref())?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let user = fresh.0.user();
    let mut done = recovery::set_key(&ctx, p.store, &mut p.draws(), fresh.0, &verifier).await?;
    if let Some(envelope) = &b.envelope {
        done.writes.push(e2ee::recovery(&ctx, p.store, user, envelope).await?);
    }
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct KeyStart {
    identifier: String,
    display_name: String,
}

#[derive(Serialize)]
struct KeyOptions {
    #[serde(flatten)]
    options: CreationOptions,
    namespace: Box<str>,
    /// With end-to-end encryption: the identity key, sealed with the recovery key. For an unknown name, one that looks
    /// the same.
    #[serde(skip_serializing_if = "Option::is_none")]
    envelope: Option<Envelope>,
}

async fn key_start<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    Json(b): Json<KeyStart>,
) -> Result<Json<KeyOptions>> {
    let p = auth.auth();
    if !p.hooks.valid_names(Some(&b.identifier), &b.display_name) {
        return Err(Refused(Code::InvalidRequest));
    }
    let mut user = p.hooks.find_account(p.store, &b.identifier).await;
    // With email identity, an account has the lookup key of its address. One from before can have it as written.
    let key = p.config.identifier(&b.identifier);
    if key != b.identifier {
        let by_key = p.hooks.find_account(p.store, &key).await;
        user = user.or(by_key);
    }
    let names = Names { user_name: &b.identifier, display_name: &b.display_name };
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let options = recovery::key_start(&ctx, p.store, &mut p.draws(), user, names).await?;
    let envelope = if p.e2ee { Some(e2ee::recovery_or_decoy(p.store, p.keys, options.user_id).await?) } else { None };
    Ok(Json(KeyOptions { options, namespace: p.config.namespace.clone(), envelope }))
}

#[derive(Deserialize)]
struct KeyFinish {
    ceremony: String,
    credential: NewCredential,
    #[serde(with = "serde_b64")]
    signature: Vec<u8>,
    #[serde(flatten)]
    mldsa: Composite,
    /// With end-to-end encryption: the identity key, sealed for the new passkey.
    #[serde(default)]
    envelope: Option<Envelope>,
}

/// The ML-DSA-65 part of a proof with the recovery key. A client of an older version sends neither.
#[derive(Deserialize)]
struct Composite {
    #[serde(default)]
    verifier_mldsa: Option<String>,
    #[serde(default)]
    signature_mldsa: Option<String>,
}

impl Composite {
    fn decode(&self) -> Result<Option<(Vec<u8>, Vec<u8>)>> {
        let bad = |_| Refused(Code::InvalidRequest);
        match (&self.verifier_mldsa, &self.signature_mldsa) {
            (Some(key), Some(signature)) => Ok(Some((unb64(key).map_err(bad)?, unb64(signature).map_err(bad)?))),
            (None, None) => Ok(None),
            _ => Err(Refused(Code::InvalidRequest)),
        }
    }
}

fn mldsa_proof(parts: Option<&(Vec<u8>, Vec<u8>)>) -> Option<MlDsaProof<'_>> {
    parts.map(|(key, signature)| MlDsaProof { key, signature })
}

async fn key_finish<A: Service>(
    State(auth): St<A>,
    Public(ip): Public,
    proof: MaybeProof,
    headers: HeaderMap,
    Json(b): Json<KeyFinish>,
) -> Result<Response> {
    let p = auth.auth();
    e2ee::expect(p.e2ee, b.envelope.as_ref())?;
    let bind = page(&p, &headers, &proof)?;
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let mldsa = b.mldsa.decode()?;
    let mut done = recovery::key_finish(
        &ctx,
        p.store,
        &mut p.draws(),
        &b.ceremony,
        &b.signature,
        mldsa_proof(mldsa.as_ref()),
        &b.credential,
    )
    .await?;
    if let Some(envelope) = &b.envelope {
        done.writes.push(e2ee::passkey(&ctx, done.out.user(), &b.credential.id, envelope)?);
    }
    finish(&p, ip.as_deref(), bind, done).await
}

async fn upgrade_start<A: Service>(
    seen: Seen,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
) -> Result<Json<Challenge>> {
    let p = auth.auth();
    Ok(Json(recovery::upgrade_start(&seen.ctx(&p, Tenant::ROOT), &mut p.draws(), fresh.0)?))
}

#[derive(Deserialize)]
struct UpgradeFinish {
    ceremony: String,
    #[serde(with = "serde_b64")]
    signature: Vec<u8>,
    #[serde(flatten)]
    mldsa: Composite,
}

async fn upgrade_finish<A: Service>(
    seen: Seen,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<UpgradeFinish>,
) -> Result<StatusCode> {
    let p = auth.auth();
    let mldsa = b.mldsa.decode()?.ok_or(Refused(Code::InvalidRequest))?;
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let proof = MlDsaProof { key: &mldsa.0, signature: &mldsa.1 };
    let done =
        recovery::upgrade_finish(&ctx, p.store, &mut p.draws(), fresh.0, &b.ceremony, &b.signature, proof).await?;
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct Whose {
    user: UserId,
}

#[derive(Serialize)]
struct Token {
    token: String,
}

async fn owner<A: Service>(
    seen: Seen,
    who: InPerson,
    fresh: FreshLogin<SENSITIVE>,
    State(auth): St<A>,
    Json(b): Json<Whose>,
) -> Result<Json<Token>> {
    let p = auth.auth();
    without_e2ee(&p)?;
    if !p.hooks.may_recover(&who.0, b.user).await {
        return Err(Refused(Code::Forbidden));
    }
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let done = recovery::owner_start(&ctx, p.store, &mut p.draws(), fresh.0, b.user).await?;
    p.store.commit(done.writes).await?;
    Ok(Json(Token { token: done.out }))
}

async fn cancel<A: Service>(seen: Seen, who: InPerson, State(auth): St<A>) -> Result<StatusCode> {
    let p = auth.auth();
    let done = recovery::cancel(&seen.ctx(&p, Tenant::ROOT), &mut p.draws(), &who.0)?;
    p.store.commit(done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn undo<A: Service>(seen: Seen, who: InPerson, State(auth): St<A>) -> core::result::Result<StatusCode, Refusal> {
    let p = auth.auth();
    let ctx = seen.ctx(&p, Tenant::ROOT);
    let done = recovery::undo(&ctx, p.store, &mut p.draws(), &who.0).await?;
    p.hooks.commit_undo(p.store, By { who: &who.0, ip: ctx.ip }, &done.out, done.writes).await?;
    Ok(StatusCode::NO_CONTENT)
}
