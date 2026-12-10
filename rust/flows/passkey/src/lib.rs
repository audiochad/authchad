#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::ceremony::{self, Finished, Started};
use auth_chad_core::outbox::{PASSKEY_CHANGED, queue};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Event, Passkey, Session, Token, User};
use auth_chad_core::{
    Authenticated, Code, CommitError, Ctx, Decision, Draws, Error, Fresh, Method, Proved, Reader, SessionId, Store,
    Stored, UnixTime, UserId, Write,
};
use auth_chad_webauthn::{AssertionInput, RelyingParty, WebauthnError, verify_assertion, verify_registration};
use serde::{Deserialize, Serialize};

pub use auth_chad_webauthn::ALGORITHMS;

/// What a browser needs for `navigator.credentials.create`. Binary values are base64url.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct CreationOptions {
    pub ceremony: String,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub challenge: [u8; 32],
    pub user_id: UserId,
    pub user_name: String,
    pub display_name: String,
    pub rp_id: String,
    pub rp_name: String,
    pub algorithms: Vec<i64>,
    /// Credentials that the user has already.
    pub exclude: Vec<String>,
}

/// What a browser needs for `navigator.credentials.get`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct RequestOptions {
    pub ceremony: String,
    #[serde(with = "auth_chad_core::encoding::serde_b64::array")]
    pub challenge: [u8; 32],
    pub rp_id: String,
}

/// The answer of `navigator.credentials.create`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct NewCredential {
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    pub id: Vec<u8>,
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    pub client_data_json: Vec<u8>,
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    pub attestation_object: Vec<u8>,
}

/// The answer of `navigator.credentials.get`.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Assertion {
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    pub id: Vec<u8>,
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    pub user_handle: Vec<u8>,
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    pub client_data_json: Vec<u8>,
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    pub authenticator_data: Vec<u8>,
    #[serde(with = "auth_chad_core::encoding::serde_b64")]
    pub signature: Vec<u8>,
}

#[derive(Clone, Copy, Debug)]
pub struct Names<'a> {
    pub user_name: &'a str,
    pub display_name: &'a str,
}

pub fn creation_options(
    ctx: &Ctx<'_>,
    started: Started,
    user: UserId,
    names: Names<'_>,
    existing: &[Stored<Passkey>],
) -> CreationOptions {
    CreationOptions {
        ceremony: started.ceremony,
        challenge: started.challenge,
        user_id: user,
        user_name: names.user_name.into(),
        display_name: names.display_name.into(),
        rp_id: ctx.config.rp_id.as_ref().into(),
        rp_name: ctx.config.rp_name.as_ref().into(),
        algorithms: ALGORITHMS.into(),
        exclude: existing.iter().map(|p| auth_chad_core::encoding::b64(&p.row.id)).collect(),
    }
}

fn request_options(ctx: &Ctx<'_>, started: Started) -> RequestOptions {
    RequestOptions { ceremony: started.ceremony, challenge: started.challenge, rp_id: ctx.config.rp_id.as_ref().into() }
}

fn relying<T>(ctx: &Ctx<'_>, f: impl FnOnce(&RelyingParty<'_>) -> T) -> T {
    let origins: Vec<&str> = ctx.config.origins.iter().map(AsRef::as_ref).collect();
    f(&RelyingParty { id: &ctx.config.rp_id, origins: &origins, require_user_verification: true })
}

/// Checks a new credential. The result is a row to insert.
pub fn check_new(ctx: &Ctx<'_>, challenge: &[u8; 32], new: &NewCredential, user: UserId) -> Result<Passkey, Error> {
    let refused = Error(Code::Passkey);
    let checked = relying(ctx, |rp| verify_registration(rp, challenge, &new.client_data_json, &new.attestation_object))
        .map_err(|_| refused)?;
    if checked.credential_id != new.id || (ctx.config.policy.device_bound_passkeys && checked.backup_eligible) {
        return Err(refused);
    }
    Ok(Passkey {
        id: checked.credential_id,
        user,
        public_key: checked.public_key,
        sign_count: checked.sign_count,
        backup_eligible: checked.backup_eligible,
        aaguid: checked.aaguid,
        created: ctx.now,
        last_used: None,
    })
}

struct Checked {
    proved: Proved,
    writes: [Write; 2],
}

/// Why an assertion was refused. A counter that went backwards writes an event even so.
enum Refusal {
    Refused(Error),
    Counter { user: UserId, credential: Vec<u8> },
}

impl<E: Into<Error>> From<E> for Refusal {
    fn from(e: E) -> Self {
        Self::Refused(e.into())
    }
}

/// The event of a signature counter that went backwards: a sign of a copied authenticator.
fn counter_event(ctx: &Ctx<'_>, draws: &mut impl Draws, user: UserId, credential: &[u8]) -> Event {
    let mut event = ctx.event(draws, Some(user), "passkey_counter");
    event.target = Some(auth_chad_core::encoding::b64(credential));
    event
}

async fn check(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    challenge: &[u8; 32],
    assertion: &Assertion,
) -> Result<Checked, Refusal> {
    let refused = Error(Code::Passkey);
    let passkey = reader.get::<Passkey>(&[assertion.id.clone().store()]).await?.ok_or(refused)?;
    let user = reader.get::<User>(&[passkey.row.user.store()]).await?.filter(|u| !u.row.disabled).ok_or(refused)?;
    if assertion.user_handle != passkey.row.user.0 {
        return Err(refused.into());
    }
    let input = AssertionInput {
        client_data_json: &assertion.client_data_json,
        authenticator_data: &assertion.authenticator_data,
        signature: &assertion.signature,
    };
    let row = &passkey.row;
    let done = match relying(ctx, |rp| verify_assertion(rp, challenge, &row.public_key, row.sign_count, input)) {
        Ok(done) => done,
        Err(WebauthnError::Counter) => return Err(Refusal::Counter { user: row.user, credential: row.id.clone() }),
        Err(_) => return Err(refused.into()),
    };
    let bound = ctx.config.policy.device_bound_passkeys;
    if done.backup_eligible != row.backup_eligible || (bound && row.backup_eligible) {
        return Err(refused.into());
    }
    let proved = Proved::assert(user.row.id, row.id.clone(), ctx.now);
    let next = Passkey { sign_count: done.sign_count, last_used: Some(ctx.now), ..row.clone() };
    Ok(Checked { proved, writes: [user.require(), passkey.replace(next)] })
}

/// Checks an assertion of a ceremony. A refusal for a counter that went backwards commits its event with the ceremony's
/// single-use mark, because the login that it refuses commits nothing. A replay of a used ceremony writes nothing.
async fn checked(
    ctx: &Ctx<'_>,
    store: &impl Store,
    draws: &mut impl Draws,
    state: &Finished<impl Sized>,
    assertion: &Assertion,
) -> Result<Checked, Error> {
    match check(ctx, store, &state.challenge, assertion).await {
        Ok(done) => Ok(done),
        Err(Refusal::Refused(e)) => Err(e),
        Err(Refusal::Counter { user, credential }) => {
            let event = Write::insert(counter_event(ctx, draws, user, &credential));
            match store.commit([state.used.clone(), event].into()).await {
                Ok(()) | Err(CommitError::Duplicate(_) | CommitError::Stale(_)) => Err(Code::Passkey.into()),
                Err(CommitError::Backend) => Err(Code::Backend.into()),
            }
        }
    }
}

pub fn login_start(ctx: &Ctx<'_>, draws: &mut impl Draws) -> Result<RequestOptions, Error> {
    ceremony::start(ctx, draws, "login", ()).map(|s| request_options(ctx, s))
}

/// Proves the user. Add a session to the same commit. A signature counter that went backwards is refused, and its event
/// is committed at once.
pub async fn login_finish(
    ctx: &Ctx<'_>,
    store: &impl Store,
    draws: &mut impl Draws,
    ceremony: &str,
    assertion: &Assertion,
) -> Result<Decision<Proved>, Error> {
    let state = ceremony::finish::<()>(ctx, "login", ceremony)?;
    let checked = checked(ctx, store, draws, &state, assertion).await?;
    let event = ctx.event(draws, Some(checked.proved.user()), "login");
    let mut writes = Vec::from([state.used]);
    writes.extend(checked.writes);
    writes.push(Write::insert(event));
    Ok(Decision { out: checked.proved, writes })
}

#[derive(Serialize, Deserialize)]
struct StepUp {
    user: UserId,
    session: Option<SessionId>,
    action: String,
}

/// Asks for a new assertion in a session, for one named action.
pub fn step_up_start(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    who: &Authenticated,
    action: &str,
) -> Result<RequestOptions, Error> {
    let data = StepUp { user: who.in_person()?, session: who.session(), action: action.into() };
    ceremony::start(ctx, draws, "step_up", data).map(|s| request_options(ctx, s))
}

/// The challenge of a step-up, for an application that signs it with a key of its own.
pub fn step_up_challenge(ctx: &Ctx<'_>, ceremony: &str) -> Result<[u8; 32], Error> {
    ceremony::finish::<StepUp>(ctx, "step_up", ceremony).map(|s| s.challenge)
}

/// Proves the same user again. A signature counter that went backwards is refused as in [`login_finish`].
pub async fn step_up_finish(
    ctx: &Ctx<'_>,
    store: &impl Store,
    draws: &mut impl Draws,
    who: &Authenticated,
    action: &str,
    ceremony: &str,
    assertion: &Assertion,
) -> Result<Decision<Proved>, Error> {
    let state = ceremony::finish::<StepUp>(ctx, "step_up", ceremony)?;
    let user = who.in_person()?;
    if state.data.user != user || state.data.session != who.session() || state.data.action != action {
        return Err(Code::Ceremony.into());
    }
    let checked = checked(ctx, store, draws, &state, assertion).await?;
    if checked.proved.user() != user {
        return Err(Code::Passkey.into());
    }
    let mut writes = Vec::from([state.used]);
    writes.extend(checked.writes);
    writes.push(Write::insert(ctx.event(draws, Some(user), "step_up")));
    Ok(Decision { out: checked.proved, writes })
}

pub async fn list(reader: &impl Reader, user: UserId) -> Result<Vec<Stored<Passkey>>, Error> {
    Ok(reader.find_by::<Passkey>("user", user.store()).await?)
}

#[derive(Serialize, Deserialize)]
struct Add {
    user: UserId,
}

pub async fn add_start<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    names: Names<'_>,
) -> Result<CreationOptions, Error> {
    let user = fresh.user();
    let existing = list(reader, user).await?;
    let started = ceremony::start(ctx, draws, "add_passkey", Add { user })?;
    Ok(creation_options(ctx, started, user, names, &existing))
}

/// The address that gets a notice of a passkey change, if the application has one for the user.
fn notice(ctx: &Ctx<'_>, draws: &mut impl Draws, to: Option<&str>, change: &str) -> Option<Write> {
    to.map(|to| queue(ctx, draws, PASSKEY_CHANGED, to, change.into()))
}

/// Adds a passkey. `notify` is the user's address, if the application has one: it gets a notice.
pub async fn add_finish<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    ceremony: &str,
    new: &NewCredential,
    notify: Option<&str>,
) -> Result<Decision<()>, Error> {
    let state = ceremony::finish::<Add>(ctx, "add_passkey", ceremony)?;
    let user = fresh.user();
    if state.data.user != user {
        return Err(Code::Ceremony.into());
    }
    let row = check_new(ctx, &state.challenge, new, user)?;
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    let event = ctx.event(draws, Some(user), "passkey_add");
    let mut writes = Vec::from([state.used, owner.require(), Write::insert(row), Write::insert(event)]);
    writes.extend(notice(ctx, draws, notify, "added"));
    Ok(Decision { out: (), writes })
}

/// Removes a passkey, and the sessions that it started, except the caller's own: the caller proved the user a short time
/// ago and removes the passkey from that session. `notify` is the user's address, if the application has one: it gets a
/// notice.
pub async fn remove<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    id: &[u8],
    notify: Option<&str>,
) -> Result<Decision<()>, Error> {
    let user = fresh.user();
    let owner = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let all = list(reader, user).await?;
    let passkey = all.iter().find(|p| p.row.id == id).ok_or(Code::NotFound)?;
    if all.len() < 2 {
        return Err(Code::LastPasskey.into());
    }
    let held = owner.row.hold_until.is_some_and(|until| ctx.now < until);
    if held && owner.row.recovered_at.is_some_and(|at| passkey.row.created < at) {
        return Err(Code::OnHold.into());
    }
    let mut writes = Vec::from([owner.touch(), passkey.delete()]);
    for session in reader.find_by::<Session>("credential", id.to_vec().store()).await? {
        // Another method can have the same bytes here: the client chooses the ID of a passkey.
        if session.row.method == Method::Passkey && Some(session.row.id) != fresh.session() {
            writes.push(Write::delete_where::<Token>("session", session.row.id.store()));
            writes.push(session.delete());
        }
    }
    // A session without a passkey does not say which passkey made it fresh, so it loses that.
    for session in reader.find_by::<Session>("user", user.store()).await? {
        if session.row.method != Method::Passkey
            && session.row.proved_at.0 > 0
            && Some(session.row.id) != fresh.session()
        {
            writes.push(session.replace(Session { proved_at: UnixTime(0), ..session.row.clone() }));
        }
    }
    writes.push(Write::insert(ctx.event(draws, Some(user), "passkey_remove")));
    writes.extend(notice(ctx, draws, notify, "removed"));
    Ok(Decision { out: (), writes })
}
