//! A fresh proof by email, for a person without a passkey: a second mail confirms one named action of one session
//! (spec 19).
//!
//! [`start`] mails a code to the address of the account. [`check`] takes it back once and gives an [`EmailProof`], which
//! names the session and the action. It is no fresh login: only a function that takes an [`EmailProof`] accepts it.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::encoding::b64;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Session, Used, User};
use auth_chad_core::shared::place;
use auth_chad_core::{
    Authenticated, Code, Ctx, Decision, Draws, EmailProof, Error, Keys, Reader, SessionId, UserId, Write, email,
};

use crate::sign_in::{has_passkey, minutes, settings, short_code, typed};
use crate::{About, Checked, DAY, Mailing, Mails, Purpose, State, open, same, seal, sender_allowed, used_mark};

const MAX_ACTION: usize = 64;
/// Codes that all sessions of one account get in a day together. One session gets [`CODES_PER_DAY`](crate::CODES_PER_DAY).
pub const CONFIRM_CODES_PER_DAY: usize = 30;

/// The name of an action: 1 to 64 lower-case letters, digits and `_`.
pub fn valid_action(action: &str) -> bool {
    let ok = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_';
    (1..=MAX_ACTION).contains(&action.len()) && action.bytes().all(ok)
}

fn code_of(keys: &Keys, state: &State, user: UserId, session: SessionId, action: &str) -> Result<String, Error> {
    let parts: [&[u8]; 4] = [&user.0, &session.0, action.as_bytes(), &state.challenge];
    short_code(keys, Purpose::Confirm, &parts)
}

/// The caller's session, if the account has no passkey. With one, the person uses it: `step_up_required`.
async fn session_of(reader: &impl Reader, who: &Authenticated) -> Result<(UserId, SessionId), Error> {
    let user = who.in_person()?;
    let session = who.session().ok_or(Code::Forbidden)?;
    if has_passkey(reader, user).await? { Err(Code::StepUp.into()) } else { Ok((user, session)) }
}

/// The kind of an action with details (`api_key_`, `tenant_key_` or `connect_app_` and 32 hexadecimal digits), if it is one.
fn detailed(action: &str) -> Option<&'static str> {
    let digest = |rest: &str| rest.len() == 32 && rest.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    ["api_key", "tenant_key", "connect_app"]
        .into_iter()
        .find(|kind| action.strip_prefix(kind).and_then(|r| r.strip_prefix('_')).is_some_and(digest))
}

/// Mails a code that confirms `action` in the session of the caller. An action with details, of an API key or a consent,
/// needs `about` of its kind, and no other action has it: check first that `action` is the action of these details.
/// Details that a mail cannot show in full are `invalid_request`, and details without
/// [`EmailLinks::approve_access`](auth_chad_core::EmailLinks::approve_access) are `forbidden`. The limits of codes count for
/// the session, so that a stolen session cannot use up the codes of the owner's other sessions.
pub async fn start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    mails: &impl Mails,
    who: &Authenticated,
    action: &str,
    about: Option<About<'_>>,
) -> Result<Decision<String>, Error> {
    let links = settings(ctx)?;
    if about.is_some() && !links.approve_access {
        return Err(Code::Forbidden.into());
    }
    let shows = about.is_none_or(|a| a.fits());
    if !valid_action(action) || detailed(action) != about.map(|a| a.kind()) || !shows {
        return Err(Code::InvalidRequest.into());
    }
    let (user, session) = session_of(reader, who).await?;
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    let address = owner.row.identifier.as_deref().and_then(email::parse).ok_or(Code::StepUp)?;
    // A session can open any number of sessions in tenants: they count as their root.
    let own = reader.get::<Session>(&[session.store()]).await?.ok_or(Code::Unauthenticated)?.row;
    let root = b64(&own.parent.unwrap_or(own.id).0);
    let all = format!("confirm_all.{}", b64(&user.0));
    let all = place(reader, &all, ctx.now, DAY, CONFIRM_CODES_PER_DAY).await?.ok_or(Code::TooManyCodes)?;
    let (minute, day) = (format!("confirm_minute.{root}"), format!("confirm.{root}"));
    let [minute, day] = sender_allowed(reader, &minute, &day, ctx.now).await?;
    let state = State {
        user: Some(user),
        session: Some(session),
        action: Some(action.into()),
        link: None,
        address: address.display.clone(),
        challenge: draws.bytes("confirm"),
        expires: ctx.now.plus(ctx.config.limits.email_link).0,
    };
    let code = code_of(ctx.keys, &state, user, session, action)?;
    let sealed = seal(ctx.keys, Purpose::Confirm, &state)?;
    let mailing = Mailing::Confirm { action, about, code: &code, minutes: minutes(ctx) };
    let mut event = ctx.event(draws, Some(user), "email_confirm");
    event.target = Some(action.into());
    let writes = [
        owner.require(),
        mails.queue(ctx, draws, Purpose::Confirm, &address, mailing),
        minute,
        day,
        all,
        Write::insert(event),
    ];
    Ok(Decision { out: sealed, writes: writes.into() })
}

/// Takes the code back, in the session that asked for it. Right or wrong, the writes use the state up: commit them before
/// the proof is used.
pub async fn check(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    who: &Authenticated,
    state: &str,
    code: &str,
) -> Result<Decision<Checked<EmailProof>>, Error> {
    settings(ctx)?;
    let state = open(ctx, Purpose::Confirm, state)?;
    let (user, session) = session_of(reader, who).await?;
    let action = state.action.as_deref().ok_or(Code::Ceremony)?;
    if state.user != Some(user) || state.session != Some(session) {
        return Err(Code::Ceremony.into());
    }
    let used = used_mark(&state.challenge, state.expires);
    if reader.get::<Used>(&[used.hash.store()]).await?.is_some() {
        return Err(Code::Ceremony.into());
    }
    let right = same(&typed(code), &code_of(ctx.keys, &state, user, session, action)?);
    let out = if right { Checked::Right(EmailProof::assert(user, session, action)) } else { Checked::Wrong };
    Ok(Decision { out, writes: Vec::from([Write::insert(used)]) })
}
