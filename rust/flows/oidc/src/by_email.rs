//! A login that matches no account waits for a sign-in by email link in the same client, which links it (spec 20).
//!
//! Only the mailbox says which account opens. [`wait`] keeps the login in its client and gives it a name, and the request
//! for the mail carries that name. [`link`] links it in the commit of the sign-in, if the person agreed to this login.

use alloc::string::String;

use auth_chad_core::ceremony;
use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::labelled;
use auth_chad_core::{Code, Ctx, Decision, Draws, Error, Method, Proved, Reader, UnixTime, Write};

use crate::sign_in::{SIGN_IN, has_passkey, settings};
use crate::{CHECKED, Carrier, Identity, new_row, opened, stored};

/// The purpose of a login that waits for a mail. It signs nobody in.
pub const WAITS: &str = "link_by_email";
/// The longest wait, over all mails that the person asks for.
pub const LONGEST_WAIT: u64 = 30 * 60;

impl Identity {
    /// Names the login that waits, for the request for the mail and for the person's consent. It is a hash of the issuer and
    /// the subject.
    pub fn waiting_name(&self) -> [u8; 32] {
        sha256(&labelled(&["external waits"], &[self.issuer().as_bytes(), self.subject().as_bytes()]))
    }
}

/// The login that waits in a client, or the one of a sign-in that found no account. Refused for a provider without
/// `link_by_email`. The writes use the text up.
pub async fn waiting(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    text: &str,
    carrier: Carrier,
) -> Result<Decision<Identity>, Error> {
    let state = opened(ctx, text, carrier, &[SIGN_IN, WAITS])?;
    let who = Identity(state.data);
    if !settings(ctx, who.issuer())?.link_by_email {
        return Err(Code::NotFound.into());
    }
    if ceremony::is_used(reader, &state.challenge).await? {
        return Err(Code::Ceremony.into());
    }
    Ok(Decision { out: who, writes: [state.used].into() })
}

/// The text of the login for the time of a mail, and its end. Commit the writes of [`waiting`] with the request for the mail:
/// the text from before then works no more.
pub fn wait(ctx: &Ctx<'_>, draws: &mut impl Draws, who: Identity) -> Result<(String, UnixTime), Error> {
    let latest = who.0.waits_until.unwrap_or_else(|| ctx.now.plus(LONGEST_WAIT));
    let end = ctx.now.plus(ctx.config.limits.email_link).min(latest);
    let mut next = who.0;
    next.purpose = WAITS.into();
    next.waits_until = Some(latest);
    Ok((ceremony::start_until(ctx, draws, CHECKED, next, end)?.ceremony, end))
}

/// What [`link`] did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Linked {
    Now,
    /// The account had this identity already.
    Before,
}

/// Links the login to the person that a mail proved a moment ago. `asked` is the name in the request for that mail, and
/// `agreed` the name that the person saw and agreed to: both must be this login. Refused with `step_up_required` for an account
/// with a passkey, as every link without a fresh login, and with `taken` if another account has the identity.
///
/// Commit the writes with those of the sign-in, which insert the user or change its version: so a first passkey or a
/// disabled account at the same moment stops one of the two.
pub async fn link(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    proved: &Proved,
    asked: Option<[u8; 32]>,
    agreed: [u8; 32],
    login: Decision<Identity>,
) -> Result<Decision<Linked>, Error> {
    let who = login.out;
    let name = who.waiting_name();
    if proved.method() != Method::EmailLink || who.purpose() != WAITS || asked != Some(name) || agreed != name {
        return Err(Code::Ceremony.into());
    }
    let user = proved.user();
    if has_passkey(reader, user).await? {
        return Err(Code::StepUp.into());
    }
    match stored(reader, &who).await? {
        Some(found) if found.row.user == user => return Ok(Decision { out: Linked::Before, writes: login.writes }),
        Some(_) => return Err(Code::Taken.into()),
        None => {}
    }
    let event = ctx.event(draws, Some(user), "identity_link");
    let writes = [Write::insert(new_row(ctx, user, &who)), Write::insert(event)];
    Ok(Decision { out: Linked::Now, writes: login.writes }.and(writes))
}
