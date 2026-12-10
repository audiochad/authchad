//! What a provider tells the server about an identity: the person took the permission back, or the account there is gone.

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::crypto::sha256;
use auth_chad_core::encoding::labelled;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{ExternalIdentity, Used};
use auth_chad_core::{Ctx, Decision, Draws, Error, Reader, UnixTime, UserId, Write};
use auth_chad_jose::SKEW_SECS;

use crate::find;
use crate::sign_in::end_sessions;

/// An older event is refused. The mark that makes an event work once lives as long.
pub const MAX_EVENT_AGE_SECS: u64 = 30 * 24 * 60 * 60;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum EventKind {
    /// The person took the permission back. A new login at the provider gives it again.
    ConsentRevoked,
    /// The account at the provider is gone.
    AccountDeleted,
    /// The relay address does not forward mail now.
    EmailDisabled,
    EmailEnabled,
}

/// A checked event.
#[derive(Clone, PartialEq, Eq)]
pub struct ProviderEvent {
    issuer: String,
    subject: String,
    kind: EventKind,
    at: UnixTime,
    id: String,
    email: Option<String>,
    private_relay: bool,
}

impl core::fmt::Debug for ProviderEvent {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let mut f = f.debug_struct("ProviderEvent");
        f.field("issuer", &self.issuer).field("kind", &self.kind).field("at", &self.at).finish_non_exhaustive()
    }
}

impl ProviderEvent {
    pub(crate) const fn new(
        issuer: String,
        subject: String,
        kind: EventKind,
        at: UnixTime,
        id: String,
        email: Option<String>,
        private_relay: bool,
    ) -> Self {
        Self { issuer, subject, kind, at, id, email, private_relay }
    }

    pub fn issuer(&self) -> &str {
        &self.issuer
    }

    pub fn subject(&self) -> &str {
        &self.subject
    }

    pub const fn kind(&self) -> EventKind {
        self.kind
    }

    /// When it happened, by the clock of the provider.
    pub const fn at(&self) -> UnixTime {
        self.at
    }

    /// The address of an email event.
    pub fn email(&self) -> Option<&str> {
        self.email.as_deref()
    }

    pub const fn private_relay(&self) -> bool {
        self.private_relay
    }
}

/// Does what an event says. [`EventKind::ConsentRevoked`] and [`EventKind::AccountDeleted`] end the sessions that the identity opened until
/// then, and refuse ID tokens from before. The identity stays linked, so a new login at the provider opens the same
/// account, and the account has its other ways in.
///
/// The answer is the user, for the application. It is `None` if there is nothing to tell: the identity is not linked, the event
/// came before, or the person logged in again since. Commit the writes in both cases, and decide again after a conflict.
pub async fn apply(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    event: &ProviderEvent,
) -> Result<Decision<Option<UserId>>, Error> {
    let nothing = Decision { out: None, writes: Vec::new() };
    let Some(found) = find(reader, &event.issuer, &event.subject).await? else { return Ok(nothing) };
    let hash = sha256(&labelled(&["external event"], &[event.issuer.as_bytes(), event.id.as_bytes()]));
    if reader.get::<Used>(&[hash.store()]).await?.is_some() {
        return Ok(nothing);
    }
    let user = found.row.user;
    let mut writes = Vec::from([Write::insert(Used { hash, expires: ctx.now.plus(MAX_EVENT_AGE_SECS + SKEW_SECS) })]);
    if matches!(event.kind, EventKind::EmailDisabled | EventKind::EmailEnabled) {
        return Ok(Decision { out: Some(user), writes });
    }
    // The clocks of the two servers can differ. A session that opened at the same moment ends too.
    let until = event.at.plus(SKEW_SECS);
    let current = found.row.checked <= until;
    let revoked = Some(found.row.revoked.map_or(event.at, |at| at.max(event.at)));
    let checked = if current { UnixTime(0) } else { found.row.checked };
    writes.push(found.replace(ExternalIdentity { checked, revoked, ..found.row.clone() }));
    writes.extend(end_sessions(reader, &event.issuer, &event.subject, Some(until)).await?);
    let mut record = ctx.event(draws, Some(user), "identity_revoke");
    record.ip = None;
    writes.push(Write::insert(record));
    Ok(Decision { out: current.then_some(user), writes })
}
