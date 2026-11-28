//! The account as a whole: deleting it, and exporting what the library knows about it.
//!
//! These flows touch only the library's rows. The application adds its own writes to the same commit, or refuses.
#![no_std]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::row::{Field, Row};
use auth_chad_core::rows::{
    ApiKey, AuthCode, Device, DeviceKind, Envelope, Event, ExternalIdentity, Grant, Invite, Membership, Passkey, Place,
    Recovery, RecoveryKey, Session, Token, User,
};
use auth_chad_core::schema::Feature;
use auth_chad_core::store::{Query, missing};
use auth_chad_core::{Code, Ctx, Decision, DeviceId, Draws, Error, Fresh, Reader, Stored, UnixTime, UserId, Write};
use serde::Serialize;

/// How recent the passkey use of a deletion must be, in seconds.
pub const DELETE_FRESH: u64 = 900;
/// The most events that an export holds, newest first.
pub const EXPORT_EVENTS: usize = 10_000;
const PAGE: u32 = 500;
/// What a person without an identifier types to confirm a deletion.
pub const CONFIRM_WITHOUT_IDENTIFIER: &str = "delete";

/// What a deletion removes that the application may hold data for.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Deleted {
    pub user: UserId,
    /// The user devices that the deletion removes.
    pub devices: Vec<DeviceId>,
    /// The machines that the user approved. They act as themselves and stay; the deletion requires their versions, so
    /// a change to one in between refuses the commit. Revoke them in the application's writes if they must go.
    pub machines: Vec<Stored<Device>>,
}

/// Is `confirm` the identifier of the account, as the person typed it? Case and spaces around it do not matter. An
/// account without an identifier types [`CONFIRM_WITHOUT_IDENTIFIER`].
pub fn confirmed(identifier: Option<&str>, confirm: &str) -> bool {
    let typed = confirm.trim();
    match identifier {
        Some(id) => !id.is_empty() && typed.eq_ignore_ascii_case(id),
        None => typed == CONFIRM_WITHOUT_IDENTIFIER,
    }
}

/// Deletes the library's rows of the account of `fresh`, in one commit: sessions, tokens, user devices, passkeys,
/// envelopes, the recovery key and recoveries, grants and codes of connected apps, API keys, outside identities, the
/// invites that the user made and are still open, memberships, the user's events, and the user. The user's own place
/// ([`auth_chad_place`]) goes to `removing`, with the work that removes its data. One event `account_delete` stays,
/// without the user's other data. `confirm` is the identifier as the person typed it.
pub async fn delete<const S: u64>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    fresh: Fresh<S>,
    confirm: &str,
) -> Result<Decision<Deleted>, Error> {
    const { assert!(S <= DELETE_FRESH) };
    let id = fresh.user();
    let user = reader.get::<User>(&[id.store()]).await?.ok_or(Code::NotFound)?;
    if !confirmed(user.row.identifier.as_deref(), confirm) {
        return Err(Code::Unconfirmed.into());
    }
    let all = reader.find_by::<Device>("user", id.store()).await?;
    let (mine, machines): (Vec<_>, Vec<_>) = all.into_iter().partition(|d| d.row.kind == DeviceKind::User);
    let mut writes: Vec<Write> = machines.iter().map(Stored::require).collect();
    for d in &mine {
        writes.push(Write::delete_where::<Token>("device", d.row.id.store()));
        writes.push(d.delete());
    }
    writes.extend([
        Write::delete_where::<Token>("user", Some(id).store()),
        Write::delete_where::<Session>("user", id.store()),
        Write::delete_where::<Passkey>("user", id.store()),
        Write::delete_where::<Envelope>("user", id.store()),
        Write::delete_where::<Recovery>("user", id.store()),
        Write::delete_where::<Grant>("user", id.store()),
        Write::delete_where::<ApiKey>("user", id.store()),
        Write::delete_where::<AuthCode>("user", Some(id).store()),
        Write::delete_where::<ExternalIdentity>("user", id.store()),
        Write::delete_where::<Invite>("creator", Some(id).store()),
        Write::delete_where::<Event>("user", Some(id).store()),
    ]);
    if missing(reader, &[Feature::Tenants]).await?.is_none() {
        writes.push(Write::delete_where::<Membership>("user", id.store()));
    }
    if missing(reader, &[Feature::Places]).await?.is_none() && reader.get::<Place>(&[id.0.store()]).await?.is_some() {
        writes.extend(auth_chad_place::remove(ctx, reader, draws, id.0).await?.writes);
    }
    if let Some(key) = reader.get::<RecoveryKey>(&[id.store()]).await? {
        writes.push(key.delete());
    }
    writes.push(user.delete());
    writes.push(Write::insert(Event { ip: None, device: None, ..ctx.event(draws, Some(id), "account_delete") }));
    let devices = mine.iter().map(|d| d.row.id).collect();
    Ok(Decision { out: Deleted { user: id, devices, machines }, writes })
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ExportDevice {
    pub name: String,
    /// A machine acts as itself; a user device acts as the user.
    pub machine: bool,
    pub created: UnixTime,
    pub revoked: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ExportPasskey {
    pub created: UnixTime,
    pub last_used: Option<UnixTime>,
    /// The passkey can sync between the devices of its provider.
    pub syncs: bool,
}

#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ExportEvent {
    pub time: UnixTime,
    pub action: String,
    pub target: Option<String>,
    pub ip: Option<String>,
}

/// What the library knows about an account, without keys, hashes or envelopes.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Export {
    pub identifier: Option<String>,
    pub created: UnixTime,
    pub devices: Vec<ExportDevice>,
    pub passkeys: Vec<ExportPasskey>,
    /// The account's own events, newest first, at most [`EXPORT_EVENTS`].
    pub events: Vec<ExportEvent>,
}

/// The library's data of `user`, for the person themself.
pub async fn export(reader: &impl Reader, user: UserId) -> Result<Export, Error> {
    let account = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?.row;
    let devices = reader.find_by::<Device>("user", user.store()).await?;
    let passkeys = reader.find_by::<Passkey>("user", user.store()).await?;
    let mut events = Vec::new();
    let mut after = None;
    loop {
        let query = Query {
            table: Event::TABLE,
            column: "user",
            value: Some(user).store(),
            descending: true,
            after,
            limit: PAGE,
        };
        let page = reader.find::<Event>(query).await?;
        let full = page.len() == PAGE as usize;
        after = page.last().map(|e| e.row.id.store());
        events.extend(page.into_iter().map(|e| ExportEvent {
            time: e.row.time,
            action: e.row.action,
            target: e.row.target,
            ip: e.row.ip,
        }));
        if !full || events.len() >= EXPORT_EVENTS {
            break;
        }
    }
    events.truncate(EXPORT_EVENTS);
    Ok(Export {
        identifier: account.identifier,
        created: account.created,
        devices: devices
            .into_iter()
            .map(|d| ExportDevice {
                name: d.row.name,
                machine: d.row.kind == DeviceKind::Machine,
                created: d.row.created,
                revoked: d.row.revoked,
            })
            .collect(),
        passkeys: passkeys
            .into_iter()
            .map(|p| ExportPasskey { created: p.row.created, last_used: p.row.last_used, syncs: p.row.backup_eligible })
            .collect(),
        events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_typed_identifier_ignores_case_and_spaces() {
        assert!(confirmed(Some("alice@example.com"), " Alice@Example.COM "));
        assert!(!confirmed(Some("alice@example.com"), "bob@example.com"));
        assert!(!confirmed(Some(""), ""));
        assert!(confirmed(None, " delete "));
        assert!(!confirmed(None, ""));
    }
}
