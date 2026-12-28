//! The account as a whole: deleting it, exporting what the library knows about it, and disabling it.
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
use auth_chad_core::{
    ActionProof, Code, Ctx, Decision, DeviceId, Draws, Error, Fresh, Reader, Stored, Tenant, UnixTime, UserId, Write,
};
use serde::Serialize;

/// How recent the passkey use of a deletion must be, in seconds.
pub const DELETE_FRESH: u64 = 900;
/// The most events that an export holds, newest first.
pub const EXPORT_EVENTS: usize = 10_000;
const PAGE: u32 = 500;
/// What a person without an identifier types to confirm a deletion.
pub const CONFIRM_WITHOUT_IDENTIFIER: &str = "delete";

/// The action that a proof without a passkey must name to delete an account ([`delete_confirmed`]).
pub const DELETE_ACTION: &str = "delete_account";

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
    remove(ctx, reader, draws, fresh.user(), confirm).await
}

/// [`delete`] for a person without a passkey, with a proof of [`DELETE_ACTION`] by email or by another provider. Refused
/// unless `delete_account` is on for that method, and if the account has a passkey by now.
pub async fn delete_confirmed<'p>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    proof: impl Into<ActionProof<'p>>,
    confirm: &str,
) -> Result<Decision<Deleted>, Error> {
    let proof = proof.into();
    let on = match proof {
        ActionProof::Email(_) => ctx.config.email_links.is_some_and(|l| l.delete_account),
        ActionProof::Provider(p) => ctx.config.signs_in(p.issuer()).is_some_and(|s| s.delete_account),
        ActionProof::Password(_) => ctx.config.passwords().is_some_and(|s| s.delete_account),
    };
    if !on || proof.action() != DELETE_ACTION {
        return Err(Code::StepUp.into());
    }
    // The account can have a passkey since the proof. The deletion depends on the user's version, which the first one changes.
    if !reader.find_by::<Passkey>("user", proof.user().store()).await?.is_empty() {
        return Err(Code::StepUp.into());
    }
    remove(ctx, reader, draws, proof.user(), confirm).await
}

async fn remove(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    id: UserId,
    confirm: &str,
) -> Result<Decision<Deleted>, Error> {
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
    writes.extend(auth_chad_core::owner::forget_password(reader, id).await?);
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

/// The password of an account (spec 22), without its hash and the name of its pepper.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ExportPassword {
    pub created: UnixTime,
    pub changed: UnixTime,
    /// `argon2id`, or `imported-argon2` until the next sign-in rehashes it.
    pub scheme: String,
}

/// The TOTP of an account (spec 23), without its secret.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct ExportTotp {
    pub created: UnixTime,
    /// `None` while the secret waits for its first code.
    pub confirmed: Option<UnixTime>,
}

/// What the library knows about an account, without keys, hashes, secrets or envelopes.
#[derive(Clone, PartialEq, Eq, Debug, Serialize)]
pub struct Export {
    pub identifier: Option<String>,
    pub created: UnixTime,
    pub devices: Vec<ExportDevice>,
    pub passkeys: Vec<ExportPasskey>,
    /// The password, if the account has one, also while password sign-in is off.
    pub password: Option<ExportPassword>,
    /// The TOTP, if the account has one, also while TOTP is off.
    pub totp: Option<ExportTotp>,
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
    let password = match missing(reader, &[Feature::Passwords]).await? {
        Some(_) => None,
        None => reader.get::<auth_chad_core::rows::Password>(&[user.store()]).await?.map(|p| ExportPassword {
            created: p.row.created,
            changed: p.row.changed,
            scheme: p.row.scheme,
        }),
    };
    let totp = match missing(reader, &[Feature::Totp]).await? {
        Some(_) => None,
        None => reader
            .get::<auth_chad_core::rows::Totp>(&[user.store()])
            .await?
            .map(|t| ExportTotp { created: t.row.created, confirmed: t.row.confirmed }),
    };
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
        password,
        totp,
        events,
    })
}

/// What disabling or enabling an account does, or did.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Access {
    /// False when the account is in that state already: nothing changes.
    pub changed: bool,
    /// The user devices that a disable revokes.
    pub devices: Vec<Stored<Device>>,
    /// The live machines that the user approved. A disable revokes them only when asked.
    pub machines: Vec<Stored<Device>>,
    /// Whether the machines are revoked too.
    pub revoke_machines: bool,
    /// The open invites that the user made. A disable deletes them.
    pub invites: usize,
}

async fn live(
    reader: &impl Reader,
    tenant: Tenant,
    user: UserId,
    kind: DeviceKind,
) -> Result<Vec<Stored<Device>>, Error> {
    let all = reader.find_by::<Device>("user", user.store()).await?;
    Ok(all.into_iter().filter(|d| d.row.kind == kind && !d.row.revoked && d.row.tenant == tenant).collect())
}

/// Disables or enables `user`. The application decides who may, and refuses the last of its administrators itself.
/// A disable ends every session, token, connected-app grant and API key, revokes the user devices (and, with
/// `revoke_machines`, the machines that the user approved), and deletes the user's invites, in one commit. An enable
/// revokes nothing back. Without committing, the decision is a dry run: `out` says what it would do. After the commit,
/// run [`leftovers`]: a device that was approved between the reads and the commit escapes this pass.
pub async fn set_access(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    disable: bool,
    revoke_machines: bool,
) -> Result<Decision<Access>, Error> {
    let account = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let changed = account.row.disabled != disable;
    let cuts = disable && changed;
    let revoke_machines = revoke_machines && disable;
    let mut access = Access { changed, devices: Vec::new(), machines: Vec::new(), revoke_machines, invites: 0 };
    if !changed {
        return Ok(Decision { out: access, writes: Vec::new() });
    }
    let mut writes = auth_chad_session::set_disabled(ctx, reader, draws, user, disable).await?.writes;
    if cuts {
        access.devices = live(reader, ctx.tenant, user, DeviceKind::User).await?;
        access.machines = live(reader, ctx.tenant, user, DeviceKind::Machine).await?;
        let invites = reader.find_by::<Invite>("creator", Some(user).store()).await?;
        access.invites = invites.iter().filter(|i| i.row.expires > ctx.now).count();
        let ended = access.machines.iter().filter(|_| revoke_machines);
        for device in access.devices.iter().chain(ended) {
            writes.extend(auth_chad_device::revoke(ctx, reader, draws, user, device.row.id).await?.writes);
        }
        writes.push(Write::delete_where::<Invite>("creator", Some(user).store()));
    }
    Ok(Decision { out: access, writes })
}

/// The second pass of a disable, after its commit: revokes the user devices of the disabled user that are still live
/// (and, with `revoke_machines`, the machines that the user approved). After the first commit every approval by the
/// user fails its check of `disabled`, so this pass finds every device that escaped. No writes when there is none.
pub async fn leftovers(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    user: UserId,
    revoke_machines: bool,
) -> Result<Decision<Vec<Stored<Device>>>, Error> {
    let account = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    if !account.row.disabled {
        return Ok(Decision { out: Vec::new(), writes: Vec::new() });
    }
    let mut found = live(reader, ctx.tenant, user, DeviceKind::User).await?;
    if revoke_machines {
        found.extend(live(reader, ctx.tenant, user, DeviceKind::Machine).await?);
    }
    let mut writes = Vec::new();
    for device in &found {
        writes.extend(auth_chad_device::revoke(ctx, reader, draws, user, device.row.id).await?.writes);
    }
    if !writes.is_empty() {
        writes.push(account.require());
    }
    Ok(Decision { out: found, writes })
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
