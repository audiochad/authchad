//! Where the data of a tenant or a user is, for an application with a separate directory database. The application
//! defines the content of a place. The library stores it as JSON, gives it a generation, and hands it back.
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::ToString;
use alloc::vec::Vec;
use core::future::Future;

use auth_chad_core::encoding::{b64, unb64_array};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Outbox, Place, PlaceState};
use auth_chad_core::{
    Code, CommitError, Ctx, Decision, Draws, Error, Reader, Store, Stored, UnixTime, Write, id, shared,
};

/// The largest place, as JSON.
pub const MAX_PLACE: usize = 4096;
const PROVISION: &str = "provision";
const REMOVE: &str = "remove";
/// How long a runner holds a piece of work, and how long failed work waits.
const LEASE_SECS: u64 = 300;

/// The 16 bytes of a tenant or a user. An application chooses one of the two when it is set up.
pub type Owner = [u8; 16];

fn checked(place: &str) -> Result<(), Error> {
    if place.len() <= MAX_PLACE { Ok(()) } else { Err(Code::InvalidRequest.into()) }
}

fn work(ctx: &Ctx<'_>, draws: &mut impl Draws, kind: &str, owner: Owner, place: &str) -> Write {
    Write::insert(Outbox {
        id: id::sortable(ctx.now, ctx.millis, draws.bytes("outbox")),
        kind: kind.into(),
        to: b64(&owner),
        data: place.into(),
        created: ctx.now,
        attempts: 0,
    })
}

fn event(ctx: &Ctx<'_>, draws: &mut impl Draws, action: &'static str, owner: Owner) -> Write {
    let mut e = ctx.event(draws, None, action);
    e.target = Some(b64(&owner));
    Write::insert(e)
}

/// A new place, in the state `creating`, and the work to provision it. Add the writes to the commit that creates the
/// tenant or the user.
pub fn create(ctx: &Ctx<'_>, draws: &mut impl Draws, owner: Owner, place: &str) -> Result<Vec<Write>, Error> {
    checked(place)?;
    let row = Place { owner, place: place.into(), state: PlaceState::Creating, generation: 1, created: ctx.now };
    Ok([Write::insert(row), work(ctx, draws, PROVISION, owner, place), event(ctx, draws, "place_create", owner)].into())
}

async fn stored(reader: &impl Reader, owner: Owner) -> Result<Stored<Place>, Error> {
    reader.get::<Place>(&[owner.store()]).await?.ok_or_else(|| Code::NotFound.into())
}

/// The place of a request. A place that is not ready or moves gives a refusal to try again soon.
pub async fn at(reader: &impl Reader, owner: Owner) -> Result<Place, Error> {
    let found = stored(reader, owner).await?.row;
    match found.state {
        PlaceState::Active => Ok(found),
        PlaceState::Creating => Err(Code::NotReady.into()),
        PlaceState::Moving => Err(Code::Moving.into()),
        PlaceState::Removing => Err(Code::NotFound.into()),
    }
}

async fn in_state(reader: &impl Reader, owner: Owner, state: PlaceState) -> Result<Stored<Place>, Error> {
    let found = stored(reader, owner).await?;
    if found.row.state == state { Ok(found) } else { Err(Code::Conflict.into()) }
}

/// Starts a move: requests get `moving` until [`finish_move`] or [`cancel_move`]. Copy the data in between.
pub async fn begin_move(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    owner: Owner,
) -> Result<Decision<Place>, Error> {
    let found = in_state(reader, owner, PlaceState::Active).await?;
    let next = Place { state: PlaceState::Moving, ..found.row.clone() };
    Ok(Decision {
        out: found.row.clone(),
        writes: [found.replace(next), event(ctx, draws, "place_move", owner)].into(),
    })
}

/// Ends a move at the new place. The generation grows. The data at the old place is yours to delete.
pub async fn finish_move(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    owner: Owner,
    place: &str,
) -> Result<Decision<()>, Error> {
    checked(place)?;
    let found = in_state(reader, owner, PlaceState::Moving).await?;
    let generation = found.row.generation + 1;
    let next = Place { owner, place: place.into(), state: PlaceState::Active, generation, created: found.row.created };
    Ok(Decision { out: (), writes: [found.replace(next), event(ctx, draws, "place_moved", owner)].into() })
}

/// Ends a move at the old place.
pub async fn cancel_move(reader: &impl Reader, owner: Owner) -> Result<Decision<()>, Error> {
    let found = in_state(reader, owner, PlaceState::Moving).await?;
    let next = Place { state: PlaceState::Active, ..found.row.clone() };
    Ok(Decision { out: (), writes: [found.replace(next)].into() })
}

/// Starts to remove a place: requests get `not_found`, and the work to remove its data is in the same commit.
pub async fn remove(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    owner: Owner,
) -> Result<Decision<()>, Error> {
    let found = stored(reader, owner).await?;
    if found.row.state == PlaceState::Removing {
        return Ok(Decision { out: (), writes: Vec::new() });
    }
    let next = Place { state: PlaceState::Removing, ..found.row.clone() };
    let writes = [
        found.replace(next),
        work(ctx, draws, REMOVE, owner, &found.row.place),
        event(ctx, draws, "place_remove", owner),
    ];
    Ok(Decision { out: (), writes: writes.into() })
}

/// Places in a state, for example the ones that wait for their data too long.
pub async fn in_states(reader: &impl Reader, state: PlaceState) -> Result<Vec<Place>, Error> {
    let found = reader.find_by::<Place>("state", state.store()).await?;
    Ok(found.into_iter().map(|p| p.row).collect())
}

/// The application's side of the work. Each call can come more than once for one `id`: it must be safe to repeat.
pub trait Worker: Send + Sync {
    /// Creates the data of a new place, for example a database. `true` when it is there.
    fn provision(&self, owner: Owner, place: &str, id: [u8; 16]) -> impl Future<Output = bool> + Send;

    /// Deletes the data of a place. `true` when it is gone.
    fn remove(&self, owner: Owner, place: &str, id: [u8; 16]) -> impl Future<Output = bool> + Send;
}

/// What a run did.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Done {
    pub provisioned: u32,
    pub removed: u32,
    /// The application answered `false`. The work stays for the next run.
    pub failed: u32,
}

/// Runs the work that waits. Call it after a signup or a new tenant, and every few seconds. Any number of runners can
/// run at once: each piece of work has a lease of 5 minutes, and work that failed waits until it expires. Work that takes
/// longer can run twice at the same time. Work to provision a
/// place that no longer waits for it is dropped.
pub async fn run<S: Store>(store: &S, worker: &impl Worker, now: UnixTime) -> Result<Done, Error> {
    let mut done = Done::default();
    for kind in [PROVISION, REMOVE] {
        for entry in store.find_by::<Outbox>("kind", kind.to_string().store()).await? {
            let Ok(owner) = unb64_array::<16>(&entry.row.to) else { continue };
            let waits =
                store.get::<Place>(&[owner.store()]).await?.is_some_and(|p| p.row.state == PlaceState::Creating);
            if kind == PROVISION && !waits {
                match store.commit([entry.delete()].into()).await {
                    Ok(()) | Err(CommitError::Stale(_)) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
            let name = format!("outbox.{}", b64(&entry.row.id));
            let Some(lease) = shared::lease(store, &name, now, now.plus(LEASE_SECS)).await? else { continue };
            let claimed = Outbox { attempts: entry.row.attempts.saturating_add(1), ..entry.row.clone() };
            match store.commit([lease, entry.replace(claimed.clone())].into()).await {
                Ok(()) => {}
                Err(CommitError::Stale(_) | CommitError::Duplicate(_)) => continue,
                Err(e) => return Err(e.into()),
            }
            let claimed = Stored { row: claimed, version: entry.version + 1 };
            let ok = if kind == PROVISION {
                worker.provision(owner, &entry.row.data, entry.row.id).await
            } else {
                worker.remove(owner, &entry.row.data, entry.row.id).await
            };
            if !ok {
                done.failed += 1;
                continue;
            }
            let mut writes = Vec::from([claimed.delete(), shared::release(&name)]);
            match (kind == PROVISION, store.get::<Place>(&[owner.store()]).await?) {
                (true, Some(p)) if p.row.state == PlaceState::Creating => {
                    writes.push(p.replace(Place { state: PlaceState::Active, ..p.row.clone() }));
                    done.provisioned += 1;
                }
                (false, Some(p)) if p.row.state == PlaceState::Removing => {
                    writes.push(p.delete());
                    done.removed += 1;
                }
                _ => {}
            }
            match store.commit(writes).await {
                Ok(()) | Err(CommitError::Stale(_)) => {}
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(done)
}
