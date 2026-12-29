use std::future::Future;

use auth_chad_core::{Authenticated, Code, Ctx, Error, Subject, Tenant, Write};
use auth_chad_place::{self as place, Done, Owner, Worker};
use axum::extract::FromRequestParts;
use axum::http::request::Parts as HttpParts;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::{Parts, Refused, Service};

/// What decides where data is. An application chooses one when it is set up, and never has both.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PlaceBy {
    /// All data of a tenant is at one place. A request outside a tenant has no place.
    Tenant,
    /// All data of a user is at one place.
    User,
}

/// Where the data of each tenant or user is: the application's part of a separate directory.
///
/// Each call of `provision` and `remove` can come more than once for one `id`: it must be safe to repeat.
pub trait Placement: Send + Sync + 'static {
    /// Your own type, for example a server and a database name. At most 4 KiB as JSON, and no credentials.
    type Place: Serialize + DeserializeOwned + Clone + Send + Sync + 'static;
    /// `None` turns places off.
    const BY: Option<PlaceBy>;

    /// The place of a new tenant or user, for example where there is room. `None` refuses the signup or tenant.
    fn choose(&self, owner: Owner) -> impl Future<Output = Option<Self::Place>> + Send;

    /// Creates the data of a new place. `true` when it is there.
    fn provision(&self, owner: Owner, place: &Self::Place, id: [u8; 16]) -> impl Future<Output = bool> + Send;

    /// Deletes the data of a place. `true` when it is gone.
    fn remove(&self, owner: Owner, place: &Self::Place, id: [u8; 16]) -> impl Future<Output = bool> + Send;
}

/// No places: all data is in the database of the auth tables.
#[derive(Clone, Copy, Default, Debug)]
pub struct NoPlaces;

impl Placement for NoPlaces {
    type Place = ();
    const BY: Option<PlaceBy> = None;

    fn choose(&self, _: Owner) -> impl Future<Output = Option<()>> + Send {
        std::future::ready(None)
    }

    fn provision(&self, _: Owner, (): &(), _: [u8; 16]) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    fn remove(&self, _: Owner, (): &(), _: [u8; 16]) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }
}

/// The place of the request's tenant or user. A place that is not ready or moves gives `503` with `Retry-After`.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct At<P> {
    pub place: P,
    /// Grows with each move.
    pub generation: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct Placed<P>(Result<At<P>, Refused>);

impl<S: Sync, P: Clone + Send + Sync + 'static> FromRequestParts<S> for At<P> {
    type Rejection = Refused;

    fn from_request_parts(parts: &mut HttpParts, _: &S) -> impl Future<Output = Result<Self, Refused>> + Send {
        let found = parts.extensions.get::<Placed<P>>().map(|p| p.0.clone());
        std::future::ready(found.unwrap_or(Err(Refused(Code::NotFound))))
    }
}

/// The writes of a new place for a new tenant or user, if the application places by that.
pub(crate) async fn new_place<A: Service>(
    p: &Parts<'_, A>,
    ctx: &Ctx<'_>,
    by: PlaceBy,
    owner: Owner,
) -> Result<Vec<Write>, Refused> {
    if <A::Placement as Placement>::BY != Some(by) {
        return Ok(Vec::new());
    }
    let chosen = p.placement.choose(owner).await.ok_or(Refused(Code::Backend))?;
    let json = serde_json::to_string(&chosen).map_err(|_| Refused(Code::Backend))?;
    Ok(place::create(ctx, &mut p.draws(), owner, &json)?)
}

/// The place of a request, or why there is none. `None` without places.
pub(crate) async fn placed<A: Service>(
    p: &Parts<'_, A>,
    tenant: Tenant,
    who: Option<&Authenticated>,
) -> Option<Placed<<A::Placement as Placement>::Place>> {
    let owner = match <A::Placement as Placement>::BY? {
        PlaceBy::Tenant => match who?.subject() {
            // The key names its tenant, also when the request does not.
            Subject::Tenant(own) => own.0,
            _ => (tenant != Tenant::ROOT && who?.tenant() == tenant).then_some(tenant.0)?,
        },
        PlaceBy::User => match who?.subject() {
            Subject::User(user) => user.0,
            Subject::Machine(_) | Subject::Tenant(_) | Subject::Owner(_) => return None,
        },
    };
    let found = match place::at(p.store, owner).await {
        Ok(row) => serde_json::from_str(&row.place)
            .map(|place| At { place, generation: row.generation })
            .map_err(|_| Refused(Code::Backend)),
        Err(e) => Err(e.into()),
    };
    Some(Placed(found))
}

struct Typed<'a, P>(&'a P);

impl<P: Placement> Worker for Typed<'_, P> {
    async fn provision(&self, owner: Owner, place: &str, id: [u8; 16]) -> bool {
        match serde_json::from_str(place) {
            Ok(place) => self.0.provision(owner, &place, id).await,
            Err(_) => false,
        }
    }

    async fn remove(&self, owner: Owner, place: &str, id: [u8; 16]) -> bool {
        match serde_json::from_str(place) {
            Ok(place) => self.0.remove(owner, &place, id).await,
            Err(_) => false,
        }
    }
}

/// Runs the work of new and removed places. Call it after a signup or a new tenant. [`work`](crate::work) calls it too.
pub async fn run_places<A: Service>(auth: &A) -> Result<Done, Error> {
    let p = auth.auth();
    place::run(p.store, &Typed(p.placement), p.now).await
}
