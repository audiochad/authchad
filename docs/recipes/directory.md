# A separate directory

The auth database becomes the directory: users, sessions, tenants, memberships and the place of each tenant or user.
Your data is in other databases. Rules: [spec 15](../../spec/15-places.md). Costs and when to use it: the
[wiki](../wiki/architectures.html).

```rust
use std::sync::Arc;
use auth_chad::Store;
use auth_chad::axum::{At, Auth, FirstParty, PlaceBy, Placement, Service, run_places};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
struct Place {
    database: String,   // no password here: it belongs to your server's configuration
}

struct Databases;

impl Placement for Databases {
    type Place = Place;
    const BY: Option<PlaceBy> = Some(PlaceBy::Tenant);

    async fn choose(&self, owner: [u8; 16]) -> Option<Place> {
        Some(Place { database: format!("tenant-{:02x}{:02x}.db", owner[0], owner[1]) })
    }

    async fn provision(&self, _owner: [u8; 16], place: &Place, _id: [u8; 16]) -> bool {
        std::fs::OpenOptions::new().create(true).append(true).open(&place.database).is_ok()   // safe to repeat
    }

    async fn remove(&self, _owner: [u8; 16], place: &Place, _id: [u8; 16]) -> bool {
        std::fs::remove_file(&place.database).map_or_else(|e| e.kind() == std::io::ErrorKind::NotFound, |()| true)
    }
}

fn setup<S: Store + 'static>(auth: Auth<S>) -> Arc<impl Service> {
    Arc::new(auth.with_places(Databases))
}

async fn work<A: Service>(auth: &A) {
    run_places(auth).await.ok();   // after a signup or a new tenant, and every few seconds
}

async fn notes(who: FirstParty, at: At<Place>) -> String {
    format!("{} uses {}", who.0.tenant(), at.place.database)   // open at.place.database
}
```

- **By tenant or by user:** `BY` decides. Never both.
- **A new tenant or user** gets its place in the same commit, in the state `creating`. Until `provision` answers `true`,
  `At` gives `503 not_ready` with `Retry-After`.
- **Moving:** `place::begin_move` (requests get `503 moving`), copy the data, then `place::finish_move` with the new
  place. The generation grows.
- **Removing:** `place::remove`. Requests get `404` at once, and `remove` runs until it answers `true`.
- **Waiting too long:** `place::in_states(store, PlaceState::Creating)`.
- **After a restore** of the directory: `auth-chad after-restore sqlite` prints the SQL that ends every session.
