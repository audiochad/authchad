# A separate directory

A **directory** tells the app where each tenant’s or user’s data lives. The users’ database keeps this location alongside accounts, sessions and memberships. The application data lives on PostgreSQL servers, with either shared or separate databases.

Suppose the design team’s notes live on `db2`. When Alice opens that workspace, the handler needs the server and database for the design team. The `Place` type below carries those two names.

See [when to split databases](../guide/scaling.md#step-3-your-data-on-database-servers) and [the placement rules](../../spec/15-places.md).

```rust
use std::collections::HashMap;
use std::sync::Arc;
use auth_chad::Store;
use auth_chad::axum::{At, Auth, FirstParty, PlaceBy, Placement, Service, run_places};
use serde::{Deserialize, Serialize};

#[derive(Clone, Serialize, Deserialize)]
struct Place {
    server: String,     // a name, for example "db2"
    database: String,   // no password here: it belongs to the process's configuration
}

struct Databases {
    servers: HashMap<String, String>,   // name → connection string, from environment variables
}

impl Databases {
    fn from_env() -> Self {
        let names = std::env::var("DB_SERVERS").unwrap_or_default();   // "db1,db2"
        let url = |name: &str| std::env::var(format!("DB_{}_URL", name.to_uppercase())).ok();
        Self { servers: names.split(',').filter_map(|n| Some((n.to_owned(), url(n)?))).collect() }
    }
}

async fn create_database(url: &str, name: &str) -> bool {
    let _ = (url, name);   // CREATE DATABASE if it is missing, then your migrations
    true
}

async fn drop_database(url: &str, name: &str) -> bool {
    let _ = (url, name);   // DROP DATABASE IF EXISTS
    true
}

impl Placement for Databases {
    type Place = Place;
    const BY: Option<PlaceBy> = Some(PlaceBy::Tenant);

    async fn choose(&self, owner: [u8; 16]) -> Option<Place> {
        let mut names: Vec<&String> = self.servers.keys().collect();
        names.sort();
        let server = names.get(usize::from(owner[0]) % names.len().max(1))?;   // or: where there is room
        let database = format!("tenant_{}", owner.iter().map(|b| format!("{b:02x}")).collect::<String>());
        Some(Place { server: (*server).clone(), database })
    }

    async fn provision(&self, _owner: [u8; 16], place: &Place, _id: [u8; 16]) -> bool {
        let Some(url) = self.servers.get(&place.server) else { return false };
        create_database(url, &place.database).await   // safe to repeat
    }

    async fn remove(&self, _owner: [u8; 16], place: &Place, _id: [u8; 16]) -> bool {
        let Some(url) = self.servers.get(&place.server) else { return false };
        drop_database(url, &place.database).await
    }
}

fn setup<S: Store + 'static>(auth: Auth<S>) -> Arc<impl Service> {
    Arc::new(auth.with_places(Databases::from_env()))
}

async fn after_signup<A: Service>(auth: &A) {
    run_places(auth).await.ok();   // sooner than the next run of the worker
}

async fn notes(who: FirstParty, at: At<Place>) -> String {
    format!("{} uses {} on {}", who.0.tenant(), at.place.database, at.place.server)
}
```

The `notes` handler receives the location through `At<Place>`. If the team moves to another database, the directory can point to the new location without changing the handler.

- **Tables:** places are an optional feature (`Feature::Places`, and `Feature::Tenants` to place by tenant). Migrate
  with them and call `auth.check_tables()` at start.
- **By tenant or by user:** `BY` decides. Never both.
- **One database for many tenants:** give them the same `database`, and give your tables a tenant column.
- **A new tenant or user** gets its place in the same commit, in the state `creating`. Until `provision` answers `true`,
  `At` gives `503 not_ready` with `Retry-After`.
- **The worker** runs `provision` and `remove` ([load-balancer](load-balancer.md)). Work that fails runs again after
  its lease of 5 minutes.
- **Moving:** `place::begin_move` (requests get `503 moving`), copy the data, then `place::finish_move` with the new
  place. The generation grows.
- **Removing:** `place::remove`. Requests get `404` at once, and `remove` runs until it answers `true`.
- **Waiting too long:** `place::in_states(store, PlaceState::Creating)`.
- **Connections:** a PostgreSQL connection is for one database. With a database for each tenant, keep a small pool for
  each active one.
- **After a restore** of the directory: `auth-chad after-restore postgres` prints the SQL that ends every session. Add
  `--with tenant_keys,owner_keys` if you have API keys of tenants or of your own accounts. In
  a Loco application, `cargo loco task auth_chad:after_restore` runs it on the application's database.
  You can leave `owner_keys` out if the copy is of a moment ago, such as a replica that takes over: the programs of your
  accounts then continue. A key that was revoked after the copy works again, and so does a secret that a rotation replaced:
  do these again. For an older copy, end them all.
