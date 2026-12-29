//! Rotation and renewal, the same for each kind of API key (spec 13). A key keeps its ID: each of its secrets is a row, and
//! one of them is the current one. So a key cannot rotate itself through a secret that a rotation replaced.

use alloc::string::{String, ToString as _};
use alloc::vec::Vec;

use auth_chad_core::row::{Field as _, Row};
use auth_chad_core::rows::{ApiKey, OwnerKey, TenantKey, Used};
use auth_chad_core::{
    Authenticated, Code, Ctx, Decision, Error, KeyId, Level, Reader, Stored, UnixTime, Write, token_hash,
};
use serde::{Deserialize, Serialize};

use crate::ApiKeys;

/// The new secret of a key, shown once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rotated {
    pub id: KeyId,
    pub secret: String,
    /// The end of the key, as before.
    pub expires: UnixTime,
    /// When the last of the older secrets ends. `None`: they ended with the commit.
    pub overlap_until: Option<UnixTime>,
    #[serde(skip)]
    pub name: String,
    /// With a space between them.
    #[serde(skip)]
    pub scope: String,
}

impl core::fmt::Debug for Rotated {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Rotated({})", self.id)
    }
}

/// The new end of a key.
#[derive(Clone, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct Renewed {
    pub id: KeyId,
    pub expires: UnixTime,
    #[serde(skip)]
    pub name: String,
    /// With a space between them.
    #[serde(skip)]
    pub scope: String,
}

/// One secret of a key.
pub(crate) trait Secret: Row + Clone + Send + Sync {
    fn hash(&self) -> [u8; 32];
    fn name(&self) -> &str;
    fn scope(&self) -> &str;
    fn expires(&self) -> UnixTime;
    fn replaced(&self) -> Option<UnixTime>;
    fn until(self, expires: UnixTime, replaced: Option<UnixTime>) -> Self;
    /// The same key with another secret, never used.
    fn next(self, hash: [u8; 32], now: UnixTime) -> Self;
}

macro_rules! secrets {
    ($($row:ty),*) => {$(
        impl Secret for $row {
            fn hash(&self) -> [u8; 32] {
                self.hash
            }

            fn name(&self) -> &str {
                &self.name
            }

            fn scope(&self) -> &str {
                &self.scope
            }

            fn expires(&self) -> UnixTime {
                self.expires
            }

            fn replaced(&self) -> Option<UnixTime> {
                self.replaced
            }

            fn until(self, expires: UnixTime, replaced: Option<UnixTime>) -> Self {
                Self { expires, replaced, ..self }
            }

            fn next(self, hash: [u8; 32], now: UnixTime) -> Self {
                Self { hash, created: now, last_used: None, last_ip: None, replaced: None, ..self }
            }
        }
    )*};
}

secrets!(ApiKey, TenantKey, OwnerKey);

/// A key that works, with its secrets.
pub(crate) struct Held<T> {
    id: KeyId,
    current: Stored<T>,
    older: Vec<Stored<T>>,
}

/// The key `id`, if it works and is `mine`. Otherwise `not_found`.
pub(crate) async fn held<T: Secret>(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    id: KeyId,
    mine: impl Fn(&T) -> bool + Send + Sync,
) -> Result<Held<T>, Error> {
    let rows = reader.find_by::<T>("id", id.store()).await?;
    let (current, older): (Vec<_>, Vec<_>) =
        rows.into_iter().filter(|k| mine(&k.row)).partition(|k| k.row.replaced().is_none());
    let current = current.into_iter().next().filter(|k| k.row.expires() > ctx.now).ok_or(Code::NotFound)?;
    Ok(Held { id, current, older })
}

impl<T: Secret> Held<T> {
    /// A revocation, a rotation or a renewal of this key at the same moment fails the commit.
    pub(crate) fn require(&self) -> Write {
        self.current.require()
    }

    pub(crate) fn rotate(self, ctx: &Ctx<'_>, secret: String, overlap: u64) -> Result<Decision<Rotated>, Error> {
        if overlap > ctx.config.limits.key_overlap {
            return Err(Code::InvalidRequest.into());
        }
        let until = ctx.now.plus(overlap);
        let end = |k: &Stored<T>| k.row.expires().min(until);
        let mut writes = Vec::from(lock("key", &self.id.to_string()));
        for k in &self.older {
            if end(k) <= ctx.now {
                writes.push(Write::delete_where::<T>("hash", k.row.hash().store()));
            } else if k.row.expires() > until {
                writes.push(k.replace(k.row.clone().until(until, k.row.replaced())));
            }
        }
        // With its version: of two rotations at the same moment, one fails.
        writes.push(if overlap == 0 {
            self.current.delete()
        } else {
            self.current.replace(self.current.row.clone().until(end(&self.current), Some(ctx.now)))
        });
        let row = self.current.row.clone().next(token_hash(&secret), ctx.now);
        let out = Rotated {
            id: self.id,
            secret,
            expires: row.expires(),
            overlap_until: (overlap > 0).then(|| end(&self.current)),
            name: row.name().to_string(),
            scope: row.scope().to_string(),
        };
        writes.push(Write::insert(row));
        Ok(Decision { out, writes })
    }

    pub(crate) fn renew(self, ctx: &Ctx<'_>, lifetime: u64, longest: u64) -> Result<Decision<Renewed>, Error> {
        if !(1..=longest).contains(&lifetime) {
            return Err(Code::InvalidRequest.into());
        }
        let row = self.current.row.clone().until(ctx.now.plus(lifetime), None);
        // No older secret works after the end of its key.
        let mut writes: Vec<_> = self
            .older
            .iter()
            .filter(|k| k.row.expires() > row.expires())
            .map(|k| k.replace(k.row.clone().until(row.expires(), k.row.replaced())))
            .collect();
        let out = Renewed {
            id: self.id,
            expires: row.expires(),
            name: row.name().to_string(),
            scope: row.scope().to_string(),
        };
        writes.push(self.current.replace(row));
        Ok(Decision { out, writes })
    }
}

/// The ID of the key of `who`, if it may rotate the key `id`: with the scope of [`ApiKeys::with_rotation`], and never itself.
/// Nor with a replaced secret: its thief could rotate a second key and come back through it, past the end of the overlap.
pub(crate) fn caller(keys: &ApiKeys, who: &Authenticated, id: KeyId) -> Result<KeyId, Error> {
    let may = keys.rotation().is_some_and(|scope| who.has_scope(scope)) && !who.old_secret();
    match who.level() {
        Level::ApiKey(own) if may && *own != id => Ok(*own),
        _ => Err(Code::Forbidden.into()),
    }
}

/// Makes the commits that name the same thing wait for each other: the row holds its unique place until the commit ends, and
/// is gone then. A rotation inserts a row, and in PostgreSQL a `delete_where` that waits for that commit does not see the new
/// row. So the lock comes before the delete, and is the first write of both.
pub(crate) fn lock(kind: &str, id: &str) -> [Write; 2] {
    let hash = token_hash(&alloc::format!("api_key_lock\n{kind}\n{id}"));
    [Write::insert(Used { hash, expires: UnixTime(0) }), Write::delete_where::<Used>("hash", hash.store())]
}

/// Ends every secret of a key. Without a version: a use or a rotation at the same moment must not stop it.
pub(crate) fn end<T: Row>(id: KeyId) -> impl Iterator<Item = Write> {
    lock("key", &id.to_string()).into_iter().chain([Write::delete_where::<T>("id", id.store())])
}

/// The decision with `writes` before its own.
pub(crate) fn after<T>(writes: impl IntoIterator<Item = Write>, decision: Decision<T>) -> Decision<T> {
    Decision { out: decision.out, writes: writes.into_iter().chain(decision.writes).collect() }
}

pub(crate) async fn ending<T: Secret>(ctx: &Ctx<'_>, reader: &impl Reader, within: u64) -> Result<Vec<T>, Error> {
    let rows = reader.between::<T>("expires", ctx.now, ctx.now.plus(within)).await?;
    Ok(rows.into_iter().map(|k| k.row).filter(|k| k.replaced().is_none()).collect())
}
