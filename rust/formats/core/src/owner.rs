//! The owner of a new credential.

use crate::row::Field;
use crate::rows::{Device, Session, User};
use crate::{Authenticated, Code, Error, Reader, SessionId, Stored, UserId};

/// The user who adds a credential in `session`. Commit [`Stored::touch`] of it with the new credential.
///
/// A flow that removes credentials in bulk, such as the undo of a recovery, reads a list and changes the user in its commit.
/// If it commits after this read, one of the two commits is stale. If it committed before, the session that it ended is
/// gone. This is why the session is read after the user.
pub async fn adding(reader: &impl Reader, user: UserId, session: Option<SessionId>) -> Result<Stored<User>, Error> {
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    let mut next = Some(session.ok_or(Code::Forbidden)?);
    while let Some(id) = next {
        next = reader.get::<Session>(&[id.store()]).await?.ok_or(Code::Unauthenticated)?.row.parent;
    }
    Ok(owner)
}

/// As [`adding`], for a caller who can also be on a user device, which has no session. The device must not be revoked.
pub async fn acting(reader: &impl Reader, who: &Authenticated) -> Result<Stored<User>, Error> {
    let user = who.in_person()?;
    let Some(device) = who.device().filter(|_| who.session().is_none()) else {
        return adding(reader, user, who.session()).await;
    };
    let owner = reader.get::<User>(&[user.store()]).await?.filter(|u| !u.row.disabled).ok_or(Code::Forbidden)?;
    reader.get::<Device>(&[device.store()]).await?.filter(|d| !d.row.revoked).ok_or(Code::Unauthenticated)?;
    Ok(owner)
}
