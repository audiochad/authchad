//! A password proof: a person without a passkey confirms one named action of one session with the password (spec 22).
//!
//! It is no fresh login. An action accepts it only if the server names that action for it, as the emailed proof of spec 19.
//! [`start`] counts the try and answers what to verify, [`finish`] answers the sealed proof, and the client sends it in the
//! header `password-proof` of the request for the action, where [`check`] uses it up.

use alloc::string::String;
use alloc::vec::Vec;

use auth_chad_core::ceremony;
use auth_chad_core::encoding::b64;
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Passkey, Password as Row, User};
use auth_chad_core::{
    Authenticated, Code, Ctx, Decision, Draws, Error, PasswordProof, Reader, SessionId, Stored, UserId,
};
use serde::{Deserialize, Serialize};

use crate::{Check, PER_IDENTIFIER_PER_HOUR, Pending, Salt, Verified, client, identifier_place, settings, tries};

const KIND: &str = "password_proof";

/// The action and the session that a proof confirms.
#[derive(Debug, Serialize, Deserialize)]
struct Confirming {
    user: UserId,
    session: SessionId,
    action: String,
}

/// A proof that waits for its hash, and the password row at the version that the commit of the proof requires.
#[derive(Debug)]
pub struct Asked {
    confirming: Confirming,
    row: Stored<Row>,
}

/// A name of 1 to 64 characters of `a-z`, `0-9` and `_`, as for an emailed proof.
fn named(action: &str) -> bool {
    (1..=64).contains(&action.len())
        && action.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

/// Starts a proof of `action` in the caller's session. An account with a passkey gets `step_up_required`, and one without a
/// password `not_found`. Without a client address the answer is `backend`. Tries count with those of sign-in: of the client
/// address, and of the lookup key of the account's identifier (or of the account, if it has none) from all clients without
/// a device token. So a thief of the session gets no more guesses than a sign-in gives.
pub async fn start(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    draws: &mut impl Draws,
    address: Option<&str>,
    who: &Authenticated,
    action: &str,
) -> Result<Decision<Pending<Asked>>, Error> {
    settings(ctx)?;
    let address = client(address)?;
    if !named(action) {
        return Err(Code::InvalidRequest.into());
    }
    let user = who.in_person()?;
    let session = who.session().ok_or(Code::Forbidden)?;
    let account = reader.get::<User>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let key = account.row.identifier.unwrap_or_else(|| b64(&user.0));
    let place = identifier_place("password", &key);
    let writes = tries(ctx, reader, "password", address, &place, PER_IDENTIFIER_PER_HOUR).await?;
    if !reader.find_by::<Passkey>("user", user.store()).await?.is_empty() {
        return Err(Code::StepUp.into());
    }
    let row = reader.get::<Row>(&[user.store()]).await?.ok_or(Code::NotFound)?;
    let confirming = Confirming { user, session, action: action.into() };
    let check = Check::of(&row.row);
    let pending = Pending { check, salt: Salt(draws.bytes("password_salt")), then: Asked { confirming, row } };
    Ok(Decision { out: pending, writes: writes.into() })
}

/// The sealed proof, which works for the time of a ceremony (5 minutes), once, in that session. A wrong password is
/// `wrong_credentials`. The writes require the password row at the version of [`start`]: commit them before the proof goes
/// out. A conflict is a change of the password at the same moment, so decide again.
pub fn finish(
    ctx: &Ctx<'_>,
    draws: &mut impl Draws,
    pending: Pending<Asked>,
    verified: &Verified,
) -> Result<Decision<String>, Error> {
    if !verified.right {
        return Err(Code::WrongCredentials.into());
    }
    let Asked { confirming, row } = pending.then;
    let proof = ceremony::start(ctx, draws, KIND, confirming)?.ceremony;
    Ok(Decision { out: proof, writes: Vec::from([row.require()]) })
}

/// Takes a proof from a request of `who`. Commit the writes, the single-use mark, before the action runs. A proof of another
/// session or an unknown one is `ceremony_invalid`. An account that has a passkey by now is `step_up_required`.
pub async fn check(
    ctx: &Ctx<'_>,
    reader: &impl Reader,
    who: &Authenticated,
    proof: &str,
) -> Result<Decision<PasswordProof>, Error> {
    settings(ctx)?;
    let state = ceremony::finish::<Confirming>(ctx, KIND, proof)?;
    let data = state.data;
    if Some(data.user) != who.in_person().ok() || Some(data.session) != who.session() {
        return Err(Code::Ceremony.into());
    }
    if !reader.find_by::<Passkey>("user", data.user.store()).await?.is_empty() {
        return Err(Code::StepUp.into());
    }
    let proof = PasswordProof::assert(data.user, data.session, &data.action);
    Ok(Decision { out: proof, writes: Vec::from([state.used]) })
}
