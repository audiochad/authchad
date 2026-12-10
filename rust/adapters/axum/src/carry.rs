use auth_chad_core::{Decision, Tenant};
use auth_chad_session::{self as session, CheckedOldSession};
use axum::http::request::Parts;
use axum::response::Response;

use crate::Service;
use crate::error::Refused;
use crate::extract::{MaybeProof, client_ip, proof, single};
use crate::routes::{opened, page};

/// Opens a session in exchange for a session of the application's old login, in a route of the application below
/// [`Auth::layer`](crate::Auth::layer). [`CheckedOldSession`] says what the application promises.
///
/// A request with a `DPoP` proof gets an access token for its key. Every other request gets the cookie, and must be a `POST`
/// with an allowed `Origin`. Commit the writes and the end of the old session in one transaction, then send the response:
/// it is the one of a login. Add the header that deletes the old cookie to it.
pub async fn carry_over_session<A: Service>(
    auth: &A,
    request: &Parts,
    old: CheckedOldSession<'_>,
) -> Result<Decision<Response>, Refused> {
    let p = auth.auth();
    let proof = match single(&request.headers, "dpop")? {
        Some(_) => Some(proof(auth, request, None)?.first_use(p.store).await?),
        None => None,
    };
    let bind = page(&p, &request.headers, &MaybeProof(proof))?;
    let ip = client_ip(request, p.proxies, p.ip_header);
    let ctx = p.ctx(Tenant::ROOT, ip.as_deref());
    let next = session::carry_over(&ctx, p.store, &mut p.draws(), old, bind).await?;
    Ok(next.map(|o| opened(&p, old.user, o, bind, None)))
}
