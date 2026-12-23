//! Work for after the commit: mails that the worker sends.

use alloc::string::String;

use crate::rows::Outbox;
use crate::{Ctx, Draws, Write};

/// A notice that a passkey of the account was added or removed: `data` is `added` or `removed`. It has no link.
pub const PASSKEY_CHANGED: &str = "passkey_changed";
/// A notice that an identity that signs in to the account was linked or unlinked: `data` is `added` or `removed`, a space,
/// and the issuer. It has no link.
pub const IDENTITY_CHANGED: &str = "identity_changed";
/// A notice that the password of the account was added, changed or removed: `data` is `added`, `changed` or `removed`
/// (spec 22). It has no link.
pub const PASSWORD_CHANGED: &str = "password_changed";
/// A notice that TOTP of the account was added or removed: `data` is `added` or `removed` (spec 23). It has no link.
pub const TOTP_CHANGED: &str = "totp_changed";
/// The kind of the notice that a right password was followed by wrong TOTP codes until its state was used up (spec 23).
/// No data.
pub const TOTP_FAILED: &str = "totp_failed";

/// An outbox entry, for the commit of the change that sends it. `data` can be a secret: the entry is removed when it is
/// sent.
pub fn queue(ctx: &Ctx<'_>, draws: &mut impl Draws, kind: &str, to: &str, data: String) -> Write {
    Write::insert(Outbox {
        id: crate::id::sortable(ctx.now, ctx.millis, draws.bytes("outbox")),
        kind: kind.into(),
        to: to.into(),
        data,
        created: ctx.now,
        attempts: 0,
    })
}
