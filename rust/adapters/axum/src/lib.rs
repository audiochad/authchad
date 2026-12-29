//! An authentication API for axum.
//!
//! 1. Make an [`Auth`] with a [`Config`] and a store.
//! 2. Mount [`Auth::router`] below `/auth`.
//! 3. Add [`Auth::layer`] to the application's routes.
//! 4. Add [`FirstParty`] or [`FreshLogin`] to the arguments of a handler, with any state.
//!
//! `examples/minimal` is a whole application.

mod account;
mod api_key;
mod carry;
mod e2ee;
mod email;
mod error;
mod external;
mod extract;
mod key_change;
mod oauth;
mod owner_key;
#[cfg(feature = "password")]
mod password;
mod place;
mod rate;
mod recover;
mod routes;
mod tenant;
mod tenant_key;
#[cfg(feature = "totp")]
mod totp;

use std::marker::PhantomData;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use auth_chad_api_key::ApiKeys;
use auth_chad_api_key::owner::OwnerKeys;
use auth_chad_core::Value;
use auth_chad_core::member::Columns;
use auth_chad_core::rows::{Device, DeviceKind, DeviceRequest, User};
use auth_chad_core::schema::Feature;
use auth_chad_core::{
    Authenticated, Clock, Code, CommitError, Config, Ctx, Decision, Draws, Error, Keys, OwnerId, Store, Subject,
    Tenant, UnixTime, UserId, Writes,
};
use auth_chad_jose::KeySet;
use auth_chad_provider::{Granted, NewGrant, Provider};
use auth_chad_recovery::{Mailer, Pass, deliver_pass};
use auth_chad_signup::Created;

pub use auth_chad_email::OpenSignup;
pub use auth_chad_email::sign_in::SignedIn;
pub use auth_chad_oidc::events::{EventKind, ProviderEvent};
pub use auth_chad_oidc::sign_in::SignedIn as ExternalSignedIn;
pub use auth_chad_oidc::{Revocation, Tokens};
pub use auth_chad_place::Done;
pub use auth_chad_recovery::{About, MACHINE_CONFIRM, Machine, MachineCode, Mail};
pub use carry::carry_over_session;
pub use error::{Refusal, Refused, RefusedApp, status};
pub use external::{External, ExternalEvents};
pub use extract::{
    Action, ApiKey, Caller, Confirmation, Confirmed, ConnectedApp, FirstParty, FreshLogin, InPerson, OwnerKey,
    SecondFactor, TenantKey, authenticate, header_ip,
};
#[cfg(feature = "password")]
pub use password::{RemovePassword, SetPassword, WAIT as PASSWORD_WAIT};
pub use place::{At, NoPlaces, PlaceBy, Placement, run_places};
pub use rate::KeyRates;
pub use tenant::{Here, Member, Tenancy};
#[cfg(feature = "totp")]
pub use totp::{RemoveTotp, SetTotp};

#[cfg(feature = "password")]
type Passwords = password::Passwords;
/// Without the feature `password` there is no hasher.
#[cfg(not(feature = "password"))]
#[derive(Debug)]
enum Passwords {}

/// A new API key, for [`Hooks::commit_api_key`], [`Hooks::commit_tenant_key`] and [`Hooks::commit_owner_key`]. The secret is
/// not here.
#[derive(Clone, Copy, Debug)]
pub struct NewKey<'a> {
    pub id: auth_chad_core::KeyId,
    /// Without the spaces around it.
    pub name: &'a str,
    /// Sorted, without repeats.
    pub scopes: &'a [&'a str],
    pub expires: UnixTime,
}

/// A key that a rotation or a renewal changes, for [`Hooks::commit_key_change`]. Its ID stays. No secret is here.
#[derive(Clone, Copy, Debug)]
pub struct ChangedKey<'a> {
    pub id: auth_chad_core::KeyId,
    /// Whose key it is: a user, a tenant or an owner.
    pub of: Subject,
    /// The label of a key of an owner.
    pub label: Option<&'a str>,
    pub name: &'a str,
    /// Sorted, without repeats.
    pub scopes: &'a [&'a str],
    /// The end of the key after the change.
    pub expires: UnixTime,
    pub change: KeyChange,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum KeyChange {
    /// It has a new secret. The older ones work until `overlap_until`, or ended.
    Rotated { overlap_until: Option<UnixTime> },
    /// It has a new end.
    Renewed,
}

/// A request that the application can protect with a CAPTCHA, for [`Hooks::captcha`]. Each one is unauthenticated and makes
/// an account or sends a mail.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[non_exhaustive]
pub enum CaptchaFor {
    /// `signup/start`: a signup with a passkey.
    Signup,
    /// `signup/password`.
    PasswordSignup,
    /// `signup/code/start`: a mailed code for an open signup.
    SignupCode,
    /// `sign-in/email`: a mailed link and code.
    EmailSignIn,
    /// `recovery/email`: a mailed recovery link.
    EmailRecovery,
}

/// What [`Hooks::captcha`] decides about.
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub struct Captcha<'a> {
    pub request: CaptchaFor,
    /// The field `captcha` of the body: the answer of the widget. It is untrusted text.
    pub answer: Option<&'a str>,
    /// The client address, also with [`Auth::without_addresses`]. Do not store it then.
    pub ip: Option<&'a str>,
    pub headers: &'a axum::http::HeaderMap,
}

/// Who does an action that a hook commits, and the address of the request (none with
/// [`Auth::without_addresses`]).
#[derive(Clone, Copy, Debug)]
pub struct By<'a> {
    pub who: &'a Authenticated,
    pub ip: Option<&'a str>,
}

/// What the application decides. Every method has a default.
pub trait Hooks<S: Store>: Send + Sync + 'static {
    /// Commits a signup. An application with its own tables adds its rows to the same transaction. `app` is the
    /// signup's own `app` field, `null` without one: check it, and refuse it with a [`Refusal`]: a code such as
    /// `Code::InvalidRequest`, or the application's own.
    fn commit_signup(
        &self,
        store: &S,
        _created: &Created,
        _app: &serde_json::Value,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Are these names good for a signup or a new passkey? For example a pattern for handles. At a signup, `identifier`
    /// is the one that the invite names, if it names one.
    fn valid_names(&self, _identifier: Option<&str>, _display_name: &str) -> bool {
        true
    }

    /// May a person choose this new password (spec 22)? `password` is in NFKC and long enough. For example check it
    /// against a list of breached passwords: the library ships none. `false` answers `weak_password`. `identifier` is the
    /// account's, if known. Never store or log the password.
    fn password_allowed(&self, _identifier: Option<&str>, _password: &str) -> impl Future<Output = bool> + Send {
        async { true }
    }

    /// Is there a person behind this request, for example by the answer of a CAPTCHA? Verify the answer at the service that
    /// made it, with a timeout. `false` answers `captcha_failed`, and nothing else ran: the library calls this before it reads
    /// anything about the address or the identifier, which it does not give here. The limit of [`Auth::with_limit`] comes
    /// first. The default lets every request through.
    fn captcha(&self, _check: Captcha<'_>) -> impl Future<Output = bool> + Send {
        async { true }
    }

    /// The data of a new invite, from what the person who invites asked for. `None` refuses it. The default stores what
    /// was asked: an application that gives rights through the data checks it here.
    fn invite_data(
        &self,
        _store: &S,
        _who: &Authenticated,
        _tenant: Tenant,
        asked: &str,
    ) -> impl Future<Output = Option<String>> + Send {
        core::future::ready(Some(asked.into()))
    }

    /// May a device ask to log in with this scope and data? For example the scopes and the keys that the application
    /// knows.
    fn may_request_device(&self, _scope: &str, _data: &str) -> impl Future<Output = bool> + Send {
        core::future::ready(true)
    }

    /// The kind of an approved device, from the kind that the approving person asked for. `None` refuses. For example
    /// the kind that the scope says.
    fn device_kind(&self, _scope: &str, _data: &str, asked: DeviceKind) -> Option<DeviceKind> {
        Some(asked)
    }

    /// Commits the approval of a device. `app` is the approval's own `app` field, `null` without one.
    ///
    /// When this returns `conflict` because the device polled at the same moment, it is called again with new writes.
    /// So do nothing outside the commit before the commit succeeds.
    ///
    /// An approval again ([`device::request_again`](auth_chad_device::request_again)) also comes here: then
    /// `request.device` names a device that is already approved, and the event is `device_approve_again`. It is not a
    /// new device, so do not send a new-device notice for it. Its result is a new encryption key for an existing
    /// device: a notice for it names the device and says that it got a new key.
    fn commit_approve(
        &self,
        store: &S,
        _by: By<'_>,
        _request: &DeviceRequest,
        _kind: DeviceKind,
        _app: &serde_json::Value,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Commits the revocation of a device. Refuse it with an error, for example a kind that this route must not
    /// revoke.
    fn commit_revoke(
        &self,
        store: &S,
        _by: By<'_>,
        _device: &Device,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Commits a new name of a device (`PATCH /devices/{id}`). `device` is the device before the rename. Refuse it with
    /// an error, for example a kind that this route must not rename.
    fn commit_rename(
        &self,
        store: &S,
        _by: By<'_>,
        _device: &Device,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// May this user create and cancel invites of this tenant? [`Tenant::ROOT`] is the realm. A suspended member of the tenant
    /// is refused before this.
    fn may_invite(&self, _store: &S, _who: &Authenticated, _tenant: Tenant) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// May this user create a tenant? The user becomes its first member.
    fn may_create_tenant(&self, _who: &Authenticated) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// May this user list, add, suspend and remove the members of this tenant? Read your own columns of the
    /// memberships table to decide, for example a role. A suspended member is refused before this.
    fn may_manage(&self, _store: &S, _who: &Authenticated, _tenant: Tenant) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// Commits a consent to a connected app, on the consent page or for a device code. An application with its own log
    /// of activity adds its row to the same transaction. A conflict is decided again.
    fn commit_consent(
        &self,
        store: &S,
        _by: By<'_>,
        _granted: &Granted,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Commits the grant that a consent gave, when the app exchanges its code. [`NewGrant::consent`] is the ID that
    /// [`Hooks::commit_consent`] got, so an application that keeps terms of its own for a consent, for example a limit,
    /// connects them to the grant in the same transaction. No person is here, only the app. A refusal commits nothing,
    /// and the app gets `invalid_grant`, after which it starts again. For a failure that passes, answer [`Code::Backend`]:
    /// the app gets `server_error` and can send the same code again. It is not called for a refresh, or for
    /// [`carry_over`](auth_chad_provider::carry_over), whose decision the application commits itself.
    ///
    /// Do nothing outside the commit before it succeeds. After `conflict`, an app with a device code asks again, and this
    /// is called again; an app with an authorization code gets `invalid_grant`. A row of yours that exists already is a
    /// `conflict` too, so an insert that can never succeed keeps a device waiting until its code ends.
    fn commit_grant(
        &self,
        store: &S,
        _new: &NewGrant,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Commits a new API key. An application with its own log of activity adds its row to the same transaction.
    fn commit_api_key(
        &self,
        store: &S,
        _by: By<'_>,
        _key: &NewKey<'_>,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// May this user list, make, rotate, renew and revoke the API keys of this tenant? `scopes` are the ones of the key, and
    /// empty for a list and a revocation. Read your own columns of the memberships table to decide, for example a role: the user's membership
    /// must then not change before the commit. A suspended member is refused before this. Called only if [`Auth::with_tenant_keys`] turned them on. Nobody may, by default.
    fn may_manage_keys(
        &self,
        _store: &S,
        _who: &Authenticated,
        _tenant: Tenant,
        _scopes: &[&str],
    ) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// Commits a new API key of a tenant. An application with its own log of activity adds its row to the same transaction.
    fn commit_tenant_key(
        &self,
        store: &S,
        _by: By<'_>,
        _tenant: Tenant,
        _key: &NewKey<'_>,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// May this user list, make, rotate, renew and revoke the API keys of this owner, an ID of yours? `scopes` are the ones of
    /// the key, and empty for a list and a revocation. Your own rows decide: what must not change before the commit, check
    /// again in [`Hooks::commit_owner_key`] and [`Hooks::commit_key_change`]. Called only if [`Auth::with_owner_keys`] turned
    /// them on. Nobody may, by default.
    fn may_manage_owner_keys(
        &self,
        _store: &S,
        _who: &Authenticated,
        _owner: OwnerId,
        _scopes: &[&str],
    ) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// Commits a new API key of an owner. Add your own terms of the key to the same transaction, by its ID: a rotation keeps
    /// it.
    fn commit_owner_key(
        &self,
        store: &S,
        _by: By<'_>,
        _owner: OwnerId,
        _label: &str,
        _key: &NewKey<'_>,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Commits the rotation or the renewal of an API key of any kind. `by` is a person, or, for a rotation, another key of the
    /// same owner: its level is then [`Level::ApiKey`](auth_chad_core::Level::ApiKey). Refuse it here if your own terms of the
    /// two keys differ: the caller gets the new secret, and with it everything that the other key may do.
    fn commit_key_change(
        &self,
        store: &S,
        _by: By<'_>,
        _key: &ChangedKey<'_>,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// The most calls that this API key may make in a minute. `usual` is the number of its kind ([`Auth::with_key_rates`]), and
    /// the answer by default. Answer another number for one key, one owner, one label or one scope, and `None` for no limit.
    /// It runs for each request with a key: read from memory, not from the database.
    fn key_rate(
        &self,
        _store: &S,
        _key: &Authenticated,
        usual: Option<u32>,
    ) -> impl Future<Output = Option<u32>> + Send {
        std::future::ready(usual)
    }

    /// May this user see, approve and deny a device request with this scope and data?
    fn may_approve(&self, _who: &Authenticated, _scope: &str, _data: &str) -> impl Future<Output = bool> + Send {
        std::future::ready(true)
    }

    /// May this user make, rotate or renew an API key with these scopes? Called only if [`Auth::with_api_keys`] turned them on.
    fn may_create_key(&self, _who: &Authenticated, _scopes: &[&str]) -> impl Future<Output = bool> + Send {
        std::future::ready(true)
    }

    /// The user with this verified address, for a recovery by email. Never a user that only typed it. With email identity,
    /// another spelling of the user's identifier sends the mail to the identifier as stored. A second address that you
    /// verified gets the mail itself.
    fn verified_address(&self, _store: &S, _address: &str) -> impl Future<Output = Option<UserId>> + Send {
        std::future::ready(None)
    }

    /// The address of a user for notices, for example of a passkey change. `None` sends none. `verified` is the
    /// identifier with email identity ([`Auth::with_email_identity`]), a proved address; the default sends the notice
    /// there.
    fn notice_address(
        &self,
        _store: &S,
        _user: UserId,
        verified: Option<&str>,
    ) -> impl Future<Output = Option<String>> + Send {
        std::future::ready(verified.map(Into::into))
    }

    /// The user with this name, for a recovery with a key.
    fn find_account(&self, store: &S, name: &str) -> impl Future<Output = Option<UserId>> + Send {
        let name = Value::Text(name.into());
        async move { store.find_by::<User>("identifier", name).await.ok()?.pop().map(|u| u.row.id) }
    }

    /// May this person see the application as that user, for example for support? Nobody may, by default.
    fn may_view(&self, _who: &Authenticated, _user: UserId) -> impl Future<Output = Option<ViewMode>> + Send {
        std::future::ready(None)
    }

    /// May this user approve the recovery of that user? For example an owner of the same organization.
    fn may_recover(&self, _who: &Authenticated, _user: UserId) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// Commits the undo of a recovery, which revoked `revoked`. Add what a revocation of each needs, as in
    /// [`Hooks::commit_revoke`].
    fn commit_undo(
        &self,
        store: &S,
        _by: By<'_>,
        _revoked: &[Device],
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Commits a new identifier from a mailed code ([`Auth::with_email_identity`]). `address` is the address as
    /// written; the identifier is its lower-case key. Add your own rows, for example the address in a profile.
    fn commit_identifier(
        &self,
        store: &S,
        _user: UserId,
        _address: &auth_chad_core::email::Address,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Commits the deletion of the caller's account. Add the writes that delete your own rows of the account, or refuse,
    /// for example while the user is the last admin or the only owner of something. `app` is the request's own `app`
    /// field, `null` without one. `deleted` names the user devices that go and the machines that stay.
    fn commit_delete(
        &self,
        store: &S,
        _by: By<'_>,
        _deleted: &auth_chad_account::Deleted,
        _app: &serde_json::Value,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Your part of the caller's data export (`me/export`), as the field `app`. `null` by default.
    fn export_data(&self, _store: &S, _user: UserId) -> impl Future<Output = serde_json::Value> + Send {
        core::future::ready(serde_json::Value::Null)
    }

    /// The data of the invite that a proved address gets in an open signup ([`Auth::with_open_signup`]).
    fn open_invite_data(&self, _address: &auth_chad_core::email::Address) -> String {
        String::new()
    }

    /// May this address, which has no account, get one by email link (`EmailLinks::new_accounts`)? Asked before the mail,
    /// after the answer, also for an address that has an account. `false` sends no mail, and the answer does not show
    /// it. A condition that the person brings, for example an invite, belongs in [`Hooks::commit_sign_in`].
    fn may_join(&self, _store: &S, _address: &auth_chad_core::email::Address) -> impl Future<Output = bool> + Send {
        std::future::ready(true)
    }

    /// Commits a sign-in by email link. The address in `signed_in` is proved now. `created` says that the account is new:
    /// add your own row, or connect a row that you had for this address, in the same transaction, or refuse. Connect only a
    /// row that has no user yet, and never replace a user ID: that row belongs to another account. `app` is the
    /// request's own `app` field, `null` without one. A refusal commits nothing, so the link still works. The default
    /// gives a new account to [`Hooks::commit_signup`], without a display name and an invite.
    fn commit_sign_in(
        &self,
        store: &S,
        signed_in: &SignedIn,
        app: &serde_json::Value,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move {
            if !signed_in.created {
                return Ok(store.commit(writes).await?);
            }
            let (user, proved) = (signed_in.user.clone(), signed_in.proved.clone());
            let created = Created { user, display_name: String::new(), proved, invite: None };
            self.commit_signup(store, &created, app, writes).await
        }
    }

    /// Commits a recovery. Add a notice to every address of the user.
    ///
    /// With [`Config::with_machine_proofs`], `writes` can also revoke the machines of an account that had no passkey.
    /// [`owner::revoked_devices(&writes)`](auth_chad_core::owner::revoked_devices) names them: add what a revocation of each
    /// needs, as in [`Hooks::commit_revoke`], which is not called for them.
    fn commit_recovery(
        &self,
        store: &S,
        _user: UserId,
        writes: Writes,
    ) -> impl Future<Output = Result<(), CommitError>> + Send {
        store.commit(writes)
    }

    /// Commits the first passkey of an account that had none, after a signup without one. Called for each, as the other commit
    /// hooks are, not for the passkey of a signup ([`Hooks::commit_signup`]) or of a recovery ([`Hooks::commit_recovery`]).
    /// `revoked` are the machines that `writes` revoke, often none: whoever had the mailbox could approve them
    /// ([`Config::with_machine_proofs`]). Add what a revocation of each needs, as in [`Hooks::commit_revoke`], which is not
    /// called for them. A refusal commits nothing.
    fn commit_first_passkey(
        &self,
        store: &S,
        _user: UserId,
        _revoked: &[Device],
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Sends a message. `false` tries again later.
    fn send(&self, _mail: Mail<'_>) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// Posts `form` to the token endpoint of an external provider, with the client's secret or key, and returns
    /// `id_token`. Use a timeout, no redirects, and a limit for the size.
    fn exchange(
        &self,
        _provider: &External,
        _form: &[(&'static str, String)],
    ) -> impl Future<Output = Option<String>> + Send {
        std::future::ready(None)
    }

    /// [`Hooks::exchange`] with the other tokens of the answer ([`Tokens::from_json`]). Only a revocation needs them. The default
    /// has the ID token alone, so a deletion revokes nothing at the provider.
    fn tokens(
        &self,
        provider: &External,
        form: &[(&'static str, String)],
    ) -> impl Future<Output = Option<Tokens>> + Send {
        async move {
            let id_token = self.exchange(provider, form).await?;
            Some(Tokens { id_token: Some(id_token), revocable: None })
        }
    }

    /// Posts `form` to the revocation endpoint of an external provider, with the client's secret. `false` tries again later.
    /// The default cannot, and the token is dropped after some tries.
    fn revoke_token(
        &self,
        _provider: &External,
        _form: &[(&'static str, zeroize::Zeroizing<String>)],
    ) -> impl Future<Output = bool> + Send {
        std::future::ready(false)
    }

    /// Commits a sign-in with another provider (`Config::with_provider_sign_in`). `created` says that the account is new: add
    /// your own row in the same transaction, or refuse. `signed_in.identity` has what the provider said. Its address is no
    /// key of an account: connect a row that you had for an address only if [`Identity::verified_email`] has it and the row
    /// has no user yet, and never replace a user ID. For a person who has an account already, refuse with your own code. A
    /// refusal commits nothing, so the same login can then be linked to that account, after a proof of it. `app` is the request's own
    /// `app` field, `null` without one. The default gives a new account to [`Hooks::commit_signup`], with the name that
    /// came with the login, which nobody checked, or with an empty one if [`Hooks::valid_names`] refuses it.
    ///
    /// [`Identity::verified_email`]: auth_chad_oidc::Identity::verified_email
    fn commit_external_sign_in(
        &self,
        store: &S,
        signed_in: &ExternalSignedIn,
        app: &serde_json::Value,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move {
            if !signed_in.created {
                return Ok(store.commit(writes).await?);
            }
            let (user, proved) = (signed_in.user.clone(), signed_in.proved.clone());
            let name = signed_in.identity.untrusted_name().filter(|name| self.valid_names(None, name));
            let display_name = name.unwrap_or_default().into();
            let created = Created { user, display_name, proved, invite: None };
            self.commit_signup(store, &created, app, writes).await
        }
    }

    /// Commits a notification of a provider about the identity of `user` ([`ExternalEvents`]). The writes end the sessions
    /// of the identity if the person took the permission back or deleted the account at the provider. Add your own, for example
    /// work that deletes the data that you got from the provider. Called again after a conflict, so do nothing outside the
    /// commit before it succeeds. An error makes the provider send it again.
    fn commit_external_event(
        &self,
        store: &S,
        _user: UserId,
        _event: &ProviderEvent,
        writes: Writes,
    ) -> impl Future<Output = Result<(), Refusal>> + Send {
        async move { Ok(store.commit(writes).await?) }
    }

    /// Fetches the keys of an external provider from its `jwks_uri`, with a timeout, no redirects, and a limit for the size. The library
    /// keeps them for an hour, and asks at most once in a minute.
    fn provider_keys(&self, _provider: &External) -> impl Future<Output = Option<KeySet>> + Send {
        std::future::ready(None)
    }

    /// A client metadata document (an `https` URL), for connected apps. The application fetches it: public addresses
    /// only, no redirects, at most 64 KiB, with a timeout. Without this, only registered clients work.
    fn fetch_client(&self, _url: &str) -> impl Future<Output = Option<String>> + Send {
        std::future::ready(None)
    }
}

/// How a person may see the application as another user.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ViewMode {
    /// Only `GET`, `HEAD`, `OPTIONS` and `TRACE`.
    ReadOnly,
    /// What the user may do, without account changes and without anything that needs a recent passkey.
    Write,
}

/// The settings of email identity ([`Auth::with_email_identity`]).
#[derive(Clone, Default, Debug)]
pub struct EmailIdentity {
    pub(crate) signup: Option<auth_chad_email::OpenSignup>,
}

/// Whether a person can delete their own account with the account API ([`Auth::with_account_deletion`]).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum Deletion {
    #[default]
    Off,
    On,
}

/// Whether a person can download the data of their own account ([`Auth::with_account_export`]).
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum Export {
    #[default]
    Off,
    On,
}

/// Every default.
#[derive(Clone, Copy, Default, Debug)]
pub struct NoHooks;

impl<S: Store> Hooks<S> for NoHooks {}

#[derive(Clone, Copy, Default, Debug)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UnixTime {
        self.now_millis().0
    }

    fn now_millis(&self) -> (UnixTime, u16) {
        let since = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        (UnixTime(since.as_secs()), u16::try_from(since.subsec_millis()).unwrap_or(0))
    }
}

/// The operating system's random source.
#[derive(Clone, Copy, Default, Debug)]
pub struct OsDraws;

impl Draws for OsDraws {
    fn fill(&mut self, _: &'static str, out: &mut [u8]) {
        // Without randomness nothing here is safe, and there is nothing to recover.
        if getrandom::fill(out).is_err() {
            std::process::abort();
        }
    }
}

/// Where the parts of the application are.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub struct Paths {
    /// Where [`Auth::router`] is mounted, for example `/auth`.
    pub mount: Box<str>,
    /// The page that asks for consent. It gets `?request=<id>`.
    pub consent: Box<str>,
    /// The page that approves devices. It gets `?user_code=<code>`.
    pub device: Box<str>,
    /// The page that connects an app with a code, for `Provider::device_flow`. It gets `?user_code=<code>`.
    pub app_device: Box<str>,
    /// The page that continues after another provider. It gets `?purpose=<purpose>`, or `?error=<code>`.
    pub external: Box<str>,
    /// The audience of bearer tokens that [`ConnectedApp`] accepts.
    pub audience: Arc<str>,
    /// The login page, for a person who enters a tenant on its own host without a session. It gets `?return=<path>`.
    pub login: Box<str>,
}

pub struct Auth<S, H = NoHooks, C = SystemClock, D = OsDraws, M = (), P = NoPlaces> {
    pub(crate) config: Config,
    pub(crate) keys: Keys,
    pub(crate) store: S,
    pub(crate) hooks: H,
    pub(crate) clock: C,
    pub(crate) draws: D,
    pub(crate) provider: Provider,
    pub(crate) external: Vec<External>,
    pub(crate) external_keys: Vec<external::KeySlot>,
    pub(crate) api_keys: Option<ApiKeys>,
    pub(crate) tenant_keys: Option<ApiKeys>,
    pub(crate) owner_keys: Option<OwnerKeys>,
    pub(crate) key_rates: KeyRates,
    pub(crate) key_calls: rate::Calls,
    pub(crate) paths: Paths,
    pub(crate) limit: Option<u32>,
    pub(crate) proxies: u8,
    pub(crate) ip_header: Option<axum::http::HeaderName>,
    pub(crate) e2ee: bool,
    pub(crate) passwords: Option<Arc<Passwords>>,
    /// The keys of the master keys before the current one, which still decrypt TOTP secrets.
    #[cfg(feature = "totp")]
    pub(crate) previous_keys: Vec<Keys>,
    pub(crate) email: Option<EmailIdentity>,
    pub(crate) deletion: Deletion,
    pub(crate) export: Export,
    pub(crate) addresses: bool,
    pub(crate) web_origins: Vec<Box<str>>,
    pub(crate) secure: bool,
    pub(crate) tenancy: Tenancy,
    pub(crate) placement: P,
    pub(crate) members: PhantomData<fn() -> M>,
}

impl<S, H, C, D, M, P> core::fmt::Debug for Auth<S, H, C, D, M, P> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "Auth({})", self.config.issuer)
    }
}

impl<S: Store> Auth<S> {
    /// `master` is 32 random bytes that the application keeps secret. A new value ends open ceremonies and links, not
    /// sessions. A configuration with TOTP ([`Config::with_totp`]) needs the crate feature `totp`: without it this is
    /// `invalid_request`, so that no account with TOTP signs in without its code.
    pub fn new(config: Config, master: &[u8; 32], store: S) -> Result<Self, Error> {
        if config.totp().is_some() && !cfg!(feature = "totp") {
            return Err(Code::InvalidRequest.into());
        }
        let keys = Keys::new(master, &config.namespace)?;
        #[cfg(feature = "password")]
        let passwords = match config.passwords() {
            Some(settings) => Some(Arc::new(Passwords::new(&keys, &settings)?)),
            None => None,
        };
        #[cfg(not(feature = "password"))]
        let passwords = None;
        let secure = config.origins.iter().any(|o| o.starts_with("https://"));
        let paths = Paths {
            mount: "/auth".into(),
            consent: "/consent".into(),
            device: "/device".into(),
            app_device: "/connect".into(),
            external: "/".into(),
            audience: config.issuer.as_ref().into(),
            login: "/".into(),
        };
        Ok(Self {
            config,
            keys,
            store,
            hooks: NoHooks,
            clock: SystemClock,
            draws: OsDraws,
            provider: Provider::default(),
            external: Vec::new(),
            external_keys: Vec::new(),
            api_keys: None,
            tenant_keys: None,
            owner_keys: None,
            key_rates: KeyRates::default(),
            key_calls: rate::Calls::default(),
            paths,
            limit: Some(120),
            proxies: 0,
            ip_header: None,
            e2ee: false,
            passwords,
            #[cfg(feature = "totp")]
            previous_keys: Vec::new(),
            email: None,
            deletion: Deletion::Off,
            export: Export::Off,
            addresses: true,
            web_origins: Vec::new(),
            secure,
            tenancy: Tenancy::None,
            placement: NoPlaces,
            members: PhantomData,
        })
    }
}

impl<S, H, C, D, M, P> Auth<S, H, C, D, M, P> {
    pub fn with_hooks<H2>(self, hooks: H2) -> Auth<S, H2, C, D, M, P> {
        Auth {
            config: self.config,
            keys: self.keys,
            store: self.store,
            hooks,
            clock: self.clock,
            draws: self.draws,
            provider: self.provider,
            external: self.external,
            external_keys: self.external_keys,
            api_keys: self.api_keys,
            tenant_keys: self.tenant_keys,
            owner_keys: self.owner_keys,
            key_rates: self.key_rates,
            key_calls: self.key_calls,
            paths: self.paths,
            limit: self.limit,
            proxies: self.proxies,
            ip_header: self.ip_header,
            e2ee: self.e2ee,
            passwords: self.passwords,
            #[cfg(feature = "totp")]
            previous_keys: self.previous_keys,
            email: self.email,
            deletion: self.deletion,
            export: self.export,
            addresses: self.addresses,
            web_origins: self.web_origins,
            secure: self.secure,
            tenancy: self.tenancy,
            placement: self.placement,
            members: self.members,
        }
    }

    /// For tests: another clock and another random source.
    pub fn with_sources<C2, D2>(self, clock: C2, draws: D2) -> Auth<S, H, C2, D2, M, P> {
        Auth {
            config: self.config,
            keys: self.keys,
            store: self.store,
            hooks: self.hooks,
            clock,
            draws,
            provider: self.provider,
            external: self.external,
            external_keys: self.external_keys,
            api_keys: self.api_keys,
            tenant_keys: self.tenant_keys,
            owner_keys: self.owner_keys,
            key_rates: self.key_rates,
            key_calls: self.key_calls,
            paths: self.paths,
            limit: self.limit,
            proxies: self.proxies,
            ip_header: self.ip_header,
            e2ee: self.e2ee,
            passwords: self.passwords,
            #[cfg(feature = "totp")]
            previous_keys: self.previous_keys,
            email: self.email,
            deletion: self.deletion,
            export: self.export,
            addresses: self.addresses,
            web_origins: self.web_origins,
            secure: self.secure,
            tenancy: self.tenancy,
            placement: self.placement,
            members: self.members,
        }
    }

    /// Your own columns of the memberships table. [`Member`] gives them to a handler, read with each request.
    pub fn with_members<M2: Columns + Clone>(self) -> Auth<S, H, C, D, M2, P> {
        Auth {
            config: self.config,
            keys: self.keys,
            store: self.store,
            hooks: self.hooks,
            clock: self.clock,
            draws: self.draws,
            provider: self.provider,
            external: self.external,
            external_keys: self.external_keys,
            api_keys: self.api_keys,
            tenant_keys: self.tenant_keys,
            owner_keys: self.owner_keys,
            key_rates: self.key_rates,
            key_calls: self.key_calls,
            paths: self.paths,
            limit: self.limit,
            proxies: self.proxies,
            ip_header: self.ip_header,
            e2ee: self.e2ee,
            passwords: self.passwords,
            #[cfg(feature = "totp")]
            previous_keys: self.previous_keys,
            email: self.email,
            deletion: self.deletion,
            export: self.export,
            addresses: self.addresses,
            web_origins: self.web_origins,
            secure: self.secure,
            tenancy: self.tenancy,
            placement: self.placement,
            members: PhantomData,
        }
    }

    /// A separate directory: the data of each tenant or user is at a place that `placement` chooses. The auth
    /// database is then the directory database. [`At`] gives the place to a handler.
    pub fn with_places<P2: Placement>(self, placement: P2) -> Auth<S, H, C, D, M, P2> {
        Auth {
            config: self.config,
            keys: self.keys,
            store: self.store,
            hooks: self.hooks,
            clock: self.clock,
            draws: self.draws,
            provider: self.provider,
            external: self.external,
            external_keys: self.external_keys,
            api_keys: self.api_keys,
            tenant_keys: self.tenant_keys,
            owner_keys: self.owner_keys,
            key_rates: self.key_rates,
            key_calls: self.key_calls,
            paths: self.paths,
            limit: self.limit,
            proxies: self.proxies,
            ip_header: self.ip_header,
            e2ee: self.e2ee,
            passwords: self.passwords,
            #[cfg(feature = "totp")]
            previous_keys: self.previous_keys,
            email: self.email,
            deletion: self.deletion,
            export: self.export,
            addresses: self.addresses,
            web_origins: self.web_origins,
            secure: self.secure,
            tenancy: self.tenancy,
            placement,
            members: self.members,
        }
    }

    /// How a request names its tenant. The default is no tenants.
    #[must_use]
    pub fn with_tenancy(mut self, tenancy: Tenancy) -> Self {
        self.tenancy = tenancy;
        self
    }

    /// The login page, for a person who enters a tenant on its own host without a session.
    #[must_use]
    pub fn with_login_page(mut self, path: &str) -> Self {
        self.paths.login = path.into();
        self
    }

    /// Turns on connected apps.
    #[must_use]
    pub fn with_provider(mut self, provider: Provider) -> Self {
        if let Some(first) = provider.audiences.first() {
            self.paths.audience = first.as_str().into();
        }
        self.provider = provider;
        self
    }

    /// Turns on API keys. They are off by default, and not recommended: whoever has one can use it.
    #[must_use]
    pub fn with_api_keys(mut self, keys: ApiKeys) -> Self {
        self.api_keys = Some(keys);
        self
    }

    /// Turns on API keys of a tenant (spec 13), which act as the tenant and as no person: [`TenantKey`] is their extractor.
    /// They are off by default, and not recommended: whoever has one can use it. They need the table features `tenants` and
    /// `tenant_keys`, and [`Hooks::may_manage_keys`] says who may make them. Call it after [`Auth::with_api_keys`]: the same
    /// prefix as the keys of people is `invalid_request`. In the other order nothing checks it, and keys of tenants with that
    /// prefix do not work.
    pub fn with_tenant_keys(mut self, keys: ApiKeys) -> Result<Self, Error> {
        let owners = self.owner_keys.as_ref().is_some_and(|own| own.same_prefix(&keys));
        if owners || self.api_keys.as_ref().is_some_and(|own| own.same_prefix(&keys)) {
            return Err(Code::InvalidRequest.into());
        }
        self.tenant_keys = Some(keys);
        Ok(self)
    }

    /// Turns on API keys of owners that only the application knows, such as its accounts (spec 13): [`OwnerKey`] is their
    /// extractor. They are off by default, and not recommended: whoever has one can use it. They need the table feature
    /// `owner_keys`, and [`Hooks::may_manage_owner_keys`] says who may make them. Call it after [`Auth::with_api_keys`]: a
    /// prefix that another kind has is `invalid_request`.
    pub fn with_owner_keys(mut self, keys: OwnerKeys) -> Result<Self, Error> {
        if self.api_keys.iter().chain(&self.tenant_keys).any(|other| keys.same_prefix(other)) {
            return Err(Code::InvalidRequest.into());
        }
        self.owner_keys = Some(keys);
        Ok(self)
    }

    /// The most calls in a minute for each API key, for each kind of key: [`KeyRates::default`] is 120. One more is
    /// `rate_limited` (`429`) with `Retry-After`. Each server process counts in its own memory, so `n` processes allow up to `n`
    /// times the number. [`Hooks::key_rate`] changes it for one key.
    #[must_use]
    pub const fn with_key_rates(mut self, rates: KeyRates) -> Self {
        self.key_rates = rates;
        self
    }

    #[must_use]
    pub fn with_pages(mut self, consent: &str, device: &str) -> Self {
        self.paths.consent = consent.into();
        self.paths.device = device.into();
        self
    }

    /// The page that connects an app with a code, for `Provider::device_flow`: `/connect` by default. It is another page than
    /// the one that approves the application's own devices.
    #[must_use]
    pub fn with_app_device_page(mut self, page: &str) -> Self {
        self.paths.app_device = page.into();
        self
    }

    /// Other providers that prove a claim. `page` continues after them. `Config::with_provider_sign_in` lets one of them sign
    /// people in.
    #[must_use]
    pub fn with_external(mut self, providers: Vec<External>, page: &str) -> Self {
        self.external_keys = providers.iter().map(|_| external::KeySlot::default()).collect();
        self.external = providers;
        self.paths.external = page.into();
        self
    }

    #[must_use]
    pub fn mounted_at(mut self, path: &str) -> Self {
        self.paths.mount = path.into();
        self
    }

    /// Calls of unauthenticated endpoints per minute and address, counted in the store for all server processes. `None`
    /// if a proxy does this.
    #[must_use]
    pub fn with_limit(mut self, per_minute: Option<u32>) -> Self {
        self.limit = per_minute;
        self
    }

    /// End-to-end encryption: signup, passkeys, the recovery key and approved user devices carry the envelopes of the
    /// identity key, and recovery by email or by owners is refused, because it cannot restore the key. Sign-in by email
    /// link and with another provider are off too. See spec 12.
    /// Needs the `e2ee` feature.
    #[cfg(feature = "e2ee")]
    #[must_use]
    pub fn with_e2ee(mut self) -> Self {
        self.e2ee = true;
        self.config.password_sign_in = None;
        self.passwords = None;
        self.config.email_links = None;
        self.config.carry_over = false;
        self.config.provider_sign_in.clear();
        self
    }

    /// The master keys that were current before `master`: a password hash with the pepper of one still verifies, and the
    /// next good sign-in rehashes it with the current pepper. With the feature `totp`, a TOTP secret under the key of one
    /// still decrypts, and its next accepted code encrypts it again under the current key. Needs the `password` feature.
    #[cfg(feature = "password")]
    pub fn with_previous_masters(mut self, masters: &[[u8; 32]]) -> Result<Self, Error> {
        for master in masters {
            let keys = Keys::new(master, &self.config.namespace)?;
            self.passwords = self.passwords.map(|p| Arc::new(Arc::unwrap_or_clone(p).with_previous(&keys)));
            #[cfg(feature = "totp")]
            self.previous_keys.push(keys);
        }
        Ok(self)
    }

    /// The imported password hashes that the table still has: one sample PHC string for each distinct set of parameters
    /// (spec 22). Every sign-in with a password then runs one Argon2 more for each, so that the time does not show which
    /// accounts are imported. Remove them when `auth_chad_password::import::imported_remaining` is 0. A sample that is no
    /// Argon2 PHC string is `invalid_request`. Needs the `password` feature.
    #[cfg(feature = "password")]
    pub fn with_password_imports(mut self, samples: &[&str]) -> Result<Self, Error> {
        if let Some(p) = self.passwords.take() {
            self.passwords = Some(Arc::new(Arc::unwrap_or_clone(p).with_imports(samples)?));
        }
        Ok(self)
    }

    /// Older costs of the password profile that the table still has, after a raise of `memory_kib` or `passes` (spec 22):
    /// one call for each set. Every sign-in with a password then runs one Argon2id more for each, so that the time does not
    /// show which accounts did not sign in since. Declare every older set until
    /// `auth_chad_password::import::older_costs_remaining` is 0. Needs the `password` feature.
    #[cfg(feature = "password")]
    pub fn with_previous_password_costs(mut self, memory_kib: u32, passes: u32) -> Result<Self, Error> {
        if let Some(p) = self.passwords.take() {
            self.passwords = Some(Arc::new(Arc::unwrap_or_clone(p).with_previous_costs(memory_kib, passes)?));
        }
        Ok(self)
    }

    /// How many password hashes run at once, at least 1. The default is the processors of the machine, at most 8. Each
    /// takes the memory of the profile, 19 MiB by default, and more with imports and older costs. Needs the `password`
    /// feature.
    #[cfg(feature = "password")]
    #[must_use]
    pub fn with_password_hashes(mut self, at_once: usize) -> Self {
        self.passwords = self.passwords.map(|p| Arc::new(Arc::unwrap_or_clone(p).with_slots(at_once)));
        self
    }

    /// Email identity: the identifier of an account is an email address. A person changes it with a mailed code
    /// (`me/identifier/start`, then `me/identifier`). The mails are queued as `Mail::Code` and `Mail::Known`. An invite for an
    /// address, and the account that it makes, have the lookup key of the address ([`Config::identifier`]).
    #[must_use]
    pub fn with_email_identity(mut self) -> Self {
        self.email = Some(EmailIdentity::default());
        self.config.email_identity = true;
        self
    }

    /// Open signup with a mailed code, with email identity: `signup/code/start` mails a code, and `signup/code` answers
    /// the token of a short invite for the proved address, for the usual signup with a passkey. Refused when the
    /// settings are not [`OpenSignup::valid`](auth_chad_email::OpenSignup::valid).
    pub fn with_open_signup(mut self, settings: auth_chad_email::OpenSignup) -> Result<Self, Error> {
        if !settings.valid() {
            return Err(Error(auth_chad_core::Code::InvalidRequest));
        }
        self.email = Some(EmailIdentity { signup: Some(settings) });
        self.config.email_identity = true;
        Ok(self)
    }

    /// A person can delete their own account (`me/delete`) after a passkey use in the last 15 minutes, with the
    /// identifier typed. Implement [`Hooks::commit_delete`] to delete your own rows of the account in the same commit,
    /// or to refuse. Off by default.
    #[must_use]
    pub const fn with_account_deletion(mut self) -> Self {
        self.deletion = Deletion::On;
        self
    }

    /// A person in person, with a first-party client, can download what the library knows about their account
    /// (`me/export`), with your part from [`Hooks::export_data`]. Off by default.
    #[must_use]
    pub const fn with_account_export(mut self) -> Self {
        self.export = Export::On;
        self
    }

    /// Keeps client addresses out of every stored row: audit events, device requests and the last address of an API
    /// key. Rate limits still count by address.
    #[must_use]
    pub const fn without_addresses(mut self) -> Self {
        self.addresses = false;
        self
    }

    /// Pages on these other origins may call the account API, for example a web app on its own host. They get CORS
    /// headers without credentials, so a browser sends no cookie with them. List each origin in `Config` origins too:
    /// passkeys work only there. Pages there then log in with a key-bound token.
    #[must_use]
    pub fn with_web_origins(mut self, origins: &[&str]) -> Self {
        self.web_origins = origins.iter().map(|o| (*o).into()).collect();
        self
    }

    /// The number of proxies in front of the server that add the client address to `X-Forwarded-For`. The address is
    /// the entry that the outer proxy added. With 0, the default, it is the address of the connection. The server must
    /// be reachable only through these proxies.
    #[must_use]
    pub const fn with_proxies(mut self, hops: u8) -> Self {
        self.proxies = hops;
        self
    }

    /// A header that a proxy sets to the client address, for example `x-real-ip`, instead of `X-Forwarded-For`. The
    /// header must have exactly one value, and the server must be reachable only through that proxy. An unauthenticated
    /// request without it is refused with `client_ip_missing`, so that clients never share the limit of one key.
    pub fn with_client_ip_header(mut self, name: &str) -> Result<Self, Error> {
        let name = axum::http::HeaderName::try_from(name).map_err(|_| Error(auth_chad_core::Code::InvalidRequest))?;
        self.ip_header = Some(name);
        Ok(self)
    }

    pub const fn store(&self) -> &S {
        &self.store
    }

    pub const fn config(&self) -> &Config {
        &self.config
    }

    pub const fn provider(&self) -> &Provider {
        &self.provider
    }
}

/// The database does not have the tables of this feature, or has them at an older level. Migrate with it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TablesMissing(pub &'static str);

impl core::fmt::Display for TablesMissing {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "the tables of {} are missing or older: migrate with this feature", self.0)
    }
}

impl std::error::Error for TablesMissing {}

/// The features whose tables a configuration needs.
pub fn features<A: Service>(auth: &A) -> Vec<Feature> {
    let keys = auth.auth().tenant_keys.is_some();
    let tenants = (keys || *auth.auth().tenancy != Tenancy::None).then_some(Feature::Tenants);
    let places = A::Placement::BY.map(|_| Feature::Places);
    let passwords = auth.auth().config.passwords().map(|_| Feature::Passwords);
    let totp = auth.auth().config.totp().map(|_| Feature::Totp);
    let keys = keys.then_some(Feature::TenantKeys);
    let owners = auth.auth().owner_keys.map(|_| Feature::OwnerKeys);
    tenants.into_iter().chain(places).chain(passwords).chain(totp).chain(keys).chain(owners).collect()
}

/// Fails when the database does not have the tables of a feature that the configuration uses. Call it at start.
pub async fn check_tables<A: Service>(auth: &A) -> Result<(), TablesMissing> {
    match auth_chad_core::store::outdated(auth.auth().store, &features(auth)).await {
        Ok(None) => Ok(()),
        Ok(Some(feature)) => Err(TablesMissing(feature.name())),
        Err(_) => Err(TablesMissing("core")),
    }
}

/// The bounds of a running [`Auth`].
pub trait Service: Send + Sync + 'static {
    type Store: Store + 'static;
    type Hooks: Hooks<Self::Store>;
    type Draws: Draws + Clone + Send + Sync + 'static;
    type Member: Columns + Clone;
    type Placement: Placement;

    fn auth(&self) -> Parts<'_, Self>;
}

/// The parts of an [`Auth`], for handlers.
pub struct Parts<'a, T: Service + ?Sized> {
    pub config: &'a Config,
    pub keys: &'a Keys,
    pub store: &'a T::Store,
    pub hooks: &'a T::Hooks,
    pub provider: &'a Provider,
    pub external: &'a [External],
    pub api_keys: Option<&'a ApiKeys>,
    pub tenant_keys: Option<&'a ApiKeys>,
    pub owner_keys: Option<&'a OwnerKeys>,
    pub(crate) key_rates: KeyRates,
    pub(crate) key_calls: &'a rate::Calls,
    pub paths: &'a Paths,
    pub now: UnixTime,
    pub millis: u16,
    pub tenancy: &'a Tenancy,
    pub placement: &'a T::Placement,
    pub(crate) external_keys: &'a [external::KeySlot],
    pub(crate) limit: Option<u32>,
    pub(crate) proxies: u8,
    pub(crate) ip_header: Option<&'a axum::http::HeaderName>,
    pub(crate) e2ee: bool,
    #[cfg_attr(not(feature = "password"), allow(dead_code))]
    pub(crate) passwords: Option<&'a Arc<Passwords>>,
    #[cfg(feature = "totp")]
    pub(crate) previous_keys: &'a [Keys],
    pub(crate) email: Option<&'a EmailIdentity>,
    pub(crate) deletion: Deletion,
    pub(crate) export: Export,
    pub(crate) addresses: bool,
    pub(crate) web_origins: &'a [Box<str>],
    pub(crate) secure: bool,
    draws: &'a T::Draws,
}

impl<T: Service + ?Sized> Parts<'_, T> {
    pub fn ctx<'a>(&'a self, tenant: Tenant, ip: Option<&'a str>) -> Ctx<'a> {
        let ip = ip.filter(|_| self.addresses);
        Ctx { now: self.now, millis: self.millis, tenant, config: self.config, keys: self.keys, ip, device: None }
    }

    pub fn draws(&self) -> T::Draws {
        self.draws.clone()
    }

    /// Asks [`Hooks::captcha`]. A handler calls it before any read that depends on the request's address or identifier.
    pub(crate) async fn captcha(
        &self,
        request: CaptchaFor,
        answer: Option<&str>,
        ip: Option<&str>,
        headers: &axum::http::HeaderMap,
    ) -> Result<(), Refused> {
        let check = Captcha { request, answer, ip, headers };
        if self.hooks.captcha(check).await { Ok(()) } else { Err(Refused(Code::Captcha)) }
    }
}

impl<S, H, C, D, M, P> Service for Auth<S, H, C, D, M, P>
where
    S: Store + 'static,
    H: Hooks<S>,
    C: Clock + Send + Sync + 'static,
    D: Draws + Clone + Send + Sync + 'static,
    M: Columns + Clone,
    P: Placement,
{
    type Store = S;
    type Hooks = H;
    type Draws = D;
    type Member = M;
    type Placement = P;

    fn auth(&self) -> Parts<'_, Self> {
        let (now, millis) = self.clock.now_millis();
        Parts {
            config: &self.config,
            keys: &self.keys,
            store: &self.store,
            hooks: &self.hooks,
            provider: &self.provider,
            external: &self.external,
            external_keys: &self.external_keys,
            api_keys: self.api_keys.as_ref(),
            tenant_keys: self.tenant_keys.as_ref(),
            owner_keys: self.owner_keys.as_ref(),
            key_rates: self.key_rates,
            key_calls: &self.key_calls,
            paths: &self.paths,
            now,
            millis,
            tenancy: &self.tenancy,
            placement: &self.placement,
            limit: self.limit,
            proxies: self.proxies,
            ip_header: self.ip_header.as_ref(),
            e2ee: self.e2ee,
            passwords: self.passwords.as_ref(),
            #[cfg(feature = "totp")]
            previous_keys: &self.previous_keys,
            email: self.email.as_ref(),
            deletion: self.deletion,
            export: self.export,
            addresses: self.addresses,
            web_origins: &self.web_origins,
            secure: self.secure,
            draws: &self.draws,
        }
    }
}

struct Sender<'a, A: Service>(&'a A);

impl<A: Service> Mailer for Sender<'_, A> {
    async fn send(&self, mail: Mail<'_>) -> bool {
        match mail {
            Mail::App { kind: auth_chad_oidc::EXTERNAL_REVOKE, to, data } => external::revoke(self.0, to, data).await,
            mail => self.0.auth().hooks.send(mail).await,
        }
    }
}

/// Most mails in one call of [`deliver`], and most revocations in one call of [`work`]. The next call continues.
const MAILS: Pass = Pass { limit: 200, secs: u64::MAX, skip_failed: false };
/// A provider that does not answer takes some seconds for each token, so after a failure its other tokens wait for the
/// next call. With the 10 seconds of the last hook, the pass takes about 30 seconds at most.
const REVOCATIONS: Pass = Pass { limit: 20, secs: 20, skip_failed: true };

/// Sends the mails that wait. [`work`] calls it, and revokes the tokens of other providers after it.
pub async fn deliver<A: Service>(auth: &A) -> Result<u32, Error> {
    let mails = |kind: &str| kind != auth_chad_oidc::EXTERNAL_REVOKE;
    deliver_pass(auth.auth().store, &Sender(auth), &Now(auth), mails, MAILS).await
}

async fn revoke<A: Service>(auth: &A) -> Result<u32, Error> {
    let tokens = |kind: &str| kind == auth_chad_oidc::EXTERNAL_REVOKE;
    deliver_pass(auth.auth().store, &Sender(auth), &Now(auth), tokens, REVOCATIONS).await
}

/// How often a handler decides again when [`committed`] gives `None`. Each time, another commit succeeded.
pub(crate) const DECISIONS: usize = 32;

/// Commits a decision. `None` after a conflict: decide again, from what is in the store then.
pub(crate) async fn committed<T>(store: &impl Store, made: Decision<T>) -> Result<Option<T>, Error> {
    match store.commit(made.writes).await {
        Ok(()) => Ok(Some(made.out)),
        Err(CommitError::Backend) => Err(Code::Backend.into()),
        Err(CommitError::Duplicate(_) | CommitError::Stale(_)) => Ok(None),
    }
}

/// The clock of a running [`Auth`], read again for each use.
struct Now<'a, A: Service>(&'a A);

impl<A: Service> Clock for Now<'_, A> {
    fn now(&self) -> UnixTime {
        self.0.auth().now
    }
}

/// Most prune batches in one call of [`work`]. The next call continues.
const PRUNE_BATCHES: usize = 100;

/// What one call of [`work`] did.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub struct Worked {
    pub pruned: u64,
    pub mailed: u32,
    pub places: Done,
}

/// The background work of auth: removes expired rows, sends mails that wait, runs the work of places, and revokes the
/// tokens of other providers that wait. Call it every few seconds from a worker, or from a task in the web process. Any
/// number of processes can call it at once.
pub async fn work<A: Service>(auth: &A) -> Result<Worked, Error> {
    let p = auth.auth();
    let mut pruned = 0;
    for _ in 0..PRUNE_BATCHES {
        let batch = p.store.prune(p.now).await?;
        pruned += batch;
        if batch == 0 {
            break;
        }
    }
    let mailed = deliver(auth).await?;
    let places = run_places(auth).await;
    revoke(auth).await?;
    let places = places?;
    Ok(Worked { pruned, mailed, places })
}

/// The API below [`Paths::mount`], for a single tenant.
pub fn router<A: Service, T: Clone + Send + Sync + 'static>(auth: Arc<A>) -> axum::Router<T> {
    routes::router(auth)
}

/// The `OAuth` endpoints and metadata, at fixed paths: merge it at the root.
pub fn oauth_router<A: Service, T: Clone + Send + Sync + 'static>(auth: Arc<A>) -> axum::Router<T> {
    oauth::router(auth)
}

impl<S, H, C, D, M, P> Auth<S, H, C, D, M, P>
where
    Self: Service,
{
    /// The features whose tables this configuration needs.
    pub fn features(&self) -> Vec<Feature> {
        features(self)
    }

    /// See [`check_tables`].
    pub async fn check_tables(&self) -> Result<(), TablesMissing> {
        check_tables(self).await
    }

    /// The API below [`Paths::mount`], for a single tenant.
    pub fn router<T: Clone + Send + Sync + 'static>(self: &Arc<Self>) -> axum::Router<T> {
        routes::router(Arc::clone(self))
    }

    /// The OAuth endpoints and metadata, at fixed paths: merge it at the root.
    pub fn oauth_router<T: Clone + Send + Sync + 'static>(self: &Arc<Self>) -> axum::Router<T> {
        oauth::router(Arc::clone(self))
    }

    /// Adds [`authenticate`] to `router`. Its handlers can use the extractors. A request to a path without a route uses up
    /// no proof: only an extractor that takes it, such as [`Confirmed`], commits its single-use mark.
    pub fn layer<T: Clone + Send + Sync + 'static>(self: &Arc<Self>, router: axum::Router<T>) -> axum::Router<T> {
        router.layer(axum::middleware::from_fn_with_state(Arc::clone(self), authenticate::<Self>))
    }
}
