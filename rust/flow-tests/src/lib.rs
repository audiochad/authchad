//! A realm in memory, with people that have passkeys.
#![allow(clippy::unwrap_used, clippy::missing_panics_doc)]

use auth_chad_core::{Authenticated, Code, Ctx, Decision, Error, Fresh, Store, Tenant, UserId, store::settle};
use auth_chad_dpop::{Proof, Target};
use auth_chad_keys::SigningKey;
use auth_chad_passkey::{self as passkey, Assertion, CreationOptions, Names, NewCredential};
use auth_chad_recovery::Verifier;
use auth_chad_session::{self as session, Bind, Opened};
use auth_chad_signup::{self as signup, Permission};
pub use auth_chad_testing::{ISSUER, SoftAuthenticator, World, block_on};

/// The verifier of a recovery key, which the default policy needs at signup: an Ed25519 public key, in the form of a
/// client from before the composite.
pub const RECOVERY: Option<Verifier> = Some(Verifier {
    ed25519: [
        0x3d, 0x40, 0x17, 0xc3, 0xe8, 0x43, 0x89, 0x5a, 0x92, 0xb7, 0x0a, 0xa7, 0x4d, 0x1b, 0x7e, 0xbc, 0x9c, 0x98,
        0x2c, 0xcf, 0x2e, 0xc4, 0x96, 0x8c, 0xc0, 0xcd, 0x55, 0xf1, 0x2a, 0xf4, 0x66, 0x0c,
    ],
    mldsa: None,
});

pub const NAMES: Names<'static> = Names { user_name: "jane", display_name: "Jane Doe" };

pub fn code<T>(result: Result<T, Error>) -> Option<Code> {
    result.err().map(Error::code)
}

pub async fn done<T>(w: &World, decision: Decision<T>) -> T {
    settle(&w.store, decision).await.unwrap()
}

pub async fn attempt<T>(w: &World, decision: Result<Decision<T>, Error>) -> Result<T, Error> {
    settle(&w.store, decision?).await
}

pub fn new_credential(soft: &SoftAuthenticator, options: &CreationOptions) -> NewCredential {
    let made = soft.create(&options.challenge);
    NewCredential {
        id: soft.credential_id.clone(),
        client_data_json: made.client_data_json,
        attestation_object: made.attestation_object,
    }
}

pub fn assertion(soft: &SoftAuthenticator, user: UserId, challenge: &[u8; 32], count: u32) -> Assertion {
    let got = soft.get(challenge, count);
    Assertion {
        id: soft.credential_id.clone(),
        user_handle: user.0.to_vec(),
        client_data_json: got.client_data_json,
        authenticator_data: got.authenticator_data,
        signature: got.signature,
    }
}

#[derive(Debug)]
pub struct Person {
    pub id: UserId,
    pub soft: SoftAuthenticator,
    pub key: SigningKey,
    pub opened: Opened,
}

/// A checked `DPoP` proof.
pub fn proof(w: &World, key: &SigningKey, token: Option<&str>) -> Proof {
    let nonce = auth_chad_dpop::nonce(&w.keys, w.ctx().now).unwrap();
    let target = Target { method: "POST", path: "/x", token };
    let text = auth_chad_dpop::prove(key, w.ctx().now, &mut w.draws(), ISSUER, target, Some(&nonce)).unwrap();
    block_on(auth_chad_dpop::verify(&w.ctx(), &text, target).unwrap().first_use(&w.store)).unwrap()
}

impl Person {
    /// Signs up with an invite and opens a key-bound session.
    pub async fn join(w: &World, seed: u8, name: &str) -> Self {
        Self::join_in(w, &w.ctx(), seed, name).await
    }

    pub async fn join_in(w: &World, ctx: &Ctx<'_>, seed: u8, name: &str) -> Self {
        let invite = done(w, signup::create_invite(ctx, &mut w.draws(), None, None, "")).await;
        Self::join_at(w, ctx, seed, Permission::Invite(&invite.token), Some(name)).await
    }

    /// Signs up with this permission and opens a key-bound session.
    pub async fn join_with(w: &World, seed: u8, permission: Permission<'_>, name: Option<&str>) -> Self {
        Self::join_at(w, &w.ctx(), seed, permission, name).await
    }

    async fn join_at(w: &World, ctx: &Ctx<'_>, seed: u8, permission: Permission<'_>, name: Option<&str>) -> Self {
        let mut draws = w.draws();
        let options = signup::start(ctx, &w.store, &mut draws, permission, name, NAMES).await.unwrap();
        let soft = World::passkey(seed);
        let credential = new_credential(&soft, &options);
        let recovery = RECOVERY.filter(|_| ctx.config.policy.recovery_key_required);
        let created =
            signup::finish(ctx, &w.store, &mut draws, &options.ceremony, &credential, recovery.as_ref()).await.unwrap();
        let key = SigningKey::ed25519(&[seed; 32]);
        let bind = Bind::Key { jkt: key.public().thumbprint(), native: false };
        let opened = session::open(ctx, &w.store, &mut draws, &created.out.proved, bind).await.unwrap();
        let id = created.out.user.id;
        let opened = done(w, opened.and(created.writes)).await;
        Self { id, soft, key, opened }
    }

    pub async fn login(&self, w: &World, soft: &SoftAuthenticator, bind: Bind, count: u32) -> Result<Opened, Error> {
        self.login_in(w, Tenant::ROOT, soft, bind, count).await
    }

    pub async fn login_in(
        &self,
        w: &World,
        tenant: Tenant,
        soft: &SoftAuthenticator,
        bind: Bind,
        count: u32,
    ) -> Result<Opened, Error> {
        let (ctx, mut draws) = (w.ctx_in(tenant), w.draws());
        let options = passkey::login_start(&ctx, &mut draws).unwrap();
        let answer = assertion(soft, self.id, &options.challenge, count);
        let proved = passkey::login_finish(&ctx, &w.store, &mut draws, &options.ceremony, &answer).await?;
        let opened = session::open(&ctx, &w.store, &mut draws, &proved.out, bind).await?;
        settle(&w.store, opened.and(proved.writes)).await
    }

    pub async fn who(&self, w: &World) -> Result<Authenticated, Error> {
        self.who_with(w, &self.opened.token).await
    }

    pub async fn who_with(&self, w: &World, token: &str) -> Result<Authenticated, Error> {
        let proof = proof(w, &self.key, Some(token));
        session::authenticate_key(&w.ctx(), &w.store, token, &proof).await
    }

    /// Signs in again, also when the first session ended.
    pub async fn anew(&self, w: &World) -> Fresh<900> {
        let bind = Bind::Key { jkt: self.key.public().thumbprint(), native: false };
        let opened = self.login(w, &self.soft, bind, 0).await.unwrap();
        self.who_with(w, &opened.token).await.unwrap().fresh::<900>(w.ctx().now).unwrap()
    }

    pub async fn fresh(&self, w: &World) -> Fresh<900> {
        self.who(w).await.unwrap().fresh::<900>(w.ctx().now).unwrap()
    }
}

/// Every action in the audit log of a user, oldest first.
pub async fn actions(store: &impl Store, user: UserId) -> Vec<String> {
    use auth_chad_core::row::Field;
    let events = store.find_by::<auth_chad_core::rows::Event>("user", user.store()).await.unwrap();
    events.into_iter().map(|e| e.row.action).collect()
}
