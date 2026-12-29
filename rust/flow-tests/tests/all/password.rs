#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use std::sync::Mutex;

use auth_chad_core::row::{Field, Table};
use auth_chad_core::rows::{Password as Row, Session, User};
use auth_chad_core::store::{Between, Query, RawRow, StoreError};
use auth_chad_core::{
    ActionProof, Approval, Authenticated, Code, Keys, Method, PasswordSignIn, Reader, Store as _, UserId, Write,
    store::settle,
};
use auth_chad_flow_tests::{NAMES, Person, RECOVERY, World, block_on, code, done, new_credential};
use auth_chad_keys::SigningKey;
use auth_chad_password::device::DeviceToken;
use auth_chad_password::import::{import, imported_remaining, older_costs_remaining};
use auth_chad_password::legacy;
use auth_chad_password::manage::{self, REMOVE_ACTION, SET_ACTION};
use auth_chad_password::{Argon2id, Hasher as _, IMPORTED, NewHash, PROFILE, Password, Salt, proof, sign_in};
use auth_chad_session::{self as session, Bind, Opened};
use auth_chad_signup::{self as signup, FIRST_PASSKEY, Permission, first_passkey_finish, first_passkey_start};
use auth_chad_testing::MemStore;

pub(crate) const RIGHT: &str = "correct horse battery staple";
pub(crate) const WRONG: &str = "correct horse battery stapler";
const NEW: &str = "a new and longer passphrase";
pub(crate) const CLIENT: Option<&str> = Some("192.0.2.1");

/// The parameters of argon2-cffi, with a zero salt and output: the sample of the import set.
pub(crate) const CFFI: &str =
    "$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// A made-up hash with the parameters of argon2-cffi: the password `correct horse battery staple`, the salt
/// `madeupsaltbytes!`. The reference `argon2` program gives the same.
pub(crate) const CFFI_RIGHT: &str =
    "$argon2id$v=19$m=65536,t=3,p=4$bWFkZXVwc2FsdGJ5dGVzIQ$3qrXad/UWJp+brLV3tQZkXVDud/NUm5Yz2TuuGqAJAg";

/// New accounts may sign up with a password: an invite gives the permission.
pub(crate) fn settings() -> PasswordSignIn {
    PasswordSignIn { new_accounts: true, ..PasswordSignIn::default() }
}

pub(crate) fn world(settings: PasswordSignIn) -> World {
    let mut w = World::default();
    w.config = w.config.clone().with_password_sign_in(settings);
    w
}

fn on() -> World {
    world(settings())
}

pub(crate) fn hasher(w: &World) -> Argon2id {
    Argon2id::new(&w.keys, &w.config.passwords().unwrap(), &mut w.draws()).unwrap()
}

pub(crate) fn password(text: &str) -> Password {
    Password::new(text).unwrap()
}

pub(crate) fn hashed(h: &Argon2id, text: &str) -> NewHash {
    h.hash(&password(text), &Salt::new([5; 16])).unwrap()
}

/// A session and the key that it is bound to.
pub(crate) struct Signed {
    pub(crate) user: UserId,
    pub(crate) opened: Opened,
    pub(crate) key: SigningKey,
}

impl Signed {
    pub(crate) async fn who(&self, w: &World) -> Result<Authenticated, auth_chad_core::Error> {
        let proof = auth_chad_flow_tests::proof(w, &self.key, Some(&self.opened.token));
        session::authenticate_key(&w.ctx(), &w.store, &self.opened.token, &proof).await
    }
}

pub(crate) fn bind(seed: u8) -> (SigningKey, Bind) {
    let key = SigningKey::ed25519(&[seed; 32]);
    let bind = Bind::Key { jkt: key.public().thumbprint(), native: false };
    (key, bind)
}

/// A new account with a password, without a passkey, and its session.
pub(crate) async fn join(w: &World, h: &Argon2id, name: &str) -> Signed {
    let (ctx, mut draws) = (w.ctx(), w.draws());
    let invite = done(w, signup::create_invite(&ctx, &mut draws, None, None, "")).await;
    let new = hashed(h, RIGHT);
    let permission = Permission::Invite(&invite.token);
    let made = manage::signup(&ctx, &w.store, &mut draws, permission, Some(name), "Jane Doe", &new).await.unwrap();
    let (key, bind) = bind(40);
    let opened = session::open(&ctx, &w.store, &mut draws, &made.out.proved, bind).await.unwrap();
    Signed { user: made.out.user.id, opened: done(w, opened.and(made.writes)).await, key }
}

/// Signs in, as the adapter does: the counts commit before the hash.
pub(crate) async fn sign_in(
    w: &World,
    h: &Argon2id,
    identifier: &str,
    typed: &str,
    seed: u8,
) -> Result<(Signed, bool), Code> {
    let (signed, rehashed, _) = from_device(w, h, identifier, typed, seed, None).await?;
    Ok((signed, rehashed))
}

/// [`sign_in`] with the device token of an earlier sign-in, and the new one of the answer.
async fn from_device(
    w: &World,
    h: &Argon2id,
    identifier: &str,
    typed: &str,
    seed: u8,
    device: Option<&str>,
) -> Result<(Signed, bool, DeviceToken), Code> {
    let mut draws = w.draws();
    let made = sign_in::start(&w.ctx(), &w.store, &mut draws, CLIENT, identifier, device)
        .await
        .map_err(auth_chad_core::Error::code)?;
    let pending = done(w, made).await;
    let verified = h.verify(pending.check(), &password(typed), pending.salt());
    let made = sign_in::finish(&w.ctx(), &mut draws, pending, verified).map_err(auth_chad_core::Error::code)?;
    let out = signed_in(made.out);
    let (key, bind) = bind(seed);
    let opened = session::open(&w.ctx(), &w.store, &mut draws, &out.proved, bind).await.unwrap();
    let opened = settle(&w.store, opened.and(made.writes)).await.unwrap();
    Ok((Signed { user: out.user.id, opened, key }, out.rehashed, out.device))
}

/// The session of a right password, for an account without TOTP.
pub(crate) fn signed_in(outcome: sign_in::Outcome) -> sign_in::SignedIn {
    match outcome {
        sign_in::Outcome::SignedIn(out) => out,
        sign_in::Outcome::CodeNeeded(_) => unreachable!("an account without TOTP"),
    }
}

/// A password proof of `action`, as `confirm/password` and the header `password-proof` give it.
pub(crate) async fn confirmed(
    w: &World,
    h: &Argon2id,
    who: &Authenticated,
    action: &str,
    typed: &str,
) -> Result<String, Code> {
    let mut draws = w.draws();
    let made =
        proof::start(&w.ctx(), &w.store, &mut draws, CLIENT, who, action).await.map_err(auth_chad_core::Error::code)?;
    let pending = done(w, made).await;
    let verified = h.verify(pending.check(), &password(typed), pending.salt());
    let made = proof::finish(&w.ctx(), &mut draws, pending, &verified).map_err(auth_chad_core::Error::code)?;
    Ok(done(w, made).await)
}

async fn row(w: &World, user: UserId) -> Option<Row> {
    w.store.get::<Row>(&[user.store()]).await.unwrap().map(|r| r.row)
}

/// A reader that writes down which tables and columns a flow reads, without the values.
pub(crate) struct Recording<'a> {
    pub(crate) inner: &'a MemStore,
    pub(crate) reads: Mutex<Vec<String>>,
}

impl Reader for Recording<'_> {
    async fn get_raw(
        &self,
        table: &'static Table,
        key: &[auth_chad_core::Value],
    ) -> Result<Option<RawRow>, StoreError> {
        self.reads.lock().unwrap().push(format!("get {}", table.name));
        self.inner.get_raw(table, key).await
    }

    async fn find_raw(&self, query: &Query) -> Result<Vec<RawRow>, StoreError> {
        self.reads.lock().unwrap().push(format!("find {}.{}", query.table.name, query.column));
        self.inner.find_raw(query).await
    }

    async fn between_raw(&self, range: &Between) -> Result<Vec<RawRow>, StoreError> {
        self.reads.lock().unwrap().push(format!("between {}.{}", range.table.name, range.column));
        self.inner.between_raw(range).await
    }
}

fn shape(writes: &[Write]) -> Vec<String> {
    let name = |w: &Write| match w {
        Write::Insert { table, .. } => format!("insert {}", table.name),
        Write::Replace { table, .. } => format!("replace {}", table.name),
        Write::Delete { table, .. } => format!("delete {}", table.name),
        Write::Require { table, .. } => format!("require {}", table.name),
        Write::DeleteWhere { table, .. } => format!("delete_where {}", table.name),
    };
    writes.iter().map(name).collect()
}

/// An account with a passkey and a password, added while "with passkey" was on. It is off again then.
pub(crate) async fn with_passkey_password(w: &mut World, h: &Argon2id) -> Person {
    w.config = w.config.clone().with_password_sign_in(PasswordSignIn { with_passkey: true, ..settings() });
    let person = Person::join(w, 1, "jane").await;
    let fresh = person.fresh(w).await;
    let new = hashed(h, RIGHT);
    let (ctx, mut draws) = (w.ctx(), w.draws());
    let made = manage::set(&ctx, &w.store, &mut draws, Approval::Passkey(fresh), &new, None).await.unwrap();
    done(w, made).await;
    w.config = w.config.clone().with_password_sign_in(settings());
    person
}

#[derive(Clone, Copy, Debug)]
enum Case {
    Unknown,
    NoPassword,
    Disabled,
    PasskeyToo,
    Imported,
    Wrong,
    WrongWithTotp,
}

/// One sign-in of `case` in a world of its own, with a declared import: what it read, what it wrote before the hash,
/// the Argon2 runs of its verify, whether the hasher got a dummy, and the answer.
fn trace(case: Case) -> (Vec<String>, Vec<String>, usize, bool, Option<Code>) {
    block_on(async {
        let with_passkey = matches!(case, Case::NoPassword);
        let mut w = world(PasswordSignIn { with_passkey, ..settings() });
        w.config = w.config.clone().with_totp(auth_chad_core::Totp::default());
        let h = hasher(&w).with_imports(&[CFFI]).unwrap();
        match case {
            Case::Unknown => {}
            Case::NoPassword => {
                Person::join(&w, 1, "jane").await;
            }
            Case::Disabled => {
                let id = join(&w, &h, "jane").await.user;
                let user = w.store.get::<User>(&[id.store()]).await.unwrap().unwrap();
                let off = User { disabled: true, ..user.row.clone() };
                w.store.commit(vec![user.replace(off)]).await.unwrap();
            }
            Case::PasskeyToo => {
                with_passkey_password(&mut w, &h).await;
            }
            Case::Imported => {
                let id = Person::join(&w, 1, "jane").await.id;
                let made = import(&w.ctx(), &w.store, &mut w.draws(), id, CFFI_RIGHT).await.unwrap();
                done(&w, made).await;
                w.store
                    .commit(vec![Write::delete_where::<auth_chad_core::rows::Passkey>("user", id.store())])
                    .await
                    .unwrap();
            }
            Case::Wrong => {
                join(&w, &h, "jane").await;
            }
            Case::WrongWithTotp => {
                let id = join(&w, &h, "jane").await.user;
                crate::totp::with_totp(&w, id).await;
            }
        }
        let typed = if matches!(case, Case::Wrong | Case::Imported | Case::WrongWithTotp) { WRONG } else { RIGHT };
        let recording = Recording { inner: &w.store, reads: Mutex::new(Vec::new()) };
        let mut draws = w.draws();
        let made = sign_in::start(&w.ctx(), &recording, &mut draws, CLIENT, "jane", None).await.unwrap();
        let writes = shape(&made.writes);
        let pending = done(&w, made).await;
        let dummy = pending.check().is_dummy();
        let verified = h.verify(pending.check(), &password(typed), pending.salt());
        let answer = code(sign_in::finish(&w.ctx(), &mut draws, pending, verified));
        (recording.reads.into_inner().unwrap(), writes, h.runs(), dummy, answer)
    })
}

#[test]
fn every_refusal_reads_writes_and_hashes_the_same() {
    let cases = [
        Case::Unknown,
        Case::NoPassword,
        Case::Disabled,
        Case::PasskeyToo,
        Case::Imported,
        Case::Wrong,
        Case::WrongWithTotp,
    ];
    let traces: Vec<_> = cases.iter().map(|c| trace(*c)).collect();
    let (reads, writes, _, _, _) = &traces[0];
    // TOTP is on in every case: its row is read for the user ID of nobody too.
    let expected = [
        "find users.identifier",
        "get passwords",
        "find passkeys.user",
        "get features",
        "get totp",
        "find limits.hash",
        "find limits.hash",
    ];
    assert_eq!(reads, &expected);
    assert_eq!(writes, &["insert limits", "insert limits"]);
    for ((r, wr, runs, dummy, answer), case) in traces.iter().zip(cases) {
        assert_eq!(r, reads, "{case:?} reads the same");
        assert_eq!(wr, writes, "{case:?} counts the same, before the hash");
        assert_eq!(*runs, 2, "{case:?}: one run of the profile, one of the import");
        assert_eq!(*answer, Some(Code::WrongCredentials), "{case:?} has one code");
        assert_eq!(*dummy, !matches!(case, Case::Wrong | Case::Imported | Case::WrongWithTotp), "{case:?}");
    }
}

#[test]
fn a_right_password_opens_a_password_session_that_is_never_fresh() {
    block_on(async {
        let w = on();
        let h = hasher(&w);
        let jane = join(&w, &h, "jane").await;
        assert_eq!(sign_in(&w, &h, "jane", WRONG, 41).await.err(), Some(Code::WrongCredentials));
        let (signed, rehashed) = sign_in(&w, &h, "jane", RIGHT, 41).await.unwrap();
        assert!(!rehashed);
        assert_eq!(signed.user, jane.user);
        let who = signed.who(&w).await.unwrap();
        assert_eq!(who.method(), Some(Method::Password));
        assert!(who.fresh::<900>(w.ctx().now).is_err(), "a password is no passkey use");
        let actions = auth_chad_flow_tests::actions(&w.store, jane.user).await;
        assert!(actions.iter().any(|a| a == "login"));
        let long: String = std::iter::repeat_n('a', 257).collect();
        assert!(Password::new(&long).is_err(), "invalid_request before any read");
    });
}

#[test]
fn tries_are_counted_for_every_identifier_before_the_hash() {
    block_on(async {
        let w = on();
        let h = hasher(&w);
        join(&w, &h, "jane").await;
        for name in ["jane", "nobody"] {
            for _ in 0..auth_chad_password::PER_IDENTIFIER_PER_HOUR {
                assert_eq!(sign_in(&w, &h, name, WRONG, 41).await.err(), Some(Code::WrongCredentials));
            }
            let full = sign_in::start(&w.ctx(), &w.store, &mut w.draws(), CLIENT, name, None).await;
            assert_eq!(code(full), Some(Code::RateLimited), "{name}: the same for an unknown identifier");
        }
        w.clock.advance(60 * 60);
        assert!(sign_in(&w, &h, "jane", RIGHT, 41).await.is_ok(), "no lockout");
    });
}

#[test]
fn while_off_nothing_answers_and_password_sessions_end() {
    block_on(async {
        let mut w = on();
        let h = hasher(&w);
        let jane = join(&w, &h, "jane").await;
        let who = jane.who(&w).await.unwrap();
        w.config = World::default().config;
        let before = w.store.count("limits");
        assert_eq!(
            code(sign_in::start(&w.ctx(), &w.store, &mut w.draws(), CLIENT, "jane", None).await),
            Some(Code::NotFound)
        );
        assert_eq!(w.store.count("limits"), before, "nothing is written");
        let started = proof::start(&w.ctx(), &w.store, &mut w.draws(), CLIENT, &who, SET_ACTION).await;
        assert_eq!(code(started), Some(Code::NotFound));
        let new = hashed(&h, NEW);
        let ctx = w.ctx();
        let signup = manage::signup(&ctx, &w.store, &mut w.draws(), Permission::Open, Some("x"), "X", &new).await;
        assert_eq!(code(signup), Some(Code::NotFound));
        assert!(jane.who(&w).await.is_err(), "a password session is refused while passwords are off");
        assert_eq!(manage::status(&w.ctx(), &w.store, jane.user).await.unwrap(), None);
        let mut e2ee = on();
        e2ee.config.policy.device_bound_passkeys = true;
        assert!(e2ee.config.passwords().is_none(), "never with device-bound passkeys");
    });
}

#[test]
fn a_password_proof_confirms_one_action_once() {
    block_on(async {
        let w = on();
        let h = hasher(&w);
        let jane = join(&w, &h, "jane").await;
        let who = jane.who(&w).await.unwrap();
        assert_eq!(confirmed(&w, &h, &who, SET_ACTION, WRONG).await, Err(Code::WrongCredentials));
        assert_eq!(confirmed(&w, &h, &who, "Bad Name", RIGHT).await, Err(Code::InvalidRequest));
        let text = confirmed(&w, &h, &who, SET_ACTION, RIGHT).await.unwrap();
        let checked = proof::check(&w.ctx(), &w.store, &who, &text).await.unwrap();
        assert_eq!(checked.out.action(), SET_ACTION);
        done(&w, checked).await;
        let again = proof::check(&w.ctx(), &w.store, &who, &text).await.unwrap();
        assert!(w.store.commit(again.writes).await.is_err(), "once: its mark is in the store");
        let (other, _) = sign_in(&w, &h, "jane", RIGHT, 42).await.unwrap();
        let text = confirmed(&w, &h, &who, SET_ACTION, RIGHT).await.unwrap();
        let elsewhere = other.who(&w).await.unwrap();
        assert_eq!(code(proof::check(&w.ctx(), &w.store, &elsewhere, &text).await), Some(Code::Ceremony));
    });
}

#[test]
fn a_change_needs_a_proof_and_ends_the_other_password_sessions() {
    block_on(async {
        let w = on();
        let h = hasher(&w);
        let jane = join(&w, &h, "jane").await;
        let (other, _) = sign_in(&w, &h, "jane", RIGHT, 42).await.unwrap();
        let who = jane.who(&w).await.unwrap();
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let new = hashed(&h, NEW);
        let bare = manage::set(&ctx, &w.store, &mut draws, Approval::<900>::SignIn(&who), &new, None).await;
        assert_eq!(code(bare), Some(Code::StepUp));
        let text = confirmed(&w, &h, &who, REMOVE_ACTION, RIGHT).await.unwrap();
        let wrong = done(&w, proof::check(&ctx, &w.store, &who, &text).await.unwrap()).await;
        let named =
            manage::set(&ctx, &w.store, &mut draws, Approval::<900>::Proof(ActionProof::from(&wrong)), &new, None)
                .await;
        assert_eq!(code(named), Some(Code::StepUp), "a proof of another action");
        let text = confirmed(&w, &h, &who, SET_ACTION, RIGHT).await.unwrap();
        let right = done(&w, proof::check(&ctx, &w.store, &who, &text).await.unwrap()).await;
        let to = Some("jane@example.com");
        let made = manage::set(&ctx, &w.store, &mut draws, Approval::<900>::Proof(ActionProof::from(&right)), &new, to);
        done(&w, made.await.unwrap()).await;
        assert!(jane.who(&w).await.is_ok(), "the session that changed it stays");
        assert!(other.who(&w).await.is_err(), "the other password session ends");
        assert_eq!(sign_in(&w, &h, "jane", RIGHT, 43).await.err(), Some(Code::WrongCredentials));
        assert!(sign_in(&w, &h, "jane", NEW, 43).await.is_ok());
        let kinds: Vec<_> = (w.store.find_by::<auth_chad_core::rows::Outbox>("attempts", 0u32.store()).await.unwrap())
            .into_iter()
            .map(|r| (r.row.kind, r.row.data))
            .collect();
        assert_eq!(kinds, [(auth_chad_password::PASSWORD_CHANGED.into(), "changed".into())]);
    });
}

#[test]
fn the_last_way_in_stays() {
    block_on(async {
        let w = on();
        let h = hasher(&w);
        let jane = join(&w, &h, "jane").await;
        let who = jane.who(&w).await.unwrap();
        let text = confirmed(&w, &h, &who, REMOVE_ACTION, RIGHT).await.unwrap();
        let ctx = w.ctx();
        let right = done(&w, proof::check(&ctx, &w.store, &who, &text).await.unwrap()).await;
        let removed =
            manage::remove(&ctx, &w.store, &mut w.draws(), Approval::<900>::Proof((&right).into()), None).await;
        assert_eq!(code(removed), Some(Code::LastSignIn));
        assert!(row(&w, jane.user).await.is_some());
    });
}

#[test]
fn the_first_passkey_replaces_the_password() {
    block_on(async {
        for keep in [false, true] {
            let mut w = world(PasswordSignIn { with_passkey: keep, ..settings() });
            w.config.policy.recovery_key_required = true;
            let h = hasher(&w);
            let jane = join(&w, &h, "jane").await;
            let (other, _) = sign_in(&w, &h, "jane", RIGHT, 42).await.unwrap();
            let who = jane.who(&w).await.unwrap();
            let text = confirmed(&w, &h, &who, FIRST_PASSKEY, RIGHT).await.unwrap();
            let (ctx, mut draws) = (w.ctx(), w.draws());
            let right = done(&w, proof::check(&ctx, &w.store, &who, &text).await.unwrap()).await;
            let options = first_passkey_start(&ctx, &w.store, &mut draws, &right, NAMES).await.unwrap();
            let new = new_credential(&World::passkey(3), &options);
            let recovery = RECOVERY.filter(|_| !keep);
            let made = first_passkey_finish(
                &ctx,
                &w.store,
                &mut draws,
                &who,
                &options.ceremony,
                &new,
                recovery.as_ref(),
                None,
            );
            done(&w, made.await.unwrap()).await;
            assert_eq!(row(&w, jane.user).await.is_some(), keep, "keep: {keep}");
            assert_eq!(other.who(&w).await.is_ok(), keep, "the other password session, keep: {keep}");
            assert_eq!(sign_in(&w, &h, "jane", RIGHT, 43).await.is_ok(), keep);
        }
    });
}

#[test]
fn an_account_with_a_passkey_signs_in_with_its_password_only_with_passkey_on() {
    block_on(async {
        let mut w = on();
        let h = hasher(&w);
        let jane = with_passkey_password(&mut w, &h).await;
        assert_eq!(sign_in(&w, &h, "jane", RIGHT, 41).await.err(), Some(Code::WrongCredentials));
        w.config = w.config.clone().with_password_sign_in(PasswordSignIn { with_passkey: true, ..settings() });
        let (signed, _) = sign_in(&w, &h, "jane", RIGHT, 41).await.unwrap();
        assert_eq!(signed.user, jane.id);
        let who = signed.who(&w).await.unwrap();
        let started = proof::start(&w.ctx(), &w.store, &mut w.draws(), CLIENT, &who, SET_ACTION).await;
        assert_eq!(code(started), Some(Code::StepUp), "a passkey confirms for an account that has one");
    });
}

#[test]
fn a_new_master_key_verifies_the_old_pepper_and_rehashes() {
    block_on(async {
        let mut w = on();
        let old = w.keys.clone();
        let jane = join(&w, &hasher(&w), "jane").await;
        assert_eq!(row(&w, jane.user).await.unwrap().pepper, Some(old.password_pepper_id()));
        w.keys = Keys::new(&[8; 32], "test/v1").unwrap();
        assert_eq!(sign_in(&w, &hasher(&w), "jane", RIGHT, 41).await.err(), Some(Code::WrongCredentials));
        let h = hasher(&w).with_previous(&old);
        assert_eq!(sign_in(&w, &h, "jane", WRONG, 41).await.err(), Some(Code::WrongCredentials));
        let (_, rehashed) = sign_in(&w, &h, "jane", RIGHT, 41).await.unwrap();
        assert!(rehashed);
        let now = row(&w, jane.user).await.unwrap();
        assert_eq!(now.pepper, Some(w.keys.password_pepper_id()));
        let (_, again) = sign_in(&w, &hasher(&w), "jane", RIGHT, 42).await.unwrap();
        assert!(!again, "the old pepper is not needed any more");
    });
}

#[test]
fn an_imported_hash_signs_in_once_and_moves_to_the_profile() {
    block_on(async {
        let w = world(PasswordSignIn { with_passkey: true, ..settings() });
        let jane = Person::join(&w, 1, "jane").await;
        let ctx = w.ctx();
        for bad in [
            "",
            "$2b$12$notargon2",
            "$argon2id$v=19$m=4096,t=3,p=1$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ] {
            assert_eq!(code(import(&ctx, &w.store, &mut w.draws(), jane.id, bad).await), Some(Code::InvalidRequest));
        }
        let nobody = import(&ctx, &w.store, &mut w.draws(), UserId([9; 16]), CFFI_RIGHT).await;
        assert_eq!(code(nobody), Some(Code::NotFound));
        assert!(done(&w, import(&ctx, &w.store, &mut w.draws(), jane.id, CFFI_RIGHT).await.unwrap()).await);
        let again = import(&ctx, &w.store, &mut w.draws(), jane.id, CFFI_RIGHT).await.unwrap();
        assert!(!again.out && again.writes.is_empty(), "a rerun changes nothing");
        assert_eq!(imported_remaining(&w.store).await.unwrap(), 1);
        let stored = row(&w, jane.id).await.unwrap();
        assert_eq!((stored.scheme.as_str(), stored.pepper), (IMPORTED, None));
        let h = hasher(&w).with_imports(&[CFFI]).unwrap();
        assert_eq!(sign_in(&w, &h, "jane", WRONG, 41).await.err(), Some(Code::WrongCredentials));
        let (signed, rehashed) = sign_in(&w, &h, "jane", RIGHT, 41).await.unwrap();
        assert!(rehashed && signed.user == jane.id);
        let moved = row(&w, jane.id).await.unwrap();
        assert_eq!((moved.scheme.as_str(), moved.pepper), (PROFILE, Some(w.keys.password_pepper_id())));
        assert!(moved.hash.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"));
        assert_eq!(imported_remaining(&w.store).await.unwrap(), 0);
        let after = done(&w, import(&ctx, &w.store, &mut w.draws(), jane.id, CFFI_RIGHT).await.unwrap()).await;
        assert!(!after, "a rerun never takes back a rehash");
        assert!(sign_in(&w, &hasher(&w), "jane", RIGHT, 42).await.is_ok(), "without the import sample now");
        let sessions = w.store.find_by::<Session>("user", jane.id.store()).await.unwrap();
        assert!(sessions.iter().any(|s| s.row.method == Method::Password));
    });
}

#[test]
fn deleting_the_account_deletes_the_password() {
    block_on(async {
        let mut w = on();
        w.config = w.config.clone().with_password_sign_in(PasswordSignIn { delete_account: true, ..settings() });
        let h = hasher(&w);
        let jane = join(&w, &h, "jane").await;
        let who = jane.who(&w).await.unwrap();
        let text = confirmed(&w, &h, &who, auth_chad_account::DELETE_ACTION, RIGHT).await.unwrap();
        let ctx = w.ctx();
        let right = done(&w, proof::check(&ctx, &w.store, &who, &text).await.unwrap()).await;
        let made = auth_chad_account::delete_confirmed(&ctx, &w.store, &mut w.draws(), &right, "jane").await.unwrap();
        done(&w, made).await;
        assert_eq!((w.store.count("users"), w.store.count("passwords")), (0, 0));
    });
}

#[test]
fn a_known_device_signs_in_while_the_identifier_is_full() {
    block_on(async {
        let w = on();
        let h = hasher(&w);
        join(&w, &h, "jane").await;
        join(&w, &h, "john").await;
        let (_, _, jane_device) = from_device(&w, &h, "jane", RIGHT, 41, None).await.unwrap();
        let (_, _, john_device) = from_device(&w, &h, "john", RIGHT, 41, None).await.unwrap();
        for _ in 1..auth_chad_password::PER_IDENTIFIER_PER_HOUR {
            assert_eq!(sign_in(&w, &h, "jane", WRONG, 41).await.err(), Some(Code::WrongCredentials));
        }
        assert_eq!(sign_in(&w, &h, "jane", RIGHT, 41).await.err(), Some(Code::RateLimited), "an unknown device");
        let other = from_device(&w, &h, "jane", RIGHT, 41, Some(john_device.as_str())).await;
        assert_eq!(other.err(), Some(Code::RateLimited), "a token of another identifier counts as none");
        let forged = from_device(&w, &h, "jane", RIGHT, 41, Some("not.a-token")).await;
        assert_eq!(forged.err(), Some(Code::RateLimited));
        let (_, _, next) = from_device(&w, &h, "jane", RIGHT, 42, Some(jane_device.as_str())).await.unwrap();
        assert_ne!(next, jane_device, "each good sign-in gives a new token");
        let mut tries = 1;
        while from_device(&w, &h, "jane", WRONG, 42, Some(jane_device.as_str())).await.err()
            == Some(Code::WrongCredentials)
        {
            tries += 1;
        }
        assert_eq!(tries, auth_chad_password::PER_DEVICE_PER_HOUR, "a wrong password counts for the pair");
        assert!(from_device(&w, &h, "jane", RIGHT, 43, Some(next.as_str())).await.is_ok(), "another device of jane");
        w.clock.advance(auth_chad_password::device::DEVICE_SECS);
        let old = from_device(&w, &h, "jane", RIGHT, 43, Some(next.as_str())).await;
        assert!(old.is_ok(), "an expired token counts as none, and the hour of the identifier is over");
    });
}

#[test]
fn a_proof_counts_for_its_account_and_not_for_the_identifier() {
    block_on(async {
        let w = on();
        let h = hasher(&w);
        let jane = join(&w, &h, "jane").await;
        let who = jane.who(&w).await.unwrap();
        for _ in 0..auth_chad_password::PER_IDENTIFIER_PER_HOUR {
            assert_eq!(sign_in(&w, &h, "jane", WRONG, 41).await.err(), Some(Code::WrongCredentials));
        }
        assert_eq!(sign_in(&w, &h, "jane", RIGHT, 41).await.err(), Some(Code::RateLimited), "the identifier is full");
        assert!(confirmed(&w, &h, &who, SET_ACTION, RIGHT).await.is_ok(), "the owner's proof still works");
        for _ in 1..proof::PER_ACCOUNT_PER_HOUR {
            assert_eq!(confirmed(&w, &h, &who, SET_ACTION, WRONG).await, Err(Code::WrongCredentials));
        }
        assert_eq!(confirmed(&w, &h, &who, SET_ACTION, RIGHT).await, Err(Code::RateLimited), "10 an hour");
    });
}

#[test]
fn a_proof_needs_the_password_of_its_start() {
    block_on(async {
        let w = on();
        let h = hasher(&w);
        let jane = join(&w, &h, "jane").await;
        let who = jane.who(&w).await.unwrap();
        let mut draws = w.draws();
        let pending =
            done(&w, proof::start(&w.ctx(), &w.store, &mut draws, CLIENT, &who, SET_ACTION).await.unwrap()).await;
        let verified = h.verify(pending.check(), &password(RIGHT), pending.salt());
        let changed = w.store.get::<Row>(&[jane.user.store()]).await.unwrap().unwrap();
        let new = Row { changed: w.ctx().now.plus(1), ..changed.row.clone() };
        w.store.commit(vec![changed.replace(new)]).await.unwrap();
        let made = proof::finish(&w.ctx(), &mut draws, pending, &verified).unwrap();
        assert_eq!(shape(&made.writes), ["require passwords"]);
        assert!(w.store.commit(made.writes).await.is_err(), "the password changed: no proof goes out");
    });
}

#[test]
fn without_a_client_address_every_route_is_a_setup_error() {
    block_on(async {
        let w = on();
        let h = hasher(&w);
        let jane = join(&w, &h, "jane").await;
        let who = jane.who(&w).await.unwrap();
        let before = w.store.count("limits");
        for name in ["jane", "nobody"] {
            let started = sign_in::start(&w.ctx(), &w.store, &mut w.draws(), None, name, None).await;
            assert_eq!(code(started), Some(Code::Backend), "{name}");
            assert_eq!(code(legacy::tries(&w.ctx(), &w.store, None, name).await), Some(Code::Backend), "{name}");
            let signup = manage::may_sign_up(&w.ctx(), &w.store, None, Permission::Open, Some(name), "Jane Doe").await;
            assert_eq!(code(signup), Some(Code::Backend), "{name}");
        }
        let started = proof::start(&w.ctx(), &w.store, &mut w.draws(), None, &who, SET_ACTION).await;
        assert_eq!(code(started), Some(Code::Backend));
        assert_eq!(w.store.count("limits"), before, "nothing is written");
    });
}

#[test]
fn a_signup_checks_and_counts_before_its_hash() {
    block_on(async {
        let mut w = world(PasswordSignIn::default());
        let (ctx, mut draws) = (w.ctx(), w.draws());
        let made = done(&w, signup::create_invite(&ctx, &mut draws, None, None, "")).await;
        let invite = Permission::Invite(&made.token);
        let closed = manage::may_sign_up(&ctx, &w.store, CLIENT, invite, Some("jane"), "Jane Doe").await;
        assert_eq!(code(closed), Some(Code::SignupClosed), "new accounts off");
        w.config = on().config;
        let ctx = w.ctx();
        let wrong = manage::may_sign_up(&ctx, &w.store, CLIENT, Permission::Invite("nope"), None, "Jane Doe").await;
        assert_eq!(code(wrong), Some(Code::NotFound), "an unknown invite, before any count");
        assert_eq!(w.store.count("limits"), 0);
        for _ in 0..auth_chad_password::SIGNUPS_PER_CLIENT_PER_HOUR {
            done(&w, manage::may_sign_up(&ctx, &w.store, CLIENT, invite, Some("jane"), "Jane Doe").await.unwrap())
                .await;
        }
        let full = manage::may_sign_up(&ctx, &w.store, CLIENT, invite, Some("jane"), "Jane Doe").await;
        assert_eq!(code(full), Some(Code::RateLimited));
        let elsewhere = Some("198.51.100.7");
        assert!(manage::may_sign_up(&ctx, &w.store, elsewhere, invite, Some("jane"), "Jane Doe").await.is_ok());
    });
}

#[test]
fn older_costs_count_until_their_rehash() {
    block_on(async {
        let mut w = on();
        let h = hasher(&w);
        join(&w, &h, "jane").await;
        let raised = PasswordSignIn { passes: 3, ..settings() };
        assert_eq!(older_costs_remaining(&w.store, &raised).await.unwrap(), 1);
        assert_eq!(older_costs_remaining(&w.store, &settings()).await.unwrap(), 0);
        w.config = w.config.clone().with_password_sign_in(raised);
        let h = hasher(&w).with_previous_costs(settings().memory_kib, settings().passes).unwrap();
        assert_eq!(h.runs(), 2);
        let (_, rehashed) = sign_in(&w, &h, "jane", RIGHT, 41).await.unwrap();
        assert!(rehashed);
        assert_eq!(older_costs_remaining(&w.store, &raised).await.unwrap(), 0, "the older costs can go");
    });
}

#[test]
fn a_device_token_ends_with_a_change_of_the_password_or_of_the_account() {
    block_on(async {
        let w = on();
        let h = hasher(&w);
        let jane = join(&w, &h, "jane").await;
        let (_, _, token) = from_device(&w, &h, "jane", RIGHT, 41, None).await.unwrap();
        let (_, _, kept) = from_device(&w, &h, "jane", RIGHT, 41, Some(token.as_str())).await.unwrap();
        fill(&w, "jane").await;
        assert!(from_device(&w, &h, "jane", RIGHT, 42, Some(kept.as_str())).await.is_ok(), "the same password");
        let stored = w.store.get::<Row>(&[jane.user.store()]).await.unwrap().unwrap();
        let changed = Row { changed: w.ctx().now.plus(1), ..stored.row.clone() };
        w.store.commit(vec![stored.replace(changed)]).await.unwrap();
        let after = from_device(&w, &h, "jane", RIGHT, 42, Some(kept.as_str())).await;
        assert_eq!(after.err(), Some(Code::RateLimited), "after a change of the password: the count of the identifier");

        let w = on();
        let first = join(&w, &h, "jane").await;
        let (_, _, old) = from_device(&w, &h, "jane", RIGHT, 41, None).await.unwrap();
        let user = w.store.get::<User>(&[first.user.store()]).await.unwrap().unwrap();
        let renamed = User { identifier: Some("jane-old".into()), ..user.row.clone() };
        w.store.commit(vec![user.replace(renamed)]).await.unwrap();
        join(&w, &h, "jane").await;
        fill(&w, "jane").await;
        let reused = from_device(&w, &h, "jane", RIGHT, 42, Some(old.as_str())).await;
        assert_eq!(reused.err(), Some(Code::RateLimited), "another account has the identifier now");
    });
}

/// Uses up the count of `identifier` from another client, without a device token.
async fn fill(w: &World, identifier: &str) {
    let mut draws = w.draws();
    while let Ok(made) = sign_in::start(&w.ctx(), &w.store, &mut draws, Some("198.51.100.7"), identifier, None).await {
        done(w, made).await;
    }
}
