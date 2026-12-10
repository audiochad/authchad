#![allow(clippy::unwrap_used)]

use auth_chad_api_key::{self as api_key, ApiKeys, Request};
use auth_chad_core::member::{self, Member};
use auth_chad_core::rows::{Device, DeviceKind, MemberState, Session, Token};
use auth_chad_core::{Authenticated, Code, DeviceId, Error, Reader, Tenant, Write};
use auth_chad_flow_tests::*;
use auth_chad_session::{self as session, Bind, Opened};
use auth_chad_signup::{self as signup, Permission};
use auth_chad_tenant as tenant;

async fn acme(w: &World, owner: &Person) -> Tenant {
    done(w, tenant::create(&w.ctx(), &w.store, &mut w.draws(), "acme", Some(owner.id)).await.unwrap()).await.id
}

fn bind(p: &Person) -> Bind {
    Bind::Key { jkt: p.key.public().thumbprint(), native: false }
}

async fn enter(w: &World, t: Tenant, p: &Person) -> Result<Opened, Error> {
    let root = p.who(w).await?;
    attempt(w, session::enter(&w.ctx_in(t), &w.store, &mut w.draws(), &root, bind(p)).await).await
}

async fn who_in(w: &World, t: Tenant, p: &Person, token: &str) -> Result<Authenticated, Error> {
    session::authenticate_key(&w.ctx_in(t), &w.store, token, &proof(w, &p.key, Some(token))).await
}

#[test]
fn a_member_enters_and_the_session_ends_with_the_root_session() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let t = acme(&w, &jane).await;
        let child = enter(&w, t, &jane).await.unwrap();
        let who = who_in(&w, t, &jane, &child.token).await.unwrap();
        assert_eq!(
            (who.tenant(), who.user(), who.proved_at()),
            (t, Ok(jane.id), jane.who(&w).await.unwrap().proved_at())
        );
        assert_eq!(code(who_in(&w, Tenant::ROOT, &jane, &child.token).await), Some(Code::Unauthenticated), "not root");
        assert_eq!(
            code(who_in(&w, t, &jane, &jane.opened.token).await),
            Some(Code::Unauthenticated),
            "root is not acme"
        );
        assert_eq!(
            code(attempt(&w, session::enter(&w.ctx_in(t), &w.store, &mut w.draws(), &who, bind(&jane)).await).await),
            Some(Code::Forbidden),
            "from a tenant"
        );
        let root = jane.who(&w).await.unwrap();
        done(&w, session::logout(&w.ctx(), &w.store, &mut w.draws(), &root, root.session().unwrap()).await.unwrap())
            .await;
        assert_eq!(code(who_in(&w, t, &jane, &child.token).await), Some(Code::Unauthenticated));
        assert_eq!(w.store.count("sessions"), 0);
        assert_eq!(w.store.count("tokens"), 0);
        assert!(actions(&w.store, jane.id).await.contains(&"tenant_enter".into()));
    });
}

#[test]
fn only_members_enter_and_strangers_see_the_same_refusal() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let john = Person::join(&w, 2, "john").await;
        let t = acme(&w, &jane).await;
        let unknown = Tenant([9; 16]);
        assert_eq!(code(enter(&w, t, &john).await), Some(Code::NotFound));
        assert_eq!(code(enter(&w, unknown, &john).await), Some(Code::NotFound));
        assert_eq!(code(enter(&w, unknown, &jane).await), Some(Code::NotFound));
        assert_eq!(
            code(john.login_in(&w, t, &john.soft, bind(&john), 1).await),
            Some(Code::NotFound),
            "login in a tenant"
        );
        assert!(jane.login_in(&w, t, &jane.soft, bind(&jane), 1).await.is_ok());
        assert_eq!(
            code(attempt(&w, tenant::create(&w.ctx(), &w.store, &mut w.draws(), "acme", None).await).await),
            Some(Code::Taken)
        );
        assert_eq!(
            code(attempt(&w, tenant::create(&w.ctx(), &w.store, &mut w.draws(), "Acme", None).await).await),
            Some(Code::InvalidRequest)
        );
    });
}

#[test]
fn ending_a_membership_ends_everything_in_that_tenant_at_once() {
    block_on(async {
        let w = World::default();
        let owner = Person::join(&w, 1, "owner").await;
        let jane = Person::join(&w, 2, "jane").await;
        let t = acme(&w, &owner).await;
        done(&w, tenant::join(&w.ctx_in(t), &w.store, &mut w.draws(), Some(owner.id), jane.id).await.unwrap()).await;
        let child = enter(&w, t, &jane).await.unwrap();
        let keys = ApiKeys::new("test_", &["read"]).unwrap();
        let read = Request { name: "sync", scopes: &["read"], lifetime: 3600 };
        let made = api_key::create(&w.ctx_in(t), &w.store, &mut w.draws(), &keys, jane.fresh(&w).await, read).await;
        let key = attempt(&w, made).await.unwrap();
        let elsewhere = api_key::create(&w.ctx(), &w.store, &mut w.draws(), &keys, jane.fresh(&w).await, read).await;
        let root_key = attempt(&w, elsewhere).await.unwrap();
        let device = |id: u8, kind| Device {
            id: DeviceId([id; 16]),
            tenant: t,
            kind,
            user: jane.id,
            name: "d".into(),
            public_key: "{}".into(),
            jkt: [id; 32],
            scope: String::new(),
            data: String::new(),
            created: w.ctx().now,
            revoked: false,
        };
        done(
            &w,
            auth_chad_core::Decision {
                out: (),
                writes: vec![
                    Write::insert(device(1, DeviceKind::User)),
                    Write::insert(device(2, DeviceKind::Machine)),
                    Write::insert(auth_chad_core::rows::Envelope {
                        user: jane.id,
                        kid: auth_chad_core::rows::Envelope::device_kid(DeviceId([1; 16])),
                        method: "device".into(),
                        envelope: vec![0; 112],
                        created: w.ctx().now,
                        suite: Some(auth_chad_core::rows::DeviceSuite::X25519),
                    }),
                ],
            },
        )
        .await;
        let use_key = async |t, secret: &str| {
            attempt(&w, api_key::authenticate(&w.ctx_in(t), &w.store, &mut w.draws(), &keys, secret).await).await
        };
        assert!(use_key(t, &key.secret).await.is_ok());

        done(&w, tenant::end(&w.ctx_in(t), &w.store, &mut w.draws(), Some(owner.id), jane.id).await.unwrap()).await;
        assert_eq!(code(who_in(&w, t, &jane, &child.token).await), Some(Code::Unauthenticated));
        assert_eq!(code(use_key(t, &key.secret).await), Some(Code::Unauthenticated));
        assert!(use_key(Tenant::ROOT, &root_key.secret).await.is_ok(), "the root tenant stays");
        assert!(jane.who(&w).await.is_ok(), "the root session stays");
        let devices = w.store.find_by::<Device>("user", auth_chad_core::row::Field::store(jane.id)).await.unwrap();
        let revoked: Vec<_> = devices.iter().map(|d| (d.row.kind, d.row.revoked)).collect();
        assert_eq!(revoked, [(DeviceKind::User, true), (DeviceKind::Machine, false)], "machines act as themselves");
        let sealed =
            w.store.find_by::<auth_chad_core::rows::Envelope>("user", auth_chad_core::row::Field::store(jane.id));
        assert_eq!(sealed.await.unwrap(), [], "the revoked device's envelope goes");
        assert_eq!(code(enter(&w, t, &jane).await), Some(Code::NotFound));
        assert!(actions(&w.store, owner.id).await.contains(&"member_end".into()));
    });
}

#[test]
fn a_session_left_behind_does_not_outlive_its_membership() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let t = acme(&w, &jane).await;
        let child = enter(&w, t, &jane).await.unwrap();
        let m = w
            .store
            .get::<auth_chad_core::rows::Membership>(&[
                auth_chad_core::row::Field::store(t),
                auth_chad_core::row::Field::store(jane.id),
            ])
            .await
            .unwrap()
            .unwrap();
        done(&w, auth_chad_core::Decision { out: (), writes: vec![m.delete()] }).await;
        assert_eq!(w.store.count("sessions"), 2);
        assert_eq!(code(who_in(&w, t, &jane, &child.token).await), Some(Code::Unauthenticated));
    });
}

#[test]
fn suspending_ends_access_and_resuming_needs_a_new_entry() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let t = acme(&w, &jane).await;
        let child = enter(&w, t, &jane).await.unwrap();
        let set = async |state| {
            done(&w, tenant::set_state(&w.ctx_in(t), &w.store, &mut w.draws(), None, jane.id, state).await.unwrap())
                .await;
        };
        set(MemberState::Suspended).await;
        assert_eq!(code(who_in(&w, t, &jane, &child.token).await), Some(Code::Unauthenticated));
        assert_eq!(code(enter(&w, t, &jane).await), Some(Code::NotFound));
        set(MemberState::Active).await;
        assert_eq!(
            code(who_in(&w, t, &jane, &child.token).await),
            Some(Code::Unauthenticated),
            "the old session is gone"
        );
        assert!(enter(&w, t, &jane).await.is_ok());
    });
}

#[test]
fn an_entry_decided_before_the_end_cannot_commit_after_it() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let t = acme(&w, &jane).await;
        let root = jane.who(&w).await.unwrap();
        let entry = session::enter(&w.ctx_in(t), &w.store, &mut w.draws(), &root, bind(&jane)).await.unwrap();
        done(&w, tenant::end(&w.ctx_in(t), &w.store, &mut w.draws(), None, jane.id).await.unwrap()).await;
        assert_eq!(code(attempt(&w, Ok(entry)).await), Some(Code::Conflict));
        assert_eq!(w.store.count("sessions"), 1);
    });
}

#[test]
fn an_invite_of_a_tenant_makes_a_member() {
    block_on(async {
        let w = World::default();
        let owner = Person::join(&w, 1, "owner").await;
        let t = acme(&w, &owner).await;
        let jane = Person::join_in(&w, &w.ctx_in(t), 2, "jane").await;
        let who = who_in(&w, t, &jane, &jane.opened.token).await.unwrap();
        assert_eq!(who.tenant(), t);
        let names: Vec<_> =
            tenant::tenants_of(&w.store, jane.id).await.unwrap().into_iter().map(|(t, s)| (t.name, s)).collect();
        assert_eq!(names, [("acme".to_string(), MemberState::Active)]);

        let john = Person::join(&w, 3, "john").await;
        let invite =
            |id: Option<&str>| done(&w, signup::create_invite(&w.ctx_in(t), &mut w.draws(), Some(owner.id), id, ""));
        let other = invite(Some("someone")).await;
        let root = john.who(&w).await.unwrap();
        let accept = async |token: &str| {
            attempt(&w, tenant::accept(&w.ctx_in(t), &w.store, &mut w.draws(), &root, token).await).await
        };
        assert_eq!(code(accept(&other.token).await), Some(Code::Forbidden), "for another identifier");
        let open = invite(None).await;
        assert_eq!(
            code(attempt(&w, tenant::accept(&w.ctx(), &w.store, &mut w.draws(), &root, &open.token).await).await),
            Some(Code::NotFound),
            "another tenant"
        );
        assert!(accept(&open.token).await.is_ok());
        assert_eq!(code(accept(&open.token).await), Some(Code::NotFound), "single use");
        assert_eq!(code(accept(&invite(None).await.token).await), Some(Code::Taken));
        assert!(enter(&w, t, &john).await.is_ok());
        let members: Vec<_> = tenant::members(&w.store, t).await.unwrap().into_iter().map(|m| m.user).collect();
        assert_eq!(members.len(), 3);
        assert!(members.contains(&john.id) && members.contains(&jane.id) && members.contains(&owner.id));
        let permission = Permission::Invite(&invite(None).await.token);
        assert_eq!(
            code(signup::start(&w.ctx(), &w.store, &mut w.draws(), permission, None, NAMES).await),
            Some(Code::NotFound),
            "a tenant's invite is for its tenant"
        );
    });
}

#[test]
fn removing_a_tenant_removes_what_was_in_it() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let t = acme(&w, &jane).await;
        let child = enter(&w, t, &jane).await.unwrap();
        done(&w, signup::create_invite(&w.ctx_in(t), &mut w.draws(), Some(jane.id), None, "")).await;
        done(&w, tenant::remove(&w.ctx(), &w.store, &mut w.draws(), Some(jane.id), t).await.unwrap()).await;
        assert_eq!(code(who_in(&w, t, &jane, &child.token).await), Some(Code::Unauthenticated));
        assert_eq!((w.store.count("tenants"), w.store.count("memberships"), w.store.count("invites")), (0, 0, 0));
        assert!(tenant::by_name(&w.store, "acme").await.unwrap().is_none());
        assert!(jane.who(&w).await.is_ok());
        assert_eq!(
            w.store.find_by::<Session>("user", auth_chad_core::row::Field::store(jane.id)).await.unwrap().len(),
            1
        );
        assert_eq!(
            w.store.count("tokens"),
            w.store.find_by::<Token>("user", auth_chad_core::row::Field::store(jane.id)).await.unwrap().len()
        );
    });
}

auth_chad_core::member_columns! {
    struct Role { role: Option<String> }
}

#[test]
fn a_membership_reads_with_the_applications_columns() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let t = acme(&w, &jane).await;
        let got: Option<Member<Role>> = member::read(&w.store, t, jane.id).await.unwrap();
        assert_eq!(got.map(|m| (m.state, m.columns)), Some((MemberState::Active, Role { role: None })));
        assert_eq!(member::read::<()>(&w.store, Tenant([3; 16]), jane.id).await.unwrap(), None);
    });
}

#[test]
fn a_code_enters_a_tenant_on_its_own_host_once() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let john = Person::join(&w, 2, "john").await;
        let t = acme(&w, &jane).await;
        let other = done(&w, tenant::create(&w.ctx(), &w.store, &mut w.draws(), "other", Some(jane.id)).await.unwrap())
            .await
            .id;
        let verifier = "a-verifier-that-only-the-tenant-host-has";
        let challenge = auth_chad_core::crypto::sha256(verifier.as_bytes());
        let code_for = async |p: &Person, t: Tenant| {
            let root = p.who(&w).await?;
            attempt(&w, session::enter_code(&w.ctx_in(t), &w.store, &mut w.draws(), &root, challenge).await).await
        };
        let with = async |t: Tenant, code: &str, verifier: &str| {
            let made =
                session::enter_with_code(&w.ctx_in(t), &w.store, &mut w.draws(), code, verifier, Bind::Cookie).await;
            attempt(&w, made).await
        };
        assert_eq!(code(code_for(&john, t).await), Some(Code::NotFound), "not a member");
        let code1 = code_for(&jane, t).await.unwrap();
        assert_eq!(code(with(t, &code1, "another verifier").await), Some(Code::InvalidGrant));
        assert_eq!(code(with(other, &code1, verifier).await), Some(Code::InvalidGrant), "another tenant");
        let opened = with(t, &code1, verifier).await.unwrap();
        let who = session::authenticate_cookie(&w.ctx_in(t), &w.store, &opened.token).await.unwrap().out;
        assert_eq!((who.tenant(), who.user()), (t, Ok(jane.id)));
        assert_eq!(code(with(t, &code1, verifier).await), Some(Code::InvalidGrant), "once");
        let late = code_for(&jane, t).await.unwrap();
        w.clock.advance(60);
        assert_eq!(code(with(t, &late, verifier).await), Some(Code::InvalidGrant), "60 seconds");
        let ended = code_for(&jane, t).await.unwrap();
        let root = jane.who(&w).await.unwrap();
        done(&w, session::logout(&w.ctx(), &w.store, &mut w.draws(), &root, root.session().unwrap()).await.unwrap())
            .await;
        assert_eq!(code(with(t, &ended, verifier).await), Some(Code::Unauthenticated), "the root session ended");
        assert!(session::authenticate_cookie(&w.ctx_in(t), &w.store, &opened.token).await.is_err());
    });
}

#[test]
fn a_tenant_signup_needs_an_invite_of_that_tenant() {
    block_on(async {
        let w = World::default();
        let owner = Person::join(&w, 1, "owner").await;
        let t = acme(&w, &owner).await;
        let start = signup::start(&w.ctx_in(t), &w.store, &mut w.draws(), Permission::Open, None, NAMES).await;
        assert_eq!(code(start), Some(Code::SignupClosed));
        let app = signup::start(&w.ctx_in(t), &w.store, &mut w.draws(), Permission::App, None, NAMES).await;
        assert_eq!(code(app), Some(Code::SignupClosed));
        assert_eq!(tenant::members(&w.store, t).await.unwrap().len(), 1);
    });
}

#[test]
fn an_api_key_decided_before_a_suspension_cannot_commit_after_it() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let t = acme(&w, &jane).await;
        let keys = ApiKeys::new("test_", &["read"]).unwrap();
        let read = Request { name: "sync", scopes: &["read"], lifetime: 3600 };
        let made =
            api_key::create(&w.ctx_in(t), &w.store, &mut w.draws(), &keys, jane.fresh(&w).await, read).await.unwrap();
        let suspend =
            tenant::set_state(&w.ctx_in(t), &w.store, &mut w.draws(), None, jane.id, MemberState::Suspended).await;
        done(&w, suspend.unwrap()).await;
        assert_eq!(code(attempt(&w, Ok(made)).await), Some(Code::Conflict));
        let late = api_key::create(&w.ctx_in(t), &w.store, &mut w.draws(), &keys, jane.fresh(&w).await, read).await;
        assert_eq!(code(late), Some(Code::NotFound));
    });
}

#[test]
fn work_in_a_tenant_keeps_the_root_session_and_follows_its_step_up() {
    block_on(async {
        let w = World::default();
        let jane = Person::join(&w, 1, "jane").await;
        let t = acme(&w, &jane).await;
        let mut token = enter(&w, t, &jane).await.unwrap().token;
        let idle = auth_chad_core::Limits::PROFILE.browser_idle;
        for _ in 0..3 {
            w.clock.advance(idle - 600);
            let proof = proof(&w, &jane.key, None);
            token = attempt(&w, session::renew(&w.ctx_in(t), &w.store, &mut w.draws(), &token, &proof).await)
                .await
                .unwrap()
                .token;
        }
        assert!(who_in(&w, t, &jane, &token).await.is_ok(), "the root session lives on with its tenant");
        let stale = who_in(&w, t, &jane, &token).await.unwrap();
        assert_eq!(code(stale.fresh::<900>(w.ctx().now)), Some(Code::StepUp));

        let root = jane.who_with(&w, &renewed_root(&w, &jane).await).await.unwrap();
        let mut draws = w.draws();
        let options = auth_chad_passkey::step_up_start(&w.ctx(), &mut draws, &root, "x").unwrap();
        let answer = assertion(&jane.soft, jane.id, &options.challenge, 2);
        let proved =
            auth_chad_passkey::step_up_finish(&w.ctx(), &w.store, &mut draws, &root, "x", &options.ceremony, &answer)
                .await
                .unwrap();
        done(
            &w,
            session::step_up(&w.ctx(), &w.store, &mut draws, &root, &proved.out).await.unwrap().and(proved.writes),
        )
        .await;
        assert!(
            who_in(&w, t, &jane, &token).await.unwrap().fresh::<900>(w.ctx().now).is_ok(),
            "the tenant session follows"
        );

        done(&w, tenant::end(&w.ctx_in(t), &w.store, &mut w.draws(), None, jane.id).await.unwrap()).await;
        let proof = proof(&w, &jane.key, None);
        assert_eq!(
            code(session::renew(&w.ctx_in(t), &w.store, &mut w.draws(), &token, &proof).await),
            Some(Code::Unauthenticated)
        );
    });
}

async fn renewed_root(w: &World, p: &Person) -> String {
    let proof = proof(w, &p.key, None);
    attempt(w, session::renew(&w.ctx(), &w.store, &mut w.draws(), &p.opened.token, &proof).await).await.unwrap().token
}

#[test]
fn with_email_identity_an_invite_into_a_tenant_has_the_lookup_key() {
    block_on(async {
        let mut w = World::default();
        let jane = Person::join(&w, 1, "jane@example.com").await;
        let owner = Person::join(&w, 2, "owner@example.com").await;
        let t = acme(&w, &owner).await;
        let invite =
            |w: &World| signup::create_invite(&w.ctx_in(t), &mut w.draws(), None, Some("Jane@Example.com"), "");
        let before = done(&w, invite(&w)).await;
        let who = jane.who(&w).await.unwrap();
        let accept = async |w: &World, token: &str| {
            tenant::accept(&w.ctx_in(t), &w.store, &mut w.draws(), &who, token).await.map(|_| ())
        };
        assert_eq!(code(accept(&w, &before.token).await), Some(Code::Forbidden), "without it, text is text");
        w.config.email_identity = true;
        let made = done(&w, invite(&w)).await;
        assert!(accept(&w, &before.token).await.is_ok() && accept(&w, &made.token).await.is_ok());
    });
}
