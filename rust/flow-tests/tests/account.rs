#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

use auth_chad_account::{Deleted, delete, export};
use auth_chad_core::row::Field;
use auth_chad_core::rows::{Device, DeviceKind, Envelope, Event, RecoveryKey};
use auth_chad_core::{Code, DeviceId, Reader as _, Store as _, Tenant, UserId, Write};
use auth_chad_flow_tests::{Person, World, actions, block_on, code, done};
use auth_chad_signup as signup;

fn device(w: &World, id: u8, user: UserId, kind: DeviceKind) -> Device {
    Device {
        id: DeviceId([id; 16]),
        tenant: Tenant::ROOT,
        kind,
        user,
        name: format!("device {id}"),
        public_key: String::new(),
        jkt: [id; 32],
        scope: String::new(),
        data: String::new(),
        created: w.ctx().now,
        revoked: false,
    }
}

/// A person with a user device, a machine, an open invite and, with `e2ee`, envelopes and a recovery key.
async fn furnished(w: &World, seed: u8, name: &str, e2ee: bool) -> Person {
    let p = Person::join(w, seed, name).await;
    let mut writes = vec![
        Write::insert(device(w, seed, p.id, DeviceKind::User)),
        Write::insert(device(w, seed + 100, p.id, DeviceKind::Machine)),
    ];
    if e2ee {
        let envelope = |kid: &str| Envelope {
            user: p.id,
            kid: kid.into(),
            method: "prf".into(),
            envelope: vec![1, 2],
            created: w.ctx().now,
            suite: None,
        };
        writes.extend([Write::insert(envelope("a")), Write::insert(envelope("recovery"))]);
        writes.push(Write::insert(RecoveryKey {
            user: p.id,
            verifier: [seed; 32],
            created: w.ctx().now,
            mldsa: None,
            mldsa_added: None,
        }));
    }
    w.store.commit(writes).await.unwrap();
    done(w, signup::create_invite(&w.ctx(), &mut w.draws(), Some(p.id), None, "")).await;
    p
}

#[test]
fn a_deletion_removes_the_librarys_rows_of_the_account_with_and_without_e2ee() {
    for e2ee in [false, true] {
        block_on(async {
            let w = World::default();
            let jane = furnished(&w, 1, "jane@example.com", e2ee).await;
            let bob = furnished(&w, 2, "bob@example.com", e2ee).await;
            let counts = |names: &[&str]| names.iter().map(|n| w.store.count(n)).collect::<Vec<_>>();
            let tables = ["users", "passkeys", "sessions", "devices", "envelopes", "recovery_keys", "invites"];
            let before = counts(&tables);
            let fresh = jane.fresh(&w).await;
            let made = delete(&w.ctx(), &w.store, &mut w.draws(), fresh, " JANE@example.com ").await.unwrap();
            let Deleted { user, devices, machines } = made.out.clone();
            assert_eq!((user, devices), (jane.id, vec![DeviceId([1; 16])]));
            assert_eq!(machines.len(), 1, "a machine acts as itself and stays");
            w.store.commit(made.writes).await.unwrap();
            let per = usize::from(e2ee);
            let after = counts(&tables);
            let expected = [1, 1, 1, 1, 2 * per, per, 1];
            assert_eq!(after, before.iter().zip(expected).map(|(b, e)| b - e).collect::<Vec<_>>(), "e2ee {e2ee}");
            assert_eq!(actions(&w.store, jane.id).await, ["account_delete"], "the account's events go, but one");
            let left = w.store.find_by::<Event>("user", Some(jane.id).store()).await.unwrap();
            assert_eq!((left[0].row.ip.as_deref(), left[0].row.device), (None, None));
            assert!(bob.who(&w).await.is_ok(), "nothing of another account");
            assert_eq!(code(jane.who(&w).await), Some(Code::Unauthenticated));
            assert!(w.store.get::<Device>(&[DeviceId([101; 16]).store()]).await.unwrap().is_some());
        });
    }
}

#[test]
fn a_deletion_needs_the_typed_identifier_and_a_changed_machine_refuses_it() {
    block_on(async {
        let w = World::default();
        let jane = furnished(&w, 1, "jane@example.com", false).await;
        let fresh = || async { jane.fresh(&w).await };
        let wrong = delete(&w.ctx(), &w.store, &mut w.draws(), fresh().await, "bob@example.com").await;
        assert_eq!(code(wrong), Some(Code::Unconfirmed));
        let made = delete(&w.ctx(), &w.store, &mut w.draws(), fresh().await, "jane@example.com").await.unwrap();
        let machine = w.store.get::<Device>(&[DeviceId([101; 16]).store()]).await.unwrap().unwrap();
        w.store.commit(vec![machine.replace(Device { revoked: true, ..machine.row.clone() })]).await.unwrap();
        assert!(w.store.commit(made.writes).await.is_err(), "the machine changed in between");
    });
}

#[test]
fn an_export_has_the_profile_devices_passkeys_and_own_events_without_keys() {
    block_on(async {
        let w = World::default();
        let jane = furnished(&w, 1, "jane@example.com", true).await;
        furnished(&w, 2, "bob@example.com", true).await;
        let got = export(&w.store, jane.id).await.unwrap();
        assert_eq!(got.identifier.as_deref(), Some("jane@example.com"));
        assert_eq!((got.devices.len(), got.passkeys.len()), (2, 1));
        assert!(got.devices.iter().any(|d| d.machine) && got.devices.iter().any(|d| !d.machine));
        assert_eq!(got.events.first().map(|e| e.action.as_str()), Some("invite_create"), "newest first");
        assert!(got.events.len() >= 2);
        assert_eq!(code(export(&w.store, UserId([9; 16])).await), Some(Code::NotFound));
    });
}

#[test]
fn a_deletion_removes_the_users_own_place_with_its_work() {
    block_on(async {
        let w = World::default();
        let jane = furnished(&w, 1, "jane", false).await;
        let made = auth_chad_place::create(&w.ctx(), &mut w.draws(), jane.id.0, "\"disk-1\"").unwrap();
        w.store.commit(made).await.unwrap();
        let fresh = jane.fresh(&w).await;
        let deleted = delete(&w.ctx(), &w.store, &mut w.draws(), fresh, "jane").await.unwrap();
        w.store.commit(deleted.writes).await.unwrap();
        let place = w.store.get::<auth_chad_core::rows::Place>(&[jane.id.0.store()]).await.unwrap().unwrap();
        assert_eq!(place.row.state, auth_chad_core::rows::PlaceState::Removing, "the worker removes its data");
    });
}

mod access {
    use auth_chad_account::{leftovers, set_access};
    use auth_chad_core::row::Field;
    use auth_chad_core::rows::{Device, DeviceKind, User};
    use auth_chad_core::{Code, DeviceId, Reader as _, Store as _, UserId, Write};
    use auth_chad_flow_tests::{World, actions, block_on, code};

    use super::{device, furnished};

    async fn revoked(w: &World, id: u8) -> bool {
        w.store.get::<Device>(&[DeviceId([id; 16]).store()]).await.unwrap().unwrap().row.revoked
    }

    async fn disabled(w: &World, user: UserId) -> bool {
        w.store.get::<User>(&[user.store()]).await.unwrap().unwrap().row.disabled
    }

    #[test]
    fn a_disable_ends_sessions_revokes_user_devices_and_deletes_invites() {
        block_on(async {
            let w = World::default();
            let jane = furnished(&w, 1, "jane", true).await;
            let dry = set_access(&w.ctx(), &w.store, &mut w.draws(), jane.id, true, false).await.unwrap();
            assert!(dry.out.changed && !dry.out.revoke_machines);
            assert_eq!((dry.out.devices.len(), dry.out.machines.len(), dry.out.invites), (1, 1, 1));
            assert!(!disabled(&w, jane.id).await, "nothing without the commit: a dry run");
            w.store.commit(dry.writes).await.unwrap();
            assert!(disabled(&w, jane.id).await && revoked(&w, 1).await && !revoked(&w, 101).await);
            assert_eq!(w.store.count("invites"), 0);
            assert_eq!(w.store.count("envelopes"), 2, "the envelopes are the application's to drop");
            assert_eq!(code(jane.who(&w).await), Some(Code::Unauthenticated));
            assert_eq!(actions(&w.store, jane.id).await.iter().filter(|a| *a == "device_revoke").count(), 1);
            let again = set_access(&w.ctx(), &w.store, &mut w.draws(), jane.id, true, true).await.unwrap();
            assert!(!again.out.changed && again.writes.is_empty(), "already disabled");
            let back = set_access(&w.ctx(), &w.store, &mut w.draws(), jane.id, false, true).await.unwrap();
            assert!(back.out.changed && !back.out.revoke_machines && back.out.devices.is_empty());
            w.store.commit(back.writes).await.unwrap();
            assert!(!disabled(&w, jane.id).await && revoked(&w, 1).await, "an enable revokes nothing back");
            assert_eq!(
                code(set_access(&w.ctx(), &w.store, &mut w.draws(), UserId([9; 16]), true, false).await),
                Some(Code::NotFound)
            );
        });
    }

    #[test]
    fn machines_go_only_when_asked_and_a_second_pass_finds_a_late_device() {
        block_on(async {
            let w = World::default();
            let jane = furnished(&w, 1, "jane", false).await;
            let made = set_access(&w.ctx(), &w.store, &mut w.draws(), jane.id, true, true).await.unwrap();
            assert!(made.out.revoke_machines);
            w.store.commit(made.writes).await.unwrap();
            assert!(revoked(&w, 1).await && revoked(&w, 101).await);
            let none = leftovers(&w.ctx(), &w.store, &mut w.draws(), jane.id, true).await.unwrap();
            assert!(none.out.is_empty() && none.writes.is_empty());
            w.store.commit(vec![Write::insert(device(&w, 7, jane.id, DeviceKind::User))]).await.unwrap();
            w.store.commit(vec![Write::insert(device(&w, 107, jane.id, DeviceKind::Machine))]).await.unwrap();
            let late = leftovers(&w.ctx(), &w.store, &mut w.draws(), jane.id, false).await.unwrap();
            assert_eq!(late.out.len(), 1);
            w.store.commit(late.writes).await.unwrap();
            assert!(revoked(&w, 7).await && !revoked(&w, 107).await);
        });
    }
}
