#![allow(clippy::unwrap_used)]

use auth_chad_core::rows::{Session, User};
use auth_chad_core::{Code, Reader, Store};
use auth_chad_flow_tests::*;
use auth_chad_session as session;

#[test]
fn only_a_fresh_own_session_opens_a_view() {
    block_on(async {
        let w = World::default();
        let (jane, admin) = (Person::join(&w, 1, "jane").await, Person::join(&w, 2, "admin").await);
        let fresh = admin.fresh(&w).await;
        let opened = session::view_as(&w.ctx(), &w.store, &mut w.draws(), fresh, jane.id, false).await;
        let opened = attempt(&w, opened).await.unwrap();
        let who = admin.who_with(&w, &opened.token).await.unwrap();
        assert_eq!((who.user(), who.in_person()), (Ok(jane.id), Err(Code::Viewing.into())));
        assert_eq!(who.view().unwrap().by, admin.id);
        assert_eq!(who.fresh::<900>(w.ctx().now).err(), Some(Code::Viewing.into()));
        assert_eq!(code(session::sign_link(&w.ctx(), &who, "GET", "/a")), Some(Code::Viewing));
        assert_eq!(
            code(session::logout_everywhere(&w.ctx(), &w.store, &mut w.draws(), &who).await),
            Some(Code::Viewing)
        );
        assert!(actions(&w.store, jane.id).await.contains(&"viewed".to_owned()));
        assert!(actions(&w.store, admin.id).await.contains(&"view_as".to_owned()));
        let own = admin.who(&w).await.unwrap();
        assert_eq!(code(session::end_view(&w.ctx(), &w.store, &mut w.draws(), &own).await), Some(Code::Forbidden));
        attempt(&w, session::end_view(&w.ctx(), &w.store, &mut w.draws(), &who).await).await.unwrap();
        assert_eq!(code(admin.who_with(&w, &opened.token).await), Some(Code::Unauthenticated));
    });
}

#[test]
fn a_view_ends_with_either_person() {
    block_on(async {
        for (disable_viewer, want) in [(true, Code::ViewEnded), (false, Code::Unauthenticated)] {
            let w = World::default();
            let (jane, admin) = (Person::join(&w, 1, "jane").await, Person::join(&w, 2, "admin").await);
            let fresh = admin.fresh(&w).await;
            let opened = session::view_as(&w.ctx(), &w.store, &mut w.draws(), fresh, jane.id, true).await;
            let opened = attempt(&w, opened).await.unwrap();
            let gone = if disable_viewer { admin.id } else { jane.id };
            let done = session::set_disabled(&w.ctx(), &w.store, &mut w.draws(), gone, true).await;
            attempt(&w, done).await.unwrap();
            assert_eq!(code(admin.who_with(&w, &opened.token).await), Some(want));
            let fresh_target =
                w.store.get::<User>(&[auth_chad_core::row::Field::store(jane.id)]).await.unwrap().unwrap();
            if fresh_target.row.disabled {
                let fresh = admin.fresh(&w).await;
                let again = session::view_as(&w.ctx(), &w.store, &mut w.draws(), fresh, jane.id, true).await;
                assert_eq!(code(again), Some(Code::NotFound));
            }
        }
    });
}

#[test]
fn two_views_do_not_stack_and_old_sessions_are_removed() {
    block_on(async {
        let w = World::default();
        let (jane, admin) = (Person::join(&w, 1, "jane").await, Person::join(&w, 2, "admin").await);
        let fresh = admin.fresh(&w).await;
        let opened = session::view_as(&w.ctx(), &w.store, &mut w.draws(), fresh, jane.id, true).await;
        attempt(&w, opened).await.unwrap();
        let own = fresh.session().unwrap();
        let stored = w.store.get::<Session>(&[auth_chad_core::row::Field::store(own)]).await.unwrap().unwrap();
        let view = Session { parent: Some(own), actor: Some(jane.id), ..stored.row.clone() };
        w.store.commit(vec![stored.replace(view)]).await.unwrap();
        let again = session::view_as(&w.ctx(), &w.store, &mut w.draws(), fresh, jane.id, true).await;
        assert!(again.is_err());
        let count = w.store.count("sessions");
        w.clock.advance(3600);
        w.store.prune(w.ctx().now).await.unwrap();
        assert!(w.store.count("sessions") < count, "the views are over");
        w.clock.advance(400 * 24 * 3600);
        w.store.prune(w.ctx().now).await.unwrap();
        assert_eq!(w.store.count("sessions"), 0);
    });
}
