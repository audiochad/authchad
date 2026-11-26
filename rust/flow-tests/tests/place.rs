#![allow(clippy::unwrap_used, clippy::unused_async_trait_impl)]

use std::sync::Mutex;

use auth_chad_core::rows::PlaceState;
use auth_chad_core::{Code, Decision};
use auth_chad_flow_tests::*;
use auth_chad_place::{self as place, Done, Owner, Worker};

type Call = (String, Owner, String, [u8; 16]);

#[derive(Default)]
struct Disks {
    answer: Mutex<bool>,
    calls: Mutex<Vec<Call>>,
}

impl Worker for Disks {
    async fn provision(&self, owner: Owner, place: &str, id: [u8; 16]) -> bool {
        self.calls.lock().unwrap().push(("provision".into(), owner, place.into(), id));
        *self.answer.lock().unwrap()
    }

    async fn remove(&self, owner: Owner, place: &str, id: [u8; 16]) -> bool {
        self.calls.lock().unwrap().push(("remove".into(), owner, place.into(), id));
        *self.answer.lock().unwrap()
    }
}

const ACME: Owner = [4; 16];

#[test]
fn a_place_is_ready_after_its_data_is_there() {
    block_on(async {
        let w = World::default();
        let made = place::create(&w.ctx(), &mut w.draws(), ACME, r#"{"db":"a"}"#).unwrap();
        done(&w, Decision { out: (), writes: made }).await;
        assert_eq!(code(place::at(&w.store, ACME).await), Some(Code::NotReady));
        assert_eq!(code(place::at(&w.store, [5; 16]).await), Some(Code::NotFound));
        let disks = Disks::default();
        assert_eq!(place::run(&w.store, &disks, w.ctx().now).await.unwrap(), Done { failed: 1, ..Done::default() });
        assert_eq!(code(place::at(&w.store, ACME).await), Some(Code::NotReady), "still waits");
        *disks.answer.lock().unwrap() = true;
        assert_eq!(place::run(&w.store, &disks, w.ctx().now).await.unwrap(), Done::default(), "the lease holds");
        w.clock.advance(300);
        assert_eq!(
            place::run(&w.store, &disks, w.ctx().now).await.unwrap(),
            Done { provisioned: 1, ..Done::default() }
        );
        assert_eq!(place::run(&w.store, &disks, w.ctx().now).await.unwrap(), Done::default(), "nothing left");
        let calls = disks.calls.lock().unwrap().clone();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0], calls[1], "the same id again: safe to repeat");
        assert_eq!((calls[0].1, calls[0].2.as_str()), (ACME, r#"{"db":"a"}"#));
        let p = place::at(&w.store, ACME).await.unwrap();
        assert_eq!((p.state, p.generation), (PlaceState::Active, 1));
        assert_eq!(auth_chad_recovery::deliver(&w.store, &NoMail, w.ctx().now).await.unwrap(), 0, "no mail");
    });
}

struct NoMail;

impl auth_chad_recovery::Mailer for NoMail {
    async fn send(&self, _: auth_chad_recovery::Mail<'_>) -> bool {
        unreachable!()
    }
}

async fn active(w: &World, disks: &Disks) {
    let made = place::create(&w.ctx(), &mut w.draws(), ACME, "1").unwrap();
    done(w, Decision { out: (), writes: made }).await;
    *disks.answer.lock().unwrap() = true;
    place::run(&w.store, disks, w.ctx().now).await.unwrap();
}

#[test]
fn a_move_answers_moving_and_ends_with_a_new_generation() {
    block_on(async {
        let w = World::default();
        let disks = Disks::default();
        active(&w, &disks).await;
        let old = done(&w, place::begin_move(&w.ctx(), &w.store, &mut w.draws(), ACME).await.unwrap()).await;
        assert_eq!(old.place, "1");
        assert_eq!(code(place::at(&w.store, ACME).await), Some(Code::Moving));
        assert_eq!(code(place::begin_move(&w.ctx(), &w.store, &mut w.draws(), ACME).await), Some(Code::Conflict));
        done(&w, place::cancel_move(&w.store, ACME).await.unwrap()).await;
        assert_eq!(place::at(&w.store, ACME).await.unwrap().generation, 1);
        done(&w, place::begin_move(&w.ctx(), &w.store, &mut w.draws(), ACME).await.unwrap()).await;
        let too_big = "x".repeat(place::MAX_PLACE + 1);
        assert_eq!(
            code(place::finish_move(&w.ctx(), &w.store, &mut w.draws(), ACME, &too_big).await),
            Some(Code::InvalidRequest)
        );
        done(&w, place::finish_move(&w.ctx(), &w.store, &mut w.draws(), ACME, "2").await.unwrap()).await;
        let p = place::at(&w.store, ACME).await.unwrap();
        assert_eq!((p.place.as_str(), p.generation), ("2", 2));
        assert_eq!(code(place::finish_move(&w.ctx(), &w.store, &mut w.draws(), ACME, "3").await), Some(Code::Conflict));
    });
}

#[test]
fn a_removed_place_is_gone_for_requests_at_once_and_for_good_after_its_data() {
    block_on(async {
        let w = World::default();
        let disks = Disks::default();
        active(&w, &disks).await;
        done(&w, place::remove(&w.ctx(), &w.store, &mut w.draws(), ACME).await.unwrap()).await;
        assert_eq!(code(place::at(&w.store, ACME).await), Some(Code::NotFound));
        assert_eq!(place::in_states(&w.store, PlaceState::Removing).await.unwrap().len(), 1);
        done(&w, place::remove(&w.ctx(), &w.store, &mut w.draws(), ACME).await.unwrap()).await;
        assert_eq!(place::run(&w.store, &disks, w.ctx().now).await.unwrap(), Done { removed: 1, ..Done::default() });
        assert_eq!((w.store.count("places"), w.store.count("outbox")), (0, 0));
    });
}

#[test]
fn work_for_a_place_that_was_removed_first_does_not_provision_it() {
    block_on(async {
        let w = World::default();
        let made = place::create(&w.ctx(), &mut w.draws(), ACME, "1").unwrap();
        done(&w, Decision { out: (), writes: made }).await;
        done(&w, place::remove(&w.ctx(), &w.store, &mut w.draws(), ACME).await.unwrap()).await;
        let disks = Disks::default();
        *disks.answer.lock().unwrap() = true;
        assert_eq!(place::run(&w.store, &disks, w.ctx().now).await.unwrap(), Done { removed: 1, ..Done::default() });
        let kinds: Vec<_> = disks.calls.lock().unwrap().iter().map(|c| c.0.clone()).collect();
        assert_eq!(kinds, ["remove"]);
        assert_eq!((w.store.count("places"), w.store.count("outbox")), (0, 0));
    });
}
