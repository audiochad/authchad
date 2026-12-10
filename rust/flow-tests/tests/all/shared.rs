use auth_chad_core::{Code, Once, Store as _, shared};
use auth_chad_flow_tests::{World, block_on};

#[test]
fn a_mark_is_good_once_until_it_expires() {
    block_on(async {
        let w = World::default();
        let now = w.ctx().now;
        let once = || Once::new(7, "dpop.k.1", now.plus(600), Code::DpopProof);
        assert_eq!(once().first_use(&w.store).await, Ok(7));
        assert_eq!(once().first_use(&w.store).await, Err(Code::DpopProof.into()));
        assert_eq!(Once::new(8, "dpop.k.2", now.plus(600), Code::DpopProof).first_use(&w.store).await, Ok(8));
        assert_eq!(Once::unmarked(9).first_use(&w.store).await, Ok(9));
        assert_eq!(w.store.prune(now.plus(600)).await.unwrap(), 2);
    });
}

#[test]
fn a_limit_counts_each_key_for_a_minute() {
    block_on(async {
        let w = World::default();
        let minute = w.ctx().now.0 / 60 * 60;
        let at = |s: u64| auth_chad_core::UnixTime(minute + s);
        for n in 0..5 {
            assert_eq!(shared::allow(&w.store, &mut w.draws(), "ip.a", at(n), 3).await.unwrap(), n < 3, "{n}");
        }
        assert!(shared::allow(&w.store, &mut w.draws(), "ip.b", at(5), 3).await.unwrap(), "another key");
        assert_eq!(w.store.count("limits"), 4, "a refused call writes nothing");
        assert!(shared::allow(&w.store, &mut w.draws(), "ip.a", at(60), 3).await.unwrap(), "a new minute");
        assert_eq!(w.store.prune(at(120)).await.unwrap(), 5);
        assert_eq!(w.store.count("limits"), 0);
    });
}

#[test]
fn a_lease_has_one_holder_until_it_expires() {
    block_on(async {
        let w = World::default();
        let now = w.ctx().now;
        let store = &w.store;
        let take = |at: u64| async move {
            let write = shared::lease(store, "job", now.plus(at), now.plus(at + 60)).await.unwrap();
            match write {
                Some(write) => store.commit(vec![write]).await.is_ok(),
                None => false,
            }
        };
        assert!(take(0).await);
        assert!(!take(59).await, "held");
        assert!(take(60).await, "expired: another holder takes it");
        w.store.commit(vec![shared::release("job")]).await.unwrap();
        assert!(take(61).await, "given back");
    });
}
