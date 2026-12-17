//! Routing observations cannot replace exact native preparation or renew ownership.
use super::*;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_dispatch_routes_exact_journal_without_consuming_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(
        &files,
        &[
            (0, "one.db", ProfileSlotIntentV1::OpenExisting),
            (1, "two.db", ProfileSlotIntentV1::OpenExisting),
        ],
    );
    let local = LocalSet::new();
    let mut a = Fixture::new(&local, &registry);
    let mut b = Fixture::in_pool(&local, &registry, ProfileSlotV1::Two, a.pool.clone());
    let mut original = Setup::new(&mut a);
    let foreign = Setup::new(&mut b);
    let work = original.work(&mut a);
    for _ in 0..2 {
        assert_eq!(
            original.page.as_ref().unwrap().matches_abandonment(&work),
            Ok(true)
        );
        assert_eq!(
            foreign.page.as_ref().unwrap().matches_abandonment(&work),
            Ok(false)
        );
    }
    a.replies.assert_empty();
    b.replies.assert_empty();
    let mut read = original
        .page
        .as_mut()
        .unwrap()
        .prepare_abandonment(&a.native, &a.intent, work)
        .unwrap();
    let result = completed_check(&original, &mut read, &mut a);
    a.core.close();
    b.core.close();
    drop((read, result, original, foreign));
    a.finish(&local).await;
    b.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_dispatch_rechecks_released_original_operation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let mut setup = Setup::new(&mut f);
    let work = setup.work(&mut f);
    assert_eq!(
        setup.page.as_ref().unwrap().matches_abandonment(&work),
        Ok(true)
    );
    release(&mut f, ReferenceKindV1::ContactOperation, &setup.name);
    assert!(
        setup
            .page
            .as_ref()
            .unwrap()
            .matches_abandonment(&work)
            .is_err()
    );
    assert!(
        setup
            .page
            .as_mut()
            .unwrap()
            .prepare_abandonment(&f.native, &f.intent, work)
            .is_err()
    );
    f.replies.assert_empty();
    f.core.close();
    drop(setup);
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_dispatch_routing_does_not_authorize_lost_native_snapshot() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for loss in 0..2 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let mut setup = Setup::new(&mut f);
        let work = setup.work(&mut f);
        // This is only core issuer identity, never a native-authority check.
        assert_eq!(
            setup.page.as_ref().unwrap().matches_abandonment(&work),
            Ok(true)
        );
        if loss == 0 {
            f.replies.advance_epoch();
            assert!(
                setup
                    .page
                    .as_mut()
                    .unwrap()
                    .prepare_abandonment(&f.native, &f.intent, work)
                    .is_err()
            );
        } else {
            let mut read = setup
                .page
                .as_mut()
                .unwrap()
                .prepare_abandonment(&f.native, &f.intent, work)
                .unwrap();
            // The snapshot is captured by preparation, not by the routing hint.
            // Loss after capture must refuse before the first native enqueue.
            invalidate_snapshot(&f);
            assert!(matches!(poll_check(&mut read, &f), Poll::Ready(Err(_))));
        }
        f.replies.assert_empty();
        f.core.close();
        drop(setup);
        f.finish(&local).await;
    }
}
