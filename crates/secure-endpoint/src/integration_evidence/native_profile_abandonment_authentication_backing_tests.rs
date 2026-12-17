//! Original native/request accounting only, not actual account/PAM admission.
use super::*;
use std::sync::atomic::Ordering;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn authentication_backing_native_stale_work_cannot_consume_a_buffered_debit_or_dispatch() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for consume in [false, true] {
        for close in [false, true] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (setup, value, intake, mut owner) = retained(&mut f);
            owner
                .reserve_native_authentication(&f.native, &f.intent)
                .unwrap();
            if consume {
                owner.fixture_attempt().fixture_ready_without_debit();
            }
            if close {
                f.core.close();
            } else {
                owner.refuse_unavailable().unwrap();
            }
            let attempt = owner.fixture_attempt();
            if consume {
                assert!(attempt.consume(&[7; 32], 1000).is_err());
            } else {
                assert!(
                    attempt
                        .advance(
                            &[7; 32],
                            1000,
                            std::time::Instant::now() + Duration::from_secs(5)
                        )
                        .is_err()
                );
            }
            assert!(attempt.failed());
            assert!(!attempt.is_pending());
            assert!(attempt.poll_cleanup());
            f.core.close();
            drop((owner, value, intake, setup));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn authentication_backing_native_reserves_once_without_requery_or_strong_native_lease() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (setup, value, intake, mut owner) = retained(&mut f);
    let weak = Rc::downgrade(f.native.binding.as_ref().unwrap());
    let strong = weak.strong_count();
    owner
        .reserve_native_authentication(&f.native, &f.intent)
        .unwrap();
    assert_eq!(weak.strong_count(), strong);
    owner
        .with_native_entry(&f.native, &f.intent, |_| ())
        .unwrap();
    assert!(!owner.fixture_attempt().configured());
    assert!(!owner.fixture_attempt().is_pending());
    f.replies.assert_empty();
    assert!(
        owner
            .reserve_native_authentication(&f.native, &f.intent)
            .is_err()
    );
    assert!(
        owner
            .with_native_entry(&f.native, &f.intent, |_| ())
            .is_err()
    );
    f.core.close();
    drop((owner, value, intake, setup));
    f.finish(&local).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn authentication_backing_native_original_losses_refuse_before_and_after_reservation() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for reserved in [false, true] {
        for cut in 0..8 {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let local = LocalSet::new();
            let mut f = Fixture::new(&local, &registry);
            let (mut setup, value, intake, mut owner) = retained(&mut f);
            if reserved {
                owner
                    .reserve_native_authentication(&f.native, &f.intent)
                    .unwrap();
            }
            match cut {
                0..=5 => lose(&mut f, cut).await,
                6 => invalidate_snapshot(&f),
                7 => drop(setup.page.take()),
                _ => unreachable!(),
            }
            if reserved {
                assert!(
                    owner
                        .with_native_entry(&f.native, &f.intent, |_| ())
                        .is_err()
                );
            } else {
                assert!(
                    owner
                        .reserve_native_authentication(&f.native, &f.intent)
                        .is_err()
                );
            }
            assert!(
                owner
                    .reserve_native_authentication(&f.native, &f.intent)
                    .is_err()
            );
            f.replies.assert_contact_queue_drained();
            f.core.close();
            drop((owner, value, intake, setup));
            f.finish(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn authentication_backing_native_foreign_owners_permanently_retire_original() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..2 {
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
        let (setup, value, intake, mut owner) = retained(&mut a);
        assert!(
            owner
                .reserve_native_authentication(
                    if cut == 0 { &b.native } else { &a.native },
                    if cut == 1 { &b.intent } else { &a.intent },
                )
                .is_err()
        );
        assert!(
            owner
                .reserve_native_authentication(&a.native, &a.intent)
                .is_err()
        );
        a.core.close();
        b.core.close();
        drop((owner, value, intake, setup));
        a.finish(&local).await;
        b.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn authentication_backing_native_actual_pending_worker_survives_owner_drop_without_pool_reuse()
 {
    let _serial = PROFILE_TEST.lock().unwrap();
    for panic in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (setup, value, intake, mut owner) = retained(&mut f);
        owner
            .reserve_native_authentication(&f.native, &f.intent)
            .unwrap();
        let (send, done) = owner
            .fixture_attempt()
            .fixture_pending_charged_worker(panic);
        assert!(owner.fixture_attempt().is_pending());
        owner.refuse_unavailable().unwrap();
        f.core.close();
        drop((owner, value, intake, setup));
        f.finish(&local).await;
        assert!(!done.load(Ordering::Acquire));
        assert!(StoragePoolV1::new().is_err());
        send.send(()).unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !done.load(Ordering::Acquire) {
            assert!(std::time::Instant::now() < end);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(StoragePoolV1::new().is_ok());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn authentication_backing_native_cleanup_retains_accounting_until_actual_join_and_drop() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for panic in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (setup, value, intake, mut owner) = retained(&mut f);
        owner
            .reserve_native_authentication(&f.native, &f.intent)
            .unwrap();
        let (send, _) = owner
            .fixture_attempt()
            .fixture_pending_charged_worker(panic);
        owner.fixture_attempt().begin_cleanup();
        assert!(!owner.fixture_attempt().poll_cleanup());
        send.send(()).unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !owner.fixture_attempt().poll_cleanup() {
            assert!(std::time::Instant::now() < end);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert!(!owner.fixture_attempt().is_pending());
        assert_eq!(owner.fixture_attempt().failed(), panic);
        f.core.close();
        drop((value, intake, setup));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_err());
        drop(owner);
        assert!(StoragePoolV1::new().is_ok());
    }
}
