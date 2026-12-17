//! Controlled native replies/inactive monitor; no account, debit or PAM proof.
use super::*;
#[path = "native_profile_abandonment_commit_tests.rs"]
mod commit_tests;
#[path = "native_profile_abandonment_retirement_tests.rs"]
mod retirement_tests;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn fresh_abandonment_job_reserves_before_source_and_reuses_only_its_exact_backing() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for reserved in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (setup, value, intake, mut owner) = retained(&mut f);
        if reserved {
            owner
                .reserve_native_authentication(&f.native, &f.intent)
                .unwrap();
        }
        let weak = Rc::downgrade(f.native.binding.as_ref().unwrap());
        let count = weak.strong_count();
        let job = owner
            .fixture_fresh_authentication_job(&f.native, &f.intent)
            .unwrap();
        assert_eq!(weak.strong_count(), count);
        job.borrow_mut().check().unwrap();
        assert!(!job.borrow().attempt.configured());
        assert!(!job.borrow().attempt.is_pending());
        owner
            .with_native_entry(&f.native, &f.intent, |_| ())
            .unwrap();
        assert!(
            owner
                .fixture_fresh_authentication_job(&f.native, &f.intent)
                .is_err()
        );
        assert!(job.borrow_mut().check().is_err());
        f.replies.assert_empty();
        f.core.close();
        drop((owner, job, value, intake, setup));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn fresh_abandonment_job_original_losses_permanently_revoke_retained_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for cut in 0..9 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (mut setup, value, intake, mut owner) = retained(&mut f);
        let job = owner
            .fixture_fresh_authentication_job(&f.native, &f.intent)
            .unwrap();
        match cut {
            0..=5 => lose(&mut f, cut).await,
            6 => invalidate_snapshot(&f),
            7 => drop(setup.page.take()),
            8 => owner.refuse_unavailable().unwrap(),
            _ => unreachable!(),
        }
        assert!(job.borrow_mut().check().is_err());
        assert!(
            owner
                .with_native_entry(&f.native, &f.intent, |_| ())
                .is_err()
        );
        assert!(job.borrow_mut().check().is_err());
        assert!(!job.borrow().attempt.is_pending());
        f.replies.assert_contact_queue_drained();
        f.core.close();
        drop((owner, job, value, intake, setup));
        f.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn fresh_abandonment_job_foreign_owner_cannot_restore_original_handle() {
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
        let job = owner
            .fixture_fresh_authentication_job(&a.native, &a.intent)
            .unwrap();
        assert!(
            owner
                .with_native_entry(
                    if cut == 0 { &b.native } else { &a.native },
                    if cut == 1 { &b.intent } else { &a.intent },
                    |_| ()
                )
                .is_err()
        );
        assert!(job.borrow_mut().check().is_err());
        assert!(
            owner
                .with_native_entry(&a.native, &a.intent, |_| ())
                .is_err()
        );
        a.core.close();
        b.core.close();
        drop((owner, job, value, intake, setup));
        a.finish(&local).await;
        b.finish(&local).await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn fresh_abandonment_job_caller_drop_revokes_but_retains_actual_worker_charge() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for panic in [false, true] {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (setup, value, intake, mut owner) = retained(&mut f);
        let job = owner
            .fixture_fresh_authentication_job(&f.native, &f.intent)
            .unwrap();
        let (send, _) = job
            .borrow_mut()
            .attempt
            .fixture_pending_charged_worker(panic);
        drop(owner);
        assert!(job.borrow_mut().check().is_err());
        job.borrow_mut().begin_cleanup();
        assert!(!job.borrow_mut().attempt.poll_cleanup());
        f.core.close();
        drop((value, intake, setup));
        f.finish(&local).await;
        assert!(StoragePoolV1::new().is_err());
        send.send(()).unwrap();
        let end = std::time::Instant::now() + Duration::from_secs(5);
        while !job.borrow_mut().attempt.poll_cleanup() {
            assert!(std::time::Instant::now() < end);
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(job.borrow().attempt.join_failed(), panic);
        assert!(StoragePoolV1::new().is_err());
        drop(job);
        assert!(StoragePoolV1::new().is_ok());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn fresh_abandonment_job_lost_host_storage_cannot_be_replaced_by_equal_work() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (setup, value, intake, mut owner) = retained(&mut f);
    let job = owner
        .fixture_fresh_authentication_job(&f.native, &f.intent)
        .unwrap();
    let weak = Rc::downgrade(&job);
    drop(job);
    assert!(weak.upgrade().is_none());
    assert!(
        owner
            .with_native_entry(&f.native, &f.intent, |_| ())
            .is_err()
    );
    assert!(
        owner
            .fixture_fresh_authentication_job(&f.native, &f.intent)
            .is_err()
    );
    f.core.close();
    drop((owner, value, intake, setup));
    f.finish(&local).await;
}
