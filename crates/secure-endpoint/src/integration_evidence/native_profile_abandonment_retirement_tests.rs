//! Synthetic custody rejection only; no typed consent can be constructed here.
use super::*;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_native_retirement_requires_actual_completed_typed_consent() {
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in 0..3 {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
        let local = LocalSet::new();
        let mut f = Fixture::new(&local, &registry);
        let (setup, value, intake, mut owner) = retained(&mut f);
        if case == 1 {
            owner
                .reserve_native_authentication(&f.native, &f.intent)
                .unwrap();
        }
        let job = (case == 2).then(|| {
            owner
                .fixture_fresh_authentication_job(&f.native, &f.intent)
                .unwrap()
        });
        if let Some(job) = &job {
            job.borrow_mut().check().unwrap();
        }
        let mut borrowed = false;
        assert!(
            owner
                .fixture_begin_output_retirement(&mut f.core, &f.native, &f.intent)
                .is_err()
        );
        assert!(
            owner
                .with_native_entry(&f.native, &f.intent, |_| borrowed = true)
                .is_err()
        );
        assert!(!borrowed);
        if let Some(job) = &job {
            assert!(job.borrow_mut().check().is_err());
            assert!(!job.borrow().attempt.is_pending());
        }
        f.replies.assert_contact_queue_drained();
        f.core.close();
        drop((owner, job, value, intake, setup));
        f.finish(&local).await;
    }
}
