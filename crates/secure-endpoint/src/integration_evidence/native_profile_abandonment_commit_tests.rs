//! Adversarial fixed-commit tests; actual consent comes only from the admitted host.
use super::*;
#[path = "native_profile_abandonment_outcome_tests.rs"]
mod outcome_tests;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_commit_cannot_use_backing_or_unfinished_job_as_consent() {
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
        let renderer = rustix::process::pidfd_open(
            rustix::process::getpid(),
            rustix::process::PidfdFlags::empty(),
        )
        .unwrap();
        assert!(
            owner
                .fixture_begin_commit(&f.native, &f.intent, renderer)
                .is_err()
        );
        let mut exposed = false;
        assert!(
            owner
                .with_native_entry(&f.native, &f.intent, |_| exposed = true)
                .is_err()
        );
        assert!(!exposed);
        if let Some(job) = &job {
            assert!(job.borrow_mut().check().is_err());
        }
        f.replies.assert_contact_queue_drained();
        f.core.close();
        drop((owner, job, value, intake, setup));
        f.finish(&local).await;
    }
}
