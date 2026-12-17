//! Retain actual native prompt ownership through cancellation and checked reaping.
use super::*;
use crate::integration_evidence::first_device::native_custody::lifecycle::contact_supervision::ContactOwner;

async fn retained_cleanup(started: bool, completed: bool) {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (intake, mut read, ceiling, _) = read(&mut f);
    let mut result = retained(&mut read, &mut f, ceiling);
    let (confirmation, mut prompt) = prepared(&mut f, &intake, &mut result);
    if started {
        prompt
            .start_component(&f.native, &f.intent, &desktop(), peer())
            .unwrap();
    }
    if completed {
        finish(&mut f, &mut prompt);
    }
    let supervisor = ContactOwner::default();
    let driver = supervisor.clone();
    driver.retain_component(prompt).unwrap();
    assert!(supervisor.has_job());
    driver.begin_cleanup();
    drop(driver);
    assert!(supervisor.has_job());
    // Enclosing application closure precedes supervisor cleanup. No expired
    // data/receipt check is used as permission to dispose of the direct child.
    f.core.close();
    drop((result, confirmation, read, intake));
    f.finish(&local).await;
    assert!(StoragePoolV1::new().is_err());
    let deadline = RealInstant::now() + RealDuration::from_secs(5);
    while !supervisor.poll_cleanup() {
        assert!(supervisor.has_job());
        assert!(RealInstant::now() < deadline);
        std::thread::sleep(RealDuration::from_millis(1));
    }
    assert!(!supervisor.has_job());
    assert!(!supervisor.failed());
    assert!(!supervisor.late());
    assert!(supervisor.configured().is_err());
    assert!(StoragePoolV1::new().is_ok());
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires admitted native registry and explicit own-build prompt fixture"]
async fn native_contact_supervision_retains_unstarted_job_until_cleanup() {
    Box::pin(retained_cleanup(false, false)).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires admitted native registry and explicit own-build prompt fixture"]
async fn native_contact_supervision_retains_started_child_after_driver_cancellation() {
    Box::pin(retained_cleanup(true, false)).await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
#[ignore = "requires admitted native registry and explicit own-build prompt fixture"]
async fn native_contact_supervision_disposes_reaped_prompt_without_reusing_receipt() {
    Box::pin(retained_cleanup(true, true)).await;
}
