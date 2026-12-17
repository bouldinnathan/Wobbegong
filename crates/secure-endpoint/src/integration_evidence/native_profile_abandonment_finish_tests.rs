//! An unfinished job cannot be destroyed as a completed native outcome.
use super::*;

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn abandonment_finish_refuses_an_unfinished_authentication_job() {
    let _serial = PROFILE_TEST.lock().unwrap();
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let mut f = Fixture::new(&local, &registry);
    let (setup, value, intake, mut owner) = retained(&mut f);
    let job = owner
        .fixture_fresh_authentication_job(&f.native, &f.intent)
        .unwrap();
    assert!(owner.check_finished_request(&job).is_err());
    job.borrow_mut().check_scheduled().unwrap();
    assert!(job.borrow_mut().finish_completed().is_err());
    job.borrow_mut().check().unwrap();
    owner.refuse_unavailable().unwrap();
    assert!(job.borrow_mut().check_scheduled().is_err());
    assert!(job.borrow_mut().finish_completed().is_err());
    f.core.close();
    drop((owner, job, value, intake, setup));
    f.finish(&local).await;
}
