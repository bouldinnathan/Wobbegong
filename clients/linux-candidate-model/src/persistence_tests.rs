use super::*;
use crate::model::{Action, Model};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
// Test watchdog for real filesystem synchronization under shared CI load.
const WORKER_WAIT: Duration = Duration::from_secs(30);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!(
            "wbg-persistence-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        Self(path)
    }
    fn store(&self) -> PathBuf {
        self.0.join("store")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn start(path: &Path) -> (Worker, Startup) {
    let mut worker = Worker::start(path.to_owned()).unwrap();
    let end = Instant::now() + WORKER_WAIT;
    loop {
        if let Some(boot) = worker.poll() {
            return (worker, boot);
        }
        assert!(worker.healthy(), "synthetic worker refused during startup");
        assert!(
            Instant::now() < end,
            "synthetic worker startup deadline expired"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}
fn terminal(worker: &mut Worker) {
    let end = Instant::now() + WORKER_WAIT;
    while !worker.terminal() {
        worker.poll();
        assert!(
            Instant::now() < end,
            "synthetic worker terminal deadline expired"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn bounded_latest_save_drains_before_close_and_reopens_locked() {
    let f = Fixture::new();
    let (mut worker, boot) = start(&f.store());
    assert!(boot.restored.is_none());
    let mut model = Model::new().unwrap();
    model.dispatch(Action::Create).unwrap();
    worker.queue(model.restart_snapshot().unwrap());
    worker.poll();
    assert!(worker.active);
    model.dispatch(Action::Approve).unwrap();
    worker.queue(model.restart_snapshot().unwrap());
    model.dispatch(Action::Unlock).unwrap();
    model.dispatch(Action::SelectRoom(0)).unwrap();
    model.dispatch(Action::MarkRead).unwrap();
    let final_snapshot = model.restart_snapshot().unwrap().unwrap();
    worker.queue(Some(final_snapshot.clone()));
    assert_eq!(worker.pending.as_ref(), Some(&final_snapshot));
    worker.finish();
    terminal(&mut worker);
    assert!(worker.healthy());
    let (mut worker, boot) = start(&f.store());
    let mut restored = Model::from_restored(boot.restored.unwrap()).unwrap();
    assert!(restored.view().profile_exists);
    assert!(!restored.view().unlocked && !restored.view().selected);
    assert_eq!(
        restored.restart_snapshot().unwrap().unwrap(),
        final_snapshot
    );
    restored.dispatch(Action::Unlock).unwrap();
    assert!(restored.view().unlocked);
    restored.dispatch(Action::Close).unwrap();
    assert_eq!(
        restored.restart_snapshot().unwrap().unwrap(),
        final_snapshot
    );
    worker.finish();
    terminal(&mut worker);
}

#[test]
fn migration_and_interrupted_initial_save_have_honest_startup_states() {
    let f = Fixture::new();
    drop(Store::open(&f.store()).unwrap());
    let current = f.store().join("snapshot.db");
    fs::write(&current, b"WBG-SYN\0\x01\x01").unwrap();
    fs::set_permissions(&current, fs::Permissions::from_mode(0o600)).unwrap();
    let (mut worker, boot) = start(&f.store());
    assert!(boot.migrated && boot.restored.is_some());
    assert!(worker.label().contains("migrated"));
    assert_eq!(
        fs::read(&current).unwrap().len(),
        core_api::candidate_restart::SNAPSHOT_BYTES
    );
    worker.finish();
    terminal(&mut worker);
    fs::remove_file(current).unwrap();
    let staged = f.store().join(".snapshot-next");
    fs::write(&staged, b"partial").unwrap();
    fs::set_permissions(&staged, fs::Permissions::from_mode(0o600)).unwrap();
    let (mut worker, boot) = start(&f.store());
    assert!(boot.recovered && boot.restored.is_none());
    assert!(worker.label().contains("No committed synthetic profile"));
    worker.finish();
    terminal(&mut worker);
}

#[test]
fn corruption_refuses_startup_without_reset_and_owner_releases() {
    let f = Fixture::new();
    drop(Store::open(&f.store()).unwrap());
    let current = f.store().join("snapshot.db");
    fs::write(&current, b"malformed").unwrap();
    fs::set_permissions(&current, fs::Permissions::from_mode(0o600)).unwrap();
    let mut worker = Worker::start(f.store()).unwrap();
    terminal(&mut worker);
    assert!(!worker.healthy());
    assert!(worker.label().contains("not reset"));
    assert_eq!(fs::read(&current).unwrap(), b"malformed");
    fs::remove_file(current).unwrap();
    drop(Store::open(&f.store()).unwrap());
}

#[test]
fn closing_during_startup_never_creates_a_profile_or_accepts_later_work() {
    let f = Fixture::new();
    let mut worker = Worker::start(f.store()).unwrap();
    worker.finish();
    let mut model = Model::new().unwrap();
    model.dispatch(Action::Create).unwrap();
    worker.queue(model.restart_snapshot().unwrap());
    terminal(&mut worker);
    assert!(worker.healthy());
    assert!(Store::open(&f.store()).unwrap().load().unwrap().is_none());
}

#[test]
fn changed_disk_state_is_not_overwritten_by_queued_save() {
    let f = Fixture::new();
    let (mut worker, _) = start(&f.store());
    let current = f.store().join("snapshot.db");
    fs::write(&current, b"external").unwrap();
    fs::set_permissions(&current, fs::Permissions::from_mode(0o600)).unwrap();
    let mut model = Model::new().unwrap();
    model.dispatch(Action::Create).unwrap();
    worker.queue(model.restart_snapshot().unwrap());
    terminal(&mut worker);
    assert!(!worker.healthy());
    assert_eq!(fs::read(current).unwrap(), b"external");
}
