use super::*;
use crate::{CLIENT_CORE_API_VERSION, ClientCoreApi, LockStateView, SecondDeviceApprovalView};
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
};

static NEXT: AtomicUsize = AtomicUsize::new(0);
// Fork/exec for the crash child briefly inherits other threads' lock FDs.
// Keep independent filesystem fixtures from overlapping that fork window.
static FIXTURES: std::sync::Mutex<()> = std::sync::Mutex::new(());

struct Fixture {
    root: PathBuf,
    _guard: std::sync::MutexGuard<'static, ()>,
}
impl Fixture {
    fn new() -> Self {
        let guard = FIXTURES.lock().unwrap();
        let root = std::env::temp_dir().join(format!(
            "wbg-core-store-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        Self {
            root,
            _guard: guard,
        }
    }
    fn path(&self) -> PathBuf {
        self.root.join("store")
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}

fn snapshot(approved: bool) -> Snapshot {
    let mut core = ClientCoreApi::new().unwrap();
    let negotiated = core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let profile = core.create_synthetic_profile(negotiated).unwrap().handle;
    if approved {
        core.simulate_second_device_approval(profile).unwrap();
    }
    core.synthetic_restart_snapshot(negotiated, profile)
        .unwrap()
}

fn write_private(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}

#[test]
fn durable_roundtrip_exclusive_owner_and_locked_reopen() {
    let f = Fixture::new();
    let mut store = Store::open(&f.path()).unwrap();
    assert!(store.load().unwrap().is_none());
    assert!(matches!(Store::open(&f.path()), Err(StoreError::Busy)));
    assert_eq!(store.save(&snapshot(true)).unwrap(), Commit::Durable);
    assert_eq!(
        fs::metadata(f.path().join(CURRENT)).unwrap().mode() & 0o777,
        0o600
    );
    drop(store);
    let store = Store::open(&f.path()).unwrap();
    assert!(!store.recovered_staging());
    let restored = store.load().unwrap().unwrap();
    assert_eq!(restored.profile.lock_state, LockStateView::Locked);
    assert_eq!(
        restored.profile.second_device_approval,
        SecondDeviceApprovalView::Approved
    );
    assert!(!f.path().join(STAGED).exists());
}

#[test]
fn explicit_parent_creation_never_follows_links_or_changes_existing_permissions() {
    let f = Fixture::new();
    let existing = f.root.join("data");
    fs::create_dir(&existing).unwrap();
    fs::set_permissions(&existing, fs::Permissions::from_mode(0o755)).unwrap();
    let path = existing.join("new/store");
    assert!(Store::open(&path).is_err());
    drop(Store::open_with_parents(&path).unwrap());
    assert_eq!(fs::metadata(&existing).unwrap().mode() & 0o777, 0o755);
    assert_eq!(
        fs::metadata(existing.join("new")).unwrap().mode() & 0o777,
        0o700
    );
    symlink(&existing, f.root.join("alias")).unwrap();
    assert!(Store::open_with_parents(&f.root.join("alias/refused/store")).is_err());
    assert!(!existing.join("refused").exists());
}

#[test]
fn migration_requires_explicit_commit_and_bad_state_is_never_reset() {
    let f = Fixture::new();
    drop(Store::open(&f.path()).unwrap());
    let legacy = b"WBG-SYN\0\x01\x01";
    write_private(&f.path().join(CURRENT), legacy);
    let mut store = Store::open(&f.path()).unwrap();
    let restored = store.load().unwrap().unwrap();
    assert!(restored.migrated);
    assert_eq!(fs::read(f.path().join(CURRENT)).unwrap(), legacy);
    let negotiation = restored.core.negotiate(CLIENT_CORE_API_VERSION).unwrap();
    let data = restored
        .core
        .synthetic_restart_snapshot(negotiation, restored.profile.handle)
        .unwrap();
    assert_eq!(store.save(&data).unwrap(), Commit::Durable);
    drop(store);
    assert!(
        !Store::open(&f.path())
            .unwrap()
            .load()
            .unwrap()
            .unwrap()
            .migrated
    );
    for bad in [
        b"broken".to_vec(),
        b"WBG-SYN\0\x03\x01".to_vec(),
        vec![0; SNAPSHOT_BYTES + 1],
    ] {
        write_private(&f.path().join(CURRENT), &bad);
        write_private(&f.path().join(STAGED), b"partial");
        assert!(Store::open(&f.path()).is_err());
        assert_eq!(fs::read(f.path().join(CURRENT)).unwrap(), bad);
        assert_eq!(fs::read(f.path().join(STAGED)).unwrap(), b"partial");
    }
}

#[test]
fn symlinks_hardlinks_permissions_and_replaced_directory_refuse() {
    let f = Fixture::new();
    let mut store = Store::open(&f.path()).unwrap();
    assert_eq!(store.save(&snapshot(false)).unwrap(), Commit::Durable);
    drop(store);
    let link = f.root.join("link");
    symlink(f.path(), &link).unwrap();
    assert!(matches!(Store::open(&link), Err(StoreError::UnsafePath)));
    fs::set_permissions(f.path(), fs::Permissions::from_mode(0o755)).unwrap();
    assert!(matches!(
        Store::open(&f.path()),
        Err(StoreError::UnsafePath)
    ));
    fs::set_permissions(f.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let outside = f.root.join("outside");
    fs::rename(f.path().join(CURRENT), &outside).unwrap();
    symlink(&outside, f.path().join(CURRENT)).unwrap();
    let refused = Store::open(&f.path()).map(|_| "opened");
    assert_eq!(refused, Err(StoreError::UnsafePath));
    fs::remove_file(f.path().join(CURRENT)).unwrap();
    fs::hard_link(&outside, f.path().join(CURRENT)).unwrap();
    assert!(matches!(
        Store::open(&f.path()),
        Err(StoreError::UnsafePath)
    ));
    fs::remove_file(f.path().join(CURRENT)).unwrap();
    fs::rename(&outside, f.path().join(CURRENT)).unwrap();
    let mut store = Store::open(&f.path()).unwrap();
    fs::rename(f.path(), f.root.join("old")).unwrap();
    fs::create_dir(f.path()).unwrap();
    fs::set_permissions(f.path(), fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        store.save(&snapshot(true)),
        Err(StoreError::Changed)
    ));
    assert_eq!(
        fs::read(f.root.join("old").join(CURRENT)).unwrap(),
        snapshot(false).as_bytes()
    );
    assert!(!f.path().join(CURRENT).exists());
}

#[test]
fn external_change_and_staged_symlink_are_preserved() {
    let f = Fixture::new();
    let mut store = Store::open(&f.path()).unwrap();
    store.save(&snapshot(false)).unwrap();
    write_private(&f.path().join(CURRENT), snapshot(true).as_bytes());
    assert!(matches!(store.load(), Err(StoreError::Changed)));
    assert!(matches!(
        store.save(&snapshot(false)),
        Err(StoreError::Changed)
    ));
    drop(store);
    let outside = f.root.join("outside");
    write_private(&outside, b"untouched");
    symlink(&outside, f.path().join(STAGED)).unwrap();
    assert!(matches!(
        Store::open(&f.path()),
        Err(StoreError::UnsafePath)
    ));
    assert_eq!(fs::read(outside).unwrap(), b"untouched");
    assert!(f.path().join(STAGED).is_symlink());
}

#[test]
fn postcommit_path_loss_is_reported_as_published_uncertain() {
    let f = Fixture::new();
    let mut store = Store::open(&f.path()).unwrap();
    let from = f.path();
    let to = f.root.join("moved");
    store.checkpoint = Some(Box::new(move |published| {
        if published {
            fs::rename(&from, &to).unwrap();
        }
    }));
    assert_eq!(
        store.save(&snapshot(true)).unwrap(),
        Commit::PublishedUncertain
    );
    assert_eq!(
        fs::read(f.root.join("moved").join(CURRENT)).unwrap(),
        snapshot(true).as_bytes()
    );
}

#[test]
fn crash_child() {
    let Some(root) = std::env::var_os("WBG_STORE_CRASH_ROOT") else {
        return;
    };
    let phase = std::env::var("WBG_STORE_CRASH_PHASE").unwrap();
    assert!(phase == "staged" || phase == "published");
    let mut store = Store::open(Path::new(&root)).unwrap();
    store.checkpoint = Some(Box::new(move |published| {
        if published == (phase == "published") {
            std::process::exit(73);
        }
    }));
    store.save(&snapshot(true)).unwrap();
    panic!("crash checkpoint not reached");
}

#[test]
fn process_interruption_before_and_after_rename_preserves_commit_boundary() {
    for phase in ["staged", "published"] {
        let f = Fixture::new();
        let mut store = Store::open(&f.path()).unwrap();
        store.save(&snapshot(false)).unwrap();
        drop(store);
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "candidate_store::tests::crash_child",
                "--test-threads=1",
            ])
            .env("WBG_STORE_CRASH_ROOT", f.path())
            .env("WBG_STORE_CRASH_PHASE", phase)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(status.code(), Some(73));
        assert_eq!(f.path().join(STAGED).exists(), phase == "staged");
        let store = Store::open(&f.path()).unwrap();
        assert_eq!(store.recovered_staging(), phase == "staged");
        assert!(!f.path().join(STAGED).exists());
        assert_eq!(
            store
                .load()
                .unwrap()
                .unwrap()
                .profile
                .second_device_approval,
            if phase == "published" {
                SecondDeviceApprovalView::Approved
            } else {
                SecondDeviceApprovalView::Pending
            }
        );
    }
}
