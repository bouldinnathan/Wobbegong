//! Test executable only: bounded private-volume exhaustion after root advance.
use std::cell::RefCell;
use std::io::Write as _;

use super::custody_tests::{private_native_directory, wait_for_handle_release};
use super::finalization_tests::{
    assert_pending, assert_redacted, content_mutation, erase_mutation, retained_rows, transaction,
};
use super::tests::profile;
use super::*;

#[path = "post_anchor_volume.rs"]
mod volume;

const COMPLETION: &[u8] = b"post-anchor-filesystem-v1:6\n";

#[derive(Clone, Copy)]
enum Exhaustion {
    Bytes,
    Inodes,
}

enum Fill {
    Bytes(volume::Filler),
    Inodes(volume::InodeFiller),
}

impl Fill {
    fn release(self) {
        match self {
            Self::Bytes(filler) => filler.release(),
            Self::Inodes(filler) => filler.release(),
        }
    }
}

struct Armed {
    handle: SecretStoreHandle,
    test_root: PathBuf,
    volume: PathBuf,
    exhaustion: Exhaustion,
    fill: Option<Fill>,
}

thread_local! { static ARMED: RefCell<Option<Armed>> = const { RefCell::new(None) }; }

struct Guard {
    handle: SecretStoreHandle,
    // A thread-local arm must never be moved to another worker for cleanup.
    _not_send: std::marker::PhantomData<std::rc::Rc<()>>,
}

impl Guard {
    fn arm(
        test_root: &Path,
        volume: &Path,
        handle: SecretStoreHandle,
        exhaustion: Exhaustion,
    ) -> Self {
        assert!(
            post_anchor_requested(),
            "private post-anchor opt-in required"
        );
        assert!(
            private_native_directory().is_some_and(|path| path == test_root),
            "private test root mismatch"
        );
        volume::validate_volume(test_root, volume);
        ARMED.with_borrow_mut(|slot| {
            assert!(slot.is_none(), "nested post-anchor fixture");
            *slot = Some(Armed {
                handle,
                test_root: test_root.to_owned(),
                volume: volume.to_owned(),
                exhaustion,
                fill: None,
            });
        });
        Self {
            handle,
            _not_send: std::marker::PhantomData,
        }
    }

    fn observed(&self) -> bool {
        ARMED.with_borrow(|slot| {
            slot.as_ref()
                .is_some_and(|value| value.handle == self.handle && value.fill.is_some())
        })
    }

    fn release(self) {
        let mut armed = ARMED.with_borrow_mut(|slot| {
            assert!(
                slot.as_ref()
                    .is_some_and(|value| value.handle == self.handle),
                "post-anchor fixture identity mismatch"
            );
            slot.take().expect("post-anchor fixture absent")
        });
        armed
            .fill
            .take()
            .expect("post-anchor fixture not reached")
            .release();
    }
}

impl Drop for Guard {
    fn drop(&mut self) {
        ARMED.with_borrow_mut(|slot| {
            if slot
                .as_ref()
                .is_some_and(|value| value.handle == self.handle)
            {
                slot.take();
            }
        });
    }
}

fn post_anchor_requested() -> bool {
    std::env::var_os("WOBBEGONG_RUN_NATIVE_POST_ANCHOR_TEST").as_deref()
        == Some(std::ffi::OsStr::new("1"))
}

// The only call sites are cfg(test), after successful write_root_exact and
// handle validation, before finalize_pending. No callback/command/key is taken
// from the environment, and only the exact armed repository can consume it.
pub(super) fn after_anchor_advance(handle: SecretStoreHandle) {
    ARMED.with_borrow_mut(|slot| {
        let Some(armed) = slot.as_mut() else {
            return;
        };
        if armed.handle != handle {
            return;
        }
        assert!(armed.fill.is_none(), "post-anchor fixture reused");
        assert!(post_anchor_requested(), "private post-anchor opt-in lost");
        assert!(
            private_native_directory().is_some_and(|path| path == armed.test_root),
            "private test root mismatch"
        );
        armed.fill = Some(match armed.exhaustion {
            Exhaustion::Bytes => {
                Fill::Bytes(volume::Filler::exhaust(&armed.test_root, &armed.volume))
            }
            Exhaustion::Inodes => Fill::Inodes(volume::InodeFiller::exhaust(
                &armed.test_root,
                &armed.volume,
            )),
        });
    });
}

async fn assert_failed(
    repository: &mut Backend,
    original: &RootRecord,
    handle: SecretStoreHandle,
) -> RootRecord {
    assert!(repository.fenced);
    assert_eq!(repository.anchor(), original.anchor);
    let mut root = read_root(handle).await.unwrap();
    assert_eq!(
        root.anchor.generation().get(),
        original.anchor.generation().get() + 1
    );
    let next = root.anchor;
    root.anchor = original.anchor;
    assert!(
        root.fingerprint().unwrap() == original.fingerprint().unwrap(),
        "fixture custody changed"
    );
    root.anchor = next;
    assert_pending(
        &repository.connection,
        &root.anchor_key,
        original.anchor,
        next,
    );
    assert_eq!(
        repository
            .read_sealed(next.generation())
            .err()
            .unwrap()
            .code(),
        "WB-LNX-017"
    );
    assert_eq!(
        repository.contract_model().err().unwrap().code(),
        "WB-LNX-017"
    );
    assert_eq!(
        repository
            .verify_secure_state(next)
            .await
            .err()
            .unwrap()
            .code(),
        "WB-LNX-017"
    );
    let mut called = false;
    assert_eq!(
        repository
            .with_endpoint_wrapping_keys(next, |_, _| {
                called = true;
            })
            .await
            .err()
            .unwrap()
            .code(),
        "WB-LNX-017"
    );
    assert!(!called);
    root
}

async fn reopen(config: NativeRepositoryConfig, root: &RootRecord) -> Backend {
    wait_for_handle_release(config.secret_handle()).await;
    let mut repository = Backend::open(config).await.unwrap();
    assert_eq!(
        repository.recovery_status(),
        RecoveryStatus::FinalizedAnchoredCommit
    );
    assert_eq!(repository.anchor(), root.anchor);
    assert!(
        repository.root_fingerprint == root.fingerprint().unwrap(),
        "fixture custody changed on reopen"
    );
    repository.verify_secure_state(root.anchor).await.unwrap();
    repository
}

async fn structured_case(
    test_root: &Path,
    volume: &Path,
    index: usize,
    exhaustion: Exhaustion,
    erase: bool,
) {
    let config = NativeRepositoryConfig::new(
        volume.join(format!("post-anchor-structured-{index}.db")),
        SecretStoreHandle::generate().unwrap(),
        profile(),
    )
    .unwrap();
    let mut repository = Backend::create_custodied(config.clone()).await.unwrap();
    if erase {
        let anchor = repository.anchor();
        repository
            .commit_transaction(anchor, transaction(anchor, content_mutation()))
            .await
            .unwrap();
    }
    let original = read_root(config.secret_handle()).await.unwrap();
    let prior_rows = retained_rows(&repository.connection);
    let mutation = if erase {
        erase_mutation()
    } else {
        content_mutation()
    };
    let change = transaction(original.anchor, mutation);
    let mut model = repository.contract_model().unwrap().clone();
    let next = evidence_anchor(model.transact(change.clone()).unwrap().anchor());
    let expected = encode_snapshot_v1(&model).unwrap();
    let guard = Guard::arm(test_root, volume, config.secret_handle(), exhaustion);
    let Err(error) = repository
        .commit_transaction(original.anchor, change.clone())
        .await
    else {
        panic!("post-anchor exhaustion unexpectedly committed");
    };
    assert!(guard.observed(), "post-anchor exhaustion not observed");
    assert_redacted(error, "WB-LNX-016");
    let root = assert_failed(&mut repository, &original, config.secret_handle()).await;
    assert_eq!(root.anchor, next);
    let pending = retained_rows(&repository.connection);
    assert_eq!(pending.len(), prior_rows.len() + 1);
    assert!(
        pending[..prior_rows.len()] == prior_rows,
        "fixture prior snapshot changed"
    );
    assert!(
        pending.last().unwrap().1 == expected.as_bytes(),
        "fixture pending snapshot changed"
    );
    assert_eq!(
        repository
            .commit_transaction(original.anchor, change)
            .await
            .err()
            .unwrap()
            .code(),
        "WB-LNX-017"
    );
    drop(repository);
    guard.release();
    let reopened = reopen(config.clone(), &root).await;
    assert!(
        encode_snapshot_v1(reopened.contract_model().unwrap())
            .unwrap()
            .as_bytes()
            == expected.as_bytes(),
        "fixture recovered snapshot changed"
    );
    let rows = retained_rows(&reopened.connection);
    assert_eq!(rows.len(), 1);
    assert!(
        rows[0] == *pending.last().unwrap(),
        "fixture finalized snapshot changed"
    );
    drop(reopened);
    wait_for_handle_release(config.secret_handle()).await;
    let reopened = Backend::open(config).await.unwrap();
    assert_eq!(reopened.recovery_status(), RecoveryStatus::Clean);
    assert_eq!(reopened.anchor(), root.anchor);
}

async fn opaque_case(test_root: &Path, volume: &Path, index: usize, exhaustion: Exhaustion) {
    let config = NativeRepositoryConfig::new(
        volume.join(format!("post-anchor-opaque-{index}.db")),
        SecretStoreHandle::generate().unwrap(),
        profile(),
    )
    .unwrap();
    let mut repository = Backend::create_custodied(config.clone()).await.unwrap();
    let original = read_root(config.secret_handle()).await.unwrap();
    let sealed = SealedState::from_sealed_bytes(b"synthetic-post-anchor-sealed").unwrap();
    let guard = Guard::arm(test_root, volume, config.secret_handle(), exhaustion);
    let Err(error) = repository.commit(original.anchor, &sealed).await else {
        panic!("post-anchor exhaustion unexpectedly committed");
    };
    assert!(guard.observed(), "post-anchor exhaustion not observed");
    assert_redacted(error, "WB-LNX-016");
    let root = assert_failed(&mut repository, &original, config.secret_handle()).await;
    assert_eq!(
        repository
            .commit(original.anchor, &sealed)
            .await
            .err()
            .unwrap()
            .code(),
        "WB-LNX-017"
    );
    drop(repository);
    guard.release();
    let reopened = reopen(config.clone(), &root).await;
    assert!(
        reopened
            .read_sealed(root.anchor.generation())
            .unwrap()
            .unwrap()
            .as_bytes()
            == sealed.as_bytes(),
        "fixture retained bytes changed"
    );
    let rows: u32 = reopened
        .connection
        .query_row("SELECT COUNT(*) FROM sealed_commits", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 1);
    drop(reopened);
    wait_for_handle_release(config.secret_handle()).await;
    let reopened = Backend::open(config).await.unwrap();
    assert_eq!(reopened.recovery_status(), RecoveryStatus::Clean);
    assert_eq!(reopened.anchor(), root.anchor);
}

#[tokio::test]
async fn native_post_anchor_exhaustion() {
    if !post_anchor_requested() {
        return;
    }
    let test_root = private_native_directory().expect("private post-anchor harness required");
    let volume = PathBuf::from(
        std::env::var_os("WOBBEGONG_NATIVE_FILESYSTEM_ROOT").expect("private volume required"),
    );
    volume::validate_volume(&test_root, &volume);
    let marker = test_root.join("post-anchor-filesystem-complete.ready");
    assert!(
        matches!(fs::symlink_metadata(&marker), Err(error) if error.kind() == io::ErrorKind::NotFound)
    );
    let mut index = 0;
    for exhaustion in [Exhaustion::Bytes, Exhaustion::Inodes] {
        structured_case(&test_root, &volume, index, exhaustion, false).await;
        index += 1;
        structured_case(&test_root, &volume, index, exhaustion, true).await;
        index += 1;
        opaque_case(&test_root, &volume, index, exhaustion).await;
        index += 1;
    }
    assert_eq!(index, 6);
    volume::validate_volume(&test_root, &volume);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(nix::libc::O_NOFOLLOW)
        .open(marker)
        .unwrap();
    file.write_all(COMPLETION).unwrap();
    file.sync_all().unwrap();
}

fn synthetic_arm() -> Guard {
    let handle = SecretStoreHandle::from_opaque_bytes([93; 32]).unwrap();
    ARMED.with_borrow_mut(|slot| {
        assert!(slot.is_none());
        *slot = Some(Armed {
            handle,
            test_root: PathBuf::from("/nonexistent-test-context"),
            volume: PathBuf::from("/nonexistent-test-context/filesystem"),
            exhaustion: Exhaustion::Bytes,
            fill: None,
        });
    });
    Guard {
        handle,
        _not_send: std::marker::PhantomData,
    }
}

#[test]
fn unarmed_and_wrong_handle_hooks_perform_no_volume_operation() {
    let other = SecretStoreHandle::from_opaque_bytes([94; 32]).unwrap();
    after_anchor_advance(other);
    let guard = synthetic_arm();
    after_anchor_advance(other); // Invalid paths above must not be consulted.
    assert!(!guard.observed());
    assert!(ARMED.with_borrow(|slot| slot.as_ref().unwrap().handle == guard.handle));
    drop(guard);
    assert!(ARMED.with_borrow(Option::is_none));
}

#[test]
fn arm_is_thread_local_and_guard_cleanup_does_not_cross_handles() {
    let guard = synthetic_arm();
    let handle = guard.handle;
    std::thread::spawn(move || {
        after_anchor_advance(handle);
        assert!(ARMED.with_borrow(Option::is_none));
    })
    .join()
    .unwrap();
    assert!(!guard.observed());
    let other = Guard {
        handle: SecretStoreHandle::from_opaque_bytes([95; 32]).unwrap(),
        _not_send: std::marker::PhantomData,
    };
    drop(other);
    assert!(ARMED.with_borrow(Option::is_some));
    drop(guard);
    assert!(ARMED.with_borrow(Option::is_none));
}

#[test]
fn unwinding_clears_only_the_owned_arm_without_filling_a_volume() {
    let result = std::panic::catch_unwind(|| {
        let _guard = synthetic_arm();
        panic!("synthetic unwind");
    });
    assert!(result.is_err());
    assert!(ARMED.with_borrow(Option::is_none));
}
