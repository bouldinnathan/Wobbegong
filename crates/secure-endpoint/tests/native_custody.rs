#![cfg(feature = "native-linux-integration-evidence")]

//! Opt-in Secret Service/native-storage lifecycle evidence.
//!
//! These tests never contact the native service unless the explicit harness
//! flag and private root are supplied.

use std::path::{Path, PathBuf};

use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceUnlockStateV1, NativeFirstDeviceSessionV1, PRODUCTION_FIRST_DEVICE_CREATION_ENABLED,
    PRODUCTION_PRIVATE_ROLE_UNLOCK_ENABLED,
};
use wobbegong_secure_repository::RepositoryProfile;
use wobbegong_secure_repository_linux::{NativeRepositoryConfig, SecretStoreHandle};

#[cfg(target_os = "linux")]
#[path = "native_custody/copied_restore.rs"]
mod copied_restore;

#[cfg(target_os = "linux")]
#[path = "native_custody/lifecycle.rs"]
mod lifecycle;

#[cfg(target_os = "linux")]
#[path = "native_custody/replacement.rs"]
mod replacement;

#[cfg(target_os = "linux")]
#[path = "native_custody/filesystem.rs"]
mod filesystem;

#[cfg(target_os = "linux")]
#[path = "native_custody/keyring_filesystem.rs"]
mod keyring_filesystem;

#[cfg(target_os = "linux")]
#[path = "native_custody/service_crashes.rs"]
mod service_crashes;

#[cfg(all(target_os = "linux", feature = "native-device-recovery-cli"))]
#[path = "native_custody/recovery_cli.rs"]
mod recovery_cli;

#[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
#[path = "native_custody/recovery_quic_guest.rs"]
mod recovery_quic_guest;

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-initialization-evidence"
))]
#[path = "native_custody/profile_initialization.rs"]
mod profile_initialization;

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-profile-initialization-evidence",
    feature = "native-linux-selected-unlock-evidence"
))]
#[path = "native_custody/selected_unlock.rs"]
mod selected_unlock;

#[test]
fn locked_session_is_redacted_and_all_product_gates_remain_closed() {
    let session = NativeFirstDeviceSessionV1::locked();
    assert_eq!(session.state(), FirstDeviceUnlockStateV1::Locked);
    assert_eq!(
        format!("{session:?}"),
        "NativeFirstDeviceSessionV1([redacted])"
    );
    const {
        assert!(!PRODUCTION_FIRST_DEVICE_CREATION_ENABLED);
        assert!(!PRODUCTION_PRIVATE_ROLE_UNLOCK_ENABLED);
    }
}

fn harness_root() -> Option<PathBuf> {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_CUSTODY_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return None;
    }
    let root = PathBuf::from(
        std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT").expect("native test root must be explicit"),
    );
    assert!(root.is_absolute(), "native harness root must be absolute");
    assert!(root.is_dir(), "native harness root must be a directory");
    Some(root)
}

fn path(root: &Path, name: &str) -> PathBuf {
    let path = root.join(name);
    assert_eq!(path.parent(), Some(root));
    path
}

fn config(path: &Path, handle: SecretStoreHandle) -> NativeRepositoryConfig {
    NativeRepositoryConfig::new(path, handle, RepositoryProfile::new(1, 1).unwrap()).unwrap()
}

// Test-only release observation; production acquisition remains nonqueued.
async fn wait_for_handle_release(fixture_handle_bytes: [u8; 32]) {
    use std::fmt::Write as _;
    let mut name = String::from("org.wobbegong.Repository.h");
    for byte in fixture_handle_bytes {
        write!(name, "{byte:02x}").unwrap();
    }
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let result = std::process::Command::new("gdbus")
            .args([
                "call",
                "--session",
                "--timeout",
                "2",
                "--dest",
                "org.freedesktop.DBus",
                "--object-path",
                "/org/freedesktop/DBus",
                "--method",
                "org.freedesktop.DBus.NameHasOwner",
                &name,
            ])
            .stdin(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "private reservation observation failed"
        );
        if result.stdout == b"(false,)\n" {
            return;
        }
        assert!(
            result.stdout == b"(true,)\n",
            "invalid private reservation observation"
        );
        assert!(
            std::time::Instant::now() < deadline,
            "private handle release timed out"
        );
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

fn set_fixture_mode(mode: &str) {
    let status = std::process::Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--timeout",
            "2",
            "--dest",
            "org.freedesktop.secrets",
            "--object-path",
            "/org/freedesktop/secrets",
            "--method",
            "org.wobbegong.TestSecretService.SetMode",
            mode,
        ])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success(), "private fixture control failed");
}

#[tokio::test]
async fn fixture_custody_failures_drop_endpoint_authority_and_never_replace_identity() {
    let Some(root) = harness_root() else {
        return;
    };
    if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    for (index, mode) in [
        "locked",
        "unavailable",
        "missing",
        "duplicate",
        "corrupt-read",
    ]
    .iter()
    .enumerate()
    {
        let database = root.join(format!("endpoint-custody-failure-{index}.db"));
        let handle_bytes = [u8::try_from(index).unwrap() + 40; 32];
        let config = config(
            &database,
            SecretStoreHandle::from_opaque_bytes(handle_bytes).unwrap(),
        );
        let mut session = NativeFirstDeviceSessionV1::locked();
        let receipt = session.create(config.clone()).await.unwrap();
        let history = session.identity_history().await.unwrap();
        assert_eq!(
            history.current_manifest().manifest().identity_root(),
            receipt.identity_root()
        );
        set_fixture_mode(mode);
        assert!(session.identity_history().await.is_err());
        let expected = if index < 2 {
            FirstDeviceUnlockStateV1::Unavailable
        } else {
            FirstDeviceUnlockStateV1::Fenced
        };
        assert_eq!(session.state(), expected);
        set_fixture_mode("normal");
        if index >= 2 {
            session.lock();
            assert_eq!(session.state(), FirstDeviceUnlockStateV1::Fenced);
            assert!(session.unlock(config.clone()).await.is_err());
        }
        wait_for_handle_release(handle_bytes).await;
        let mut reopened = NativeFirstDeviceSessionV1::locked();
        reopened.unlock(config).await.unwrap();
        assert_eq!(
            reopened.manifest().await.unwrap().identity_root(),
            receipt.identity_root()
        );
        assert_eq!(
            reopened.identity_history().await.unwrap().as_bytes(),
            history.as_bytes()
        );
    }
}

#[tokio::test]
async fn native_create_receipt_lock_restart_and_manifest() {
    let Some(root) = harness_root() else { return };
    let database = path(&root, "wobbegong-native-custody-create.db");
    assert!(
        !database.exists(),
        "private harness has stale create artifact"
    );
    let handle_bytes = [30; 32];
    let handle = SecretStoreHandle::from_opaque_bytes(handle_bytes).unwrap();
    let repository_config = config(&database, handle);

    let mut session = NativeFirstDeviceSessionV1::locked();
    let receipt = session.create(repository_config.clone()).await.unwrap();
    let manifest = session.manifest().await.unwrap();
    assert_eq!(manifest.identity_root(), receipt.identity_root());
    assert_eq!(manifest.genesis_device(), receipt.local_device());
    let history = session.identity_history().await.unwrap();
    assert_eq!(history.current_manifest().manifest(), &manifest);
    assert_eq!(history.transitions().len(), 0);
    assert_eq!(history.current_manifest().manifest().generation(), 1);
    assert_eq!(
        wobbegong_secure_identity_wire::device_bound::decode_canonical_identity_history_v2(
            history.as_bytes(),
            wobbegong_secure_identity_wire::device_bound::DeviceBoundDecodeLimits::default(),
        )
        .unwrap(),
        history
    );

    session.lock();
    assert_eq!(session.state(), FirstDeviceUnlockStateV1::Locked);
    wait_for_handle_release(handle_bytes).await;
    assert!(session.identity_history().await.is_err());

    let mut restarted = NativeFirstDeviceSessionV1::locked();
    restarted.unlock(repository_config).await.unwrap();
    let restarted_manifest = restarted.manifest().await.unwrap();
    assert_eq!(restarted_manifest.identity_root(), receipt.identity_root());
    assert_eq!(restarted_manifest.genesis_device(), receipt.local_device());
    assert_eq!(
        restarted.identity_history().await.unwrap().as_bytes(),
        history.as_bytes()
    );

    let before = std::fs::read(&database).unwrap();
    let mut duplicate = NativeFirstDeviceSessionV1::locked();
    assert!(duplicate.create(config(&database, handle)).await.is_err());
    assert!(std::fs::read(&database).unwrap().eq(&before));
    drop(restarted);
    drop(session);
    std::fs::remove_file(database).unwrap();
}

#[tokio::test]
async fn native_ready_empty_store_requires_explicit_first_device_continuation() {
    use wobbegong_secure_repository_linux::LinuxEncryptedRepository;
    let Some(root) = harness_root() else {
        return;
    };
    let database = path(&root, "custody-initialization-resume.db");
    let handle_bytes = [31; 32];
    let config = config(
        &database,
        SecretStoreHandle::from_opaque_bytes(handle_bytes).unwrap(),
    );
    let repository = LinuxEncryptedRepository::create_custodied(config.clone())
        .await
        .unwrap();
    drop(repository);
    wait_for_handle_release(handle_bytes).await;
    let before = std::fs::read(&database).unwrap();
    let mut ordinary = NativeFirstDeviceSessionV1::locked();
    assert!(ordinary.unlock(config.clone()).await.is_err());
    wait_for_handle_release(handle_bytes).await;
    assert!(std::fs::read(&database).unwrap().eq(&before));
    let mut continued = NativeFirstDeviceSessionV1::locked();
    let receipt = continued
        .resume_initialization(config.clone())
        .await
        .unwrap();
    assert_eq!(
        continued.manifest().await.unwrap().identity_root(),
        receipt.identity_root()
    );
    continued.lock();
    wait_for_handle_release(handle_bytes).await;
    let before = std::fs::read(&database).unwrap();
    let mut repeated = NativeFirstDeviceSessionV1::locked();
    assert!(
        repeated
            .resume_initialization(config.clone())
            .await
            .is_err()
    );
    assert!(std::fs::read(&database).unwrap().eq(&before));
    wait_for_handle_release(handle_bytes).await;
    let mut restored = NativeFirstDeviceSessionV1::locked();
    restored.unlock(config).await.unwrap();
    assert_eq!(
        restored.manifest().await.unwrap().identity_root(),
        receipt.identity_root()
    );
}

#[tokio::test]
async fn native_same_handle_is_exclusive_and_missing_unlock_does_not_create() {
    let Some(root) = harness_root() else { return };
    let first_path = path(&root, "wobbegong-native-custody-fence-a.db");
    let second_path = path(&root, "wobbegong-native-custody-fence-b.db");
    let missing_path = path(&root, "wobbegong-native-custody-missing.db");
    assert!(!first_path.exists() && !second_path.exists() && !missing_path.exists());
    let handle = SecretStoreHandle::generate().unwrap();
    let mut first = NativeFirstDeviceSessionV1::locked();
    first.create(config(&first_path, handle)).await.unwrap();

    let mut competing = NativeFirstDeviceSessionV1::locked();
    let (competing_result, owner_refresh) = tokio::join!(
        competing.create(config(&second_path, handle)),
        first.refresh(),
    );
    assert!(competing_result.is_err());
    assert!(owner_refresh.is_ok());
    assert!(!second_path.exists());

    let mut missing = NativeFirstDeviceSessionV1::locked();
    assert!(missing.unlock(config(&missing_path, handle)).await.is_err());
    assert!(!missing_path.exists());

    drop(first);
    std::fs::remove_file(first_path).unwrap();
}

#[tokio::test]
async fn native_stale_database_restore_refuses_identity_replacement_and_exact_restore_unlocks() {
    use wobbegong_secure_repository_linux::LinuxEncryptedRepository;

    let Some(root) = harness_root() else { return };
    let database = path(&root, "native-stale-database-restore.db");
    assert!(!database.exists());
    let handle_bytes = [32; 32];
    let handle = SecretStoreHandle::from_opaque_bytes(handle_bytes).unwrap();
    let config = config(&database, handle);

    let repository = LinuxEncryptedRepository::create_custodied(config.clone())
        .await
        .unwrap();
    drop(repository);
    wait_for_handle_release(handle_bytes).await;
    let stale = std::fs::read(&database).unwrap();
    assert_ne!(stale.len(), 0);

    let mut session = NativeFirstDeviceSessionV1::locked();
    let receipt = session.resume_initialization(config.clone()).await.unwrap();
    let manifest = session.manifest().await.unwrap();
    assert_eq!(manifest.identity_root(), receipt.identity_root());
    assert_eq!(manifest.genesis_device(), receipt.local_device());
    session.lock();
    wait_for_handle_release(handle_bytes).await;
    let committed = std::fs::read(&database).unwrap();
    assert!(!stale.eq(&committed));

    std::fs::write(&database, &stale).unwrap();
    let mut refused = NativeFirstDeviceSessionV1::locked();
    assert!(refused.unlock(config.clone()).await.is_err());
    assert_eq!(refused.state(), FirstDeviceUnlockStateV1::Fenced);
    assert!(std::fs::read(&database).unwrap().eq(&stale));
    wait_for_handle_release(handle_bytes).await;

    std::fs::write(&database, &committed).unwrap();
    let mut restored = NativeFirstDeviceSessionV1::locked();
    restored.unlock(config).await.unwrap();
    let restored_manifest = restored.manifest().await.unwrap();
    assert_eq!(restored_manifest.identity_root(), receipt.identity_root());
    assert_eq!(restored_manifest.genesis_device(), receipt.local_device());
    drop(restored);
    std::fs::remove_file(database).unwrap();
}

#[test]
#[ignore = "private fixture subprocess only"]
fn native_endpoint_initialization_crash_worker() {
    use std::io::Write as _;
    if std::env::var_os("WOBBEGONG_NATIVE_CRASH_ENDPOINT_WORKER").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    let root = harness_root().expect("explicit private harness required");
    assert_eq!(
        std::env::var("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref(),
        Ok("1")
    );
    let index: u8 = std::env::var("WOBBEGONG_NATIVE_CRASH_ENDPOINT_INDEX")
        .unwrap()
        .parse()
        .unwrap();
    assert!(index < 2);
    let repository_config = config(
        &root.join(format!("endpoint-initialization-cut-{index}.db")),
        SecretStoreHandle::from_opaque_bytes([70 + index; 32]).unwrap(),
    );
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(async {
            let mut session = NativeFirstDeviceSessionV1::locked();
            let result = session.resume_initialization(repository_config).await;
            assert!(
                index == 1 && result.is_err(),
                "private worker returned outside its cut"
            );
        });
    let mut marker = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(root.join(format!("endpoint-initialization-cut-{index}.ready")))
        .unwrap();
    marker.write_all(b"initialization-refused\n").unwrap();
    marker.sync_all().unwrap();
    loop {
        std::thread::park();
    }
}

fn fixture_pending_writes() -> u32 {
    let output = std::process::Command::new("gdbus")
        .args([
            "call",
            "--session",
            "--timeout",
            "2",
            "--dest",
            "org.freedesktop.secrets",
            "--object-path",
            "/org/freedesktop/secrets",
            "--method",
            "org.wobbegong.TestSecretService.PendingWrites",
        ])
        .stdin(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .output()
        .unwrap();
    assert!(output.status.success(), "private write observation failed");
    let text = std::str::from_utf8(&output.stdout).unwrap();
    text.trim()
        .strip_prefix("(uint32 ")
        .and_then(|value| value.strip_suffix(",)"))
        .expect("invalid private write observation")
        .parse()
        .unwrap()
}

#[tokio::test]
async fn fixture_sigkill_during_first_identity_commit_requires_reconciliation() {
    use wobbegong_secure_repository_linux::LinuxEncryptedRepository;
    let Some(root) = harness_root() else { return };
    if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    for (index, mode) in [(0_u8, "pause-write"), (1, "fail-after-write")] {
        let handle_bytes = [70 + index; 32];
        let repository_config = config(
            &root.join(format!("endpoint-initialization-cut-{index}.db")),
            SecretStoreHandle::from_opaque_bytes(handle_bytes).unwrap(),
        );
        drop(
            LinuxEncryptedRepository::create_custodied(repository_config.clone())
                .await
                .unwrap(),
        );
        wait_for_handle_release(handle_bytes).await;
        set_fixture_mode(mode);
        let mut worker = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "native_endpoint_initialization_crash_worker",
                "--ignored",
                "--test-threads=1",
            ])
            .env("WOBBEGONG_NATIVE_CRASH_ENDPOINT_WORKER", "1")
            .env("WOBBEGONG_NATIVE_CRASH_ENDPOINT_INDEX", index.to_string())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let marker = root.join(format!("endpoint-initialization-cut-{index}.ready"));
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
        let mut reached = false;
        while std::time::Instant::now() < deadline {
            if worker.try_wait().unwrap().is_some() {
                break;
            }
            if (index == 0 && fixture_pending_writes() > 0) || (index == 1 && marker.exists()) {
                reached = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let _ = worker.kill();
        let status = worker.wait().unwrap();
        // Reset this fixture even if the child missed its cut. Its parked
        // callback fails, but that is not a durable no-effect acknowledgement.
        set_fixture_mode("normal");
        assert!(
            reached && !status.success(),
            "private endpoint worker missed its cut"
        );
        if index == 1 {
            assert!(
                std::fs::read(marker)
                    .unwrap()
                    .eq(b"initialization-refused\n")
            );
        }
        wait_for_handle_release(handle_bytes).await;
        let mut session = NativeFirstDeviceSessionV1::locked();
        if index == 0 {
            assert!(session.unlock(repository_config.clone()).await.is_err());
            wait_for_handle_release(handle_bytes).await;
            let mut continuation = NativeFirstDeviceSessionV1::locked();
            assert!(
                continuation
                    .resume_initialization(repository_config.clone())
                    .await
                    .is_err()
            );
            wait_for_handle_release(handle_bytes).await;
            let failure = LinuxEncryptedRepository::open(repository_config)
                .await
                .err()
                .unwrap();
            assert_eq!(failure.code(), "WB-LNX-016");
            continue;
        }
        session.unlock(repository_config.clone()).await.unwrap();
        let manifest = session.manifest().await.unwrap();
        session.lock();
        wait_for_handle_release(handle_bytes).await;
        let mut replacement = NativeFirstDeviceSessionV1::locked();
        assert!(
            replacement
                .resume_initialization(repository_config.clone())
                .await
                .is_err()
        );
        wait_for_handle_release(handle_bytes).await;
        let mut restored = NativeFirstDeviceSessionV1::locked();
        restored.unlock(repository_config).await.unwrap();
        let after = restored.manifest().await.unwrap();
        assert_eq!(after.identity_root(), manifest.identity_root());
        assert_eq!(after.genesis_device(), manifest.genesis_device());
    }
}
