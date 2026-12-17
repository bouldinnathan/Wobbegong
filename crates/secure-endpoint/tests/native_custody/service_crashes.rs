//! Endpoint -> repository -> private memory-only service crash boundaries.
//! No checkpoint, fault feature or control is added to either normal library.

use super::{config, wait_for_handle_release};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceUnlockStateV1, NativeFirstDeviceSessionV1,
};
use wobbegong_secure_repository_linux::{
    EvidenceAnchor, LinuxEncryptedRepository, NativeRepositoryConfig, RecoveryStatus,
    SecretStoreHandle,
};

const CASES: [&str; 7] = [
    "create-stored",
    "create-ready-before",
    "create-ready-after",
    "create-commit-before",
    "create-commit-after",
    "resume-commit-before",
    "resume-commit-after",
];
const WORKER: &str = "service_crashes::endpoint_service_crash_worker";
const COMPLETE: &[u8] = b"endpoint-service-crashes-ok\n";

fn checked<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| panic!("private service crash observation failed"))
}

fn absent(path: &Path) -> bool {
    fs::symlink_metadata(path).is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
}

fn private_directory(path: &Path, owner: u32) -> bool {
    path.is_absolute()
        && path.canonicalize().is_ok_and(|canonical| canonical == path)
        && fs::symlink_metadata(path).is_ok_and(|metadata| {
            metadata.is_dir() && metadata.uid() == owner && metadata.mode() & 0o7777 == 0o700
        })
}

fn exact_record(path: &Path, expected: &[u8], owner: u32) -> bool {
    let Ok(before) = fs::symlink_metadata(path) else {
        return false;
    };
    if expected.is_empty()
        || expected.len() > 64
        || !before.is_file()
        || before.uid() != owner
        || before.mode() & 0o7777 != 0o600
        || before.nlink() != 1
        || usize::try_from(before.len()).ok() != Some(expected.len())
    {
        return false;
    }
    let Ok(file) = File::open(path) else {
        return false;
    };
    let Ok(opened) = file.metadata() else {
        return false;
    };
    if !opened.is_file()
        || (
            before.dev(),
            before.ino(),
            before.uid(),
            before.mode(),
            before.nlink(),
            before.len(),
        ) != (
            opened.dev(),
            opened.ino(),
            opened.uid(),
            opened.mode(),
            opened.nlink(),
            opened.len(),
        )
    {
        return false;
    }
    let mut bytes = Vec::with_capacity(65);
    file.take(65).read_to_end(&mut bytes).is_ok() && bytes == expected
}

fn private_root() -> Option<PathBuf> {
    if std::env::var_os("WOBBEGONG_RUN_ENDPOINT_SERVICE_CRASH_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return None;
    }
    for flag in [
        "WOBBEGONG_NATIVE_CUSTODY_FIXTURE",
        "WOBBEGONG_RUN_NATIVE_CUSTODY_TEST",
        "WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST",
    ] {
        assert!(
            std::env::var_os(flag).as_deref() == Some(std::ffi::OsStr::new("1")),
            "private fixture service crash opt-in required"
        );
    }
    let tests = PathBuf::from(
        std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT")
            .expect("private service crash root required"),
    );
    let root = tests
        .parent()
        .expect("private service crash parent required");
    let owner = checked(fs::symlink_metadata(root)).uid();
    let mut status = String::new();
    checked(
        checked(File::open("/proc/self/status"))
            .take(65537)
            .read_to_string(&mut status),
    );
    assert!(status.len() <= 65536, "private process observation bound");
    let uids: Vec<_> = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .expect("private process identity required")
        .split_whitespace()
        .skip(1)
        .collect();
    assert!(
        owner != 0 && uids.len() == 4 && uids.iter().all(|uid| uid.parse::<u32>() == Ok(owner)),
        "private service crash UID mismatch"
    );
    assert!(
        tests == root.join("tests")
            && private_directory(root, owner)
            && private_directory(&tests, owner),
        "private service crash directory mismatch"
    );
    for (name, variable) in [
        ("data", "XDG_DATA_HOME"),
        ("config", "XDG_CONFIG_HOME"),
        ("cache", "XDG_CACHE_HOME"),
        ("state", "XDG_STATE_HOME"),
        ("runtime", "XDG_RUNTIME_DIR"),
    ] {
        let path = root.join(name);
        assert!(
            private_directory(&path, owner)
                && std::env::var_os(variable).as_deref() == Some(path.as_os_str()),
            "private service crash environment mismatch"
        );
    }
    assert!(
        exact_record(
            &root.join("private-marker"),
            b"wobbegong-native-custody-private-v1\n",
            owner
        ),
        "private service crash marker mismatch"
    );
    let bus = checked(fs::symlink_metadata(root.join("bus")));
    assert!(
        bus.file_type().is_socket() && bus.uid() == owner,
        "private service crash bus mismatch"
    );
    let address =
        std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("private service crash bus required");
    let expected = format!("unix:path={}", root.join("bus").display());
    assert!(
        address == expected
            || address.strip_prefix(&expected).is_some_and(|suffix| {
                suffix.strip_prefix(",guid=").is_some_and(|guid| {
                    guid.len() == 32 && guid.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            }),
        "private service crash bus mismatch"
    );
    Some(tests)
}

fn handle_bytes(index: usize) -> [u8; 32] {
    assert!(index < CASES.len(), "private service crash case invalid");
    let mut bytes = [247; 32];
    bytes[0] = u8::try_from(index).unwrap();
    bytes
}

fn configuration(directory: &Path, index: usize) -> NativeRepositoryConfig {
    config(
        &directory.join("identity.db"),
        checked(SecretStoreHandle::from_opaque_bytes(handle_bytes(index))),
    )
}

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() && self.0.kill().is_ok() {
            let _ = self.0.wait();
        }
    }
}

async fn state(proxy: &zbus::Proxy<'_>, generation: u32) -> u32 {
    checked(checked(
        tokio::time::timeout(
            Duration::from_secs(2),
            proxy.call("CrashBarrierState", &(generation,)),
        )
        .await,
    ))
}

async fn kill_blocked_worker(
    directory: &Path,
    index: usize,
    proxy: &zbus::Proxy<'_>,
    generation: u32,
) {
    let mut child = OwnedChild(checked(
        Command::new(checked(std::env::current_exe()))
            .args(["--exact", WORKER, "--ignored", "--test-threads=1"])
            .env("WOBBEGONG_SERVICE_CRASH_WORKER", "1")
            .env("WOBBEGONG_SERVICE_CRASH_CASE", index.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn(),
    ));
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        assert!(
            checked(child.0.try_wait()).is_none(),
            "private service worker exited before barrier"
        );
        match state(proxy, generation).await {
            1 => {}
            2 => break,
            _ => panic!("private service barrier lost live caller"),
        }
        assert!(Instant::now() < deadline, "private service barrier timeout");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    write_new(
        &directory.join("barrier-observed.ready"),
        b"service-crash-progress\n",
    );
    assert!(
        absent(&directory.join("worker-returned")),
        "private worker returned before kill"
    );
    // Observe liveness again after the asynchronous barrier query. Rust's Child
    // retains reaped status; an observed early exit is never accepted as a kill.
    assert!(
        checked(child.0.try_wait()).is_none(),
        "private service worker exited before kill"
    );
    checked(child.0.kill());
    assert!(
        checked(child.0.wait()).signal() == Some(9),
        "private service worker SIGKILL required"
    );
    write_new(
        &directory.join("sigkill-observed.ready"),
        b"service-crash-progress\n",
    );
    let deadline = Instant::now() + Duration::from_secs(5);
    while state(proxy, generation).await != 3 {
        assert!(
            Instant::now() < deadline,
            "private service caller disconnect timeout"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    checked(checked(
        tokio::time::timeout(
            Duration::from_secs(2),
            proxy.call::<_, _, ()>("ResetCrashBarrier", &(generation,)),
        )
        .await,
    ));
    wait_for_handle_release(handle_bytes(index)).await;
    assert!(
        absent(&directory.join("worker-returned")),
        "private killed worker returned"
    );
    write_new(
        &directory.join("caller-gone.ready"),
        b"service-crash-progress\n",
    );
}

fn write_new(path: &Path, bytes: &[u8]) {
    assert!(bytes.len() <= 64);
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path),
    );
    checked(file.write_all(bytes));
    checked(file.sync_all());
}

#[test]
#[ignore = "explicit private service crash subprocess only"]
fn endpoint_service_crash_worker() {
    assert!(
        std::env::var_os("WOBBEGONG_SERVICE_CRASH_WORKER").as_deref()
            == Some(std::ffi::OsStr::new("1")),
        "private service crash worker opt-in required"
    );
    let root = private_root().expect("private service crash harness required");
    let index = checked(checked(std::env::var("WOBBEGONG_SERVICE_CRASH_CASE")).parse::<usize>());
    assert!(index < CASES.len(), "private service crash case invalid");
    let directory = root.join(format!("endpoint-service-{index:02}"));
    assert!(private_directory(
        &directory,
        checked(fs::symlink_metadata(&root)).uid()
    ));
    checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    )
    .block_on(async {
        let mut session = NativeFirstDeviceSessionV1::locked();
        let result = if index < 5 {
            session.create(configuration(&directory, index)).await
        } else {
            session
                .resume_initialization(configuration(&directory, index))
                .await
        };
        // A complete or failed call is not the intended held-reply death.
        write_new(&directory.join("worker-returned"), b"unexpected-return\n");
        checked(result);
    });
    panic!("private service worker missed barrier");
}

async fn custody(repository: &mut LinuxEncryptedRepository) -> (EvidenceAnchor, [u8; 32]) {
    let anchor = repository.anchor();
    let keys = checked(
        repository
            .with_endpoint_wrapping_keys(anchor, |_, keys| {
                let mut hash = Sha256::new();
                for key in keys {
                    hash.update(key);
                }
                <[u8; 32]>::from(hash.finalize())
            })
            .await,
    );
    (anchor, keys)
}

async fn run_case(root: &Path, index: usize, proxy: &zbus::Proxy<'_>) {
    let directory = root.join(format!("endpoint-service-{index:02}"));
    checked(fs::DirBuilder::new().mode(0o700).create(&directory));
    write_new(
        &directory.join("started.ready"),
        b"service-crash-progress\n",
    );
    let config = configuration(&directory, index);
    let before = if index >= 5 {
        let mut repository =
            checked(LinuxEncryptedRepository::create_custodied(config.clone()).await);
        let before = custody(&mut repository).await;
        drop(repository);
        wait_for_handle_release(handle_bytes(index)).await;
        Some(before)
    } else {
        None
    };
    let generation: u32 = checked(checked(
        tokio::time::timeout(
            Duration::from_secs(2),
            proxy.call("ArmCrashBarrier", &(CASES[index],)),
        )
        .await,
    ));
    assert_eq!(state(proxy, generation).await, 1);
    kill_blocked_worker(&directory, index, proxy, generation).await;

    if matches!(index, 1 | 3 | 5) {
        Box::pin(verify_unresolved_write(&directory, config, index)).await;
        return;
    }

    // Pending creation must refuse ordinary unlock; resume only the existing
    // repository record, then separately continue endpoint identity setup.
    if index < 2 {
        if index == 0 {
            assert!(absent(&directory.join("identity.db")));
        } else {
            assert!(directory.join("identity.db").is_file());
        }
        let mut locked = NativeFirstDeviceSessionV1::locked();
        assert!(locked.unlock(config.clone()).await.is_err());
        assert_ne!(locked.state(), FirstDeviceUnlockStateV1::Unlocked);
        drop(locked);
        wait_for_handle_release(handle_bytes(index)).await;
    }
    let mut repository = checked(if index < 2 {
        LinuxEncryptedRepository::resume_creation(config.clone()).await
    } else {
        LinuxEncryptedRepository::open(config.clone()).await
    });
    let recovery = match index {
        4 | 6 => RecoveryStatus::FinalizedAnchoredCommit,
        _ => RecoveryStatus::Clean,
    };
    assert_eq!(repository.recovery_status(), recovery);
    let installed = matches!(index, 4 | 6);
    assert_eq!(
        repository.anchor().generation().get(),
        1 + u64::from(installed)
    );
    let model = checked(repository.contract_model());
    assert_eq!(model.identity_state().is_some(), installed);
    assert_eq!(model.identity_history_state().is_some(), installed);
    let after = custody(&mut repository).await;
    if let Some((anchor, keys)) = before {
        assert!(
            keys == after.1,
            "service crash replaced existing wrapping keys"
        );
        if !installed {
            assert!(anchor == after.0, "unanchored service crash advanced state");
        }
    }
    drop(repository);
    wait_for_handle_release(handle_bytes(index)).await;
    write_new(
        &directory.join("reconciled.ready"),
        b"service-crash-progress\n",
    );
    Box::pin(verify_identity_reopen(config, index, installed, after.1)).await;
    write_new(
        &directory.join("complete.ready"),
        b"service-crash-progress\n",
    );
}

async fn verify_unresolved_write(directory: &Path, config: NativeRepositoryConfig, index: usize) {
    let before = checked(fs::read(directory.join("identity.db")));
    let failure = LinuxEncryptedRepository::open(config.clone())
        .await
        .err()
        .unwrap();
    assert_eq!(
        failure.code(),
        if index == 1 {
            "WB-LNX-023"
        } else {
            "WB-LNX-016"
        }
    );
    wait_for_handle_release(handle_bytes(index)).await;
    if index == 1 {
        assert!(
            LinuxEncryptedRepository::resume_creation(config.clone())
                .await
                .is_err()
        );
        wait_for_handle_release(handle_bytes(index)).await;
    }
    let mut session = NativeFirstDeviceSessionV1::locked();
    assert!(session.unlock(config.clone()).await.is_err());
    wait_for_handle_release(handle_bytes(index)).await;
    assert!(session.resume_initialization(config).await.is_err());
    assert_ne!(session.state(), FirstDeviceUnlockStateV1::Unlocked);
    drop(session);
    wait_for_handle_release(handle_bytes(index)).await;
    assert!(
        checked(fs::read(directory.join("identity.db"))) == before,
        "unresolved service effect changed the retained candidate"
    );
    write_new(
        &directory.join("refused.ready"),
        b"service-crash-progress\n",
    );
    write_new(
        &directory.join("complete.ready"),
        b"service-crash-progress\n",
    );
}

async fn verify_identity_reopen(
    config: NativeRepositoryConfig,
    index: usize,
    installed: bool,
    keys: [u8; 32],
) {
    let mut restored = NativeFirstDeviceSessionV1::locked();
    if installed {
        checked(restored.unlock(config.clone()).await);
    } else {
        assert!(restored.unlock(config.clone()).await.is_err());
        assert_ne!(restored.state(), FirstDeviceUnlockStateV1::Unlocked);
        drop(restored);
        wait_for_handle_release(handle_bytes(index)).await;
        restored = NativeFirstDeviceSessionV1::locked();
        checked(restored.resume_initialization(config.clone()).await);
    }
    let manifest = checked(restored.manifest().await);
    restored.lock();
    wait_for_handle_release(handle_bytes(index)).await;
    let mut refused = NativeFirstDeviceSessionV1::locked();
    assert!(refused.create(config.clone()).await.is_err());
    drop(refused);
    wait_for_handle_release(handle_bytes(index)).await;
    let mut refused = NativeFirstDeviceSessionV1::locked();
    assert!(refused.resume_initialization(config.clone()).await.is_err());
    drop(refused);
    wait_for_handle_release(handle_bytes(index)).await;
    let mut repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
    assert_eq!(repository.recovery_status(), RecoveryStatus::Clean);
    assert_eq!(repository.anchor().generation().get(), 2);
    assert!(
        custody(&mut repository).await.1 == keys,
        "continuation replaced wrapping keys"
    );
    drop(repository);
    wait_for_handle_release(handle_bytes(index)).await;
    let mut final_session = NativeFirstDeviceSessionV1::locked();
    checked(final_session.unlock(config).await);
    let final_manifest = checked(final_session.manifest().await);
    assert!(
        manifest == final_manifest,
        "reopen replaced committed identity"
    );
    final_session.lock();
    wait_for_handle_release(handle_bytes(index)).await;
}

#[tokio::test]
async fn endpoint_service_boundary_crash_campaign() {
    let Some(root) = private_root() else { return };
    let completion = root.join("endpoint-service-complete.ready");
    assert!(
        absent(&completion),
        "private service completion must be fresh"
    );
    let connection = checked(zbus::Connection::session().await);
    let proxy = checked(
        zbus::Proxy::new(
            &connection,
            "org.freedesktop.secrets",
            "/org/freedesktop/secrets",
            "org.wobbegong.TestSecretService",
        )
        .await,
    );
    for index in 0..CASES.len() {
        Box::pin(run_case(&root, index, &proxy)).await;
    }
    write_new(&completion, COMPLETE);
}

#[test]
fn service_cases_and_invalid_worker_context_are_bounded() {
    assert_eq!(
        CASES
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        7
    );
    assert!(std::panic::catch_unwind(|| handle_bytes(CASES.len())).is_err());
    let result = checked(
        Command::new(checked(std::env::current_exe()))
            .args([
                "--exact",
                WORKER,
                "--ignored",
                "--test-threads=1",
                "--nocapture",
            ])
            .env_clear()
            .env("WOBBEGONG_SERVICE_CRASH_WORKER", "1")
            .env("WOBBEGONG_RUN_ENDPOINT_SERVICE_CRASH_TEST", "1")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .output(),
    );
    assert!(!result.status.success() && result.status.signal().is_none());
    assert!(result.stderr.len() <= 4096);
    assert!(
        String::from_utf8_lossy(&result.stderr)
            .contains("private fixture service crash opt-in required")
    );
}
