//! Endpoint-unit-test-only phase cuts. No library feature or runtime override.

use super::*;
use sha2::{Digest, Sha256};
use std::cell::RefCell;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt};
use std::os::unix::process::ExitStatusExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use wobbegong_secure_identity::{DeviceId, IdentityRoot};
use wobbegong_secure_repository::RepositoryProfile;
use wobbegong_secure_repository_linux::{EvidenceAnchor, SecretStoreHandle};

const HARNESS_MARKER: &[u8] = b"wobbegong-native-custody-private-v1\n";
const COMPLETE: &[u8] = b"endpoint-phase-crashes-v2:42\n";
const WORKER_NAME: &str =
    "integration_evidence::first_device::native_custody::crash_tests::endpoint_phase_worker";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in super::super) enum Cut {
    Initializing,
    RepositoryReady,
    PreparingRoles,
    RolesGenerated,
    GenesisPrepared,
    ManifestSealed,
    PrivateEncoded,
    PrivateSealed,
    HistorySealed,
    Prepared,
    Committed,
    ManifestRestored,
    HistoryRestored,
    PrivateOpened,
    PrivateRolesRestored,
    Restored,
    Installed,
    Unlocking,
    UnlockOpened,
    UnlockRestored,
    UnlockInstalled,
}

impl Cut {
    fn label(self) -> &'static [u8] {
        match self {
            Self::Initializing => b"initializing\n",
            Self::RepositoryReady => b"repository-ready\n",
            Self::PreparingRoles => b"preparing-roles\n",
            Self::RolesGenerated => b"roles-generated\n",
            Self::GenesisPrepared => b"genesis-prepared\n",
            Self::ManifestSealed => b"manifest-sealed\n",
            Self::PrivateEncoded => b"private-encoded\n",
            Self::PrivateSealed => b"private-sealed\n",
            Self::HistorySealed => b"history-sealed\n",
            Self::Prepared => b"prepared\n",
            Self::Committed => b"committed\n",
            Self::ManifestRestored => b"manifest-restored\n",
            Self::HistoryRestored => b"history-restored\n",
            Self::PrivateOpened => b"private-opened\n",
            Self::PrivateRolesRestored => b"private-roles-restored\n",
            Self::Restored => b"restored\n",
            Self::Installed => b"installed\n",
            Self::Unlocking => b"unlocking\n",
            Self::UnlockOpened => b"unlock-opened\n",
            Self::UnlockRestored => b"unlock-restored\n",
            Self::UnlockInstalled => b"unlock-installed\n",
        }
    }

    fn committed(self) -> bool {
        matches!(
            self,
            Self::Committed
                | Self::ManifestRestored
                | Self::HistoryRestored
                | Self::PrivateOpened
                | Self::PrivateRolesRestored
                | Self::Restored
                | Self::Installed
        )
    }
}

const INIT_CUTS: [Cut; 17] = [
    Cut::Initializing,
    Cut::RepositoryReady,
    Cut::PreparingRoles,
    Cut::RolesGenerated,
    Cut::GenesisPrepared,
    Cut::ManifestSealed,
    Cut::PrivateEncoded,
    Cut::PrivateSealed,
    Cut::HistorySealed,
    Cut::Prepared,
    Cut::Committed,
    Cut::ManifestRestored,
    Cut::HistoryRestored,
    Cut::PrivateOpened,
    Cut::PrivateRolesRestored,
    Cut::Restored,
    Cut::Installed,
];
const UNLOCK_CUTS: [Cut; 8] = [
    Cut::Unlocking,
    Cut::UnlockOpened,
    Cut::ManifestRestored,
    Cut::HistoryRestored,
    Cut::PrivateOpened,
    Cut::PrivateRolesRestored,
    Cut::UnlockRestored,
    Cut::UnlockInstalled,
];
const CASES: usize = 42;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Intent {
    Create,
    Resume,
    Unlock,
}

fn scenario(index: usize) -> (Intent, Cut) {
    assert!(index < CASES, "invalid phase case");
    if index < INIT_CUTS.len() {
        (Intent::Create, INIT_CUTS[index])
    } else if index < 2 * INIT_CUTS.len() {
        (Intent::Resume, INIT_CUTS[index - INIT_CUTS.len()])
    } else {
        (Intent::Unlock, UNLOCK_CUTS[index - 2 * INIT_CUTS.len()])
    }
}

struct Worker {
    directory: PathBuf,
    cut: Cut,
}

thread_local! {
    // Only the explicitly selected ignored worker installs this. No environment
    // variable is read by a checkpoint, and no application API can install it.
    static WORKER: RefCell<Option<Worker>> = const { RefCell::new(None) };
}

pub(in super::super) fn checkpoint(cut: Cut) {
    WORKER.with_borrow(|worker| {
        if let Some(worker) = worker.as_ref().filter(|worker| worker.cut == cut) {
            write_new(&worker.directory.join("reached"), cut.label());
            loop {
                std::thread::park();
            }
        }
    });
}

fn identity_commitment(identity: IdentityRoot, device: DeviceId) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"wobbegong.test.endpoint-phase-public-identity\0");
    hash.update(identity.to_bytes());
    hash.update(device.to_bytes());
    hash.finalize().into()
}

pub(super) fn remember_identity(identity: IdentityRoot, device: DeviceId) {
    WORKER.with_borrow(|worker| {
        if let Some(worker) = worker {
            // Synthetic public identity commitment only; never private key bytes.
            write_new(
                &worker.directory.join("prepared-identity"),
                &identity_commitment(identity, device),
            );
        }
    });
}

fn checked<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| panic!("private endpoint phase observation failed"))
}

fn owned_directory(path: &Path, owner: u32) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| {
        path.is_absolute()
            && path.canonicalize().is_ok_and(|canonical| canonical == path)
            && metadata.is_dir()
            && metadata.uid() == owner
            && owner != 0
            && metadata.mode() & 0o7777 == 0o700
    })
}

fn exact_record(path: &Path, expected: &[u8], owner: u32) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.mode() & 0o7777 != 0o600
        || metadata.nlink() != 1
        || usize::try_from(metadata.len()).ok() != Some(expected.len())
        || expected.len() > 64
    {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(opened) = file.metadata() else {
        return false;
    };
    if !opened.is_file()
        || (
            opened.dev(),
            opened.ino(),
            opened.uid(),
            opened.mode(),
            opened.nlink(),
            opened.len(),
        ) != (
            metadata.dev(),
            metadata.ino(),
            metadata.uid(),
            metadata.mode(),
            metadata.nlink(),
            metadata.len(),
        )
    {
        return false;
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(65)
        .read_to_end(&mut bytes)
        .is_ok()
        && bytes == expected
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

fn test_root() -> Option<PathBuf> {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_ENDPOINT_CRASH_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return None;
    }
    assert!(
        std::env::var("WOBBEGONG_RUN_NATIVE_CUSTODY_TEST")
            .ok()
            .as_deref()
            == Some("1"),
        "private custody opt-in required"
    );
    let path = PathBuf::from(
        std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT").expect("private phase root required"),
    );
    let root = path.parent().expect("private phase parent required");
    let owner = checked(fs::symlink_metadata(root)).uid();
    // Current process identity from procfs; no new syscall/dependency or unsafe.
    let status = checked(fs::read_to_string("/proc/self/status"));
    let uids: Vec<_> = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .unwrap()
        .split_whitespace()
        .skip(1)
        .collect();
    assert!(uids.len() == 4 && uids.iter().all(|value| value.parse::<u32>() == Ok(owner)));
    assert!(
        path == root.join("tests") && owned_directory(root, owner) && owned_directory(&path, owner)
    );
    for (name, variable) in [
        ("data", "XDG_DATA_HOME"),
        ("config", "XDG_CONFIG_HOME"),
        ("cache", "XDG_CACHE_HOME"),
        ("state", "XDG_STATE_HOME"),
        ("runtime", "XDG_RUNTIME_DIR"),
    ] {
        let directory = root.join(name);
        assert!(owned_directory(&directory, owner));
        assert!(
            std::env::var_os(variable).as_deref() == Some(directory.as_os_str()),
            "private phase environment mismatch"
        );
    }
    assert!(exact_record(
        &root.join("private-marker"),
        HARNESS_MARKER,
        owner
    ));
    let bus = checked(fs::symlink_metadata(root.join("bus")));
    assert!(bus.file_type().is_socket() && bus.uid() == owner);
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("private phase bus required");
    let expected = format!("unix:path={}", root.join("bus").display());
    assert!(
        address == expected
            || address.strip_prefix(&expected).is_some_and(|suffix| {
                suffix.strip_prefix(",guid=").is_some_and(|guid| {
                    guid.len() == 32 && guid.bytes().all(|byte| byte.is_ascii_hexdigit())
                })
            })
    );
    Some(path)
}

fn handle(index: usize) -> SecretStoreHandle {
    let mut bytes = [249; 32];
    bytes[0] = u8::try_from(index).unwrap();
    checked(SecretStoreHandle::from_opaque_bytes(bytes))
}

fn config(directory: &Path, index: usize) -> NativeRepositoryConfig {
    checked(NativeRepositoryConfig::new(
        directory.join("identity.db"),
        handle(index),
        checked(RepositoryProfile::new(1, 1)),
    ))
}

async fn wait_for_release(index: usize) {
    use std::fmt::Write as _;
    let mut name = String::from("org.wobbegong.Repository.h");
    let mut bytes = [249; 32];
    bytes[0] = u8::try_from(index).unwrap();
    for byte in bytes {
        write!(name, "{byte:02x}").unwrap();
    }
    let connection = checked(zbus::Connection::session().await);
    let proxy = checked(zbus::fdo::DBusProxy::new(&connection).await);
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        let owned = checked(checked(
            tokio::time::timeout(
                Duration::from_secs(2),
                proxy.name_has_owner(checked(zbus::names::BusName::try_from(name.as_str()))),
            )
            .await,
        ));
        if !owned {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "private phase handle release timed out"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn custody(repository: &mut LinuxEncryptedRepository) -> (EvidenceAnchor, [u8; 32]) {
    let anchor = repository.anchor();
    let digest = checked(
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
    (anchor, digest)
}

struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

async fn kill_at_cut(directory: &Path, index: usize, cut: Cut) {
    let marker = directory.join("reached");
    assert!(
        !marker.try_exists().unwrap() && !directory.join("prepared-identity").try_exists().unwrap()
    );
    let owner = checked(fs::symlink_metadata(directory)).uid();
    let mut child = OwnedChild(checked(
        Command::new(checked(std::env::current_exe()))
            .args(["--exact", WORKER_NAME, "--ignored", "--test-threads=1"])
            .env("WOBBEGONG_NATIVE_CRASH_PHASE_WORKER", "1")
            .env("WOBBEGONG_NATIVE_CRASH_PHASE_INDEX", index.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn(),
    ));
    let deadline = Instant::now() + Duration::from_secs(30);
    let mut reached = false;
    while Instant::now() < deadline {
        if checked(child.0.try_wait()).is_some() {
            break;
        }
        if exact_record(&marker, cut.label(), owner) {
            reached = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // try_wait may already have reaped an early exit. Never signal its old PID.
    assert!(reached, "private endpoint worker missed its exact phase");
    checked(child.0.kill());
    let status = checked(child.0.wait());
    assert!(
        reached && status.signal() == Some(9),
        "private endpoint phase SIGKILL not observed"
    );
    wait_for_release(index).await;
}

#[test]
#[ignore = "private endpoint phase harness subprocess only"]
fn endpoint_phase_worker() {
    assert!(
        std::env::var("WOBBEGONG_NATIVE_CRASH_PHASE_WORKER")
            .ok()
            .as_deref()
            == Some("1"),
        "private endpoint worker opt-in required"
    );
    let root = test_root().expect("explicit private phase harness required");
    let index =
        checked(checked(std::env::var("WOBBEGONG_NATIVE_CRASH_PHASE_INDEX")).parse::<usize>());
    let (intent, cut) = scenario(index);
    let directory = root.join(format!("endpoint-phase-{index:02}"));
    assert!(owned_directory(
        &directory,
        checked(fs::symlink_metadata(&root)).uid()
    ));
    WORKER.with_borrow_mut(|worker| {
        *worker = Some(Worker {
            directory: directory.clone(),
            cut,
        });
    });
    checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    )
    .block_on(async {
        let mut session = NativeFirstDeviceSessionV1::locked();
        match intent {
            Intent::Create => {
                checked(session.create(config(&directory, index)).await);
            }
            Intent::Resume => {
                checked(
                    session
                        .resume_initialization(config(&directory, index))
                        .await,
                );
            }
            Intent::Unlock => {
                checked(session.unlock(config(&directory, index)).await);
            }
        }
    });
    panic!("private endpoint worker missed exact phase");
}

async fn run_case(root: &Path, index: usize) {
    let (intent, cut) = scenario(index);
    let directory = root.join(format!("endpoint-phase-{index:02}"));
    checked(fs::DirBuilder::new().mode(0o700).create(&directory));
    let configuration = config(&directory, index);
    let mut before = None;
    let mut identity_before = None;
    if intent == Intent::Unlock {
        let mut session = NativeFirstDeviceSessionV1::locked();
        let receipt = checked(session.create(configuration.clone()).await);
        identity_before = Some(identity_commitment(
            receipt.identity_root(),
            receipt.local_device(),
        ));
        session.lock();
        wait_for_release(index).await;
    }
    if intent != Intent::Create {
        let mut repository = checked(if intent == Intent::Resume {
            LinuxEncryptedRepository::create_custodied(configuration.clone()).await
        } else {
            LinuxEncryptedRepository::open(configuration.clone()).await
        });
        before = Some(custody(&mut repository).await);
        drop(repository);
        wait_for_release(index).await;
    }
    kill_at_cut(&directory, index, cut).await;
    if intent == Intent::Create && cut == Cut::Initializing {
        assert!(!directory.join("identity.db").try_exists().unwrap());
        let mut session = NativeFirstDeviceSessionV1::locked();
        checked(session.create(configuration.clone()).await);
        session.lock();
        wait_for_release(index).await;
    }
    let mut repository = checked(LinuxEncryptedRepository::open(configuration.clone()).await);
    let after = custody(&mut repository).await;
    if let Some((anchor, keys)) = before {
        assert!(after.1 == keys, "phase crash replaced wrapping keys");
        if intent == Intent::Unlock || !cut.committed() {
            assert!(after.0 == anchor, "precommit/unlock crash advanced state");
        }
    }
    let installed = intent == Intent::Unlock
        || cut.committed()
        || cut == Cut::Initializing && intent == Intent::Create;
    assert_eq!(
        checked(repository.contract_model())
            .identity_state()
            .is_some(),
        installed
    );
    assert_eq!(
        checked(repository.contract_model())
            .identity_history_state()
            .is_some(),
        installed
    );
    drop(repository);
    wait_for_release(index).await;
    let mut restored = NativeFirstDeviceSessionV1::locked();
    if installed {
        checked(restored.unlock(configuration.clone()).await);
    } else {
        assert!(restored.unlock(configuration.clone()).await.is_err());
        assert_ne!(restored.state(), FirstDeviceUnlockStateV1::Unlocked);
        drop(restored);
        wait_for_release(index).await;
        restored = NativeFirstDeviceSessionV1::locked();
        checked(restored.resume_initialization(configuration.clone()).await);
    }
    let manifest = checked(restored.manifest().await);
    let identity = identity_commitment(manifest.identity_root(), manifest.genesis_device());
    if let Some(expected) = identity_before {
        assert!(identity == expected, "unlock crash replaced identity");
    }
    if intent != Intent::Unlock && cut.committed() {
        assert!(
            exact_record(
                &directory.join("prepared-identity"),
                &identity,
                checked(fs::symlink_metadata(&directory)).uid()
            ),
            "postcommit crash replaced prepared identity"
        );
    }
    restored.lock();
    wait_for_release(index).await;
    Box::pin(verify_final_reopen(configuration, index, identity, after.1)).await;
}

async fn verify_final_reopen(
    configuration: NativeRepositoryConfig,
    index: usize,
    identity: [u8; 32],
    keys: [u8; 32],
) {
    let mut refused = NativeFirstDeviceSessionV1::locked();
    assert!(
        refused
            .resume_initialization(configuration.clone())
            .await
            .is_err()
    );
    drop(refused);
    wait_for_release(index).await;
    let mut repository = checked(LinuxEncryptedRepository::open(configuration.clone()).await);
    assert!(
        custody(&mut repository).await.1 == keys,
        "explicit continuation replaced wrapping keys"
    );
    drop(repository);
    wait_for_release(index).await;
    let mut final_session = NativeFirstDeviceSessionV1::locked();
    checked(final_session.unlock(configuration).await);
    let manifest = checked(final_session.manifest().await);
    assert!(
        identity_commitment(manifest.identity_root(), manifest.genesis_device()) == identity,
        "final unlock changed identity"
    );
    final_session.lock();
    wait_for_release(index).await;
}

#[tokio::test]
async fn native_endpoint_phase_crash_campaign() {
    let Some(root) = test_root() else {
        return;
    };
    let completion = root.join("endpoint-phase-complete.ready");
    assert!(!completion.try_exists().unwrap());
    for index in 0..CASES {
        Box::pin(run_case(&root, index)).await;
    }
    write_new(&completion, COMPLETE);
}

#[test]
fn phases_are_unique_and_inactive_without_worker_installation() {
    let labels: std::collections::BTreeSet<_> = INIT_CUTS
        .into_iter()
        .chain(UNLOCK_CUTS)
        .map(Cut::label)
        .collect();
    assert_eq!(CASES, 2 * INIT_CUTS.len() + UNLOCK_CUTS.len());
    assert_eq!(labels.len(), 21);
    assert_eq!(
        INIT_CUTS
            .into_iter()
            .map(Cut::label)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        17
    );
    assert_eq!(
        UNLOCK_CUTS
            .into_iter()
            .map(Cut::label)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        8
    );
    assert_eq!(
        (0..CASES)
            .filter(|index| scenario(*index).0 == Intent::Create)
            .count(),
        17
    );
    assert_eq!(
        (0..CASES)
            .filter(|index| scenario(*index).0 == Intent::Resume)
            .count(),
        17
    );
    assert_eq!(
        (0..CASES)
            .filter(|index| scenario(*index).0 == Intent::Unlock)
            .count(),
        8
    );
    for cut in INIT_CUTS.into_iter().chain(UNLOCK_CUTS) {
        checkpoint(cut);
    }
    assert!(std::panic::catch_unwind(|| scenario(CASES)).is_err());
}

#[test]
fn phase_records_reject_links_modes_wrong_bytes_and_bounds() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt, symlink};
    let suffix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let root = std::env::temp_dir().join(format!(
        "wobbegong-phase-record-{}-{suffix}",
        std::process::id()
    ));
    checked(fs::DirBuilder::new().mode(0o700).create(&root));
    let owner = checked(fs::symlink_metadata(&root)).uid();
    assert!(owned_directory(&root, owner));
    let marker = root.join("marker");
    write_new(&marker, Cut::Prepared.label());
    assert!(exact_record(&marker, Cut::Prepared.label(), owner));
    assert!(!exact_record(&marker, Cut::Committed.label(), owner));
    assert!(!exact_record(
        &marker,
        Cut::Prepared.label(),
        owner.wrapping_add(1)
    ));
    assert!(!exact_record(&marker, &[0; 65], owner));
    let linked = root.join("link");
    checked(symlink(&marker, &linked));
    assert!(!exact_record(&linked, Cut::Prepared.label(), owner));
    checked(fs::remove_file(&linked));
    checked(fs::hard_link(&marker, &linked));
    assert!(!exact_record(&marker, Cut::Prepared.label(), owner));
    checked(fs::remove_file(&linked));
    checked(fs::set_permissions(
        &marker,
        fs::Permissions::from_mode(0o644),
    ));
    assert!(!exact_record(&marker, Cut::Prepared.label(), owner));
    checked(fs::set_permissions(
        &marker,
        fs::Permissions::from_mode(0o600),
    ));
    assert!(exact_record(&marker, Cut::Prepared.label(), owner));
    assert!(!exact_record(&root, b"", owner));
    assert!(!exact_record(&root.join("missing"), b"", owner));
    checked(fs::remove_file(&marker));
    checked(fs::remove_dir(&root));
}
