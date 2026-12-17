//! Real ENOSPC on the fixed runner's private tmpfs, never an ambient volume.

use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceInitializationV1, FirstDeviceUnlockStateV1, NativeFirstDeviceError,
    NativeFirstDeviceSessionV1,
};
use wobbegong_secure_repository::{
    OpaqueStateHandle, RepositoryMutation, RepositoryProfile, RepositoryTransaction,
};
use wobbegong_secure_repository_linux::{
    ErrorStage, EvidenceAnchor, LinuxEncryptedRepository, NativeRepositoryConfig, SecretStoreHandle,
};

const VOLUME_BYTES: usize = 8 * 1024 * 1024;
const VOLUME_INODES: usize = 4096;
const BLOCK_BYTES: usize = 4096;
const MAX_MOUNTINFO: u64 = 2 * 1024 * 1024;
const COMPLETION: &[u8] = b"native-filesystem-exhaustion-v3:5\n";

fn checked<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| panic!("private filesystem observation failed"))
}

fn bounded_file(path: &Path, limit: u64) -> String {
    let mut text = String::new();
    checked(
        checked(File::open(path))
            .take(limit + 1)
            .read_to_string(&mut text),
    );
    assert!(
        u64::try_from(text.len()).unwrap() <= limit,
        "private observation oversized"
    );
    text
}

fn private_directory(path: &Path, owner: u32) -> Metadata {
    assert!(path.is_absolute() && checked(path.canonicalize()) == path);
    let metadata = checked(fs::symlink_metadata(path));
    assert!(metadata.is_dir() && metadata.mode() & 0o7777 == 0o700);
    assert!(metadata.uid() == owner && owner != 0);
    metadata
}

fn mount_path(path: &Path) -> String {
    path.to_str()
        .expect("private path encoding")
        .replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012")
}

fn volume_mount_id(text: &str, volume: &Path) -> Option<u64> {
    if text.len() > usize::try_from(MAX_MOUNTINFO).unwrap() || text.lines().count() > 4096 {
        return None;
    }
    let mut matched = None;
    for line in text.lines() {
        let (left, right) = line.split_once(" - ")?;
        let left: Vec<_> = left.split_whitespace().collect();
        let right: Vec<_> = right.split_whitespace().collect();
        if left.len() < 6
            || right.len() != 3
            || left[0].parse::<u64>().is_err()
            || left[6..].iter().any(|field| {
                ["shared:", "master:", "propagate_from:"]
                    .iter()
                    .any(|prefix| field.starts_with(prefix))
            })
        {
            return None;
        }
        if left[4] != mount_path(volume) {
            continue;
        }
        let flags: Vec<_> = left[5].split(',').collect();
        let options: Vec<_> = right[2].split(',').collect();
        let sizes: Vec<_> = options
            .iter()
            .filter(|option| option.starts_with("size="))
            .collect();
        let inodes: Vec<_> = options
            .iter()
            .filter(|option| option.starts_with("nr_inodes="))
            .collect();
        if matched.is_some()
            || left[3] != "/"
            || right[0] != "tmpfs"
            || right[1] != "wobbegong-custody-test"
            || !["rw", "nosuid", "nodev", "noexec"]
                .iter()
                .all(|flag| flags.contains(flag))
            || sizes.len() != 1
            || !["size=8192k", "size=8388608"].contains(sizes[0])
            || inodes != vec![&"nr_inodes=4096"]
        {
            return None;
        }
        matched = left[0].parse().ok();
    }
    matched
}

pub(super) fn validate_volume(test_root: &Path, volume: &Path) -> u64 {
    let root = test_root.parent().expect("private campaign parent");
    assert!(test_root == root.join("tests") && volume == root.join("filesystem"));
    let owner = checked(fs::symlink_metadata(test_root)).uid();
    let root_metadata = private_directory(root, owner);
    private_directory(test_root, owner);
    let volume_metadata = private_directory(volume, owner);
    assert!(
        volume_metadata.dev() != root_metadata.dev(),
        "separate private volume required"
    );
    // Do not rely on opt-in environment variables alone at the fill site.
    // The public runner already proved distinct supervisor/worker namespaces.
    let status = bounded_file(Path::new("/proc/self/status"), 65536);
    for (label, map, identity) in [
        ("Uid:", "uid_map", owner),
        ("Gid:", "gid_map", root_metadata.gid()),
    ] {
        let values: Vec<_> = status
            .lines()
            .find(|line| line.starts_with(label))
            .expect("private process identity missing")
            .split_whitespace()
            .skip(1)
            .collect();
        assert!(
            values.len() == 4
                && values
                    .iter()
                    .all(|value| value.parse::<u32>() == Ok(identity))
        );
        let mapping = bounded_file(&Path::new("/proc/self").join(map), 128);
        let expected = [identity.to_string(), identity.to_string(), "1".to_owned()];
        assert!(
            identity != 0
                && mapping
                    .split_whitespace()
                    .eq(expected.iter().map(String::as_str)),
            "private current-user mapping required"
        );
    }
    let mounts = bounded_file(Path::new("/proc/self/mountinfo"), MAX_MOUNTINFO);
    volume_mount_id(&mounts, volume).expect("fixed private bounded tmpfs required")
}

pub(super) struct Filler {
    path: PathBuf,
    device: u64,
    inode: u64,
    owner: u32,
    present: bool,
}

impl Filler {
    fn create(path: PathBuf) -> (Self, File) {
        let file = checked(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path),
        );
        let metadata = checked(file.metadata());
        (
            Self {
                path,
                device: metadata.dev(),
                inode: metadata.ino(),
                owner: metadata.uid(),
                present: true,
            },
            file,
        )
    }

    pub(super) fn exhaust(test_root: &Path, volume: &Path) -> Self {
        let mount_id = validate_volume(test_root, volume);
        let (filler, mut file) = Self::create(volume.join("filesystem-filler"));
        let mut enospc = false;
        let mut bytes = 0;
        // Even a faulty admission check cannot write more than 8 MiB + 4 KiB.
        // Real writes, no sparse-file or SQLite page-count substitute.
        for _ in 0..=VOLUME_BYTES / BLOCK_BYTES {
            match file.write(&[0x5a; BLOCK_BYTES]) {
                Ok(count) => {
                    assert!(count > 0 && count <= BLOCK_BYTES);
                    bytes += count;
                }
                Err(error) if error.raw_os_error() == Some(28) => {
                    enospc = true;
                    break;
                }
                Err(error) => panic!("private bounded fill failed: {:?}", error.kind()),
            }
        }
        assert!(
            enospc && bytes > 0,
            "kernel ENOSPC not observed within fixed bound"
        );
        drop(file);
        assert!(
            validate_volume(test_root, volume) == mount_id,
            "private volume changed during fill"
        );
        filler
    }

    fn matches(&self) -> bool {
        fs::symlink_metadata(&self.path).is_ok_and(|metadata| {
            metadata.is_file()
                && metadata.nlink() == 1
                && metadata.mode() & 0o7777 == 0o600
                && metadata.uid() == self.owner
                && metadata.dev() == self.device
                && metadata.ino() == self.inode
        })
    }

    pub(super) fn release(mut self) {
        assert!(self.matches(), "private filler identity changed");
        checked(fs::remove_file(&self.path));
        self.present = false;
    }
}

impl Drop for Filler {
    fn drop(&mut self) {
        // Only the exclusively created synthetic filler is eligible for cleanup.
        // The runner discards the entire private mount on any failed campaign.
        if self.present && self.matches() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub(super) struct InodeFiller {
    files: Vec<Filler>,
    probe: Filler,
}

impl InodeFiller {
    pub(super) fn exhaust(test_root: &Path, volume: &Path) -> Self {
        let mount_id = validate_volume(test_root, volume);
        let (probe, mut probe_file) = Filler::create(volume.join("inode-byte-probe"));
        let mut filler = Self {
            files: Vec::new(),
            probe,
        };
        let mut enospc = false;
        // Zero-length files, at most the fixed quota's 4096 creation attempts.
        // No recursion and no attempt to exhaust the containing host filesystem.
        for index in 0..VOLUME_INODES {
            let path = volume.join(format!("inode-filler-{index:04}"));
            match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path)
            {
                Ok(file) => {
                    let metadata = checked(file.metadata());
                    assert_eq!(metadata.len(), 0);
                    filler.files.push(Filler {
                        path,
                        device: metadata.dev(),
                        inode: metadata.ino(),
                        owner: metadata.uid(),
                        present: true,
                    });
                }
                Err(error) if error.raw_os_error() == Some(28) => {
                    enospc = true;
                    break;
                }
                Err(error) => panic!("private inode fill failed: {:?}", error.kind()),
            }
        }
        assert!(
            enospc && !filler.files.is_empty(),
            "inode quota not observed"
        );
        // Distinguish unavailable inodes from unavailable data blocks. This
        // already-owned file can still allocate one non-sparse data block.
        checked(probe_file.write_all(&[0x31; BLOCK_BYTES]));
        checked(probe_file.sync_all());
        assert_eq!(checked(probe_file.metadata()).len(), BLOCK_BYTES as u64);
        drop(probe_file);
        assert_eq!(validate_volume(test_root, volume), mount_id);
        filler
    }

    pub(super) fn release(self) {
        for file in self.files {
            file.release();
        }
        self.probe.release();
    }
}

pub(super) fn key_fingerprint(keys: [&[u8; 32]; 3]) -> [u8; 32] {
    let mut digest = Sha256::new();
    for key in keys {
        digest.update(key);
    }
    digest.finalize().into()
}

pub(super) fn claim_transaction(
    anchor: EvidenceAnchor,
    claim: OpaqueStateHandle,
) -> RepositoryTransaction {
    checked(RepositoryTransaction::new_canonical(
        checked(RepositoryProfile::new(1, 1)),
        anchor.as_store_anchor(),
        vec![RepositoryMutation::ConsumePrekey(claim)],
    ))
}

#[test]
fn fill_admission_rejects_wrong_mounts_and_propagation() {
    let volume = Path::new("/test/filesystem");
    let good = "7 1 0:23 / /test/filesystem rw,nosuid,nodev,noexec - tmpfs wobbegong-custody-test rw,size=8192k,nr_inodes=4096\n";
    assert_eq!(volume_mount_id(good, volume), Some(7));
    for bad in [
        good.replace("size=8192k", "size=16384k"),
        good.replace("nr_inodes=4096", "nr_inodes=99999"),
        good.replace("nosuid,", ""),
        good.replace("nodev,", ""),
        good.replace(",noexec", ""),
        good.replace("tmpfs ", "ext4 "),
        good.replace("wobbegong-custody-test", "ambient"),
        good.replace(" - ", " shared:1 - "),
        good.replace(" - ", " master:1 - "),
        format!("{good}{good}"),
        good.replace("size=8192k", "size=8192k,size=8388608"),
        String::new(),
        "malformed".to_owned(),
    ] {
        assert!(volume_mount_id(&bad, volume).is_none());
    }
    assert!(volume_mount_id(good, Path::new("/test/elsewhere")).is_none());
}

async fn initialization_case(
    test_root: &Path,
    volume: &Path,
    config: NativeRepositoryConfig,
    handle_bytes: [u8; 32],
) -> (FirstDeviceInitializationV1, [u8; 32]) {
    let mut repository = checked(LinuxEncryptedRepository::create_custodied(config.clone()).await);
    let pristine = repository.anchor();
    let keys_before = checked(
        repository
            .with_endpoint_wrapping_keys(pristine, |_, keys| key_fingerprint(keys))
            .await,
    );
    assert!(
        checked(repository.contract_model())
            .identity_state()
            .is_none()
    );
    drop(repository);
    super::wait_for_handle_release(handle_bytes).await;

    let filler = Filler::exhaust(test_root, volume);
    let mut failed = NativeFirstDeviceSessionV1::locked();
    let error = failed
        .resume_initialization(config.clone())
        .await
        .unwrap_err();
    let NativeFirstDeviceError::Storage(error) = error else {
        panic!("expected private filesystem storage refusal");
    };
    assert_eq!(error.stage(), ErrorStage::Commit);
    assert_eq!(error.code(), "WB-LNX-025");
    assert!(!error.retryable());
    assert_eq!(failed.state(), FirstDeviceUnlockStateV1::Fenced);
    assert!(failed.manifest().await.is_err());
    failed.lock();
    assert_eq!(failed.state(), FirstDeviceUnlockStateV1::Fenced);
    assert!(failed.resume_initialization(config.clone()).await.is_err());
    drop(failed);
    super::wait_for_handle_release(handle_bytes).await;
    filler.release();

    let mut repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
    assert!(
        repository.anchor() == pristine,
        "failed initialization advanced custody"
    );
    assert!(
        checked(repository.contract_model())
            .identity_state()
            .is_none()
    );
    assert!(
        checked(repository.contract_model())
            .identity_history_state()
            .is_none()
    );
    let keys_after = checked(
        repository
            .with_endpoint_wrapping_keys(pristine, |_, keys| key_fingerprint(keys))
            .await,
    );
    assert!(
        keys_after == keys_before,
        "failed initialization replaced wrapping keys"
    );
    drop(repository);
    super::wait_for_handle_release(handle_bytes).await;
    let mut initialized = NativeFirstDeviceSessionV1::locked();
    let receipt = checked(initialized.resume_initialization(config.clone()).await);
    initialized.lock();
    super::wait_for_handle_release(handle_bytes).await;
    (receipt, keys_before)
}

async fn assert_failed_session(
    session: &mut NativeFirstDeviceSessionV1,
    error: NativeFirstDeviceError,
    code: &str,
    stage: ErrorStage,
) {
    let NativeFirstDeviceError::Storage(error) = error else {
        panic!("expected private storage refusal");
    };
    assert_eq!(error.code(), code);
    assert_eq!(error.stage(), stage);
    assert_eq!(session.state(), FirstDeviceUnlockStateV1::Fenced);
    assert!(session.manifest().await.is_err());
}

pub(super) async fn assert_identity_reopens(
    config: NativeRepositoryConfig,
    handle_bytes: [u8; 32],
    receipt: FirstDeviceInitializationV1,
) {
    let mut restored = NativeFirstDeviceSessionV1::locked();
    checked(restored.unlock(config).await);
    let manifest = checked(restored.manifest().await);
    assert!(
        manifest.identity_root() == receipt.identity_root(),
        "reopened identity differs"
    );
    assert!(
        manifest.genesis_device() == receipt.local_device(),
        "reopened device differs"
    );
    restored.lock();
    super::wait_for_handle_release(handle_bytes).await;
}

async fn fresh_byte_exhaustion_case(test_root: &Path, volume: &Path) {
    let handle_bytes = [239; 32];
    let path = volume.join("fresh-byte.db");
    let config = super::config(
        &path,
        checked(SecretStoreHandle::from_opaque_bytes(handle_bytes)),
    );
    assert!(!path.exists());
    let filler = Filler::exhaust(test_root, volume);
    let mut session = NativeFirstDeviceSessionV1::locked();
    let error = session.create(config.clone()).await.unwrap_err();
    assert_failed_session(
        &mut session,
        error,
        "WB-LNX-023",
        ErrorStage::DatabaseValidate,
    )
    .await;
    drop(session);
    super::wait_for_handle_release(handle_bytes).await;
    let before = checked(fs::symlink_metadata(&path));
    assert!(before.is_file() && before.len() == 0 && before.nlink() == 1);
    filler.release();

    // An existing empty reservation is intentionally uncertain: it cannot be
    // erased or initialized merely because capacity has returned. Preserve its
    // inode/bytes and require pending-state refusal from reopening operations.
    // This does not directly compare private pending-root bytes.
    for operation in 0..4 {
        match operation {
            0 => {
                let error = LinuxEncryptedRepository::create_custodied(config.clone())
                    .await
                    .err()
                    .expect("fresh creation must refuse a reserved file");
                assert_eq!(error.code(), "WB-LNX-022");
            }
            1 => {
                let error = LinuxEncryptedRepository::resume_creation(config.clone())
                    .await
                    .err()
                    .expect("empty reservation must remain uncertain");
                assert_eq!(error.code(), "WB-LNX-023");
                assert_eq!(error.stage(), ErrorStage::DatabaseValidate);
            }
            _ => {
                let mut refused = NativeFirstDeviceSessionV1::locked();
                let error = if operation == 2 {
                    refused.unlock(config.clone()).await.unwrap_err()
                } else {
                    refused
                        .resume_initialization(config.clone())
                        .await
                        .unwrap_err()
                };
                assert_failed_session(
                    &mut refused,
                    error,
                    "WB-LNX-023",
                    ErrorStage::AnchorReconcile,
                )
                .await;
            }
        }
        super::wait_for_handle_release(handle_bytes).await;
        let after = checked(fs::symlink_metadata(&path));
        assert!(after.dev() == before.dev() && after.ino() == before.ino());
        assert!(after.len() == 0 && after.nlink() == 1);
    }
}

async fn fresh_inode_exhaustion_case(test_root: &Path, volume: &Path, preexisting_lock: bool) {
    let (handle_bytes, name) = if preexisting_lock {
        ([241; 32], "fresh-inode-reservation.db")
    } else {
        ([240; 32], "fresh-inode-lock.db")
    };
    let path = volume.join(name);
    let config = super::config(
        &path,
        checked(SecretStoreHandle::from_opaque_bytes(handle_bytes)),
    );
    assert!(!path.exists());
    if preexisting_lock {
        // A known, exclusively created empty fixture lock lets the real writer
        // fence run normally and reaches database reservation under exhaustion.
        drop(checked(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(volume.join(format!("{name}.lock"))),
        ));
    }
    let filler = InodeFiller::exhaust(test_root, volume);
    let mut session = NativeFirstDeviceSessionV1::locked();
    let error = session.create(config.clone()).await.unwrap_err();
    let (code, stage) = if preexisting_lock {
        ("WB-LNX-023", ErrorStage::DatabaseOpen)
    } else {
        ("WB-LNX-002", ErrorStage::WriterFence)
    };
    assert_failed_session(&mut session, error, code, stage).await;
    assert!(!path.exists(), "failed reservation created a database");
    drop(session);
    super::wait_for_handle_release(handle_bytes).await;
    filler.release();

    if preexisting_lock {
        // The path is still absent, so this conflict proves that the pending
        // native root exists and cannot silently be replaced by fresh creation.
        let error = LinuxEncryptedRepository::create_custodied(config.clone())
            .await
            .err()
            .expect("fresh creation must preserve pending custody");
        assert_eq!(error.code(), "WB-LNX-022");
        assert_eq!(error.stage(), ErrorStage::Configure);
        super::wait_for_handle_release(handle_bytes).await;
        assert!(!path.exists());
        let mut repository =
            checked(LinuxEncryptedRepository::resume_creation(config.clone()).await);
        let pristine = repository.anchor();
        assert_eq!(pristine.generation().get(), 1);
        let keys_before = checked(
            repository
                .with_endpoint_wrapping_keys(pristine, |model, keys| {
                    assert!(
                        model.identity_state().is_none()
                            && model.identity_history_state().is_none()
                    );
                    key_fingerprint(keys)
                })
                .await,
        );
        drop(repository);
        super::wait_for_handle_release(handle_bytes).await;
        let mut initialized = NativeFirstDeviceSessionV1::locked();
        let receipt = checked(initialized.resume_initialization(config.clone()).await);
        initialized.lock();
        super::wait_for_handle_release(handle_bytes).await;
        let mut repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
        let anchor = repository.anchor();
        let keys_after = checked(
            repository
                .with_endpoint_wrapping_keys(anchor, |_, keys| key_fingerprint(keys))
                .await,
        );
        assert!(
            keys_before == keys_after,
            "explicit continuation replaced custody"
        );
        drop(repository);
        super::wait_for_handle_release(handle_bytes).await;
        assert_identity_reopens(config, handle_bytes, receipt).await;
    } else {
        // A failed writer-lock allocation precedes root creation. Explicit
        // reconciliation must report missing custody, not fabricate a root.
        let error = LinuxEncryptedRepository::resume_creation(config.clone())
            .await
            .err()
            .expect("writer-lock refusal must leave custody missing");
        assert_eq!(error.code(), "WB-LNX-007");
        assert_eq!(error.stage(), ErrorStage::SecretServiceRead);
        super::wait_for_handle_release(handle_bytes).await;
        assert!(!path.exists());
        let mut initialized = NativeFirstDeviceSessionV1::locked();
        let receipt = checked(initialized.create(config.clone()).await);
        initialized.lock();
        super::wait_for_handle_release(handle_bytes).await;
        assert_identity_reopens(config, handle_bytes, receipt).await;
    }
}

#[tokio::test]
async fn native_filesystem_enospc_preserves_custody_identity_and_exact_retry() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_FILESYSTEM_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    let test_root = super::harness_root().expect("explicit private custody harness required");
    let volume = PathBuf::from(
        std::env::var_os("WOBBEGONG_NATIVE_FILESYSTEM_ROOT")
            .expect("fixed private filesystem required"),
    );
    validate_volume(&test_root, &volume);
    Box::pin(fresh_byte_exhaustion_case(&test_root, &volume)).await;
    Box::pin(fresh_inode_exhaustion_case(&test_root, &volume, false)).await;
    Box::pin(fresh_inode_exhaustion_case(&test_root, &volume, true)).await;
    let handle_bytes = [237; 32];
    let config = super::config(
        &volume.join("custodied-identity.db"),
        checked(SecretStoreHandle::from_opaque_bytes(handle_bytes)),
    );
    let (receipt, keys_before) = Box::pin(initialization_case(
        &test_root,
        &volume,
        config.clone(),
        handle_bytes,
    ))
    .await;

    let mut repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
    let committed = repository.anchor();
    let claim = checked(OpaqueStateHandle::from_opaque_bytes([238; 32]));
    let filler = Filler::exhaust(&test_root, &volume);
    let error = repository
        .commit_transaction(committed, claim_transaction(committed, claim))
        .await
        .unwrap_err();
    assert_eq!(error.code(), "WB-LNX-025");
    assert!(!error.retryable());
    assert_eq!(error.stage(), ErrorStage::Commit);
    assert!(
        repository.anchor() == committed,
        "failed transaction advanced anchor"
    );
    assert!(!checked(repository.contract_model()).has_prekey_claim(claim));
    checked(repository.verify_secure_state(committed).await);
    filler.release();
    drop(repository);
    super::wait_for_handle_release(handle_bytes).await;

    let mut repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
    assert!(
        repository.anchor() == committed
            && !checked(repository.contract_model()).has_prekey_claim(claim)
    );
    let keys_after = checked(
        repository
            .with_endpoint_wrapping_keys(committed, |_, keys| key_fingerprint(keys))
            .await,
    );
    assert!(
        keys_after == keys_before,
        "failed transaction replaced wrapping keys"
    );
    checked(
        repository
            .commit_transaction(committed, claim_transaction(committed, claim))
            .await,
    );
    let final_anchor = repository.anchor();
    drop(repository);
    super::wait_for_handle_release(handle_bytes).await;
    let repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
    assert!(
        repository.anchor() == final_anchor
            && checked(repository.contract_model()).has_prekey_claim(claim)
    );
    drop(repository);
    super::wait_for_handle_release(handle_bytes).await;
    let mut restored = NativeFirstDeviceSessionV1::locked();
    checked(restored.unlock(config).await);
    let manifest = checked(restored.manifest().await);
    assert!(
        manifest.identity_root() == receipt.identity_root(),
        "restored identity changed"
    );
    assert!(
        manifest.genesis_device() == receipt.local_device(),
        "restored device changed"
    );
    restored.lock();
    super::wait_for_handle_release(handle_bytes).await;
    // Outside the exhausted volume; exact version proves all five scenarios ran.
    let mut marker = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(test_root.join("filesystem-complete.ready")),
    );
    checked(marker.write_all(COMPLETION));
    checked(marker.sync_all());
}
