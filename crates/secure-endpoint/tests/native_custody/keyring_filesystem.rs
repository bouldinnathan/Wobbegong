//! The database is outside the full volume; only owned GNOME storage is full.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::PathBuf;

use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceUnlockStateV1, NativeFirstDeviceError, NativeFirstDeviceSessionV1,
};
use wobbegong_secure_repository::OpaqueStateHandle;
use wobbegong_secure_repository_linux::{ErrorStage, LinuxEncryptedRepository, SecretStoreHandle};

use super::filesystem::{
    Filler, InodeFiller, assert_identity_reopens, claim_transaction, key_fingerprint,
    validate_volume,
};

fn checked<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| panic!("private keyring-volume observation failed"))
}

fn progress(root: &std::path::Path, index: u8) {
    assert!(index < 12);
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(format!("keyring-progress-{index}.ready"))),
    );
    checked(file.write_all(b"keyring-progress\n"));
    checked(file.sync_all());
}

fn diagnostic_phase(root: &std::path::Path, index: u8) {
    assert!(index < 16);
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(format!("keyring-phase-{index:02}.ready"))),
    );
    checked(file.write_all(b"keyring-test-phase\n"));
    checked(file.sync_all());
}

enum Scarcity {
    Bytes(Filler),
    Inodes(InodeFiller),
}

impl Scarcity {
    fn exhaust(root: &std::path::Path, volume: &std::path::Path, pair: u8) -> Self {
        match pair {
            0 => Self::Bytes(Filler::exhaust(root, volume)),
            1 => Self::Inodes(InodeFiller::exhaust(root, volume)),
            _ => panic!("private keyring scarcity protocol bound exceeded"),
        }
    }

    fn release(self) {
        match self {
            Self::Bytes(filler) => filler.release(),
            Self::Inodes(filler) => filler.release(),
        }
    }
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "Four ordered restart checkpoints share one private keyring and fault history"
)]
async fn native_keyring_enospc_refuses_and_recovers_after_restart() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_KEYRING_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    assert!(std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").is_none());
    let root = super::harness_root().expect("explicit private custody harness required");
    let volume = PathBuf::from(
        std::env::var_os("WOBBEGONG_NATIVE_KEYRING_ROOT")
            .expect("explicit keyring volume required"),
    );
    validate_volume(&root, &volume);
    diagnostic_phase(&root, 0);
    assert!(
        checked(fs::metadata(&root)).dev() != checked(fs::metadata(&volume)).dev(),
        "database and keyring volume must be separate"
    );
    let baseline_bytes = [242; 32];
    let baseline = super::config(
        &root.join("keyring-baseline.db"),
        checked(SecretStoreHandle::from_opaque_bytes(baseline_bytes)),
    );
    let mut initialized = NativeFirstDeviceSessionV1::locked();
    let receipt = checked(initialized.create(baseline.clone()).await);
    initialized.lock();
    super::wait_for_handle_release(baseline_bytes).await;
    diagnostic_phase(&root, 1);
    let mut repository = checked(LinuxEncryptedRepository::open(baseline.clone()).await);
    let mut anchor = repository.anchor();
    let keys_before = checked(
        repository
            .with_endpoint_wrapping_keys(anchor, |_, keys| key_fingerprint(keys))
            .await,
    );
    drop(repository);
    super::wait_for_handle_release(baseline_bytes).await;
    diagnostic_phase(&root, 2);

    // A real persisted collection must be on the selected volume before fill.
    let keyrings = volume.join("keyrings");
    assert!(checked(fs::symlink_metadata(&keyrings)).is_dir());
    assert!(
        checked(fs::metadata(&keyrings)).dev() == checked(fs::metadata(&volume)).dev(),
        "private keyring storage escaped fixed volume"
    );
    assert!(
        checked(fs::read_dir(&keyrings)).any(|entry| {
            let entry = checked(entry);
            entry
                .path()
                .extension()
                .is_some_and(|extension| extension == "keyring")
                && checked(entry.file_type()).is_file()
                && checked(entry.metadata()).len() > 0
        }),
        "persisted private keyring absent"
    );
    diagnostic_phase(&root, 3);

    let mut fresh_identities = Vec::new();
    for pair in 0_u8..2 {
        // CreateItem must refuse without installing a root or reserving a database.
        // The inode filler also proves a preexisting file can still acquire a block.
        let fresh_bytes = [243 + pair * 2; 32];
        let fresh_path = root.join(format!("keyring-fresh-{pair}.db"));
        let fresh = super::config(
            &fresh_path,
            checked(SecretStoreHandle::from_opaque_bytes(fresh_bytes)),
        );
        diagnostic_phase(&root, 4 + pair * 4);
        let filler = Scarcity::exhaust(&root, &volume, pair);
        diagnostic_phase(&root, 5 + pair * 4);
        progress(&root, pair * 6);
        let mut failed = NativeFirstDeviceSessionV1::locked();
        let result = failed.create(fresh.clone()).await;
        diagnostic_phase(&root, 6 + pair * 4);
        let mut observation = checked(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join(if pair == 0 {
                    "keyring-create-observation.ready"
                } else {
                    "keyring-create-inode-observation.ready"
                })),
        );
        let observed = match &result {
            Ok(_) => "ACKNOWLEDGED",
            Err(NativeFirstDeviceError::Storage(error)) => error.code(),
            Err(_) => "OTHER",
        };
        checked(writeln!(observation, "{observed}"));
        checked(observation.sync_all());
        drop(observation);
        let error = result.unwrap_err();
        let NativeFirstDeviceError::Storage(error) = error else {
            panic!("expected private keyring storage refusal");
        };
        // Creation may have crossed the service's mutation boundary even when its
        // reply fails. The existing repository deliberately recodes that uncertainty
        // as CreationIncomplete while retaining the failing operation stage.
        assert_eq!(error.code(), "WB-LNX-023");
        assert_eq!(error.stage(), ErrorStage::SecretServiceWrite);
        assert_eq!(failed.state(), FirstDeviceUnlockStateV1::Fenced);
        assert!(failed.manifest().await.is_err());
        assert!(
            !fresh_path.exists(),
            "refused keyring creation reserved database"
        );
        drop(failed);
        super::wait_for_handle_release(fresh_bytes).await;
        progress(&root, pair * 6 + 1);
        // Keep the volume full until the old service has exited and its replacement
        // has acquired the name. Freeing it earlier could mask a deferred save.
        super::replacement::replace(&root, usize::from(pair) * 2).await;
        progress(&root, pair * 6 + 2);
        filler.release();
        let mut reopened = NativeFirstDeviceSessionV1::locked();
        checked(reopened.unlock(baseline.clone()).await);
        let manifest = checked(reopened.manifest().await);
        assert!(
            manifest.identity_root() == receipt.identity_root(),
            "restarted identity changed"
        );
        assert!(
            manifest.genesis_device() == receipt.local_device(),
            "restarted device changed"
        );
        reopened.lock();
        super::wait_for_handle_release(baseline_bytes).await;
        let error = LinuxEncryptedRepository::resume_creation(fresh.clone())
            .await
            .err()
            .expect("failed keyring create must leave no root");
        assert_eq!(error.code(), "WB-LNX-007");
        super::wait_for_handle_release(fresh_bytes).await;
        let mut retried = NativeFirstDeviceSessionV1::locked();
        let fresh_receipt = checked(retried.create(fresh.clone()).await);
        retried.lock();
        super::wait_for_handle_release(fresh_bytes).await;

        // The database can stage its snapshot, but SetSecret cannot advance custody.
        let mut repository = checked(LinuxEncryptedRepository::open(baseline.clone()).await);
        assert!(repository.anchor() == anchor, "baseline anchor changed");
        let claim = checked(OpaqueStateHandle::from_opaque_bytes([244 + pair * 2; 32]));
        let filler = Scarcity::exhaust(&root, &volume, pair);
        progress(&root, pair * 6 + 3);
        let error = repository
            .commit_transaction(anchor, claim_transaction(anchor, claim))
            .await
            .unwrap_err();
        assert_eq!(error.code(), "WB-LNX-016");
        assert_eq!(error.stage(), ErrorStage::SecretServiceWrite);
        let mut invoked = false;
        let error = repository
            .with_endpoint_wrapping_keys(anchor, |_, _| {
                invoked = true;
            })
            .await
            .unwrap_err();
        assert_eq!(error.code(), "WB-LNX-017");
        assert!(!invoked, "fenced repository exposed custody");
        drop(repository);
        super::wait_for_handle_release(baseline_bytes).await;
        progress(&root, pair * 6 + 4);
        super::replacement::replace(&root, usize::from(pair) * 2 + 1).await;
        progress(&root, pair * 6 + 5);
        filler.release();

        let mut repository = checked(LinuxEncryptedRepository::open(baseline.clone()).await);
        assert!(
            repository.anchor() == anchor,
            "failed keyring write advanced persisted anchor"
        );
        assert!(!checked(repository.contract_model()).has_prekey_claim(claim));
        let keys_after = checked(
            repository
                .with_endpoint_wrapping_keys(anchor, |_, keys| key_fingerprint(keys))
                .await,
        );
        assert!(
            keys_before == keys_after,
            "keyring failure replaced wrapping keys"
        );
        checked(
            repository
                .commit_transaction(anchor, claim_transaction(anchor, claim))
                .await,
        );
        let final_anchor = repository.anchor();
        drop(repository);
        super::wait_for_handle_release(baseline_bytes).await;
        let repository = checked(LinuxEncryptedRepository::open(baseline.clone()).await);
        assert!(
            repository.anchor() == final_anchor
                && checked(repository.contract_model()).has_prekey_claim(claim)
        );
        drop(repository);
        super::wait_for_handle_release(baseline_bytes).await;
        anchor = final_anchor;
        fresh_identities.push((fresh, fresh_bytes, fresh_receipt));
    }
    assert_identity_reopens(baseline, baseline_bytes, receipt).await;
    // Both fresh identities must survive all later faults, not only their own.
    for (fresh, fresh_bytes, fresh_receipt) in fresh_identities {
        assert_identity_reopens(fresh, fresh_bytes, fresh_receipt).await;
    }

    let mut marker = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join("keyring-filesystem-complete.ready")),
    );
    checked(marker.write_all(b"native-keyring-exhaustion-v2:4\n"));
    checked(marker.sync_all());
}
