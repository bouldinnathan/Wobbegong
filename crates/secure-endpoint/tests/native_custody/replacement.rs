//! Opt-in replacement of the runner-owned GNOME Keyring, never an ambient service.

use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio::task::LocalSet;
use tokio::time::{sleep, timeout};
use wobbegong_secure_endpoint::integration_evidence::{
    FirstDeviceUnlockStateV1, NativeFirstDeviceError, NativeLifecycleControllerV1,
    NativeLifecycleErrorV1, NativeLifecycleObservationV1,
};
use wobbegong_secure_repository_linux::{LinuxEncryptedRepository, SecretStoreHandle};

fn checked<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| panic!("private replacement observation failed"))
}

async fn release(dbus: &zbus::fdo::DBusProxy<'_>, id: u8) {
    let name = format!(
        "org.wobbegong.Repository.h{}",
        format!("{id:02x}").repeat(32)
    );
    timeout(Duration::from_secs(10), async {
        while checked(dbus.name_has_owner(name.as_str().try_into().unwrap()).await) {
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("private reservation release timed out");
}

pub(super) async fn replace(root: &Path, index: usize) {
    assert!(index < 4, "private replacement protocol bound exceeded");
    let (request, expected) = [
        (b"replace-term\n".as_slice(), b"replaced-term\n".as_slice()),
        (b"replace-kill\n".as_slice(), b"replaced-kill\n".as_slice()),
    ][index % 2];
    let published = root.join(format!("service-restart-{index}.request"));
    let pending = root.join(format!("service-restart-{index}.pending"));
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&pending),
    );
    checked(file.write_all(request));
    checked(file.sync_all());
    drop(file);
    // Publish complete bytes in one rename. This is a single producer in the
    // runner's newly allocated private root, not hostile-same-UID protection.
    // Refuse any already present final marker before this cooperative rename.
    assert_eq!(
        fs::symlink_metadata(&published).unwrap_err().kind(),
        std::io::ErrorKind::NotFound
    );
    checked(fs::rename(pending, published));
    let ack = root.join(format!("service-restart-{index}.ready"));
    timeout(Duration::from_secs(45), async {
        loop {
            match fs::symlink_metadata(&ack) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => panic!(
                    "private replacement acknowledgement unavailable: {:?}",
                    error.kind()
                ),
                Ok(metadata) => {
                    assert!(metadata.is_file() && metadata.nlink() == 1);
                    assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
                    assert_eq!(metadata.uid(), checked(fs::metadata(root)).uid());
                    assert!(metadata.len() <= 64);
                    // Creation or a partial write can be observed before the
                    // flush. A short record grants nothing and remains bounded
                    // by the outer deadline. Only the exact complete value is ready.
                    if metadata.len() >= u64::try_from(expected.len()).unwrap() {
                        let mut bytes = Vec::new();
                        checked(
                            checked(fs::File::open(&ack))
                                .take(64)
                                .read_to_end(&mut bytes),
                        );
                        assert!(
                            bytes.eq(expected),
                            "invalid private replacement acknowledgement"
                        );
                        break;
                    }
                }
            }
            sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("private service replacement timed out");
}

fn key_fingerprint(keys: [&[u8; 32]; 3]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for key in keys {
        hash.update(key);
    }
    hash.finalize().into()
}

#[tokio::test(flavor = "current_thread")]
async fn native_gnome_process_replacement_fences_old_custody_and_retains_identity() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_REPLACEMENT_TEST").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return;
    }
    let root = super::harness_root().expect("explicit private custody harness required");
    assert!(std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").is_none());
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let bus = checked(zbus::Connection::session().await);
            let dbus = checked(zbus::fdo::DBusProxy::new(&bus).await);
            let service = "org.freedesktop.secrets";
            for index in 0..2 {
                let id = 221 + u8::try_from(index).unwrap() * 2;
                let config = super::config(
                    &root.join(format!("replacement-identity-{index}.db")),
                    SecretStoreHandle::from_opaque_bytes([id; 32]).unwrap(),
                );
                let probe_config = super::config(
                    &root.join(format!("replacement-probe-{index}.db")),
                    SecretStoreHandle::from_opaque_bytes([id + 1; 32]).unwrap(),
                );
                let (controller, observer) =
                    NativeLifecycleControllerV1::start_in(&local, Duration::from_mins(5)).unwrap();
                observer.observe(NativeLifecycleObservationV1::Active);
                let receipt = controller.create(config.clone()).await.unwrap();
                let manifest = controller.manifest().await.unwrap();
                assert_eq!(manifest.identity_root(), receipt.identity_root());
                let mut probe = LinuxEncryptedRepository::create_custodied(probe_config.clone())
                    .await
                    .unwrap();
                let anchor = probe.anchor();
                let before = probe
                    .with_endpoint_wrapping_keys(anchor, |_, keys| key_fingerprint(keys))
                    .await
                    .unwrap();
                let old_owner = checked(dbus.get_name_owner(service.try_into().unwrap()).await);
                replace(&root, index).await;
                let new_owner = checked(dbus.get_name_owner(service.try_into().unwrap()).await);
                assert_ne!(old_owner, new_owner);
                assert!(!checked(
                    dbus.name_has_owner(old_owner.as_str().try_into().unwrap())
                        .await
                ));
                let called = std::cell::Cell::new(false);
                let error = probe
                    .with_endpoint_wrapping_keys(anchor, |_, _| called.set(true))
                    .await
                    .unwrap_err();
                assert_eq!(error.code(), "WB-LNX-017");
                assert!(
                    !called.get(),
                    "replaced service reached old custody callback"
                );
                drop(probe);
                release(&dbus, id + 1).await;
                let result = controller.manifest().await;
                let Err(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Storage(error))) =
                    result
                else {
                    panic!("old controller accepted replaced native service");
                };
                assert_eq!(error.code(), "WB-LNX-017");
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Fenced);
                assert!(controller.unlock(config.clone()).await.is_err());
                controller.shutdown().await;
                release(&dbus, id).await;
                let mut restored = LinuxEncryptedRepository::open(probe_config).await.unwrap();
                assert_eq!(restored.anchor(), anchor);
                let after = restored
                    .with_endpoint_wrapping_keys(anchor, |_, keys| key_fingerprint(keys))
                    .await
                    .unwrap();
                // Only a hash of private synthetic-test keys leaves the callback;
                // neither keys nor hash bytes are printed by a failed assertion.
                assert!(before.eq(&after));
                drop(restored);
                release(&dbus, id + 1).await;
                let (fresh, observation) =
                    NativeLifecycleControllerV1::start_in(&local, Duration::from_mins(5)).unwrap();
                observation.observe(NativeLifecycleObservationV1::Active);
                fresh.unlock(config).await.unwrap();
                let reopened = fresh.manifest().await.unwrap();
                assert_eq!(reopened.identity_root(), receipt.identity_root());
                assert_eq!(reopened.genesis_device(), receipt.local_device());
                fresh.shutdown().await;
                release(&dbus, id).await;
            }
        }))
        .await;
}
