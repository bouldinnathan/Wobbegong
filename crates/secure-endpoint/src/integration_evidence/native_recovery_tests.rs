//! Native recovery fixtures; live bodies require both explicit private-harness opt-ins.
//! Ordinary discovery exercises only local refusal controls, not native acceptance.

#[path = "native_recovery_interrupt_tests.rs"]
mod interruption_tests;

#[path = "native_recovered_boundary_tests.rs"]
mod recovered_boundaries;

#[path = "native_owned_dm_tests.rs"]
mod owned_dm_tests;

#[path = "native_owned_contact_tests.rs"]
mod owned_contact_tests;

#[path = "native_owned_prekey_tests.rs"]
mod owned_prekey_tests;

#[path = "native_owned_receive_tests.rs"]
mod owned_receive_tests;

use super::*;
use crate::integration_evidence::device_bound_history::open_identity_history_record_v2;
use crate::integration_evidence::tests::{repository as model_repository, storage_keys};
use crate::integration_evidence::{
    EvidenceEffectDisposition, NativeRecoveredDeviceSessionV1, NativeRecoveryDeleteEvidenceError,
    NativeRecoveryTargetSessionV2, RecoveredDeviceUnlockStateV1, RegisteredRecoveryExportCommitV2,
    confirm_recovery_transfer_v2_custodied_native, decode_recovery_transfer_file_v2,
    dm_text_authorization_statement, encode_dm_text_event,
    import_registered_recovery_transfer_v2_custodied_native, initialize_first_device_v1,
    open_content_for_recovery_digest, register_recovery_offer_v1,
    register_recovery_offer_v2_custodied_native, restore_recovery_offer_v2_custodied_native,
    retain_recovery_live_item_v2, review_recovery_transfer_v2_custodied_native,
    review_registered_recovery_v2_custodied_native, seal_content_with_capability,
};
use crate::native_device_recovery_review::{
    NativeDeviceRecoveryReviewError, review_recovery_candidate_v2_custodied_native,
};
use crate::{ConversationId, DmTextEventV1, EndpointError, EventId};
use ed25519_dalek::Signer;
use sha2::{Digest, Sha256};
use std::ffi::OsStr;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::task::LocalSet;
use tokio::time::{sleep, timeout};
use wobbegong_secure_identity::{
    ContactInvite, DeviceId, VerifiedContact, verify_contact, verify_device_authorization,
};
use wobbegong_secure_recovery_wire::{
    CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1, RecoverySelectionV1,
    encode_recovery_selection_v1, recovery_claim_v1,
};
use wobbegong_secure_repository::{
    EncryptedContentRecord, OpaqueStateHandle, RepositoryProfile, RepositoryTransaction,
    encode_snapshot_v1,
};
use wobbegong_secure_repository::{StoreAnchor, StoreGeneration};
use wobbegong_secure_repository_linux::SecretStoreHandle;

const BOUND: Duration = Duration::from_secs(15);
const CASE_BOUND: Duration = Duration::from_secs(90);
const MARKER: &[u8] = b"wobbegong-native-custody-private-v1\n";
const ROUNDTRIP_MARKER: &str = "native-recovery-roundtrip.ready";
const REFUSALS_MARKER: &str = "native-recovery-refusals.ready";
const CUSTODY_MARKER: &str = "native-recovery-custody-refusals.ready";
const AUTHORITY_MARKER: &str = "native-recovery-authority-grant.ready";

fn checked<T, E>(result: Result<T, E>) -> T {
    result.unwrap_or_else(|_| panic!("private native recovery fixture refused"))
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

fn private_marker(path: &Path, owner: u32) -> bool {
    let Ok(metadata) = fs::symlink_metadata(path) else {
        return false;
    };
    if !metadata.is_file()
        || metadata.uid() != owner
        || metadata.nlink() != 1
        || metadata.mode() & 0o7777 != 0o600
        || metadata.len() != MARKER.len() as u64
    {
        return false;
    }
    let Ok(mut file) = File::open(path) else {
        return false;
    };
    let Ok(opened) = file.metadata() else {
        return false;
    };
    if (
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
    ) {
        return false;
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(64)
        .read_to_end(&mut bytes)
        .is_ok()
        && bytes == MARKER
}

pub(super) fn test_root(marker: &str) -> Option<PathBuf> {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_RECOVERY_TEST").as_deref() != Some(OsStr::new("1")) {
        return None;
    }
    let custody_opt_in =
        std::env::var_os("WOBBEGONG_RUN_NATIVE_CUSTODY_TEST").as_deref() == Some(OsStr::new("1"));
    assert!(custody_opt_in, "private custody opt-in required");
    let path = PathBuf::from(
        std::env::var_os("WOBBEGONG_NATIVE_TEST_ROOT").expect("private recovery root required"),
    );
    let root = path.parent().expect("private recovery parent required");
    let owner = checked(fs::symlink_metadata(root)).uid();
    let status = checked(fs::read_to_string("/proc/self/status"));
    let uids: Vec<_> = status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .unwrap()
        .split_whitespace()
        .skip(1)
        .collect();
    assert!(
        uids.len() == 4 && uids.iter().all(|value| value.parse::<u32>() == Ok(owner)),
        "private recovery UID mismatch"
    );
    assert!(
        path == root.join("tests") && owned_directory(root, owner) && owned_directory(&path, owner),
        "private recovery directory mismatch"
    );
    for (name, variable) in [
        ("data", "XDG_DATA_HOME"),
        ("config", "XDG_CONFIG_HOME"),
        ("cache", "XDG_CACHE_HOME"),
        ("state", "XDG_STATE_HOME"),
        ("runtime", "XDG_RUNTIME_DIR"),
    ] {
        let directory = root.join(name);
        assert!(
            owned_directory(&directory, owner),
            "private recovery environment directory refused"
        );
        assert!(
            std::env::var_os(variable).as_deref() == Some(directory.as_os_str()),
            "private recovery environment mismatch"
        );
    }
    assert!(
        private_marker(&root.join("private-marker"), owner),
        "private recovery marker refused"
    );
    let bus = checked(fs::symlink_metadata(root.join("bus")));
    assert!(
        bus.file_type().is_socket() && bus.uid() == owner,
        "private recovery bus refused"
    );
    let address = std::env::var("DBUS_SESSION_BUS_ADDRESS").expect("private recovery bus required");
    let expected = format!("unix:path={}", root.join("bus").display());
    assert!(
        address == expected
            || address.strip_prefix(&expected).is_some_and(|suffix| suffix
                .strip_prefix(",guid=")
                .is_some_and(
                    |guid| guid.len() == 32 && guid.bytes().all(|byte| byte.is_ascii_hexdigit())
                )),
        "private recovery bus mismatch"
    );
    assert!(
        matches!(fs::symlink_metadata(path.join(marker)), Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        "private recovery completion already exists"
    );
    Some(path)
}

fn complete(root: &Path, name: &str, bytes: &[u8]) {
    assert!(bytes.len() <= 64);
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(name)),
    );
    checked(file.write_all(bytes));
    checked(file.sync_all());
}

fn handle_bytes(id: u8) -> [u8; 32] {
    let mut bytes = [0xa6; 32];
    let prefix = b"native-recovery-v2";
    bytes[..prefix.len()].copy_from_slice(prefix);
    bytes[31] = id;
    bytes
}

fn handle(id: u8) -> SecretStoreHandle {
    checked(SecretStoreHandle::from_opaque_bytes(handle_bytes(id)))
}

fn configuration(root: &Path, id: u8) -> NativeRepositoryConfig {
    let path = root.join(format!("native-recovery-v2-{id}.db"));
    let within_root = path.parent() == Some(root);
    assert!(within_root, "private recovery path refused");
    checked(NativeRepositoryConfig::new(
        path,
        handle(id),
        checked(RepositoryProfile::new(1, 1)),
    ))
}

pub(super) async fn released(id: u8) {
    checked(
        timeout(BOUND, async {
            let connection = checked(zbus::Connection::session().await);
            let proxy = checked(zbus::fdo::DBusProxy::new(&connection).await);
            let mut name = String::from("org.wobbegong.Repository.h");
            for byte in handle_bytes(id) {
                checked(write!(name, "{byte:02x}"));
            }
            loop {
                if !checked(
                    proxy
                        .name_has_owner(checked(name.as_str().try_into()))
                        .await,
                ) {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await,
    );
}

fn snapshot(repository: &LinuxEncryptedRepository) -> Vec<u8> {
    checked(encode_snapshot_v1(checked(repository.contract_model())))
        .as_bytes()
        .to_vec()
}

fn native_storage_snapshot(root: &Path, id: u8) -> Vec<Option<Vec<u8>>> {
    let stem = format!("native-recovery-v2-{id}.db");
    [stem.clone(), format!("{stem}-wal"), format!("{stem}-shm")]
        .into_iter()
        .map(|name| match fs::read(root.join(name)) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
            Err(error) => Some(checked(Err(error))),
        })
        .collect()
}

fn portable_owner() -> FirstDeviceUnlockV1 {
    let mut repository = model_repository();
    let anchor = repository.anchor();
    checked(initialize_first_device_v1(
        &mut repository,
        anchor,
        &storage_keys(),
    ));
    let mut owner = FirstDeviceUnlockV1::locked();
    checked(owner.unlock(&repository, repository.anchor(), Some(&storage_keys())));
    owner
}

fn verified(owner: &FirstDeviceUnlockV1) -> VerifiedContact {
    let held = owner.unlocked.as_ref().unwrap();
    let root = held.history.current_manifest().manifest().identity_root();
    let material = vec![0x71; 16];
    let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
    statement.extend_from_slice(&root.to_bytes());
    statement.extend_from_slice(&16_u16.to_be_bytes());
    statement.extend_from_slice(&material);
    let invite = checked(ContactInvite::from_signed_parts(
        root,
        material,
        held.roles.root.sign(&statement).to_bytes(),
    ));
    checked(verify_contact(root, root.safety_code(), &invite))
}

fn selection(offer: &CanonicalRecoveryOfferV1) -> CanonicalRecoverySelectionV1 {
    checked(encode_recovery_selection_v1(&checked(
        RecoverySelectionV1::new(checked(recovery_claim_v1(offer)), vec![[41; 32]], 300, 500),
    )))
}

fn portable_offer() -> CanonicalRecoveryOfferV1 {
    let mut repository = model_repository();
    let anchor = repository.anchor();
    checked(register_recovery_offer_v1(
        &mut repository,
        anchor,
        500,
        1_000,
        &storage_keys(),
    ))
    .offer()
    .clone()
}

fn signed_event(session: &NativeFirstDeviceSessionV1, id: u8) -> DmTextEventV1 {
    let held = session.roles.unlocked.as_ref().unwrap();
    let manifest = held.history.current_manifest().manifest();
    let conversation = ConversationId::from_bytes([41; 32]);
    let event = EventId::from_bytes([id; 32]);
    let body = "public native recovery fixture";
    let statement = checked(dm_text_authorization_statement(
        conversation,
        event,
        manifest.identity_root(),
        held.roles.device,
        manifest.generation(),
        body,
    ));
    let signature = held.roles.authorization.sign(&statement).to_bytes();
    checked(verify_device_authorization(
        manifest,
        held.roles.device,
        &statement,
        signature,
    ));
    checked(DmTextEventV1::from_signed_parts(
        conversation,
        event,
        manifest.identity_root(),
        held.roles.device,
        manifest.generation(),
        body.to_owned(),
        signature,
    ))
}

async fn seed_live(session: &mut NativeFirstDeviceSessionV1, id: u8) -> DmTextEventV1 {
    let event = signed_event(session, id);
    let canonical = encode_dm_text_event(&event);
    let target = checked(OpaqueStateHandle::from_opaque_bytes([id; 32]));
    let repository = session.repository.as_mut().unwrap();
    let expected = repository.anchor();
    let transaction = checked(
        repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                let (content, wrapped, nonces) = checked(seal_content_with_capability(
                    target,
                    &canonical,
                    &[0x81; 32],
                    &keys,
                ));
                checked(RepositoryTransaction::new_canonical(
                    model.profile(),
                    expected.as_store_anchor(),
                    vec![
                        super::super::RepositoryMutation::ClaimStateAeadNonce(nonces[0]),
                        super::super::RepositoryMutation::ClaimStateAeadNonce(nonces[1]),
                        super::super::RepositoryMutation::PutRecoverableEncryptedContent {
                            record: EncryptedContentRecord::new(target, content, wrapped),
                            wrapping_nonce: nonces[1],
                        },
                    ],
                ))
            })
            .await,
    );
    checked(repository.commit_transaction(expected, transaction).await);
    let expected = repository.anchor();
    let (transaction, staged_anchor) = checked(
        repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                let mut staged = model.clone();
                let staged_commit = checked(retain_recovery_live_item_v2(
                    &mut staged,
                    expected.as_store_anchor(),
                    target,
                    400,
                    &canonical,
                    &keys,
                ));
                let record = staged.recovery_catalog_record(target).unwrap().clone();
                let transaction = checked(RepositoryTransaction::new_canonical(
                    model.profile(),
                    expected.as_store_anchor(),
                    vec![
                        super::super::RepositoryMutation::ClaimStateAeadNonce(
                            record.metadata_nonce(),
                        ),
                        super::super::RepositoryMutation::PutRecoveryCatalogRecord(record),
                    ],
                ));
                (transaction, staged_commit.anchor())
            })
            .await,
    );
    let committed = checked(repository.commit_transaction(expected, transaction).await);
    assert_eq!(committed.contract_commit().anchor(), staged_anchor);
    assert!(checked(repository.contract_model()).recovery_catalog_is_complete());
    event
}

async fn assert_imported(
    repository: &mut LinuxEncryptedRepository,
    event: &DmTextEventV1,
    expected_history: &CanonicalIdentityHistoryV2,
) {
    let expected = repository.anchor();
    checked(
        repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                assert_eq!(
                    checked(open_identity_history_record_v2(model, &keys)),
                    *expected_history
                );
                let target = checked(OpaqueStateHandle::from_opaque_bytes(
                    event.event_id.to_bytes(),
                ));
                let canonical = encode_dm_text_event(event);
                let digest = Sha256::digest(&canonical).into();
                let (plain, capability) = checked(open_content_for_recovery_digest(
                    target,
                    model.encrypted_content(target).unwrap(),
                    digest,
                    &keys,
                ));
                let exact_content = plain.as_slice() == canonical;
                let exact_capability = *capability == [0x81; 32];
                assert!(exact_content, "native recovered fixture content changed");
                assert!(
                    exact_capability,
                    "native recovered fixture capability changed"
                );
                assert!(model.recovery_catalog_record(target).is_some());
                assert!(model.recovered_object_state_nonce(target).is_some());
            })
            .await,
    );
}

fn chunks(export: &RegisteredRecoveryExportCommitV2) -> Vec<Vec<u8>> {
    export
        .chunks()
        .iter()
        .map(|chunk| chunk.as_bytes().to_vec())
        .collect()
}

fn assert_cleared(session: &NativeFirstDeviceSessionV1) {
    assert!(session.repository.is_none());
    assert!(session.roles.unlocked.is_none());
    assert!(session.roles.manifest().is_none());
    assert!(session.roles.identity_history().is_none());
    assert!(session.roles.local_device().is_none());
    assert!(session.roles.deletion_commitment().is_none());
}

async fn reconstructed_target(
    config: NativeRepositoryConfig,
    id: u8,
) -> (LinuxEncryptedRepository, CanonicalRecoveryOfferV1) {
    let mut target = checked(LinuxEncryptedRepository::create_custodied(config.clone()).await);
    let expected = target.anchor().as_store_anchor();
    let registration = checked(
        register_recovery_offer_v2_custodied_native(&mut target, expected, 500, 1_000).await,
    );
    let exact_offer = registration.offer().clone();
    assert!(!registration.may_report_local_durable());
    let registered_anchor = target.anchor();
    let registered_snapshot = snapshot(&target);
    drop(registration); // Only comparison bytes survive this lost-delivery simulation.
    drop(target);
    released(id).await;
    let mut target = checked(LinuxEncryptedRepository::open(config).await);
    assert_eq!(target.anchor(), registered_anchor);
    let expected = target.anchor().as_store_anchor();
    let restored_offer =
        checked(restore_recovery_offer_v2_custodied_native(&mut target, expected).await);
    assert_eq!(restored_offer, exact_offer);
    assert_eq!(snapshot(&target), registered_snapshot);
    (target, restored_offer)
}

async fn assert_native_recovery_candidate(
    repository: &mut LinuxEncryptedRepository,
    source_device: DeviceId,
    offer: &CanonicalRecoveryOfferV1,
) {
    let expected = repository.anchor().as_store_anchor();
    let before = snapshot(repository);
    let stale = StoreAnchor::new(
        StoreGeneration::new(expected.generation().get() + 1).unwrap(),
        expected.writer_epoch(),
        expected.tip(),
    );
    let candidate = checked(
        review_recovery_candidate_v2_custodied_native(
            repository,
            expected,
            source_device,
            500,
            offer,
        )
        .await,
    );
    assert_eq!(candidate.target_device(), offer.offer().pending_device());
    assert_eq!(candidate.expiry_bucket(), offer.offer().expiry());
    assert_eq!(candidate.source_device(), source_device);
    assert_eq!(snapshot(repository), before);
    let endpoint_error =
        crate::native_device_recovery_review::NativeDeviceRecoveryReviewError::Endpoint;
    assert_eq!(
        review_recovery_candidate_v2_custodied_native(
            repository,
            stale,
            source_device,
            500,
            offer,
        )
        .await
        .unwrap_err(),
        endpoint_error(EndpointError::RepositoryCommitFailure)
    );
    assert_eq!(snapshot(repository), before);
    let refused = endpoint_error(EndpointError::RecoveryTransferRejected);
    assert_eq!(
        review_recovery_candidate_v2_custodied_native(
            repository,
            expected,
            source_device,
            offer.offer().expiry(),
            offer,
        )
        .await
        .unwrap_err(),
        refused
    );
    assert_eq!(
        review_recovery_candidate_v2_custodied_native(
            repository,
            expected,
            offer.offer().pending_device(),
            500,
            offer,
        )
        .await
        .unwrap_err(),
        refused
    );
    assert_eq!(snapshot(repository), before);
}

async fn assert_native_recovery_review(
    source: &mut NativeFirstDeviceSessionV1,
    offer: &CanonicalRecoveryOfferV1,
    selection: &CanonicalRecoverySelectionV1,
    source_config: NativeRepositoryConfig,
    source_id: u8,
) {
    let source_device = source.roles.local_device().unwrap();
    let repository = source.repository.as_mut().unwrap();
    let expected = repository.anchor().as_store_anchor();
    let before = snapshot(repository);
    let stale = StoreAnchor::new(
        StoreGeneration::new(expected.generation().get() + 1).unwrap(),
        expected.writer_epoch(),
        expected.tip(),
    );
    assert_native_recovery_candidate(repository, source_device, offer).await;
    assert_eq!(
        review_registered_recovery_v2_custodied_native(
            repository,
            stale,
            source_device,
            500,
            offer,
            selection,
        )
        .await
        .unwrap_err(),
        NativeRecoveryDeleteEvidenceError::Endpoint(EndpointError::RepositoryCommitFailure)
    );
    assert_eq!(snapshot(repository), before);
    let refused =
        NativeRecoveryDeleteEvidenceError::Endpoint(EndpointError::RecoveryTransferRejected);
    assert_eq!(
        review_registered_recovery_v2_custodied_native(
            repository,
            expected,
            source_device,
            offer.offer().expiry(),
            offer,
            selection,
        )
        .await
        .unwrap_err(),
        refused
    );
    let wrong_claim = checked(encode_recovery_selection_v1(&checked(
        RecoverySelectionV1::new([0xa5; 32], vec![[41; 32]], 300, 500),
    )));
    assert_eq!(
        review_registered_recovery_v2_custodied_native(
            repository,
            expected,
            source_device,
            500,
            offer,
            &wrong_claim,
        )
        .await
        .unwrap_err(),
        refused
    );
    assert_eq!(
        review_registered_recovery_v2_custodied_native(
            repository,
            expected,
            offer.offer().pending_device(),
            500,
            offer,
            selection,
        )
        .await
        .unwrap_err(),
        refused
    );
    assert_eq!(snapshot(repository), before);
    #[cfg(not(feature = "native-device-recovery-operations"))]
    let _ = (&source_config, source_id);
    // The direct native review checks above apply to every native build. This
    // additional controller route exists only with recovery operations enabled.
    #[cfg(feature = "native-device-recovery-operations")]
    {
        let manifest = source.roles.manifest().unwrap();
        let expected_identity = manifest.identity_root();
        let expected_authority = manifest.recovery_authority();
        source.lock();
        released(source_id).await;
        let review = checked(
            super::review_recovery_for_test(source_config.clone(), 500, offer, selection).await,
        );
        released(source_id).await;
        checked(source.unlock(source_config).await);
        assert_eq!(review.identity_root(), expected_identity);
        assert_eq!(review.recovery_authority(), expected_authority);
        assert_eq!(review.source_device(), source_device);
        assert_eq!(review.target_device(), offer.offer().pending_device());
        assert_eq!(review.conversations(), &[[41; 32]]);
        assert_eq!(review.first_bucket(), 300);
        assert_eq!(review.last_bucket(), 500);
        assert_eq!(
            snapshot(source.repository.as_ref().unwrap()),
            before,
            "lifecycle-fenced review must not mutate source storage"
        );
    }
}

async fn restart_source_and_retry(
    source: &mut NativeFirstDeviceSessionV1,
    config: NativeRepositoryConfig,
    id: u8,
    offer: &CanonicalRecoveryOfferV1,
    exported: &RegisteredRecoveryExportCommitV2,
) {
    let original_device = source.roles.local_device();
    let original_deletion = source.roles.deletion_commitment();
    source.lock();
    released(id).await;
    *source = NativeFirstDeviceSessionV1::locked();
    checked(source.unlock(config).await);
    assert_eq!(
        checked(source.identity_history().await),
        *exported.successor_history()
    );
    assert_eq!(source.roles.local_device(), original_device);
    assert_eq!(source.roles.deletion_commitment(), original_deletion);
    let proof = signed_event(source, 102);
    assert_eq!(proof.author_manifest_generation, 2);
    let before_retry = snapshot(source.repository.as_ref().unwrap());
    let repeated = checked(
        source
            .export_selected_history_v2(2_000, offer, &selection(offer))
            .await,
    );
    assert_eq!(repeated.disposition(), EvidenceEffectDisposition::Duplicate);
    assert!(repeated.contract_commit().is_none());
    assert_eq!(chunks(&repeated), chunks(exported));
    assert_eq!(snapshot(source.repository.as_ref().unwrap()), before_retry);
}

async fn controller_source_retry(
    config: NativeRepositoryConfig,
    id: u8,
    offer: &CanonicalRecoveryOfferV1,
    exported: &RegisteredRecoveryExportCommitV2,
) {
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let (controller, observer) = checked(NativeLifecycleControllerV1::start_in(
                &local,
                Duration::from_secs(60),
            ));
            observer.observe(NativeLifecycleObservationV1::Active);
            tokio::task::yield_now().await;
            checked(controller.unlock(config).await);
            let repeated = checked(
                controller
                    .export_selected_history_v2(2_000, offer.clone(), selection(offer))
                    .await,
            );
            assert_eq!(repeated.disposition(), EvidenceEffectDisposition::Duplicate);
            assert!(repeated.contract_commit().is_none());
            assert_eq!(chunks(&repeated), chunks(exported));
            observer.lock();
            assert!(
                controller
                    .export_selected_history_v2(2_000, offer.clone(), selection(offer))
                    .await
                    .is_err()
            );
            assert_ne!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
            controller.shutdown().await;
            released(id).await;
        }))
        .await;
}

async fn imported_target_refuses_first_device_unlock(config: NativeRepositoryConfig, id: u8) {
    // Imported WBGKEY03 remains distinct from the first-device private-role decoder.
    let mut unavailable = NativeFirstDeviceSessionV1::locked();
    assert!(unavailable.unlock(config).await.is_err());
    assert_eq!(unavailable.state(), FirstDeviceUnlockStateV1::Fenced);
    assert_cleared(&unavailable);
    released(id).await;
}

async fn controller_account_only_export(
    source_config: NativeRepositoryConfig,
    offer: &CanonicalRecoveryOfferV1,
    verified: VerifiedContact,
) -> RegisteredRecoveryExportCommitV2 {
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let (controller, observer) = checked(NativeLifecycleControllerV1::start_in(
                &local,
                Duration::from_secs(60),
            ));
            observer.observe(NativeLifecycleObservationV1::Active);
            tokio::task::yield_now().await;
            checked(controller.unlock(source_config).await);
            let manifest_before = checked(controller.manifest().await);
            let review = checked(
                controller
                    .review_account_only_recovery_v2(501, offer.clone())
                    .await,
            );
            assert_eq!(review.identity_root(), verified.identity_root());
            assert_eq!(review.source_device(), manifest_before.genesis_device());
            assert_eq!(review.target_device(), offer.offer().pending_device());
            assert_eq!(manifest_before, checked(controller.manifest().await));
            let exported = checked(controller.export_account_only_v2(501, offer.clone()).await);
            let repeated = checked(
                controller
                    .export_account_only_v2(2_000, offer.clone())
                    .await,
            );
            assert_eq!(repeated.disposition(), EvidenceEffectDisposition::Duplicate);
            assert!(repeated.contract_commit().is_none());
            assert_eq!(chunks(&exported), chunks(&repeated));
            observer.lock();
            assert!(
                controller
                    .export_account_only_v2(2_000, offer.clone())
                    .await
                    .is_err()
            );
            controller.shutdown().await;
            exported
        }))
        .await
}

async fn assert_native_account_only_recovery(root: &Path) {
    let source_id = 8;
    let target_id = 9;
    let source_config = configuration(root, source_id);
    let target_config = configuration(root, target_id);
    let mut source = NativeFirstDeviceSessionV1::locked();
    checked(source.create(source_config.clone()).await);
    let wrong = verified(&portable_owner());
    let verified = verified(&source.roles);
    source.lock();
    released(source_id).await;

    assert!(
        NativeRecoveryTargetSessionV2::create(target_config.clone(), u64::MAX)
            .await
            .is_err()
    );
    let target = checked(NativeRecoveryTargetSessionV2::create(target_config.clone(), 500).await);
    let offer = target.offer().clone();
    assert_eq!(offer.offer().expiry(), 503);
    drop(target);
    released(target_id).await;
    let mut target =
        checked(NativeRecoveryTargetSessionV2::resume(target_config.clone(), 501).await);
    assert_eq!(target.offer(), &offer);
    let exact_export =
        controller_account_only_export(source_config.clone(), &offer, verified).await;
    released(source_id).await;
    let transfer_file = checked(exact_export.encode_transfer_file());
    let exact = checked(decode_recovery_transfer_file_v2(&transfer_file, &offer));
    assert_eq!(exact, chunks(&exact_export));
    assert!(target.review(503, &exact).await.is_err());
    let review = checked(target.review(501, &exact).await);
    assert_eq!(review.identity_root(), verified.identity_root());
    assert_eq!(review.live_items(), 0);
    assert!(target.confirm(501, &review, wrong, &exact).await.is_err());
    assert!(
        target
            .confirm_with_account_code(501, &review, wrong.identity_root().safety_code(), &exact)
            .await
            .is_err()
    );
    let code = verified.identity_root().safety_code();
    let mut changed = exact.clone();
    *changed[0].last_mut().unwrap() ^= 1;
    assert!(
        target
            .confirm_with_account_code(501, &review, code, &changed)
            .await
            .is_err()
    );
    let receipt = checked(
        target
            .confirm_with_account_code(501, &review, code, &exact)
            .await,
    );
    assert_eq!(receipt.disposition(), EvidenceEffectDisposition::Applied);
    assert_eq!(receipt.imported_live_items(), 0);
    assert_eq!(receipt.imported_tombstones(), 0);
    assert!(target.review(501, &exact).await.is_err());

    drop(target);
    released(target_id).await;
    assert!(
        NativeRecoveryTargetSessionV2::resume(target_config.clone(), 502)
            .await
            .is_err()
    );
    released(target_id).await;
    let mut recovered = NativeRecoveredDeviceSessionV1::locked();
    checked(recovered.unlock(target_config).await);
    recovered_projection(
        &mut recovered,
        exact_export.successor_history(),
        offer.offer().pending_device(),
    )
    .await;
    recovered.lock();
    released(target_id).await;

    // A lost device is removed by a new signed history, while the retained
    // first device and exact local commit remain available after reopening.
    let lost_device = offer.offer().pending_device();
    let previous = exact_export.successor_history();
    let previous_manifest = previous.current_manifest().manifest();
    assert!(!previous_manifest.device(lost_device).unwrap().is_revoked());
    assert!(source.revoke_lost_device_v2(lost_device).await.is_err());
    checked(source.unlock(source_config.clone()).await);
    let history = checked(source.revoke_lost_device_v2(lost_device).await);
    let current = history.current_manifest().manifest();
    assert_eq!(current.generation(), previous_manifest.generation() + 1);
    assert_eq!(current.identity_root(), previous_manifest.identity_root());
    assert!(current.device(lost_device).unwrap().is_revoked());
    assert!(
        current
            .device(previous_manifest.genesis_device())
            .unwrap()
            .is_recovery_capable()
    );
    assert!(history.transitions().starts_with(previous.transitions()));
    assert_eq!(
        checked(
            wobbegong_secure_identity_wire::device_bound::decode_canonical_identity_history_v2(
                history.as_bytes(),
                Default::default(),
            )
        ),
        history,
    );
    let committed = source.repository.as_ref().unwrap().anchor();
    source.lock();
    released(source_id).await;
    checked(source.unlock(source_config).await);
    assert_eq!(
        checked(source.revoke_lost_device_v2(lost_device).await),
        history
    );
    assert_eq!(source.repository.as_ref().unwrap().anchor(), committed);
    assert_eq!(checked(source.identity_history().await), history);
    source.lock();
    released(source_id).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_granted_device_recovers_another_account_device_after_restart() {
    let Some(root) = test_root(AUTHORITY_MARKER) else {
        return;
    };
    checked(
        Box::pin(timeout(CASE_BOUND, async {
            let source_id = 30;
            let replacement_id = 31;
            let next_id = 32;
            let source_config = configuration(&root, source_id);
            let replacement_config = configuration(&root, replacement_id);
            let next_config = configuration(&root, next_id);

            let mut source = NativeFirstDeviceSessionV1::locked();
            checked(source.create(source_config).await);
            let trusted = verified(&source.roles);
            let mut target = checked(
                NativeRecoveryTargetSessionV2::create(replacement_config.clone(), 500).await,
            );
            let target_device = target.offer().offer().pending_device();
            let first = checked(source.export_account_only_v2(500, target.offer()).await);
            let exact = chunks(&first);
            let review = checked(target.review(501, &exact).await);
            checked(target.confirm(501, &review, trusted, &exact).await);
            drop(target);
            released(replacement_id).await;

            let mut next =
                checked(NativeRecoveryTargetSessionV2::create(next_config.clone(), 502).await);
            let next_device = next.offer().offer().pending_device();
            let mut recovered = NativeRecoveredDeviceSessionV1::locked();
            checked(recovered.unlock(replacement_config.clone()).await);
            assert!(
                recovered
                    .export_recovery_with_authority_v2(502, next.offer(), None)
                    .await
                    .is_err()
            );
            let pending = checked(recovered.begin_recovery_authority_offer_v1(501).await);
            let different = checked(recovered.begin_recovery_authority_offer_v1(501).await);
            let grant = checked(
                source
                    .approve_recovery_authority_v1(pending.offer().as_bytes(), target_device, 501)
                    .await,
            );
            source.lock();
            released(source_id).await;

            let mut changed = grant.clone();
            *changed.last_mut().unwrap() ^= 1;
            assert!(
                recovered
                    .review_recovery_authority_grant_v1(&pending, &changed, 502)
                    .await
                    .is_err()
            );
            assert!(
                recovered
                    .review_recovery_authority_grant_v1(&different, &grant, 502)
                    .await
                    .is_err()
            );
            let digest = checked(
                recovered
                    .review_recovery_authority_grant_v1(&pending, &grant, 502)
                    .await,
            );
            checked(
                recovered
                    .confirm_recovery_authority_grant_v1(pending, &grant, digest, 502)
                    .await,
            );
            recovered.lock();
            released(replacement_id).await;
            checked(recovered.unlock(replacement_config).await);
            let manifest = checked(recovered.manifest().await);
            assert!(
                manifest
                    .device(target_device)
                    .unwrap()
                    .is_recovery_capable()
            );
            assert_eq!(manifest.identity_root(), trusted.identity_root());
            let lost_first_device = manifest.genesis_device();
            let revoked = checked(recovered.revoke_lost_device_v2(lost_first_device).await);
            assert!(
                revoked
                    .current_manifest()
                    .manifest()
                    .device(lost_first_device)
                    .unwrap()
                    .is_revoked()
            );
            assert_eq!(
                checked(recovered.revoke_lost_device_v2(lost_first_device).await),
                revoked
            );
            let forwarded = checked(
                recovered
                    .export_recovery_with_authority_v2(503, next.offer(), None)
                    .await,
            );
            let exact = chunks(&forwarded);
            let review = checked(next.review(503, &exact).await);
            assert_eq!(review.source_device(), target_device);
            checked(next.confirm(503, &review, trusted, &exact).await);
            drop(next);
            released(next_id).await;
            let mut ordinary = NativeRecoveredDeviceSessionV1::locked();
            checked(ordinary.unlock(next_config).await);
            let manifest = checked(ordinary.manifest().await);
            assert_eq!(manifest.identity_root(), trusted.identity_root());
            assert!(!manifest.device(next_device).unwrap().is_recovery_capable());
            assert!(manifest.device(lost_first_device).unwrap().is_revoked());
            let pending = checked(ordinary.begin_recovery_authority_offer_v1(504).await);
            let newer_grant = checked(
                recovered
                    .approve_recovery_authority_v1(pending.offer().as_bytes(), next_device, 504)
                    .await,
            );
            let digest = checked(
                ordinary
                    .review_recovery_authority_grant_v1(&pending, &newer_grant, 505)
                    .await,
            );
            checked(
                ordinary
                    .confirm_recovery_authority_grant_v1(pending, &newer_grant, digest, 505)
                    .await,
            );
            let manifest = checked(ordinary.manifest().await);
            assert!(manifest.device(next_device).unwrap().is_recovery_capable());
            ordinary.lock();
            recovered.lock();
            released(next_id).await;
            released(replacement_id).await;
        }))
        .await,
    );
    complete(
        &root,
        AUTHORITY_MARKER,
        b"native-recovery-authority-grant-v1\n",
    );
}

#[tokio::test]
async fn locked_native_recovery_refuses_without_repository_or_implicit_unlock() {
    let offer = portable_offer();
    let mut session = NativeFirstDeviceSessionV1::locked();
    assert_eq!(
        format!("{session:?}"),
        "NativeFirstDeviceSessionV1([redacted])"
    );
    assert!(
        session
            .export_selected_history_v2(500, &offer, &selection(&offer))
            .await
            .is_err()
    );
    assert_eq!(session.state(), FirstDeviceUnlockStateV1::Locked);
    assert_cleared(&session);
}

#[tokio::test]
async fn portable_roles_cannot_substitute_for_native_recovery_custody() {
    let offer = portable_offer();
    let mut session = NativeFirstDeviceSessionV1 {
        roles: portable_owner(),
        repository: None,
    };
    assert!(session.roles.manifest().is_some());
    assert!(
        session
            .export_selected_history_v2(500, &offer, &selection(&offer))
            .await
            .is_err()
    );
    assert_eq!(session.state(), FirstDeviceUnlockStateV1::Unavailable);
    assert_cleared(&session);
}

#[tokio::test(flavor = "current_thread")]
async fn controller_recovery_unknown_and_locked_refuse_without_native_access() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let offer = portable_offer();
            let (controller, observer) = checked(NativeLifecycleControllerV1::start_in(
                &local,
                Duration::from_secs(60),
            ));
            assert!(matches!(
                controller
                    .export_selected_history_v2(500, offer.clone(), selection(&offer))
                    .await,
                Err(NativeLifecycleErrorV1::NotReady)
            ));
            observer.observe(NativeLifecycleObservationV1::Active);
            tokio::task::yield_now().await;
            assert!(matches!(
                controller
                    .export_selected_history_v2(500, offer.clone(), selection(&offer))
                    .await,
                Err(NativeLifecycleErrorV1::Session(
                    NativeFirstDeviceError::Endpoint(FirstDeviceError::Unavailable)
                ))
            ));
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)] // Keep the native restore round-trip assertions together.
async fn native_custodied_recovery_restart_exact_retries_and_retirement() {
    let Some(root) = test_root(ROUNDTRIP_MARKER) else {
        return;
    };
    checked(
        Box::pin(timeout(CASE_BOUND, async {
            let source_config = configuration(&root, 1);
            let target_config = configuration(&root, 2);
            let mut source = NativeFirstDeviceSessionV1::locked();
            checked(source.create(source_config.clone()).await);
            let verified = verified(&source.roles);
            let original_device = source.roles.local_device();
            let original_deletion = source.roles.deletion_commitment();
            let event = seed_live(&mut source, 101).await;
            let (mut target, restored_offer) = reconstructed_target(target_config.clone(), 2).await;
            let claim = checked(target.contract_model())
                .pending_recovery_offer()
                .unwrap()
                .claim();
            let review_selection = selection(&restored_offer);
            Box::pin(assert_native_recovery_review(
                &mut source,
                &restored_offer,
                &review_selection,
                source_config.clone(),
                1,
            ))
            .await;
            let exported = checked(
                source
                    .export_selected_history_v2(500, &restored_offer, &review_selection)
                    .await,
            );
            assert_eq!(exported.disposition(), EvidenceEffectDisposition::Applied);
            assert!(!exported.may_report_local_durable());
            let history = exported.successor_history().clone();
            assert_eq!(history.current_manifest().manifest().generation(), 2);
            assert_eq!(source.roles.local_device(), original_device);
            assert_eq!(source.roles.deletion_commitment(), original_deletion);
            let exact = chunks(&exported);
            restart_source_and_retry(
                &mut source,
                source_config.clone(),
                1,
                &restored_offer,
                &exported,
            )
            .await;
            assert_eq!(source.roles.local_device(), original_device);
            assert_eq!(source.roles.deletion_commitment(), original_deletion);
            let expected = target.anchor().as_store_anchor();
            let before_review = snapshot(&target);
            let target_review = checked(
                review_recovery_transfer_v2_custodied_native(
                    &mut target,
                    expected,
                    500,
                    &restored_offer,
                    &exact,
                )
                .await,
            );
            assert_eq!(target_review.identity_root(), verified.identity_root());
            assert_eq!(
                target_review.target_device(),
                restored_offer.offer().pending_device()
            );
            assert_eq!(target_review.live_items(), 1);
            assert_eq!(snapshot(&target), before_review);
            let imported = checked(
                confirm_recovery_transfer_v2_custodied_native(
                    &mut target,
                    expected,
                    500,
                    &target_review,
                    verified,
                    &restored_offer,
                    &exact,
                )
                .await,
            );
            assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
            assert_eq!(imported.imported_live_items(), 1);
            assert_eq!(imported.imported_tombstones(), 0);
            assert!(!imported.may_report_local_durable());
            let model = checked(target.contract_model());
            assert!(model.pending_recovery_offer().is_none());
            assert!(model.has_retired_recovery_offer(claim));
            assert_imported(&mut target, &event, &history).await;
            let imported_snapshot = snapshot(&target);
            drop(target);
            released(2).await;
            let mut target = checked(LinuxEncryptedRepository::open(target_config.clone()).await);
            let expected = target.anchor().as_store_anchor();
            let duplicate = checked(
                confirm_recovery_transfer_v2_custodied_native(
                    &mut target,
                    expected,
                    2_000,
                    &target_review,
                    verified,
                    &restored_offer,
                    &exact,
                )
                .await,
            );
            assert_eq!(
                duplicate.disposition(),
                EvidenceEffectDisposition::Duplicate
            );
            assert!(duplicate.contract_commit().is_none());
            assert_eq!(snapshot(&target), imported_snapshot);
            assert_imported(&mut target, &event, &history).await;
            let expected = target.anchor().as_store_anchor();
            assert!(
                restore_recovery_offer_v2_custodied_native(&mut target, expected)
                    .await
                    .is_err()
            );
            assert_eq!(snapshot(&target), imported_snapshot);
            source.lock();
            drop(target);
            released(1).await;
            released(2).await;
            controller_source_retry(source_config, 1, &restored_offer, &exported).await;
            imported_target_refuses_first_device_unlock(target_config, 2).await;
            Box::pin(assert_native_account_only_recovery(&root)).await;
        }))
        .await,
    );
    complete(&root, ROUNDTRIP_MARKER, b"native-recovery-roundtrip-v1\n");
}

#[tokio::test(flavor = "current_thread")]
async fn native_custodied_recovery_wrong_root_and_chunks_preserve_pending_and_committed_state() {
    let Some(root) = test_root(REFUSALS_MARKER) else {
        return;
    };
    checked(
        Box::pin(timeout(CASE_BOUND, async {
            let mut source = NativeFirstDeviceSessionV1::locked();
            checked(source.create(configuration(&root, 3)).await);
            let correct = verified(&source.roles);
            let wrong = verified(&portable_owner());
            assert_ne!(correct.identity_root(), wrong.identity_root());
            seed_live(&mut source, 103).await;
            let (mut target, offer) = reconstructed_target(configuration(&root, 4), 4).await;
            let exported = checked(
                source
                    .export_selected_history_v2(500, &offer, &selection(&offer))
                    .await,
            );
            let exact = chunks(&exported);
            let mut changed = exact.clone();
            let last = changed[0].len() - 1;
            changed[0][last] ^= 1;
            let before = snapshot(&target);
            for (contact, supplied) in [
                (wrong, exact.as_slice()),
                (correct, changed.as_slice()),
                (correct, &[]),
            ] {
                let expected = target.anchor().as_store_anchor();
                assert!(
                    import_registered_recovery_transfer_v2_custodied_native(
                        &mut target,
                        expected,
                        500,
                        contact,
                        &offer,
                        supplied
                    )
                    .await
                    .is_err()
                );
                assert_eq!(snapshot(&target), before);
                assert!(
                    checked(target.contract_model())
                        .pending_recovery_offer()
                        .is_some()
                );
                assert!(checked(target.contract_model()).identity_state().is_none());
            }
            let expected = target.anchor().as_store_anchor();
            let imported = checked(
                import_registered_recovery_transfer_v2_custodied_native(
                    &mut target,
                    expected,
                    500,
                    correct,
                    &offer,
                    &exact,
                )
                .await,
            );
            assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
            let before = snapshot(&target);
            for (contact, supplied, error) in [
                (
                    wrong,
                    exact.as_slice(),
                    EndpointError::AuthorizationRejected,
                ),
                (
                    correct,
                    changed.as_slice(),
                    EndpointError::RecoveryChallengeUsed,
                ),
            ] {
                let expected = target.anchor().as_store_anchor();
                assert_eq!(
                    import_registered_recovery_transfer_v2_custodied_native(
                        &mut target,
                        expected,
                        2_000,
                        contact,
                        &offer,
                        supplied
                    )
                    .await
                    .unwrap_err(),
                    NativeRecoveryDeleteEvidenceError::Endpoint(error)
                );
                assert_eq!(snapshot(&target), before);
            }
            source.lock();
            drop(target);
            released(3).await;
            released(4).await;
        }))
        .await,
    );
    complete(&root, REFUSALS_MARKER, b"native-recovery-refusals-v1\n");
}

async fn fixture_mode(mode: &'static str) {
    checked(
        timeout(BOUND, async {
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
            checked(proxy.call::<_, _, ()>("SetMode", &(mode,)).await);
        })
        .await,
    );
}

struct FixtureReset(bool);

impl FixtureReset {
    async fn restore(&mut self) {
        fixture_mode("normal").await;
        self.0 = false;
    }
}

impl Drop for FixtureReset {
    fn drop(&mut self) {
        if self.0 {
            let _ = std::process::Command::new("gdbus")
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
                    "normal",
                ])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
        }
    }
}

fn lost_custody_progress(root: &Path, step: &str) {
    complete(
        root,
        &format!("lost-custody-{step}.ready"),
        b"lost-custody-progress-v1\n",
    );
}

async fn fixture_recovery_source_custody_refusal_body(root: &Path) {
    let progress = |step: &str| lost_custody_progress(root, step);
    checked(
        Box::pin(timeout(CASE_BOUND, async {
            let mut target =
                checked(LinuxEncryptedRepository::create_custodied(configuration(root, 20)).await);
            let expected = target.anchor().as_store_anchor();
            let offer = checked(
                register_recovery_offer_v2_custodied_native(&mut target, expected, 500, 1_000)
                    .await,
            )
            .offer()
            .clone();
            drop(target);
            released(20).await;
            progress("offer-ready");
            for (id, mode, state) in [
                (10, "locked", FirstDeviceUnlockStateV1::Unavailable),
                (11, "unavailable", FirstDeviceUnlockStateV1::Unavailable),
                (12, "missing", FirstDeviceUnlockStateV1::Fenced),
            ] {
                let config = configuration(root, id);
                let mut source = NativeFirstDeviceSessionV1::locked();
                checked(source.create(config.clone()).await);
                seed_live(&mut source, id).await;
                let history = checked(source.identity_history().await);
                let before = native_storage_snapshot(root, id);
                let source_device = source.roles.local_device().unwrap();
                let expected = source
                    .repository
                    .as_ref()
                    .unwrap()
                    .anchor()
                    .as_store_anchor();
                let mode_label = match mode {
                    "locked" => "locked",
                    "unavailable" => "unavailable",
                    "missing" => "missing",
                    _ => unreachable!(),
                };
                progress(&format!("{mode_label}-source-ready"));
                let mut reset = FixtureReset(true);
                fixture_mode(mode).await;
                progress(&format!("{mode_label}-fixture-set"));
                assert!(matches!(
                    review_recovery_candidate_v2_custodied_native(
                        source.repository.as_mut().unwrap(),
                        expected,
                        source_device,
                        500,
                        &offer,
                    )
                    .await,
                    Err(NativeDeviceRecoveryReviewError::Storage(_))
                ));
                progress(&format!("{mode_label}-review-refused"));
                assert_eq!(native_storage_snapshot(root, id), before);
                progress(&format!("{mode_label}-snapshot-unchanged"));
                assert!(
                    source
                        .export_selected_history_v2(500, &offer, &selection(&offer))
                        .await
                        .is_err()
                );
                progress(&format!("{mode_label}-export-refused"));
                assert_eq!(source.state(), state);
                assert_cleared(&source);
                progress(&format!("{mode_label}-roles-cleared"));
                reset.restore().await;
                progress(&format!("{mode_label}-fixture-restored"));
                released(id).await;
                let mut reopened = NativeFirstDeviceSessionV1::locked();
                checked(reopened.unlock(config).await);
                assert_eq!(checked(reopened.identity_history().await), history);
                assert_eq!(native_storage_snapshot(root, id), before);
                progress(&format!("{mode_label}-reopen-exact"));
                let accepted = checked(
                    reopened
                        .export_selected_history_v2(500, &offer, &selection(&offer))
                        .await,
                );
                assert_eq!(accepted.disposition(), EvidenceEffectDisposition::Applied);
                progress(&format!("{mode_label}-export-applied"));
                reopened.lock();
                released(id).await;
                progress(&format!("{mode_label}-complete"));
            }
        }))
        .await,
    );
}

#[tokio::test(flavor = "current_thread")]
async fn fixture_recovery_source_custody_refusal_clears_roles_without_identity_replacement() {
    let Some(root) = test_root(CUSTODY_MARKER) else {
        return;
    };
    if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref() != Some(OsStr::new("1")) {
        return;
    }
    fixture_recovery_source_custody_refusal_body(&root).await;
    complete(
        &root,
        CUSTODY_MARKER,
        b"native-recovery-custody-refusals-v1\n",
    );
}

async fn publication_case(root: &Path, id: u8, cancel_caller: bool, local: &LocalSet) {
    use crate::integration_evidence::recovery_faults::{self, Point};
    let config = configuration(root, id);
    let mut source = NativeFirstDeviceSessionV1::locked();
    checked(source.create(config.clone()).await);
    let verified = verified(&source.roles);
    let event = seed_live(&mut source, id).await;
    let mut target =
        checked(LinuxEncryptedRepository::create_custodied(configuration(root, id + 1)).await);
    let expected = target.anchor().as_store_anchor();
    let offer = checked(
        register_recovery_offer_v2_custodied_native(&mut target, expected, 500, 1_000).await,
    )
    .offer()
    .clone();
    source.lock();
    released(id).await;
    let (controller, observer) = checked(NativeLifecycleControllerV1::start_in(
        local,
        Duration::from_secs(60),
    ));
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    checked(controller.unlock(config.clone()).await);
    if cancel_caller {
        let (guard, mut reached) = recovery_faults::arm(Point::ExportChecked);
        let mut operation =
            Box::pin(controller.export_selected_history_v2(500, offer.clone(), selection(&offer)));
        tokio::select! { biased;
            result = &mut reached => checked(result),
            _ = &mut operation => panic!("recovery cancellation cut was not reached"),
            () = sleep(BOUND) => panic!("recovery cancellation cut timed out"),
        }
        drop(operation); // closes the controller caller's oneshot receiver
        drop(guard);
    } else {
        let (guard, reached) = recovery_faults::revoke_checked_export(observer.clone());
        assert!(matches!(
            controller
                .export_selected_history_v2(500, offer.clone(), selection(&offer))
                .await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
        checked(reached.await);
        drop(guard);
    }
    // Drive the live owner until cancellation/revocation has dropped its native
    // repository. This is cooperative release, not a physical erasure claim.
    released(id).await;
    assert_ne!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
    controller.shutdown().await;
    let mut reopened = NativeFirstDeviceSessionV1::locked();
    checked(reopened.unlock(config).await);
    let before = snapshot(reopened.repository.as_ref().unwrap());
    let export = checked(
        reopened
            .export_selected_history_v2(2_000, &offer, &selection(&offer))
            .await,
    );
    assert_eq!(export.disposition(), EvidenceEffectDisposition::Duplicate);
    assert!(export.contract_commit().is_none());
    assert_eq!(snapshot(reopened.repository.as_ref().unwrap()), before);
    let expected = target.anchor().as_store_anchor();
    let imported = checked(
        import_registered_recovery_transfer_v2_custodied_native(
            &mut target,
            expected,
            500,
            verified,
            &offer,
            &chunks(&export),
        )
        .await,
    );
    assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
    assert_imported(&mut target, &event, export.successor_history()).await;
    reopened.lock();
    drop(target);
    released(id).await;
    released(id + 1).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_recovery_controller_cancellation_and_same_poll_revocation_suppress_output() {
    let Some(root) = test_root("native-recovery-publication.ready") else {
        return;
    };
    let local = LocalSet::new();
    checked(
        timeout(
            CASE_BOUND,
            local.run_until(Box::pin(async {
                Box::pin(publication_case(&root, 60, true, &local)).await;
                Box::pin(publication_case(&root, 62, false, &local)).await;
            })),
        )
        .await,
    );
    complete(
        &root,
        "native-recovery-publication.ready",
        b"native-recovery-publication-v1:2\n",
    );
}

// Genuine native import; no caller-supplied endpoint wrapping keys survive.
pub(super) async fn recovered_native_fixture(
    root: &Path,
    id: u8,
) -> (
    NativeRepositoryConfig,
    CanonicalIdentityHistoryV2,
    DeviceId,
    Vec<u8>,
) {
    let source_config = configuration(root, id);
    let config = configuration(root, id + 1);
    let mut source = NativeFirstDeviceSessionV1::locked();
    checked(source.create(source_config.clone()).await);
    let contact = verified(&source.roles);
    let event = seed_live(&mut source, id).await;
    let (mut target, offer) = reconstructed_target(config.clone(), id + 1).await;
    let export = checked(
        source
            .export_selected_history_v2(500, &offer, &selection(&offer))
            .await,
    );
    let history = export.successor_history().clone();
    let expected = target.anchor().as_store_anchor();
    let imported = checked(
        import_registered_recovery_transfer_v2_custodied_native(
            &mut target,
            expected,
            500,
            contact,
            &offer,
            &chunks(&export),
        )
        .await,
    );
    assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
    assert_imported(&mut target, &event, &history).await;
    let before = snapshot(&target);
    source.lock();
    drop(target);
    released(id).await;
    released(id + 1).await;
    // Neither private-role format may acquire the other owner's authority.
    let mut ordinary = NativeRecoveredDeviceSessionV1::locked();
    assert!(ordinary.unlock(source_config).await.is_err());
    assert_eq!(ordinary.state(), RecoveredDeviceUnlockStateV1::Fenced);
    released(id).await;
    imported_target_refuses_first_device_unlock(config.clone(), id + 1).await;
    (config, history, offer.offer().pending_device(), before)
}

async fn recovered_projection(
    owner: &mut NativeRecoveredDeviceSessionV1,
    history: &CanonicalIdentityHistoryV2,
    device: DeviceId,
) {
    assert_eq!(checked(owner.identity_history().await), *history);
    assert_eq!(
        checked(owner.manifest().await),
        *history.current_manifest().manifest()
    );
    assert_eq!(checked(owner.local_device().await), device);
    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unlocked);
    let credential = history
        .current_manifest()
        .manifest()
        .device(device)
        .unwrap();
    assert!(!credential.is_revoked() && !credential.is_recovery_capable());
    assert_ne!(
        history.current_manifest().manifest().genesis_device(),
        device
    );
}

#[tokio::test(flavor = "current_thread")]
async fn native_recovered_unlock_restart_lock_and_refresh_preserve_ordinary_roles() {
    let marker = "native-recovered-unlock.ready";
    let Some(root) = test_root(marker) else {
        return;
    };
    checked(
        Box::pin(timeout(CASE_BOUND, async {
            let (config, history, device, before) =
                Box::pin(recovered_native_fixture(&root, 70)).await;
            for _ in 0..2 {
                let mut owner = NativeRecoveredDeviceSessionV1::locked();
                checked(owner.unlock(config.clone()).await);
                recovered_projection(&mut owner, &history, device).await;
                // An unpolled operation has no effects on a held native owner.
                drop(owner.refresh());
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unlocked);
                owner.lock();
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Locked);
                released(71).await;
                assert!(owner.manifest().await.is_err());
                checked(owner.unlock(config.clone()).await);
                recovered_projection(&mut owner, &history, device).await;
                drop(owner);
                released(71).await;
                let repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
                assert_eq!(snapshot(&repository), before);
                drop(repository);
                released(71).await;
            }
        }))
        .await,
    );
    complete(&root, marker, b"native-recovered-unlock-v1\n");
}

#[tokio::test(flavor = "current_thread")]
async fn fixture_recovered_custody_refusal_clears_projections_and_preserves_identity() {
    let marker = "native-recovered-custody-refusals.ready";
    let Some(root) = test_root(marker) else {
        return;
    };
    if std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref() != Some(OsStr::new("1")) {
        return;
    }
    checked(
        Box::pin(timeout(CASE_BOUND, async {
            let (config, history, device, before) =
                Box::pin(recovered_native_fixture(&root, 72)).await;
            for (mode, state) in [
                ("locked", RecoveredDeviceUnlockStateV1::Unavailable),
                ("unavailable", RecoveredDeviceUnlockStateV1::Unavailable),
                ("missing", RecoveredDeviceUnlockStateV1::Fenced),
            ] {
                let mut owner = NativeRecoveredDeviceSessionV1::locked();
                checked(owner.unlock(config.clone()).await);
                recovered_projection(&mut owner, &history, device).await;
                let mut reset = FixtureReset(true);
                fixture_mode(mode).await;
                assert!(owner.identity_history().await.is_err());
                assert_eq!(owner.state(), state);
                released(73).await;
                assert!(owner.local_device().await.is_err());
                assert!(owner.manifest().await.is_err());
                reset.restore().await;
                if state == RecoveredDeviceUnlockStateV1::Fenced {
                    owner.lock();
                    assert!(owner.unlock(config.clone()).await.is_err());
                    assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
                    owner = NativeRecoveredDeviceSessionV1::locked();
                }
                checked(owner.unlock(config.clone()).await);
                recovered_projection(&mut owner, &history, device).await;
                owner.lock();
                released(73).await;
                let repository = checked(LinuxEncryptedRepository::open(config.clone()).await);
                assert_eq!(snapshot(&repository), before);
                drop(repository);
                released(73).await;
            }
        }))
        .await,
    );
    complete(&root, marker, b"native-recovered-custody-refusals-v1:3\n");
}
