//! In-memory source-custodied recovery checks, not native/production acceptance.
//! Private-role access is confined to genuine signing fixtures in this child test module.

#[path = "recovery_sender_isolation_tests.rs"]
mod sender_isolation_tests;

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_contact_admission_tests.rs"]
mod contact_admission_tests;

#[cfg(feature = "native-linux-integration-evidence")]
#[path = "native_recovery_import_admission_tests.rs"]
mod import_admission_tests;

#[cfg(feature = "native-linux-integration-evidence")]
#[path = "native_recovery_export_admission_tests.rs"]
mod export_admission_tests;

#[path = "owned_dm_tests.rs"]
mod owned_dm_tests;
#[path = "owned_prekey_tests.rs"]
mod owned_prekey_tests;
#[path = "owned_receive_tests.rs"]
mod owned_receive_tests;
#[path = "recovered_private_tests.rs"]
mod recovered_private_tests;
#[path = "first_device_recovered_tests.rs"]
mod recovered_unlock_tests;

use super::super::device_bound_history::open_identity_history_record_v2;
use super::super::recovery_delete::device_bound_recovery::review_registered_target_transfer;
use super::super::recovery_delete::{
    open_identity_history_record_v1, seal_identity_history_record_v1,
};
use super::super::tests::{repository, storage_keys};
use super::super::{
    EvidenceEffectDisposition, OwnedDeleteEvidenceRequestV1, RegisteredRecoveryExportCommitV2,
    RegisteredRecoveryExportRequestV2, apply_owned_delete, delete_owned_authorization_statement,
    dm_text_authorization_statement, encode_dm_text_event, import_registered_recovery_transfer_v2,
    open_content_for_recovery_digest, prepare_registered_recovery_export_v2,
    read_pinned_contact_history_v2, register_recovery_offer_v1, retain_pinned_contact_history_v2,
    retain_recovery_live_item_v2, retain_recovery_tombstone_item_v2, review_registered_recovery_v2,
    seal_content_with_capability,
};
use super::*;
use crate::device_recovery_review::review_recovery_candidate_v2;
use crate::{ConversationId, DeleteOwnedEventV1, DmTextEventV1, EventId};
use std::cell::Cell;
use wobbegong_secure_identity::{
    ContactInvite, DeviceBoundManifestV1, DeviceId, DeviceTransitionV3, TransitionAction,
    VerifiedContact, device_transition_author_signing_bytes_v3,
    device_transition_recovery_signing_bytes_v3, verify_contact, verify_device_authorization,
};
use wobbegong_secure_identity_wire::{
    device_bound::encode_identity_history_v2, encode_identity_history_v1,
};
use wobbegong_secure_recovery_wire::{
    CanonicalRecoveryOfferV1, CanonicalRecoverySelectionV1, DecodeLimits, RecoverySelectionV1,
    RecoveryTransferChunkHeaderV1, RecoveryTransferChunkV1,
    decode_canonical_recovery_transfer_chunk_v1, encode_recovery_selection_v1,
    encode_recovery_transfer_chunk_v1, recovery_claim_v1,
};
use wobbegong_secure_repository::{
    EncryptedContentRecord, IdentityHistoryStateRecord, OpaqueStateHandle, decode_snapshot_v1,
};

fn target_keys() -> EvidenceStorageKeys<'static> {
    EvidenceStorageKeys::new(&[61; 32], &[62; 32], &[63; 32]).unwrap()
}

fn snapshot(repository: &RepositoryContractModel) -> Vec<u8> {
    encode_snapshot_v1(repository).unwrap().as_bytes().to_vec()
}

fn reopened(repository: &RepositoryContractModel) -> RepositoryContractModel {
    let bytes = snapshot(repository);
    let result = decode_snapshot_v1(&bytes, repository.profile()).unwrap();
    assert_eq!(snapshot(&result), bytes);
    result
}

fn handle(value: u8) -> OpaqueStateHandle {
    OpaqueStateHandle::from_opaque_bytes([value; 32]).unwrap()
}

fn verified(owner: &FirstDeviceUnlockV1) -> VerifiedContact {
    let held = owner.unlocked.as_ref().unwrap();
    let root = held.history.current_manifest().manifest().identity_root();
    let material = vec![0x71; 16];
    let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
    statement.extend_from_slice(&root.to_bytes());
    statement.extend_from_slice(&16_u16.to_be_bytes());
    statement.extend_from_slice(&material);
    let invite = ContactInvite::from_signed_parts(
        root,
        material,
        held.roles.root.sign(&statement).to_bytes(),
    )
    .unwrap();
    verify_contact(root, root.safety_code(), &invite).unwrap()
}

fn signed_event(owner: &FirstDeviceUnlockV1, id: u8, body: &str) -> DmTextEventV1 {
    let held = owner.unlocked.as_ref().unwrap();
    let manifest = held.history.current_manifest().manifest();
    let conversation = ConversationId::from_bytes([41; 32]);
    let event = EventId::from_bytes([id; 32]);
    let statement = dm_text_authorization_statement(
        conversation,
        event,
        manifest.identity_root(),
        held.roles.device,
        manifest.generation(),
        body,
    )
    .unwrap();
    let signature = held.roles.authorization.sign(&statement).to_bytes();
    verify_device_authorization(manifest, held.roles.device, &statement, signature).unwrap();
    DmTextEventV1::from_signed_parts(
        conversation,
        event,
        manifest.identity_root(),
        held.roles.device,
        manifest.generation(),
        body.to_owned(),
        signature,
    )
    .unwrap()
}

fn install_live(
    repository: &mut RepositoryContractModel,
    event: &DmTextEventV1,
    target: OpaqueStateHandle,
    catalogued: bool,
) {
    let canonical = encode_dm_text_event(event);
    let keys = storage_keys();
    let (content, wrapped, nonces) =
        seal_content_with_capability(target, &canonical, &[0x81; 32], &keys).unwrap();
    let transaction = RepositoryTransaction::new_canonical(
        repository.profile(),
        repository.anchor(),
        vec![
            RepositoryMutation::ClaimStateAeadNonce(nonces[0]),
            RepositoryMutation::ClaimStateAeadNonce(nonces[1]),
            RepositoryMutation::PutRecoverableEncryptedContent {
                record: EncryptedContentRecord::new(target, content, wrapped),
                wrapping_nonce: nonces[1],
            },
        ],
    )
    .unwrap();
    repository.transact(transaction).unwrap();
    if catalogued {
        let anchor = repository.anchor();
        retain_recovery_live_item_v2(repository, anchor, target, 400, &canonical, &keys).unwrap();
    }
}

fn assert_content(
    repository: &RepositoryContractModel,
    target: OpaqueStateHandle,
    expected: &DmTextEventV1,
    keys: &EvidenceStorageKeys<'_>,
    owned: bool,
) {
    let canonical = encode_dm_text_event(expected);
    let digest = Sha256::digest(&canonical).into();
    let (plaintext, capability) = open_content_for_recovery_digest(
        target,
        repository.encrypted_content(target).unwrap(),
        digest,
        keys,
    )
    .unwrap();
    let content_matches = plaintext.as_slice() == canonical;
    assert!(content_matches, "recovered fixture content changed");
    if owned {
        let capability_matches = *capability == [0x81; 32];
        assert!(capability_matches, "owned fixture capability changed");
    } else {
        assert!(*capability != [0; 32]);
    }
    assert!(repository.recovery_catalog_record(target).is_some());
    assert!(repository.recovered_object_state_nonce(target).is_some());
}

fn assert_cleared(owner: &FirstDeviceUnlockV1) {
    assert!(owner.unlocked.is_none());
    assert!(owner.identity_history().is_none());
    assert!(owner.manifest().is_none());
    assert!(owner.local_device().is_none());
    assert!(owner.deletion_commitment().is_none());
}

struct Source {
    repository: RepositoryContractModel,
    owner: FirstDeviceUnlockV1,
}

impl Source {
    fn new() -> Self {
        let mut repository = repository();
        let anchor = repository.anchor();
        let initialized =
            initialize_first_device_v1(&mut repository, anchor, &storage_keys()).unwrap();
        assert!(!initialized.may_report_local_durable());
        let mut owner = FirstDeviceUnlockV1::locked();
        owner
            .unlock(&repository, repository.anchor(), Some(&storage_keys()))
            .unwrap();
        assert_eq!(
            owner.manifest().unwrap().identity_root(),
            initialized.identity_root()
        );
        Self { repository, owner }
    }

    fn restored(repository: &RepositoryContractModel) -> Self {
        let repository = reopened(repository);
        let mut owner = FirstDeviceUnlockV1::locked();
        owner
            .unlock(&repository, repository.anchor(), Some(&storage_keys()))
            .unwrap();
        Self { repository, owner }
    }

    fn live(&mut self, id: u8, body: &str, catalogued: bool) -> DmTextEventV1 {
        let event = signed_event(&self.owner, id, body);
        install_live(&mut self.repository, &event, handle(id), catalogued);
        event
    }

    fn export(
        &mut self,
        offer: &CanonicalRecoveryOfferV1,
        selection: &CanonicalRecoverySelectionV1,
    ) -> RegisteredRecoveryExportCommitV2 {
        let anchor = self.repository.anchor();
        let result = self
            .owner
            .export_selected_history_v2(
                &mut self.repository,
                anchor,
                500,
                offer,
                selection,
                &storage_keys(),
            )
            .unwrap();
        assert_eq!(self.owner.state(), FirstDeviceUnlockStateV1::Unlocked);
        assert!(!result.may_report_local_durable());
        result
    }

    fn delete(&mut self, event: &DmTextEventV1, target: OpaqueStateHandle, delete_id: u8) {
        let manifest = self.owner.manifest().unwrap();
        let held = self.owner.unlocked.as_ref().unwrap();
        let commitment = self.owner.deletion_commitment().unwrap();
        let delete_id = EventId::from_bytes([delete_id; 32]);
        let statement = delete_owned_authorization_statement(
            delete_id,
            event.event_id,
            manifest.identity_root(),
            held.roles.device,
            manifest.generation(),
            commitment,
        )
        .unwrap();
        let deletion = DeleteOwnedEventV1::from_signed_parts(
            delete_id,
            event.event_id,
            manifest.identity_root(),
            held.roles.device,
            manifest.generation(),
            commitment.to_bytes(),
            held.roles.authorization.sign(&statement).to_bytes(),
        )
        .unwrap();
        let keys = storage_keys();
        let request = OwnedDeleteEvidenceRequestV1::new(
            self.repository.anchor(),
            manifest,
            manifest,
            event,
            target,
            400,
            &deletion,
            commitment,
            &keys,
        )
        .unwrap();
        assert_eq!(
            apply_owned_delete(&mut self.repository, &request)
                .unwrap()
                .disposition(),
            EvidenceEffectDisposition::Applied
        );
        let anchor = self.repository.anchor();
        retain_recovery_tombstone_item_v2(&mut self.repository, anchor, target, &keys).unwrap();
        assert!(!self.repository.has_content_material(target));
        assert!(self.repository.has_tombstone(target));
    }
}

fn target() -> (
    RepositoryContractModel,
    CanonicalRecoveryOfferV1,
    CanonicalRecoverySelectionV1,
) {
    let mut repository = repository();
    let anchor = repository.anchor();
    let receipt =
        register_recovery_offer_v1(&mut repository, anchor, 500, 1_000, &target_keys()).unwrap();
    assert!(!receipt.may_report_local_durable());
    let offer = receipt.offer().clone();
    let selection = encode_recovery_selection_v1(
        &RecoverySelectionV1::new(recovery_claim_v1(&offer).unwrap(), vec![[41; 32]], 300, 500)
            .unwrap(),
    )
    .unwrap();
    assert!(repository.pending_recovery_offer().is_some());
    (repository, offer, selection)
}

#[test]
fn recovery_review_names_the_account_authority_target_and_selected_history() {
    let mut source = Source::new();
    source.live(149, "recovery review scope", true);
    let manifest = source.owner.manifest().unwrap();
    let source_device = source.owner.local_device().unwrap();
    let history = source.owner.identity_history().unwrap();
    let (target_repository, offer, selection) = target();
    let source_before = snapshot(&source.repository);
    let target_before = snapshot(&target_repository);

    let review =
        review_registered_recovery_v2(history, source_device, 500, &offer, &selection).unwrap();
    assert_eq!(review.identity_root(), manifest.identity_root());
    assert_eq!(review.recovery_authority(), manifest.recovery_authority());
    assert_eq!(review.source_device(), source_device);
    assert_eq!(review.target_device(), offer.offer().pending_device());
    assert_eq!(review.conversations(), &[[41; 32]]);
    assert_eq!(review.first_bucket(), 300);
    assert_eq!(review.last_bucket(), 500);
    assert_eq!(review.expiry_bucket(), offer.offer().expiry());
    assert_eq!(snapshot(&source.repository), source_before);
    assert_eq!(snapshot(&target_repository), target_before);

    let (_other_target_repository, other_offer, _other_selection) = target();
    assert!(
        review_registered_recovery_v2(history, source_device, 500, &other_offer, &selection,)
            .is_err()
    );
    assert!(
        review_registered_recovery_v2(
            history,
            source_device,
            offer.offer().expiry(),
            &offer,
            &selection,
        )
        .is_err()
    );
    assert_eq!(snapshot(&source.repository), source_before);
    assert_eq!(snapshot(&target_repository), target_before);
}

#[test]
fn recovery_candidate_review_checks_source_and_expiry_without_mutation() {
    let source = Source::new();
    let source_device = source.owner.local_device().unwrap();
    let history = source.owner.identity_history().unwrap();
    let (target_repository, offer, _) = target();
    let source_before = snapshot(&source.repository);
    let target_before = snapshot(&target_repository);

    let candidate = review_recovery_candidate_v2(history, source_device, 500, &offer).unwrap();
    assert_eq!(candidate.target_device(), offer.offer().pending_device());
    assert_eq!(candidate.expiry_bucket(), offer.offer().expiry());
    assert!(
        review_recovery_candidate_v2(history, source_device, offer.offer().expiry(), &offer,)
            .is_err()
    );
    assert!(
        review_recovery_candidate_v2(history, DeviceId::from_bytes([0x99; 32]), 500, &offer,)
            .is_err()
    );

    let genesis = DeviceBoundManifestV1::from_genesis(history.genesis_manifest()).unwrap();
    let manifest = history.current_manifest().manifest();
    let unsigned = DeviceTransitionV3::from_signed_parts(
        manifest.identity_root(),
        manifest.generation() + 1,
        manifest.manifest_hash(),
        source_device,
        TransitionAction::Enroll(Box::new(offer.offer().pending_credential().clone())),
        [0; 64],
        [0; 64],
    );
    let (recovery_signature, author_signature) = enrollment_signatures(&source.owner, &unsigned);
    let enrolled_target = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery_signature,
        author_signature,
    );
    let mut transitions = history.transitions().to_vec();
    transitions.push(enrolled_target);
    let target_known_history = encode_identity_history_v2(&genesis, &transitions).unwrap();
    assert!(
        review_recovery_candidate_v2(&target_known_history, source_device, 500, &offer).is_err()
    );

    assert_eq!(snapshot(&source.repository), source_before);
    assert_eq!(snapshot(&target_repository), target_before);
}

fn exact_chunks(export: &RegisteredRecoveryExportCommitV2) -> Vec<Vec<u8>> {
    export
        .chunks()
        .iter()
        .map(|chunk| chunk.as_bytes().to_vec())
        .collect()
}

fn recovered_fixture() -> (
    Source,
    RepositoryContractModel,
    CanonicalRecoveryOfferV1,
    RegisteredRecoveryExportCommitV2,
) {
    let mut source = Source::new();
    source.live(151, "public recovered unlock fixture", true);
    let verified = verified(&source.owner);
    let (mut target, offer, selection) = target();
    let export = source.export(&offer, &selection);
    let anchor = target.anchor();
    import_registered_recovery_transfer_v2(
        &mut target,
        anchor,
        500,
        verified,
        &offer,
        &exact_chunks(&export),
        &target_keys(),
    )
    .unwrap();
    (source, reopened(&target), offer, export)
}

#[cfg(feature = "native-linux-integration-evidence")]
pub(super) fn recovered_unlock_fixture() -> crate::integration_evidence::RecoveredDeviceUnlockV1 {
    let (_, model, _, _) = recovered_fixture();
    let mut owner = crate::integration_evidence::RecoveredDeviceUnlockV1::locked();
    owner
        .unlock(&model, model.anchor(), Some(&target_keys()))
        .unwrap();
    owner
}

#[test]
fn source_custodied_export_import_and_restart_preserve_live_and_deleted_history() {
    let mut source = Source::new();
    let verified = verified(&source.owner);
    let live = source.live(101, "selected surviving message", true);
    let deleted = source.live(102, "selected deleted message", true);
    source.delete(&deleted, handle(102), 103);
    let original_device = source.owner.local_device();
    let original_commitment = source.owner.deletion_commitment();
    let (mut target, offer, selection) = target();
    let before = source.repository.anchor();
    let exported = source.export(&offer, &selection);
    assert_eq!(exported.disposition(), EvidenceEffectDisposition::Applied);
    assert_eq!(
        exported.contract_commit().unwrap().anchor(),
        source.repository.anchor()
    );
    assert_ne!(before, source.repository.anchor());
    assert_eq!(
        source.owner.identity_history(),
        Some(exported.successor_history())
    );
    assert_eq!(source.owner.manifest().unwrap().generation(), 2);
    assert_eq!(source.owner.local_device(), original_device);
    assert_eq!(source.owner.deletion_commitment(), original_commitment);
    let exact = exact_chunks(&exported);
    let anchor = target.anchor();
    let pending_snapshot = snapshot(&target);
    let review =
        review_registered_target_transfer(&target, anchor, 500, &offer, &exact, &target_keys())
            .unwrap();
    assert_eq!(review.identity_root(), verified.identity_root());
    assert_eq!(Some(review.source_device()), original_device);
    assert_eq!(review.target_device(), offer.offer().pending_device());
    assert_eq!(review.live_items(), 1);
    review.verify_confirmation(verified, &exact).unwrap();
    let another_account = self::verified(&Source::new().owner);
    assert_eq!(
        review.verify_confirmation(another_account, &exact),
        Err(EndpointError::AuthorizationRejected)
    );

    let mut damaged = exact.clone();
    *damaged[0].last_mut().unwrap() ^= 1;
    assert_eq!(
        review.verify_confirmation(verified, &damaged),
        Err(EndpointError::RecoveryTransferRejected)
    );
    assert!(
        review_registered_target_transfer(&target, anchor, 500, &offer, &damaged, &target_keys())
            .is_err()
    );
    assert!(matches!(
        review_registered_target_transfer(
            &target,
            anchor,
            offer.offer().expiry(),
            &offer,
            &exact,
            &target_keys()
        ),
        Err(EndpointError::InvalidExpiry)
    ));
    assert_eq!(snapshot(&target), pending_snapshot);

    let imported = import_registered_recovery_transfer_v2(
        &mut target,
        anchor,
        500,
        verified,
        &offer,
        &exact,
        &target_keys(),
    )
    .unwrap();
    assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
    assert_eq!(imported.imported_live_items(), 1);
    assert_eq!(imported.imported_tombstones(), 1);
    assert!(!imported.may_report_local_durable());
    assert!(target.pending_recovery_offer().is_none());
    assert!(target.has_tombstone(handle(102)));
    assert!(!target.has_content_material(handle(102)));
    assert_content(&target, handle(101), &live, &target_keys(), true);
    assert_eq!(
        open_identity_history_record_v2(&target, &target_keys()).unwrap(),
        *exported.successor_history()
    );
    let mut restarted = reopened(&target);
    let before_retry = snapshot(&restarted);
    let anchor = restarted.anchor();
    let duplicate = import_registered_recovery_transfer_v2(
        &mut restarted,
        anchor,
        2_000,
        verified,
        &offer,
        &exact,
        &target_keys(),
    )
    .unwrap();
    assert_eq!(
        duplicate.disposition(),
        EvidenceEffectDisposition::Duplicate
    );
    assert!(duplicate.contract_commit().is_none());
    assert_eq!(duplicate.imported_live_items(), 1);
    assert_eq!(duplicate.imported_tombstones(), 1);
    assert_eq!(snapshot(&restarted), before_retry);
    assert_content(&restarted, handle(101), &live, &target_keys(), true);
    assert_eq!(
        open_identity_history_record_v2(&restarted, &target_keys()).unwrap(),
        *exported.successor_history()
    );
    let mut target_unlock = FirstDeviceUnlockV1::locked();
    assert_eq!(
        target_unlock.unlock(&restarted, restarted.anchor(), Some(&target_keys())),
        Err(FirstDeviceError::Fenced)
    );
    assert_cleared(&target_unlock);
    assert_eq!(snapshot(&restarted), before_retry); // WBGKEY03 is not first-device private unlock
}

#[test]
fn second_export_restores_real_roles_and_old_retry_never_calls_signers() {
    let mut source = Source::new();
    source.live(110, "first export", true);
    let (_, first_offer, first_selection) = target();
    let first = source.export(&first_offer, &first_selection);
    let original_device = source.owner.local_device();
    let original_commitment = source.owner.deletion_commitment();
    let after = source.live(111, "signed after first export", true);
    assert_eq!(after.author_manifest_generation, 2);
    let (_, second_offer, second_selection) = target();
    let second = source.export(&second_offer, &second_selection);
    assert_eq!(
        second
            .successor_history()
            .current_manifest()
            .manifest()
            .generation(),
        3
    );
    assert_eq!(
        second.successor_history().transitions().get(..1),
        Some(first.successor_history().transitions())
    );
    source.repository = reopened(&source.repository);
    source.owner.lock();
    source
        .owner
        .unlock(
            &source.repository,
            source.repository.anchor(),
            Some(&storage_keys()),
        )
        .unwrap();
    assert_eq!(source.owner.local_device(), original_device);
    assert_eq!(source.owner.deletion_commitment(), original_commitment);
    assert_eq!(
        source.owner.identity_history(),
        Some(second.successor_history())
    );
    let proof = signed_event(
        &source.owner,
        112,
        "real roles restored after second export",
    );
    assert_eq!(proof.author_manifest_generation, 3);
    let before_retry = snapshot(&source.repository);
    let keys = storage_keys();
    let request = RegisteredRecoveryExportRequestV2::new(
        source.repository.anchor(),
        2_000,
        original_device.unwrap(),
        &first_offer,
        &first_selection,
        &keys,
    );
    let duplicate = prepare_registered_recovery_export_v2(
        &mut source.repository,
        &request,
        |_| panic!("exact retry must not authorize enrollment"),
        |_| panic!("exact retry must not authorize a payload"),
    )
    .unwrap();
    assert_eq!(
        duplicate.disposition(),
        EvidenceEffectDisposition::Duplicate
    );
    assert!(duplicate.contract_commit().is_none());
    assert_eq!(duplicate.successor_history(), first.successor_history());
    assert_eq!(exact_chunks(&duplicate), exact_chunks(&first));
    assert_eq!(snapshot(&source.repository), before_retry);
    let repeat = source.export(&first_offer, &first_selection);
    assert_eq!(repeat.disposition(), EvidenceEffectDisposition::Duplicate);
    assert_eq!(exact_chunks(&repeat), exact_chunks(&first));
    assert_eq!(
        source.owner.identity_history(),
        Some(second.successor_history())
    );
    assert_eq!(snapshot(&source.repository), before_retry);
}

#[test]
fn locked_and_unavailable_owners_cannot_implicitly_acquire_recovery_authority() {
    let mut source = Source::new();
    source.live(120, "still locked", true);
    let (_, offer, selection) = target();
    source.owner.lock();
    for unavailable in [false, true] {
        if unavailable {
            assert_eq!(
                source
                    .owner
                    .unlock(&source.repository, source.repository.anchor(), None),
                Err(FirstDeviceError::Unavailable)
            );
        }
        let expected_state = source.owner.state();
        let before = snapshot(&source.repository);
        let anchor = source.repository.anchor();
        assert_eq!(
            source
                .owner
                .export_selected_history_v2(
                    &mut source.repository,
                    anchor,
                    500,
                    &offer,
                    &selection,
                    &storage_keys()
                )
                .unwrap_err(),
            FirstDeviceError::Unavailable
        );
        assert_eq!(source.owner.state(), expected_state);
        assert_cleared(&source.owner);
        assert_eq!(snapshot(&source.repository), before);
    }
}

#[test]
fn stale_anchor_wrong_keys_and_wrong_source_repository_fence_without_commit() {
    for case in 0..5 {
        let mut source = Source::new();
        let stale = source.repository.anchor();
        source.live(121, "protected source", true);
        let (_, offer, selection) = target();
        if case == 4 {
            source.repository = Source::new().repository;
        }
        let before = snapshot(&source.repository);
        let anchor = if case == 0 {
            stale
        } else {
            source.repository.anchor()
        };
        let keys = match case {
            1 => EvidenceStorageKeys::new(&[91; 32], &[52; 32], &[53; 32]).unwrap(),
            2 => EvidenceStorageKeys::new(&[51; 32], &[92; 32], &[53; 32]).unwrap(),
            3 => EvidenceStorageKeys::new(&[51; 32], &[52; 32], &[93; 32]).unwrap(),
            _ => storage_keys(),
        };
        assert!(
            source
                .owner
                .export_selected_history_v2(
                    &mut source.repository,
                    anchor,
                    500,
                    &offer,
                    &selection,
                    &keys
                )
                .is_err()
        );
        assert_eq!(source.owner.state(), FirstDeviceUnlockStateV1::Fenced);
        assert_cleared(&source.owner);
        source.owner.lock();
        assert_eq!(source.owner.state(), FirstDeviceUnlockStateV1::Fenced);
        assert_eq!(snapshot(&source.repository), before);
    }
}

#[test]
fn cached_generation_two_refuses_authentic_predecessor_and_divergent_branch() {
    let mut source = Source::new();
    source.live(123, "same-account history continuity", true);
    let predecessor = reopened(&source.repository);
    let (_, first_offer, first_selection) = target();
    let first = source.export(&first_offer, &first_selection);
    assert_eq!(source.owner.manifest().unwrap().generation(), 2);

    // Both branches begin with the identical genuine initialized private bundle.
    let mut branch = Source::restored(&predecessor);
    let (_, branch_offer, branch_selection) = target();
    let alternative = branch.export(&branch_offer, &branch_selection);
    assert_ne!(
        first_offer.offer().pending_device(),
        branch_offer.offer().pending_device()
    );
    assert_eq!(branch.owner.manifest().unwrap().generation(), 2);
    assert_eq!(
        first.successor_history().genesis_manifest(),
        alternative.successor_history().genesis_manifest()
    );
    assert_ne!(
        first.successor_history().transitions(),
        alternative.successor_history().transitions()
    );

    let (_, next_offer, next_selection) = target();
    for mut candidate in [predecessor, branch.repository] {
        let mut cached = Source::restored(&source.repository).owner;
        let mut positive = Source::restored(&candidate);
        assert_eq!(positive.owner.local_device(), cached.local_device());
        assert_eq!(
            positive.owner.manifest().unwrap().identity_root(),
            cached.manifest().unwrap().identity_root()
        );
        let before = snapshot(&candidate);
        let anchor = candidate.anchor();
        assert_eq!(
            cached
                .export_selected_history_v2(
                    &mut candidate,
                    anchor,
                    500,
                    &next_offer,
                    &next_selection,
                    &storage_keys(),
                )
                .unwrap_err(),
            FirstDeviceError::Fenced
        );
        assert_eq!(cached.state(), FirstDeviceUnlockStateV1::Fenced);
        assert_cleared(&cached);
        assert_eq!(snapshot(&candidate), before);

        // The same candidate and requested enrollment work for its own freshly
        // authenticated owner; only the gen-2 handle's conflicting cache refuses.
        let generation = positive.owner.manifest().unwrap().generation();
        positive.export(&next_offer, &next_selection);
        assert_eq!(
            positive.owner.manifest().unwrap().generation(),
            generation + 1
        );
        assert_eq!(snapshot(&candidate), before);
    }
}

fn enrollment_signatures(
    owner: &FirstDeviceUnlockV1,
    unsigned: &DeviceTransitionV3,
) -> ([u8; 64], [u8; 64]) {
    let held = owner.unlocked.as_ref().unwrap();
    let recovery = held
        .roles
        .recovery
        .sign(&device_transition_recovery_signing_bytes_v3(unsigned))
        .to_bytes();
    let with_recovery = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        [0; 64],
    );
    let author = held
        .roles
        .authorization
        .sign(&device_transition_author_signing_bytes_v3(&with_recovery))
        .to_bytes();
    (recovery, author)
}

#[test]
fn export_engine_rejects_each_invalid_signature_before_mutation() {
    let mut source = Source::new();
    source.live(122, "fixed authorization statements", true);
    let (_, offer, selection) = target();
    let keys = storage_keys();
    for case in 0..3 {
        let before = snapshot(&source.repository);
        let request = RegisteredRecoveryExportRequestV2::new(
            source.repository.anchor(),
            500,
            source.owner.local_device().unwrap(),
            &offer,
            &selection,
            &keys,
        );
        let enrollment_calls = Cell::new(0);
        let source_calls = Cell::new(0);
        let result = prepare_registered_recovery_export_v2(
            &mut source.repository,
            &request,
            |unsigned| {
                enrollment_calls.set(enrollment_calls.get() + 1);
                let (mut recovery, mut author) = enrollment_signatures(&source.owner, unsigned);
                if case == 0 {
                    recovery[0] ^= 1;
                } else if case == 1 {
                    author[0] ^= 1;
                }
                (recovery, author)
            },
            |statement| {
                source_calls.set(source_calls.get() + 1);
                let mut signature = source
                    .owner
                    .unlocked
                    .as_ref()
                    .unwrap()
                    .roles
                    .authorization
                    .sign(statement)
                    .to_bytes();
                signature[0] ^= 1;
                signature
            },
        );
        assert!(result.is_err());
        assert_eq!(enrollment_calls.get(), 1);
        assert_eq!(source_calls.get(), u8::from(case == 2));
        assert_eq!(snapshot(&source.repository), before);
    }
    let accepted = source.export(&offer, &selection);
    assert_eq!(accepted.disposition(), EvidenceEffectDisposition::Applied);
}

fn assert_import_refused(
    repository: &mut RepositoryContractModel,
    contact: VerifiedContact,
    offer: &CanonicalRecoveryOfferV1,
    chunks: &[Vec<u8>],
) {
    let before = snapshot(repository);
    let anchor = repository.anchor();
    assert!(
        import_registered_recovery_transfer_v2(
            repository,
            anchor,
            500,
            contact,
            offer,
            chunks,
            &target_keys()
        )
        .is_err()
    );
    assert_eq!(snapshot(repository), before);
    assert!(repository.pending_recovery_offer().is_some());
    assert!(repository.identity_state().is_none());
}

#[test]
fn target_rejects_wrong_identity_and_missing_duplicate_reordered_corrupt_or_legacy_chunks() {
    let mut source = Source::new();
    let verified = verified(&source.owner);
    for id in 130..139 {
        source.live(id, &"p".repeat(8_000), true);
    }
    let (mut target, offer, selection) = target();
    let exported = source.export(&offer, &selection);
    let exact = exact_chunks(&exported);
    assert_eq!(exact.len(), 2); // each missing/reorder check starts with a genuine two-chunk export
    assert_import_refused(
        &mut target,
        self::verified(&Source::new().owner),
        &offer,
        &exact,
    );
    let mut corrupted = exact.clone();
    let last = corrupted[0].len() - 1;
    corrupted[0][last] ^= 1;
    let mut duplicate = exact.clone();
    duplicate[1] = duplicate[0].clone();
    let mut reordered = exact.clone();
    reordered.reverse();
    for chunks in [
        vec![],
        vec![exact[0].clone()],
        duplicate,
        reordered,
        corrupted,
    ] {
        assert_import_refused(&mut target, verified, &offer, &chunks);
    }
    let legacy = encode_recovery_transfer_chunk_v1(
        &offer,
        &RecoveryTransferChunkV1::new(
            RecoveryTransferChunkHeaderV1::new(&offer, 0, 1, 1, [44; 32]).unwrap(),
            [45; 32],
            vec![0x55; 17],
        )
        .unwrap(),
    )
    .unwrap();
    assert_eq!(
        decode_canonical_recovery_transfer_chunk_v1(
            legacy.as_bytes(),
            &offer,
            DecodeLimits::default()
        )
        .unwrap(),
        legacy
    );
    // This is a valid legacy wire-shape control, not an old-profile HPKE success claim.
    assert_import_refused(&mut target, verified, &offer, &[legacy.into_bytes()]);
    let anchor = target.anchor();
    let imported = import_registered_recovery_transfer_v2(
        &mut target,
        anchor,
        500,
        verified,
        &offer,
        &exact,
        &target_keys(),
    )
    .unwrap();
    assert_eq!(imported.imported_live_items(), 9);
    assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
}

#[test]
fn committed_import_refuses_conflicting_retry_and_wrong_verified_root_after_restart() {
    let mut source = Source::new();
    let verified = verified(&source.owner);
    let wrong_verified = self::verified(&Source::new().owner);
    assert_ne!(verified.identity_root(), wrong_verified.identity_root());
    let event = source.live(140, "exact committed import", true);
    let (mut target, offer, selection) = target();
    let claim = target.pending_recovery_offer().unwrap().claim();
    let exported = source.export(&offer, &selection);
    let exact = exact_chunks(&exported);
    let anchor = target.anchor();
    let applied = import_registered_recovery_transfer_v2(
        &mut target,
        anchor,
        500,
        verified,
        &offer,
        &exact,
        &target_keys(),
    )
    .unwrap();
    assert_eq!(applied.disposition(), EvidenceEffectDisposition::Applied);
    assert!(applied.contract_commit().is_some());
    let mut restarted = reopened(&target);
    assert!(restarted.pending_recovery_offer().is_none());
    assert!(restarted.has_retired_recovery_offer(claim));
    let before = snapshot(&restarted);
    let mut changed = exact.clone();
    let last = changed[0].len() - 1;
    changed[0][last] ^= 1;
    for (contact, chunks, error) in [
        (verified, changed, EndpointError::RecoveryChallengeUsed),
        (
            wrong_verified,
            exact.clone(),
            EndpointError::AuthorizationRejected,
        ),
    ] {
        let anchor = restarted.anchor();
        assert_eq!(
            import_registered_recovery_transfer_v2(
                &mut restarted,
                anchor,
                2_000,
                contact,
                &offer,
                &chunks,
                &target_keys(),
            )
            .unwrap_err(),
            error
        );
        assert_eq!(snapshot(&restarted), before);
        assert!(restarted.pending_recovery_offer().is_none());
        assert!(restarted.has_retired_recovery_offer(claim));
    }
    let anchor = restarted.anchor();
    let duplicate = import_registered_recovery_transfer_v2(
        &mut restarted,
        anchor,
        2_000,
        verified,
        &offer,
        &exact,
        &target_keys(),
    )
    .unwrap();
    assert_eq!(
        duplicate.disposition(),
        EvidenceEffectDisposition::Duplicate
    );
    assert!(duplicate.contract_commit().is_none());
    assert_eq!(duplicate.imported_live_items(), 1);
    assert_eq!(duplicate.imported_tombstones(), 0);
    assert_eq!(snapshot(&restarted), before);
    assert_content(&restarted, handle(140), &event, &target_keys(), true);
}

#[test]
fn explicitly_retired_offer_refuses_import_and_exact_reregistration() {
    let mut source = Source::new();
    let verified = verified(&source.owner);
    source.live(141, "retired target offer", true);
    let (mut target, offer, selection) = target();
    let pending = target.pending_recovery_offer().unwrap().clone();
    let registration = vec![
        RepositoryMutation::ClaimStateAeadNonce(pending.target_secrets_nonce()),
        RepositoryMutation::ClaimStateAeadNonce(pending.wrapped_key_nonce()),
        RepositoryMutation::RegisterPendingRecoveryOffer(pending.clone()),
    ];
    // Prove this exact registration is canonical and accepted on its original
    // pristine store context, rather than relying on malformed mutation refusal.
    let mut positive = repository();
    let transaction = RepositoryTransaction::new_canonical(
        positive.profile(),
        positive.anchor(),
        registration.clone(),
    )
    .unwrap();
    positive.transact(transaction).unwrap();
    assert_eq!(snapshot(&positive), snapshot(&target));
    let exact = exact_chunks(&source.export(&offer, &selection));
    let anchor = positive.anchor();
    let accepted = import_registered_recovery_transfer_v2(
        &mut positive,
        anchor,
        500,
        verified,
        &offer,
        &exact,
        &target_keys(),
    )
    .unwrap();
    assert_eq!(accepted.disposition(), EvidenceEffectDisposition::Applied);

    let transaction = RepositoryTransaction::new_canonical(
        target.profile(),
        target.anchor(),
        vec![RepositoryMutation::RetirePendingRecoveryOffer {
            claim: pending.claim(),
        }],
    )
    .unwrap();
    target.transact(transaction).unwrap();
    let mut retired = reopened(&target);
    assert!(retired.pending_recovery_offer().is_none());
    assert!(retired.has_retired_recovery_offer(pending.claim()));
    assert!(retired.identity_state().is_none());
    let before = snapshot(&retired);
    let anchor = retired.anchor();
    assert_eq!(
        import_registered_recovery_transfer_v2(
            &mut retired,
            anchor,
            500,
            verified,
            &offer,
            &exact,
            &target_keys(),
        )
        .unwrap_err(),
        EndpointError::RecoveryChallengeUsed
    );
    assert_eq!(snapshot(&retired), before);
    let transaction =
        RepositoryTransaction::new_canonical(retired.profile(), retired.anchor(), registration)
            .unwrap();
    assert!(retired.transact(transaction).is_err());
    assert_eq!(snapshot(&retired), before);
    assert!(retired.pending_recovery_offer().is_none());
    assert!(retired.has_retired_recovery_offer(pending.claim()));
}

#[test]
fn catalogue_omission_refuses_before_callbacks_and_repair_is_an_explicit_positive_control() {
    let mut source = Source::new();
    let event = source.live(140, "deliberately unindexed retained object", false);
    assert!(!source.repository.recovery_catalog_is_complete());
    let (_, offer, selection) = target();
    let before = snapshot(&source.repository);
    let keys = storage_keys();
    let request = RegisteredRecoveryExportRequestV2::new(
        source.repository.anchor(),
        500,
        source.owner.local_device().unwrap(),
        &offer,
        &selection,
        &keys,
    );
    assert_eq!(
        prepare_registered_recovery_export_v2(
            &mut source.repository,
            &request,
            |_| panic!("omitted catalog must precede enrollment signing"),
            |_| panic!("omitted catalog must precede payload signing")
        )
        .unwrap_err(),
        EndpointError::RecoveryTransferRejected
    );
    assert_eq!(snapshot(&source.repository), before);
    let anchor = source.repository.anchor();
    assert!(
        source
            .owner
            .export_selected_history_v2(
                &mut source.repository,
                anchor,
                500,
                &offer,
                &selection,
                &keys
            )
            .is_err()
    );
    assert_eq!(source.owner.state(), FirstDeviceUnlockStateV1::Fenced);
    assert_cleared(&source.owner);
    assert_eq!(snapshot(&source.repository), before);
    let anchor = source.repository.anchor();
    retain_recovery_live_item_v2(
        &mut source.repository,
        anchor,
        handle(140),
        400,
        &encode_dm_text_event(&event),
        &keys,
    )
    .unwrap();
    source.owner = FirstDeviceUnlockV1::locked();
    source
        .owner
        .unlock(&source.repository, source.repository.anchor(), Some(&keys))
        .unwrap();
    assert!(source.repository.recovery_catalog_is_complete());
    source.export(&offer, &selection);
}

#[test]
fn remote_author_requires_genuine_pin_and_imports_only_the_selected_contact_history() {
    let mut source = Source::new();
    let remote = Source::new();
    let unused_remote = Source::new();
    let source_verified = verified(&source.owner);
    let remote_verified = verified(&remote.owner);
    let remote_history = remote.owner.identity_history().unwrap().clone();
    let unused_verified = verified(&unused_remote.owner);
    let unused_history = unused_remote.owner.identity_history().unwrap().clone();
    assert_ne!(
        unused_verified.identity_root(),
        remote_verified.identity_root()
    );
    let event = signed_event(&remote.owner, 150, "verified remote author");
    install_live(&mut source.repository, &event, handle(150), false);
    let canonical = encode_dm_text_event(&event);
    let before = snapshot(&source.repository);
    let anchor = source.repository.anchor();
    assert!(
        retain_recovery_live_item_v2(
            &mut source.repository,
            anchor,
            handle(150),
            400,
            &canonical,
            &storage_keys()
        )
        .is_err()
    );
    assert_eq!(snapshot(&source.repository), before);
    let anchor = source.repository.anchor();
    retain_pinned_contact_history_v2(
        &mut source.repository,
        anchor,
        remote_verified,
        &remote_history,
        None,
        &storage_keys(),
    )
    .unwrap();
    let anchor = source.repository.anchor();
    retain_pinned_contact_history_v2(
        &mut source.repository,
        anchor,
        unused_verified,
        &unused_history,
        None,
        &storage_keys(),
    )
    .unwrap();
    assert_eq!(source.repository.pinned_contact_histories().count(), 2);
    assert_eq!(
        read_pinned_contact_history_v2(
            &source.repository,
            source.repository.anchor(),
            unused_verified,
            &storage_keys(),
        )
        .unwrap(),
        unused_history
    );
    let anchor = source.repository.anchor();
    retain_recovery_live_item_v2(
        &mut source.repository,
        anchor,
        handle(150),
        400,
        &canonical,
        &storage_keys(),
    )
    .unwrap();
    let own_event = source.live(151, "recovering account author", true);
    let (mut target, offer, selection) = target();
    let exported = source.export(&offer, &selection);
    assert_eq!(source.repository.pinned_contact_histories().count(), 2);
    let anchor = target.anchor();
    let imported = import_registered_recovery_transfer_v2(
        &mut target,
        anchor,
        500,
        source_verified,
        &offer,
        &exact_chunks(&exported),
        &target_keys(),
    )
    .unwrap();
    assert_eq!(imported.imported_live_items(), 2);
    // The importer installs every authenticated contact history in these exact
    // exported chunks; the unused genuine source pin must not be transferred.
    assert_eq!(target.pinned_contact_histories().count(), 1);
    assert_eq!(
        read_pinned_contact_history_v2(&target, target.anchor(), remote_verified, &target_keys())
            .unwrap(),
        remote_history
    );
    let before = snapshot(&target);
    assert!(
        read_pinned_contact_history_v2(&target, target.anchor(), unused_verified, &target_keys(),)
            .is_err()
    );
    assert_eq!(snapshot(&target), before);
    assert_content(&target, handle(150), &event, &target_keys(), false);
    assert_content(&target, handle(151), &own_event, &target_keys(), true);
}

fn reassemble_history(
    source: &Source,
    history: IdentityHistoryStateRecord,
) -> RepositoryContractModel {
    let identity = source.repository.identity_state().unwrap().clone();
    let plaintext = Zeroizing::new(
        aead_open(
            storage_keys().ratchet,
            identity.sealed_device_secrets().as_bytes(),
            &device_secrets_aad(
                identity.identity_commitment(),
                identity.local_device_commitment(),
                identity.manifest_generation(),
                identity.manifest_digest(),
                identity.predecessor_digest(),
            ),
        )
        .unwrap(),
    );
    assert_eq!(&plaintext[..8], PRIVATE_MAGIC);
    let offset = 8 + 16 + 32 + 4 * 32 + 32;
    let authority_nonce = sealed_value_nonce(
        &sealed_state(&plaintext[offset..offset + AUTHORITY_SEALED_BYTES]).unwrap(),
    )
    .unwrap();
    assert!(source.repository.has_state_aead_nonce(authority_nonce));
    let mut rebuilt = repository();
    assert_eq!(
        rebuilt.anchor().writer_epoch(),
        source.repository.anchor().writer_epoch()
    );
    let transaction = RepositoryTransaction::new_canonical(
        rebuilt.profile(),
        rebuilt.anchor(),
        vec![
            RepositoryMutation::ClaimStateAeadNonce(identity.manifest_nonce()),
            RepositoryMutation::ClaimStateAeadNonce(identity.device_secrets_nonce()),
            RepositoryMutation::ClaimStateAeadNonce(authority_nonce),
            RepositoryMutation::ClaimStateAeadNonce(history.history_nonce()),
            RepositoryMutation::InitializeIdentityWithHistory { identity, history },
        ],
    )
    .unwrap();
    rebuilt.transact(transaction).unwrap();
    rebuilt
}

#[test]
fn authentic_legacy_genesis_record_is_not_promoted_by_source_recovery() {
    let source = Source::new();
    let positive = reassemble_history(
        &source,
        source.repository.identity_history_state().unwrap().clone(),
    );
    let mut accepted = FirstDeviceUnlockV1::locked();
    accepted
        .unlock(&positive, positive.anchor(), Some(&storage_keys()))
        .unwrap();
    assert_eq!(accepted.identity_history(), source.owner.identity_history());
    assert_eq!(
        accepted.deletion_commitment(),
        source.owner.deletion_commitment()
    );
    let legacy = encode_identity_history_v1(source.owner.manifest().unwrap(), &[]).unwrap();
    let record = seal_identity_history_record_v1(&legacy, &storage_keys()).unwrap();
    let mut rebuilt = reassemble_history(&source, record);
    assert_eq!(
        open_identity_history_record_v1(&rebuilt, &storage_keys()).unwrap(),
        legacy
    );
    assert_eq!(
        restore_identity_manifest(&rebuilt, rebuilt.anchor(), &storage_keys())
            .unwrap()
            .manifest(),
        source.owner.manifest().unwrap()
    );
    let before = snapshot(&rebuilt);
    let (_, offer, selection) = target();
    let keys = storage_keys();
    let request = RegisteredRecoveryExportRequestV2::new(
        rebuilt.anchor(),
        500,
        source.owner.local_device().unwrap(),
        &offer,
        &selection,
        &keys,
    );
    assert!(
        prepare_registered_recovery_export_v2(
            &mut rebuilt,
            &request,
            |_| panic!("legacy history cannot request new enrollment proofs"),
            |_| panic!("legacy history cannot request payload proof")
        )
        .is_err()
    );
    assert_eq!(snapshot(&rebuilt), before);
    let mut owner = source.owner;
    let anchor = rebuilt.anchor();
    assert!(
        owner
            .export_selected_history_v2(&mut rebuilt, anchor, 500, &offer, &selection, &keys)
            .is_err()
    );
    assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced);
    assert_cleared(&owner);
    assert_eq!(snapshot(&rebuilt), before);
}
