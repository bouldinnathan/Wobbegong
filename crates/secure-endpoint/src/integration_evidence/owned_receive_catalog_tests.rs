//! Genuine portable receive/catalogue fixtures; no native or clock authority.
//! All message bodies and storage keys are public test fixtures.

use super::*;
use wobbegong_secure_repository::{
    RecoveryCatalogRecord, StateAeadNonce, decode_transaction_v1, encode_transaction_v1,
};

fn catalogue(
    model: &RepositoryContractModel,
    keys: &EvidenceStorageKeys<'_>,
    event: &DmTextEventV1,
    outcome: &OwnedIncomingOutcomeV1,
    bucket: u64,
) -> RecoveryCatalogRecord {
    let target = outcome.content_handle();
    let record = model.recovery_catalog_record(target).unwrap();
    let mut aad = b"wobbegong.secure-v1.recovery-catalog\0".to_vec();
    aad.extend_from_slice(&target.as_bytes());
    let plain = Zeroizing::new(checked(aead_open(
        keys.ratchet,
        record.sealed_metadata().as_bytes(),
        &aad,
    )));
    let canonical = Zeroizing::new(encode_dm_text_event(event));
    let digest: [u8; 32] = Sha256::digest(&canonical).into();
    let mut expected = b"WBGRC001\x01".to_vec();
    expected.extend_from_slice(&target.as_bytes());
    expected.extend_from_slice(&bucket.to_be_bytes());
    expected.extend_from_slice(&digest);
    assert_eq!(plain.len(), 81);
    assert!(
        plain.as_slice() == expected,
        "authenticated catalogue projection differs"
    );
    assert!(
        digest == outcome.canonical_event_digest(),
        "canonical digest differs"
    );
    assert_eq!(record.handle(), target);
    assert_eq!(
        checked(sealed_value_nonce(record.sealed_metadata())),
        record.metadata_nonce()
    );
    assert!(model.has_state_aead_nonce(record.metadata_nonce()));
    let receipt = model
        .incoming_commit(checked(event_replay_claim(event)))
        .unwrap();
    assert_ne!(record.metadata_nonce(), receipt.pending_ack().nonce());
    assert_ne!(
        Some(record.metadata_nonce()),
        model.recovered_object_state_nonce(target)
    );
    if let Some(account) = model.local_olm_account() {
        assert_ne!(record.metadata_nonce(), account.nonce());
    }
    let (content, _capability) = checked(open_content_for_recovery_digest(
        target,
        model.encrypted_content(target).unwrap(),
        digest,
        keys,
    ));
    assert!(
        content.as_slice() == canonical.as_slice(),
        "catalogued content differs"
    );
    record.clone()
}

fn check_catalogue(
    case: &Case,
    packet: &Packet,
    outcome: &OwnedIncomingOutcomeV1,
    bucket: u64,
) -> RecoveryCatalogRecord {
    let event = signed_event(&case.sender.owner, packet.event.to_bytes()[0], packet.body);
    catalogue(&case.model, &case.kind.keys(), &event, outcome, bucket)
}

#[test]
fn both_owners_commit_first_and_subsequent_catalogue_with_authenticated_content() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        assert!(case.model.recovery_catalog_is_complete());
        let count = case.model.recovery_catalog_records().count();
        let identity = case.model.identity_state().unwrap().clone();
        let history = case.model.identity_history_state().unwrap().clone();
        let first_packet = case.send(181, BODY, true);
        let before = case.model.anchor();
        let first = checked(case.receive(&case.input(&first_packet)));
        assert_eq!(first.contract_commit().anchor(), case.model.anchor());
        assert_eq!(case.model.generation().get(), before.generation().get() + 1);
        let first_catalogue = check_catalogue(&case, &first_packet, &first, 800);
        assert!(case.model.recovery_catalog_is_complete());
        assert_eq!(case.model.recovery_catalog_records().count(), count + 1);
        case.verify_stored(&first_packet, &first);
        case.reopen();
        assert_eq!(
            check_catalogue(&case, &first_packet, &first, 800),
            first_catalogue
        );

        let next_packet = case.send(182, NEXT_BODY, false);
        let mut next_input = case.input(&next_packet);
        next_input.current = checked(ExpiryBucket::new(850));
        let before = case.model.anchor();
        let next = checked(case.receive(&next_input));
        assert_eq!(case.model.generation().get(), before.generation().get() + 1);
        let next_catalogue = check_catalogue(&case, &next_packet, &next, 850);
        assert_ne!(
            first_catalogue.metadata_nonce(),
            next_catalogue.metadata_nonce()
        );
        assert!(case.model.recovery_catalog_is_complete());
        assert_eq!(case.model.recovery_catalog_records().count(), count + 2);
        case.verify_stored(&next_packet, &next);
        case.reopen();
        assert_eq!(
            check_catalogue(&case, &first_packet, &first, 800),
            first_catalogue
        );
        assert_eq!(
            check_catalogue(&case, &next_packet, &next, 850),
            next_catalogue
        );
        assert_eq!(case.model.identity_state(), Some(&identity));
        assert_eq!(case.model.identity_history_state(), Some(&history));
    }
}

#[test]
fn both_owners_later_current_retry_and_restart_preserve_first_metadata() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packet = case.send(183, BODY, true);
        let mut input = case.input(&packet);
        let first = checked(case.receive(&input));
        let original = check_catalogue(&case, &packet, &first, 800);
        let before = snapshot(&case.model);
        input.current = checked(ExpiryBucket::new(850));
        same_outcome(&first, &checked(case.receive(&input)));
        same_snapshot(&case.model, &before);
        case.reopen();
        same_outcome(&first, &checked(case.receive(&input)));
        same_snapshot(&case.model, &before);
        assert_eq!(check_catalogue(&case, &packet, &first, 800), original);
    }
}

#[test]
fn fresh_path_and_later_current_do_not_retimestamp_retained_inner() {
    let mut case = Case::new(Kind::First);
    let packet = case.send(184, BODY, true);
    let inner = first_inner(&case, &packet);
    let first = checked(case.receive(&case.input(&packet)));
    let original = check_catalogue(&case, &packet, &first, 800);
    let mut input = case.input(&packet);
    input.current = checked(ExpiryBucket::new(1_000));
    input.route.expiry = checked(ExpiryBucket::new(2_000));
    input.route.route_epoch = 2;
    input.route.route_handle = OpaqueRouteHandle::from_bytes([211; 32]);
    input.operation = checked(CarrierOperationId::from_opaque_bytes([212; 32]));
    let wrapped = checked(prepare_submission(input.operation, &input.route, &inner));
    input.bytes = wrapped.ciphertext().as_bytes().to_vec();
    assert!(
        input.bytes != packet.bytes,
        "rewrap must change the outer bytes"
    );
    let before = snapshot(&case.model);
    same_outcome(&first, &checked(case.receive(&input)));
    same_snapshot(&case.model, &before);
    case.reopen();
    same_outcome(&first, &checked(case.receive(&input)));
    same_snapshot(&case.model, &before);
    assert_eq!(check_catalogue(&case, &packet, &first, 800), original);
}

fn delete_received(case: &mut Case, packet: &Packet, target: OpaqueStateHandle) {
    let event = signed_event(&case.sender.owner, packet.event.to_bytes()[0], packet.body);
    let held = case.sender.owner.unlocked.as_ref().unwrap();
    let manifest = case.sender.owner.manifest().unwrap();
    let commitment = case.sender.owner.deletion_commitment().unwrap();
    let delete_id = EventId::from_bytes([185; 32]);
    let statement = checked(delete_owned_authorization_statement(
        delete_id,
        event.event_id,
        event.author_identity,
        held.roles.device,
        manifest.generation(),
        commitment,
    ));
    let deletion = checked(DeleteOwnedEventV1::from_signed_parts(
        delete_id,
        event.event_id,
        event.author_identity,
        held.roles.device,
        manifest.generation(),
        commitment.to_bytes(),
        held.roles.authorization.sign(&statement).to_bytes(),
    ));
    let keys = case.kind.keys();
    let request = checked(OwnedDeleteEvidenceRequestV1::new(
        case.model.anchor(),
        manifest,
        manifest,
        &event,
        target,
        800,
        &deletion,
        commitment,
        &keys,
    ));
    let result = checked(apply_owned_delete(&mut case.model, &request));
    assert_eq!(result.disposition(), EvidenceEffectDisposition::Applied);
}

#[test]
fn both_owners_deleted_content_retry_does_not_replace_tombstone_catalogue() {
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packet = case.send(186, BODY, true);
        let mut input = case.input(&packet);
        let first = checked(case.receive(&input));
        check_catalogue(&case, &packet, &first, 800);
        delete_received(&mut case, &packet, first.content_handle());
        assert!(case.model.has_tombstone(first.content_handle()));
        assert!(!case.model.has_content_material(first.content_handle()));
        assert!(case.model.recovery_catalog_is_complete());
        let tombstone = case
            .model
            .recovery_catalog_record(first.content_handle())
            .unwrap()
            .clone();
        let before = snapshot(&case.model);
        input.current = checked(ExpiryBucket::new(850));
        case.reopen();
        same_outcome(&first, &checked(case.receive(&input)));
        same_snapshot(&case.model, &before);
        assert_eq!(
            case.model.recovery_catalog_record(first.content_handle()),
            Some(&tombstone)
        );
        assert!(!case.model.has_content_material(first.content_handle()));
    }
}

#[test]
fn dropped_and_stale_preparation_leave_no_catalogue_or_nonce_effect() {
    let mut case = Case::new(Kind::First);
    let packet = case.send(187, BODY, true);
    let input = case.input(&packet);
    let before = snapshot(&case.model);
    drop(prepared_first(&case, &input));
    same_snapshot(&case.model, &before);
    let mut prepared = prepared_first(&case, &input);
    let transaction = prepared.take_transaction().unwrap();
    let unrelated = checked(RepositoryTransaction::new_canonical(
        case.model.profile(),
        case.model.anchor(),
        vec![RepositoryMutation::ClaimReplay(handle(241))],
    ));
    let commit = checked(case.model.transact(unrelated));
    let before = snapshot(&case.model);
    assert_eq!(
        case.model.transact(transaction),
        Err(RepositoryError::StaleGeneration)
    );
    assert!(prepared.finish(Some(commit)).is_err());
    same_snapshot(&case.model, &before);
    assert_eq!(case.model.recovery_catalog_records().count(), 0);
    case.reopen();
    let applied = checked(case.receive(&input));
    assert!(!applied.is_duplicate());
    check_catalogue(&case, &packet, &applied, 800);
}

#[test]
fn received_content_restarts_and_exports_selected_history_without_repair() {
    let mut case = Case::new(Kind::First);
    let selected = case.send(188, BODY, true);
    let selected_input = case.input(&selected);
    let received = checked(case.receive(&selected_input));
    let excluded = case.send(189, NEXT_BODY, false);
    let mut excluded_input = case.input(&excluded);
    excluded_input.current = checked(ExpiryBucket::new(850));
    let unselected = checked(case.receive(&excluded_input));
    case.reopen();
    check_catalogue(&case, &selected, &received, 800);
    check_catalogue(&case, &excluded, &unselected, 850);
    assert!(case.model.recovery_catalog_is_complete());
    let author_history = case.sender.owner.identity_history().unwrap().clone();
    assert_eq!(
        checked(read_pinned_contact_history_v2(
            &case.model,
            case.model.anchor(),
            verified(&case.sender.owner),
            &storage_keys(),
        )),
        author_history
    );
    // Only the genuine first owner has recovery authority; ordinary recovered
    // roles are intentionally not given an export facade by this fixture.
    let device = case.owner.device();
    assert!(
        case.owner
            .history()
            .current_manifest()
            .manifest()
            .device(device)
            .unwrap()
            .is_recovery_capable()
    );
    let (mut destination, offer, _) = target();
    let selection = checked(encode_recovery_selection_v1(&checked(
        RecoverySelectionV1::new(checked(recovery_claim_v1(&offer)), vec![[41; 32]], 800, 800),
    )));
    let before = case.model.anchor();
    let Owner::First(owner) = &mut case.owner else {
        unreachable!()
    };
    let exported = checked(owner.export_selected_history_v2(
        &mut case.model,
        before,
        850,
        &offer,
        &selection,
        &storage_keys(),
    ));
    assert_eq!(exported.disposition(), EvidenceEffectDisposition::Applied);
    assert_eq!(case.model.generation().get(), before.generation().get() + 1);
    let before_retry = snapshot(&case.model);
    same_outcome(&received, &checked(case.receive(&selected_input)));
    same_snapshot(&case.model, &before_retry);
    let anchor = destination.anchor();
    let imported = checked(import_registered_recovery_transfer_v2(
        &mut destination,
        anchor,
        850,
        case.receiver_contact,
        &offer,
        &exact_chunks(&exported),
        &target_keys(),
    ));
    assert_eq!(imported.disposition(), EvidenceEffectDisposition::Applied);
    assert_eq!(imported.imported_live_items(), 1);
    assert_eq!(imported.imported_tombstones(), 0);
    let restored = reopened(&destination);
    assert!(restored.recovery_catalog_is_complete());
    assert_eq!(restored.recovery_catalog_records().count(), 1);
    assert!(!restored.has_content_material(unselected.content_handle()));
    let event = signed_event(
        &case.sender.owner,
        selected.event.to_bytes()[0],
        selected.body,
    );
    assert_content(
        &restored,
        received.content_handle(),
        &event,
        &target_keys(),
        false,
    );
    assert_eq!(
        checked(open_identity_history_record_v2(&restored, &target_keys())),
        *exported.successor_history()
    );
    assert_eq!(
        checked(read_pinned_contact_history_v2(
            &restored,
            restored.anchor(),
            verified(&case.sender.owner),
            &target_keys(),
        )),
        author_history
    );
}

// Reconstructs only an old-format transaction from an authentic new preparation.
// Exact other mutation frames stay byte-identical; no sealed/private data changes.
fn without_catalogue(
    model: &RepositoryContractModel,
    transaction: &RepositoryTransaction,
) -> (RepositoryTransaction, OpaqueStateHandle, StateAeadNonce) {
    let encoded = checked(encode_transaction_v1(model.profile(), transaction));
    let bytes = encoded.as_bytes();
    assert_eq!(&bytes[..8], b"WBGRTX01");
    let anchor = transaction.expected_anchor();
    let mut header = b"WBGRTX01".to_vec();
    header.extend_from_slice(&model.profile().schema_version().to_be_bytes());
    header.extend_from_slice(&model.profile().wire_profile().to_be_bytes());
    header.extend_from_slice(&anchor.generation().get().to_be_bytes());
    header.extend_from_slice(&anchor.writer_epoch().as_bytes());
    header.extend_from_slice(&anchor.tip().as_bytes());
    header.extend_from_slice(&transaction.new_store_tip().as_bytes());
    assert_eq!(anchor.writer_epoch().as_bytes().len(), 16);
    assert_eq!(header.len(), 100);
    assert!(
        bytes[..100] == header,
        "canonical transaction header differs"
    );
    let count = u32::from_be_bytes(bytes[100..104].try_into().unwrap()) as usize;
    assert!((6..=7).contains(&count));
    let mut cursor = 104;
    let mut frames = Vec::with_capacity(count);
    for _ in 0..count {
        let start = cursor;
        let length = u32::from_be_bytes(bytes[cursor + 1..cursor + 5].try_into().unwrap()) as usize;
        cursor += 5 + length;
        frames.push(bytes.get(start..cursor).unwrap());
    }
    assert_eq!(cursor, bytes.len());
    let catalogues: Vec<_> = frames.iter().filter(|frame| frame[0] == 25).collect();
    assert_eq!(catalogues.len(), 1);
    assert_eq!(frames.iter().filter(|frame| frame[0] == 30).count(), 1);
    let payload = &catalogues[0][5..];
    let sealed_length = u32::from_be_bytes(payload[32..36].try_into().unwrap()) as usize;
    assert_eq!(payload.len(), 48 + sealed_length);
    let target = checked(OpaqueStateHandle::from_opaque_bytes(
        payload[..32].try_into().unwrap(),
    ));
    let nonce = checked(StateAeadNonce::from_opaque_bytes(
        payload[36 + sealed_length..].try_into().unwrap(),
    ));
    let mut claims = std::collections::BTreeSet::new();
    for frame in &frames {
        assert!(matches!(frame[0], 5 | 25 | 30));
        if frame[0] == 5 {
            assert_eq!(frame.len(), 17);
            assert!(
                claims.insert(&frame[5..]),
                "state nonce claim was not distinct"
            );
        }
    }
    assert!(claims.contains(nonce.as_bytes().as_slice()));
    let retained: Vec<_> = frames
        .iter()
        .copied()
        .filter(|frame| frame[0] != 25 && !(frame[0] == 5 && frame[5..] == nonce.as_bytes()))
        .collect();
    assert_eq!(retained.len(), count - 2);
    let mut body = u32::try_from(retained.len())
        .unwrap()
        .to_be_bytes()
        .to_vec();
    for frame in retained {
        body.extend_from_slice(frame);
    }
    let mut tip = Sha256::new();
    tip.update(b"wobbegong/repository-transaction-tip/v1\0");
    tip.update(&bytes[8..68]);
    tip.update(u64::try_from(body.len()).unwrap().to_be_bytes());
    tip.update(&body);
    let mut legacy = bytes[..100].to_vec();
    legacy[68..100].copy_from_slice(&tip.finalize());
    legacy.extend_from_slice(&body);
    let decoded = checked(decode_transaction_v1(&legacy, model.profile()));
    assert!(
        checked(encode_transaction_v1(model.profile(), &decoded)).as_bytes() == legacy,
        "legacy transaction did not roundtrip exactly"
    );
    (decoded, target, nonce)
}

#[test]
fn legacy_uncatalogued_receive_retries_read_only_and_fresh_export_refuses() {
    let mut case = Case::new(Kind::First);
    let packet = case.send(190, BODY, true);
    let mut input = case.input(&packet);
    let mut prepared = prepared_first(&case, &input);
    let transaction = prepared.take_transaction().unwrap();
    let (legacy, content_handle, removed_nonce) = without_catalogue(&case.model, &transaction);
    let mut positive = case.model.clone();
    let positive_commit = checked(positive.transact(transaction));
    let positive_outcome = checked(prepared.finish(Some(positive_commit)));
    let event = signed_event(&case.sender.owner, packet.event.to_bytes()[0], packet.body);
    catalogue(&positive, &storage_keys(), &event, &positive_outcome, 800);
    assert!(positive.recovery_catalog_is_complete());
    let commit = checked(case.model.transact(legacy));
    assert!(case.model.has_content_material(content_handle));
    assert!(case.model.recovery_catalog_record(content_handle).is_none());
    assert!(!case.model.has_state_aead_nonce(removed_nonce));
    assert!(!case.model.recovery_catalog_is_complete());
    case.reopen();
    let before = snapshot(&case.model);
    let original = checked(case.receive(&input));
    assert!(original.is_duplicate());
    assert_eq!(original.contract_commit(), commit);
    assert_eq!(original.content_handle(), content_handle);
    case.verify_stored(&packet, &original);
    same_snapshot(&case.model, &before);
    input.current = checked(ExpiryBucket::new(850));
    case.reopen();
    same_outcome(&original, &checked(case.receive(&input)));
    same_snapshot(&case.model, &before);
    let (_, offer, _) = target();
    let selection = checked(encode_recovery_selection_v1(&checked(
        RecoverySelectionV1::new(checked(recovery_claim_v1(&offer)), vec![[41; 32]], 800, 850),
    )));
    let keys = storage_keys();
    let request = RegisteredRecoveryExportRequestV2::new(
        case.model.anchor(),
        850,
        case.owner.device(),
        &offer,
        &selection,
        &keys,
    );
    assert_eq!(
        prepare_registered_recovery_export_v2(
            &mut case.model,
            &request,
            |_| panic!("uncatalogued legacy input must refuse before enrollment"),
            |_| panic!("uncatalogued legacy input must refuse before payload signing"),
        )
        .err(),
        Some(EndpointError::RecoveryTransferRejected)
    );
    same_snapshot(&case.model, &before);
    assert!(case.model.recovery_catalog_record(content_handle).is_none());
}

#[test]
fn new_receive_does_not_repair_an_older_uncatalogued_message() {
    let mut case = Case::new(Kind::First);
    let packet = case.send(191, BODY, true);
    let input = case.input(&packet);
    let mut prepared = prepared_first(&case, &input);
    let transaction = prepared.take_transaction().unwrap();
    let (legacy, old_content, _) = without_catalogue(&case.model, &transaction);
    let original_commit = checked(case.model.transact(legacy));
    case.reopen();
    let original = checked(case.receive(&input));
    assert!(original.is_duplicate());
    assert_eq!(original.contract_commit(), original_commit);
    let old_record = case.model.encrypted_content(old_content).unwrap().clone();
    let old_receipt = case.receipt(&packet).clone();
    let old_wrapper_nonce = case.model.recovered_object_state_nonce(old_content);
    let next = case.send(192, NEXT_BODY, false);
    let mut next_input = case.input(&next);
    next_input.current = checked(ExpiryBucket::new(850));
    let received = checked(case.receive(&next_input));
    check_catalogue(&case, &next, &received, 850);
    assert!(
        case.model.encrypted_content(old_content) == Some(&old_record),
        "new receive changed legacy sealed content"
    );
    assert_eq!(case.receipt(&packet), &old_receipt);
    assert_eq!(
        case.model.recovered_object_state_nonce(old_content),
        old_wrapper_nonce
    );
    assert!(case.model.has_content_material(old_content));
    assert!(case.model.recovery_catalog_record(old_content).is_none());
    assert!(!case.model.recovery_catalog_is_complete());
    let before = snapshot(&case.model);
    case.reopen();
    same_outcome(&original, &checked(case.receive(&input)));
    same_snapshot(&case.model, &before);
    assert!(case.model.recovery_catalog_record(old_content).is_none());
}

#[cfg(feature = "native-linux-integration-evidence")]
#[test]
fn queued_input_retains_admission_bucket_for_first_commit() {
    let mut case = Case::new(Kind::First);
    let packet = case.send(193, BODY, true);
    let mut input = case.input(&packet);
    input.current = checked(ExpiryBucket::new(801));
    let queued = owned_receive::QueuedOwnedIncoming::copy_request(&checked(input.request()));
    input.current = checked(ExpiryBucket::new(850));
    let request = queued.borrow();
    assert_eq!(request.current.get(), 801);
    let anchor = case.model.anchor();
    let outcome = checked(
        case.owner
            .receive(&mut case.model, anchor, &request, &case.kind.keys()),
    );
    assert!(!outcome.is_duplicate());
    check_catalogue(&case, &packet, &outcome, 801);
    let before = snapshot(&case.model);
    same_outcome(&outcome, &checked(case.receive(&input)));
    same_snapshot(&case.model, &before);
}
