// Original field layout retained only for encoding compatibility tests.
use super::*;

#[allow(clippy::too_many_lines)]
fn previous_encoding(
    model: &RepositoryContractModel,
) -> Result<CanonicalRepositorySnapshot, RepositoryError> {
    validate_model(model)?;
    let mut output = Encoder::with_limit(MAX_ENCODED_SNAPSHOT_BYTES);
    output.bytes(MAGIC)?;
    output.u16(model.profile.schema_version())?;
    output.u16(model.profile.wire_profile())?;
    encode_anchor(&mut output, model.anchor())?;

    output.u32_len(model.content.len())?;
    for (handle, record) in &model.content {
        output.bytes(&handle.as_bytes())?;
        output.sealed(&record.sealed_content)?;
        output.sealed(&record.wrapped_content_key)?;
    }

    output.u32_len(model.ratchets.len())?;
    for (handle, record) in &model.ratchets {
        output.bytes(&handle.as_bytes())?;
        output.u64(record.version)?;
        output.sealed(&record.sealed_state)?;
        encode_option_array(
            &mut output,
            record.state_aead_nonce.map(StateAeadNonce::as_bytes),
        )?;
        encode_option_array(
            &mut output,
            record
                .first_use_prekey_claim
                .map(OpaqueStateHandle::as_bytes),
        )?;
    }

    encode_handle_set(&mut output, &model.replay_claims)?;
    output.u32_len(model.event_commits.len())?;
    for (claim, record) in &model.event_commits {
        output.bytes(&claim.as_bytes())?;
        output.bytes(&record.intent.content_handle.as_bytes())?;
        output.bytes(&record.intent.request_digest)?;
        output.u32_len(record.intent.operation_ids.len())?;
        for operation_id in &record.intent.operation_ids {
            output.bytes(&operation_id.as_bytes())?;
        }
        encode_anchor(&mut output, record.commit.anchor())?;
    }

    encode_handle_set(&mut output, &model.prekey_claims)?;
    output.u32_len(model.state_aead_nonces.len())?;
    for nonce in &model.state_aead_nonces {
        output.bytes(&nonce.as_bytes())?;
    }

    output.u32_len(model.outbox.len())?;
    for (operation_id, intent) in &model.outbox {
        output.bytes(&operation_id.as_bytes())?;
        encode_submission(&mut output, &intent.submission)?;
        output.u16(intent.expected_device_acknowledgements)?;
    }

    output.u32_len(model.attempts.len())?;
    for ((operation_id, sequence), record) in &model.attempts {
        output.bytes(&operation_id.as_bytes())?;
        output.u32(*sequence)?;
        output.bytes(&record.attempt.nonce.as_bytes())?;
        encode_submission(&mut output, &record.attempt.exact_outer)?;
        encode_attempt_state(&mut output, record.state)?;
    }

    output.u32_len(model.ack_claims.len())?;
    for (operation_id, claims) in &model.ack_claims {
        output.bytes(&operation_id.as_bytes())?;
        output.u32_len(claims.len())?;
        for claim in claims {
            output.bytes(&claim.as_bytes())?;
        }
    }

    output.u32_len(model.reassembly.len())?;
    for (handle, state) in &model.reassembly {
        output.bytes(&handle.as_bytes())?;
        output.sealed(state)?;
    }
    encode_handle_set(&mut output, &model.recovery_imports)?;
    output.u32_len(model.recovery_import_digests.len())?;
    for (claim, transfer_digest) in &model.recovery_import_digests {
        output.bytes(&claim.as_bytes())?;
        output.bytes(&transfer_digest.as_bytes())?;
    }
    output.u32_len(model.recovery_exports.len())?;
    for (claim, sealed_transfer) in &model.recovery_exports {
        output.bytes(&claim.as_bytes())?;
        output.sealed(sealed_transfer)?;
    }

    output.u32_len(model.tombstones.len())?;
    for (target, tombstone) in &model.tombstones {
        output.bytes(&target.as_bytes())?;
        encode_tombstone(&mut output, tombstone)?;
    }
    if let Some(identity_state) = &model.identity_state {
        output.u8(1)?;
        encode_identity_state(&mut output, identity_state)?;
    }
    if has_v2_extension_state(model) {
        output.u8(2)?;
        encode_v2_extension(&mut output, model)?;
    }
    if let Some(record) = &model.local_olm_account {
        output.u8(3)?;
        encode_local_olm_account(&mut output, record)?;
    }
    if !model.incoming_commits.is_empty() {
        output.u8(4)?;
        output.u32_len(model.incoming_commits.len())?;
        for record in model.incoming_commits.values() {
            encode_incoming_record(&mut output, record)?;
        }
    }
    if !model.queued_incoming_acks.is_empty() {
        output.u8(5)?;
        output.u32_len(model.queued_incoming_acks.len())?;
        for record in model.queued_incoming_acks.values() {
            output.bytes(&record.incoming_claim.as_bytes())?;
            output.bytes(&record.pending_ack_nonce.as_bytes())?;
            output.u64(record.ratchet_version)?;
            output.bytes(&record.operation.as_bytes())?;
            output.sealed(&record.sealed_result)?;
            output.bytes(&record.result_nonce.as_bytes())?;
            encode_anchor(&mut output, record.commit.anchor())?;
        }
    }
    if !model.sent_event_ack_contexts.is_empty() || !model.received_device_acks.is_empty() {
        output.u8(6)?;
        crate::ack_receive_codec::encode_extension(&mut output, model)?;
    }
    if !model.carrier_calls.is_empty() {
        output.u8(7)?;
        crate::carrier_journal_codec::encode_extension(&mut output, model)?;
    }
    if !model.file_export_intents.is_empty() {
        output.u8(8)?;
        crate::file_export_codec::encode_extension(&mut output, model)?;
    }
    if !model.contact_confirmations.is_empty() {
        output.u8(9)?;
        crate::contact_intent_codec::encode_extension(&mut output, model)?;
    }
    if !model.stored_routes.is_empty() {
        output.u8(10)?;
        crate::route_state_codec::encode_extension(&mut output, model)?;
    }
    if !model.contact_invite_commitments.is_empty() {
        output.u8(11)?;
        crate::contact_intent_codec::encode_invite_commitments(&mut output, model)?;
    }

    let bytes = output.finish();
    if bytes.is_empty() || bytes.len() > MAX_ENCODED_SNAPSHOT_BYTES {
        return Err(RepositoryError::InvalidSnapshotEncoding);
    }
    Ok(CanonicalRepositorySnapshot(bytes))
}

#[test]
fn measured_snapshots_preserve_prior_bytes_and_exact_output_capacity() {
    for source in [
        model(),
        account_model(),
        without_account(&account_model()),
        incoming_model(true),
        incoming_model(false),
    ] {
        let original = previous_encoding(&source).unwrap();
        assert_eq!(snapshot_length(&source).unwrap(), original.len());
        let encoded = encode_snapshot_v1(&source).unwrap();
        assert_eq!(encoded, original);
        assert_eq!(encoded.0.capacity(), encoded.len());
        let reopened = decode_snapshot_v1(encoded.as_bytes(), source.profile()).unwrap();
        assert_eq!(encode_snapshot_v1(&reopened).unwrap(), original);
    }
}

pub(super) fn full_snapshot(extra: usize) -> RepositoryContractModel {
    let mut source = model();
    let base = previous_encoding(&source).unwrap().len();
    let last = MAX_ENCODED_SNAPSHOT_BYTES - base - 64 * 36 - 63 * crate::MAX_SEALED_STATE_BYTES;
    for index in 0..64 {
        source.reassembly.insert(
            handle(index + 1),
            SealedState::from_owned_sealed_bytes(vec![
                91;
                if index < 63 {
                    crate::MAX_SEALED_STATE_BYTES
                } else {
                    last + extra
                }
            ])
            .unwrap(),
        );
    }
    source
}

#[test]
fn exact_snapshot_limit_is_accepted_without_spare_output_capacity() {
    let source = full_snapshot(0);
    assert_eq!(
        snapshot_length(&source).unwrap(),
        MAX_ENCODED_SNAPSHOT_BYTES
    );
    let encoded = encode_snapshot_v1(&source).unwrap();
    assert_eq!(encoded.len(), MAX_ENCODED_SNAPSHOT_BYTES);
    assert_eq!(encoded.0.capacity(), MAX_ENCODED_SNAPSHOT_BYTES);
    assert_eq!(encoded, previous_encoding(&source).unwrap());
}

#[test]
fn one_byte_over_snapshot_limit_refuses_in_counting_pass() {
    let source = full_snapshot(1);
    assert!(validate_model(&source).is_ok());
    assert_eq!(
        snapshot_length(&source),
        Err(RepositoryError::InvalidTransactionEncoding)
    );
    assert_eq!(encode_snapshot_v1(&source), previous_encoding(&source));
    assert!(encode_snapshot_v1(&source).is_err());
}

#[test]
fn snapshot_validation_still_rejects_inconsistent_state_before_encoding() {
    let mut source = account_model();
    source.state_aead_nonces.clear();
    assert_eq!(
        encode_snapshot_v1(&source),
        Err(RepositoryError::InvalidSnapshotEncoding)
    );
    assert_eq!(encode_snapshot_v1(&source), previous_encoding(&source));
}

#[test]
fn irregular_payload_sizes_do_not_trigger_geometric_output_growth() {
    for size in [1, 7, 257, 50_003, crate::MAX_SEALED_STATE_BYTES] {
        let mut source = model();
        let sealed = SealedState::from_owned_sealed_bytes(vec![93; size]).unwrap();
        let pointer = sealed.as_bytes().as_ptr();
        source.reassembly.insert(handle(94), sealed);
        let length = snapshot_length(&source).unwrap();
        assert_eq!(source.reassembly[&handle(94)].as_bytes().as_ptr(), pointer);
        let encoded = encode_snapshot_v1(&source).unwrap();
        assert_eq!((encoded.len(), encoded.0.capacity()), (length, length));
        assert_eq!(encoded, previous_encoding(&source).unwrap());
    }
}
