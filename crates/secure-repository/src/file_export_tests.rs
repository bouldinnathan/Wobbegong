//! Synthetic sealed file-export state evidence; no filesystem, native custody,
//! cryptographic authentication, publication, or delivery authority.

use crate::*;
use wobbegong_carrier_api::{ExactCiphertext, Expiry, Lane, OpaqueReceiptId, OpaqueRouteHandle};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn operation(byte: u8) -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([byte; 32]).unwrap()
}

fn numbered_operation(value: u32) -> DurableOperationId {
    let mut bytes = [0_u8; 32];
    bytes[..4].copy_from_slice(&value.to_be_bytes());
    DurableOperationId::from_opaque_bytes(bytes).unwrap()
}

fn handle(byte: u8) -> OpaqueStateHandle {
    OpaqueStateHandle::from_opaque_bytes([byte; 32]).unwrap()
}

fn numbered_handle(value: u32) -> OpaqueStateHandle {
    let mut bytes = [0_u8; 32];
    bytes[..4].copy_from_slice(&value.to_be_bytes());
    OpaqueStateHandle::from_opaque_bytes(bytes).unwrap()
}

fn sealed(byte: u8) -> SealedState {
    SealedState::from_sealed_bytes(&[byte; 32]).unwrap()
}

fn package(byte: u8, length: usize) -> SealedState {
    SealedState::from_sealed_bytes(&vec![byte; length]).unwrap()
}

fn submission(id: DurableOperationId) -> SealedSubmission {
    let route = [81; 32];
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            route,
            vec![82; 32],
        )
        .unwrap(),
    )
    .unwrap();
    SealedSubmission::new(
        id,
        OpaqueRouteHandle::from_opaque_bytes(route).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(10_000).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn receipt(id: DurableOperationId, evidence: CarrierEvidence) -> CarrierReceipt {
    CarrierReceipt::new(
        id,
        OpaqueReceiptId::from_opaque_bytes([91; 32]).unwrap(),
        evidence,
    )
}

fn empty() -> RepositoryContractModel {
    RepositoryContractModel::new(
        RepositoryProfile::new(1, 1).unwrap(),
        StoreGeneration::new(1).unwrap(),
        WriterEpoch::from_opaque_bytes([2; 16]).unwrap(),
        AuthenticatedStoreTip::from_opaque_bytes([3; 32]).unwrap(),
    )
}

fn transaction(
    model: &RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
) -> RepositoryTransaction {
    RepositoryTransaction::new_canonical(model.profile(), model.anchor(), mutations).unwrap()
}

fn apply(
    model: &mut RepositoryContractModel,
    mutations: Vec<RepositoryMutation>,
) -> ContractCommit {
    model.transact(transaction(model, mutations)).unwrap()
}

fn snapshot(model: &RepositoryContractModel) -> Vec<u8> {
    encode_snapshot_v1(model).unwrap().as_bytes().to_vec()
}

fn unchanged(model: &RepositoryContractModel, bytes: &[u8], anchor: StoreAnchor) {
    assert_eq!(model.anchor(), anchor);
    assert!(snapshot(model) == bytes, "refusal changed synthetic state");
}

fn attempt(id: DurableOperationId, sequence: u32) -> DeliveryAttempt {
    DeliveryAttempt::new(
        id,
        sequence,
        AttemptNonce::from_opaque_bytes([u8::try_from(sequence).unwrap(); 12]).unwrap(),
        submission(id),
    )
    .unwrap()
}

fn event_mutations(id: DurableOperationId, claim: OpaqueStateHandle) -> Vec<RepositoryMutation> {
    let outer = submission(id);
    vec![
        RepositoryMutation::ClaimReplay(claim),
        RepositoryMutation::PutEncryptedContent(EncryptedContentRecord::new(
            handle(31),
            sealed(32),
            sealed(33),
        )),
        RepositoryMutation::PutOutboxIntent(OutboxIntent::new(outer.clone(), 1)),
        RepositoryMutation::PutDeliveryAttempt(
            DeliveryAttempt::new(
                id,
                1,
                AttemptNonce::from_opaque_bytes([1; 12]).unwrap(),
                outer,
            )
            .unwrap(),
        ),
        RepositoryMutation::RecordEventCommit(
            EventCommitIntent::new(claim, handle(31), [34; 32], vec![id]).unwrap(),
        ),
    ]
}

fn resolve(model: &mut RepositoryContractModel, evidence: CarrierEvidence) {
    let id = operation(1);
    apply(
        model,
        vec![RepositoryMutation::BeginCarrierCall(
            CarrierCallBegin::new(id, 1, 0, CarrierCallKind::Submit).unwrap(),
        )],
    );
    let claim = model.carrier_call(id, 1).unwrap().claim().unwrap();
    let result = match evidence {
        CarrierEvidence::Accepted => Reconciliation::Accepted(receipt(id, evidence)),
        CarrierEvidence::Stored => Reconciliation::Stored(receipt(id, evidence)),
        CarrierEvidence::Irreversible => Reconciliation::Irreversible(receipt(id, evidence)),
    };
    apply(
        model,
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(claim, CarrierCallOutcome::Definitive(result)).unwrap(),
        )],
    );
}

fn ready(evidence: CarrierEvidence) -> RepositoryContractModel {
    let mut model = empty();
    apply(&mut model, event_mutations(operation(1), handle(30)));
    resolve(&mut model, evidence);
    model
}

fn intent(bytes: SealedState) -> FileExportIntentV1 {
    FileExportIntentV1::new(
        operation(1),
        FileExportSourceV1::Dm(handle(30)),
        handle(40),
        bytes,
        [61; 64],
    )
    .unwrap()
}

fn record(model: &mut RepositoryContractModel, value: FileExportIntentV1) -> ContractCommit {
    apply(
        model,
        vec![RepositoryMutation::RecordFileExportIntent(Box::new(value))],
    )
}

fn refuse(model: &mut RepositoryContractModel, value: FileExportIntentV1) {
    let before = snapshot(model);
    let anchor = model.anchor();
    assert_eq!(
        model.transact(transaction(
            model,
            vec![RepositoryMutation::RecordFileExportIntent(Box::new(value))],
        )),
        Err(RepositoryError::InvalidFileExportIntent)
    );
    unchanged(model, &before, anchor);
}

#[test]
fn constructors_pin_exact_bounds_variants_getters_and_redaction() {
    assert_eq!(MAX_FILE_EXPORT_PACKAGE_BYTES, 66_560);
    assert_eq!(MAX_FILE_EXPORT_TOTAL_BYTES, 16 * 1024 * 1024);
    assert_eq!(MAX_FILE_EXPORT_INTENTS, 4_096);
    assert!(
        FileExportIntentV1::new(
            operation(1),
            FileExportSourceV1::Dm(handle(30)),
            handle(40),
            sealed(41),
            [0; 64]
        )
        .is_err()
    );

    for source in [
        FileExportSourceV1::Dm(handle(30)),
        FileExportSourceV1::IncomingAck(handle(31)),
    ] {
        let value = FileExportIntentV1::new(
            operation(1),
            source,
            handle(40),
            package(41, MAX_FILE_EXPORT_PACKAGE_BYTES),
            [61; 64],
        )
        .unwrap();
        assert_eq!(value.operation(), operation(1));
        assert_eq!(value.source(), source);
        assert_eq!(value.context(), handle(40));
        assert_eq!(
            value.package().as_bytes().len(),
            MAX_FILE_EXPORT_PACKAGE_BYTES
        );
        assert_eq!(format!("{value:?}"), "FileExportIntentV1([REDACTED])");

        let encoded = encode_transaction_v1(
            empty().profile(),
            &transaction(
                &empty(),
                vec![RepositoryMutation::RecordFileExportIntent(Box::new(value))],
            ),
        )
        .unwrap();
        let decoded = decode_transaction_v1(encoded.as_bytes(), empty().profile()).unwrap();
        assert_eq!(
            encode_transaction_v1(empty().profile(), &decoded).unwrap(),
            encoded
        );
    }
    assert_eq!(
        FileExportIntentV1::new(
            operation(1),
            FileExportSourceV1::Dm(handle(30)),
            handle(40),
            package(41, MAX_FILE_EXPORT_PACKAGE_BYTES + 1),
            [61; 64],
        ),
        Err(RepositoryError::InvalidFileExportIntent)
    );
}

#[test]
fn accepted_and_stored_originals_commit_once_and_round_trip_exactly() {
    for evidence in [CarrierEvidence::Accepted, CarrierEvidence::Stored] {
        let mut model = ready(evidence);
        let exact = package(51, 257);
        let mutation = RepositoryMutation::RecordFileExportIntent(Box::new(intent(exact.clone())));
        let encoded = encode_transaction_v1(
            model.profile(),
            &transaction(&model, vec![mutation.clone()]),
        )
        .unwrap();
        let decoded = decode_transaction_v1(encoded.as_bytes(), model.profile()).unwrap();
        assert_eq!(
            encode_transaction_v1(model.profile(), &decoded).unwrap(),
            encoded
        );
        let commit = model.transact(decoded).unwrap();
        let record = model.file_export_intent(operation(1)).unwrap();
        assert_eq!(record.commit(), commit);
        assert_eq!(record.intent().operation(), operation(1));
        assert_eq!(record.intent().source(), FileExportSourceV1::Dm(handle(30)));
        assert_eq!(record.intent().context(), handle(40));
        assert!(
            record.intent().package().as_bytes() == exact.as_bytes(),
            "retained bytes changed"
        );
        assert_eq!(format!("{record:?}"), "FileExportRecordV1([REDACTED])");

        let bytes = snapshot(&model);
        let reopened = decode_snapshot_v1(&bytes, model.profile()).unwrap();
        assert!(snapshot(&reopened) == bytes, "reopened snapshot changed");
        assert!(
            reopened
                .file_export_intent(operation(1))
                .unwrap()
                .intent()
                .package()
                .as_bytes()
                == exact.as_bytes(),
            "reopened package changed"
        );

        let before = snapshot(&model);
        let anchor = model.anchor();
        for mutations in [
            vec![mutation.clone()],
            vec![mutation.clone(), mutation.clone()],
            vec![
                RepositoryMutation::ClaimReplay(handle(70)),
                mutation.clone(),
            ],
        ] {
            assert!(model.transact(transaction(&model, mutations)).is_err());
            unchanged(&model, &before, anchor);
        }
    }
}

#[test]
fn missing_wrong_or_mutable_original_sources_are_atomic_refusals() {
    let value = intent(sealed(60));
    refuse(&mut empty(), value.clone());

    let mut unresolved = empty();
    apply(&mut unresolved, event_mutations(operation(1), handle(30)));
    refuse(&mut unresolved, value.clone());

    let mut in_flight = unresolved.clone();
    apply(
        &mut in_flight,
        vec![RepositoryMutation::BeginCarrierCall(
            CarrierCallBegin::new(operation(1), 1, 0, CarrierCallKind::Submit).unwrap(),
        )],
    );
    refuse(&mut in_flight, value.clone());

    let mut wrong = ready(CarrierEvidence::Accepted);
    for source in [
        FileExportSourceV1::Dm(handle(99)),
        FileExportSourceV1::IncomingAck(handle(30)),
    ] {
        refuse(
            &mut wrong,
            FileExportIntentV1::new(operation(1), source, handle(40), sealed(60), [61; 64])
                .unwrap(),
        );
    }

    let mut second_attempt = ready(CarrierEvidence::Accepted);
    apply(
        &mut second_attempt,
        vec![RepositoryMutation::PutDeliveryAttempt(attempt(
            operation(1),
            2,
        ))],
    );
    refuse(&mut second_attempt, value);
}

#[test]
fn dropped_stale_epoch_tip_and_generation_transactions_change_nothing() {
    let mut model = ready(CarrierEvidence::Accepted);
    let pending = transaction(
        &model,
        vec![RepositoryMutation::RecordFileExportIntent(Box::new(
            intent(sealed(71)),
        ))],
    );
    let stale_generation = pending.clone();
    let stale_epoch = pending.clone();
    let stale_tip = pending.clone();
    let before = snapshot(&model);
    let anchor = model.anchor();
    drop(pending);
    unchanged(&model, &before, anchor);

    apply(
        &mut model,
        vec![RepositoryMutation::ClaimReplay(handle(72))],
    );
    let changed = snapshot(&model);
    let changed_anchor = model.anchor();
    assert_eq!(
        model.transact(stale_generation),
        Err(RepositoryError::StaleGeneration)
    );
    unchanged(&model, &changed, changed_anchor);

    let mut epoch_model = ready(CarrierEvidence::Accepted);
    epoch_model.writer_epoch = WriterEpoch::from_opaque_bytes([73; 16]).unwrap();
    assert_eq!(
        epoch_model.transact(stale_epoch),
        Err(RepositoryError::StaleWriterEpoch)
    );
    assert!(epoch_model.file_export_intent(operation(1)).is_none());

    let mut tip_model = ready(CarrierEvidence::Accepted);
    tip_model.store_tip = AuthenticatedStoreTip::from_opaque_bytes([74; 32]).unwrap();
    assert_eq!(
        tip_model.transact(stale_tip),
        Err(RepositoryError::ForkOrRollback)
    );
    assert!(tip_model.file_export_intent(operation(1)).is_none());
}

#[test]
fn later_cancellation_preserves_original_package_and_commit_across_restart() {
    let mut model = ready(CarrierEvidence::Stored);
    let exact = package(81, 4097);
    let installed = record(&mut model, intent(exact.clone()));
    let revision = model.carrier_call(operation(1), 1).unwrap().revision();
    apply(
        &mut model,
        vec![RepositoryMutation::BeginCarrierCall(
            CarrierCallBegin::new(operation(1), 1, revision, CarrierCallKind::Cancel).unwrap(),
        )],
    );
    let claim = model
        .carrier_call(operation(1), 1)
        .unwrap()
        .claim()
        .unwrap();
    apply(
        &mut model,
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(
                claim,
                CarrierCallOutcome::Definitive(Reconciliation::Cancelled),
            )
            .unwrap(),
        )],
    );
    assert_eq!(
        model.attempt_state(operation(1), 1),
        Some(AttemptState::Cancelled)
    );
    let bytes = snapshot(&model);
    let reopened = decode_snapshot_v1(&bytes, model.profile()).unwrap();
    let retained = reopened.file_export_intent(operation(1)).unwrap();
    assert_eq!(retained.commit(), installed);
    assert!(
        retained.intent().package().as_bytes() == exact.as_bytes(),
        "retained bytes changed"
    );
    assert!(snapshot(&reopened) == bytes, "reopened snapshot changed");
    let mut missing_journal = reopened.clone();
    missing_journal.carrier_calls.clear();
    assert_eq!(
        file_export::validate_model(&missing_journal),
        Err(RepositoryError::InvalidFileExportIntent)
    );
}

#[test]
fn snapshot_tail_eight_is_strict_nonempty_canonical_and_nonrepeatable() {
    let mut model = ready(CarrierEvidence::Accepted);
    record(&mut model, intent(sealed(90)));
    let complete = snapshot(&model);
    let mut without = model.clone();
    without.file_export_intents.clear();
    let prefix = snapshot(&without);
    assert!(complete.starts_with(&prefix));
    let tail = &complete[prefix.len()..];
    assert_eq!(tail.first(), Some(&8));

    for end in 1..tail.len() {
        assert!(
            decode_snapshot_v1(&[prefix.as_slice(), &tail[..end]].concat(), model.profile())
                .is_err()
        );
    }
    for suffix in [tail.to_vec(), vec![9], vec![7, 0, 0, 0, 0]] {
        assert!(
            decode_snapshot_v1(&[complete.as_slice(), &suffix].concat(), model.profile()).is_err()
        );
    }
    assert!(
        decode_snapshot_v1(
            &[prefix.as_slice(), &[8, 0, 0, 0, 0]].concat(),
            model.profile()
        )
        .is_err()
    );

    let mut malformed_source = complete.clone();
    malformed_source[prefix.len() + 1 + 4 + 32] = 2;
    assert!(decode_snapshot_v1(&malformed_source, model.profile()).is_err());

    let record_bytes = &tail[5..];
    let duplicate = [
        prefix.as_slice(),
        &[8, 0, 0, 0, 2],
        record_bytes,
        record_bytes,
    ]
    .concat();
    assert!(decode_snapshot_v1(&duplicate, model.profile()).is_err());
}

#[test]
fn isolated_model_validation_enforces_count_and_total_package_budgets() {
    let mut too_many = empty();
    let prototype = FileExportRecordV1 {
        intent: intent(sealed(101)),
        commit: ContractCommit {
            generation: too_many.generation,
            anchor: too_many.anchor(),
        },
    };
    for index in 1..=u32::try_from(MAX_FILE_EXPORT_INTENTS + 1).unwrap() {
        too_many
            .file_export_intents
            .insert(numbered_operation(index), prototype.clone());
    }
    assert_eq!(
        file_export::validate_model(&too_many),
        Err(RepositoryError::InvalidFileExportIntent)
    );

    // Direct private construction isolates the aggregate validator. It is not an
    // authenticated preparation path and deliberately omits full-model history.
    let mut total = empty();
    total.generation = StoreGeneration::new(5).unwrap();
    total.store_tip = AuthenticatedStoreTip::from_opaque_bytes([103; 32]).unwrap();
    let source_anchor = StoreAnchor::new(
        StoreGeneration::new(2).unwrap(),
        total.writer_epoch,
        AuthenticatedStoreTip::from_opaque_bytes([102; 32]).unwrap(),
    );
    let source_commit = ContractCommit {
        generation: source_anchor.generation(),
        anchor: source_anchor,
    };
    let current_commit = ContractCommit {
        generation: total.generation,
        anchor: total.anchor(),
    };
    for index in 1..=253_u32 {
        let id = numbered_operation(index);
        let mut journal = *ready(CarrierEvidence::Accepted)
            .carrier_call(operation(1), 1)
            .unwrap();
        journal.operation_id = id;
        total.carrier_calls.insert((id, 1), journal);
        let claim = numbered_handle(index);
        let outer = submission(id);
        total.outbox.insert(id, OutboxIntent::new(outer.clone(), 1));
        total.attempts.insert(
            (id, 1),
            AttemptRecord {
                attempt: DeliveryAttempt::new(
                    id,
                    1,
                    AttemptNonce::from_opaque_bytes([u8::try_from(index % 255 + 1).unwrap(); 12])
                        .unwrap(),
                    outer,
                )
                .unwrap(),
                state: AttemptState::CarrierAccepted(receipt(id, CarrierEvidence::Accepted)),
            },
        );
        total.event_commits.insert(
            claim,
            EventCommitRecord {
                intent: EventCommitIntent::new(claim, handle(110), [111; 32], vec![id]).unwrap(),
                commit: source_commit,
            },
        );
        total.event_operation_claims.insert(id, claim);
        let value = FileExportIntentV1::new(
            id,
            FileExportSourceV1::Dm(claim),
            handle(112),
            package(113, MAX_FILE_EXPORT_PACKAGE_BYTES),
            [61; 64],
        )
        .unwrap();
        total.file_export_intents.insert(
            id,
            FileExportRecordV1 {
                intent: value,
                commit: current_commit,
            },
        );
        if index == 252 {
            assert_eq!(file_export::validate_model(&total), Ok(()));
        }
    }
    assert_eq!(
        file_export::validate_model(&total),
        Err(RepositoryError::InvalidFileExportIntent)
    );
}
