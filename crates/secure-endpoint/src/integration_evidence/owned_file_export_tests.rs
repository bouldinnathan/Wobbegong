use super::*;

use wobbegong_carrier_api::{
    CarrierEvidence, CarrierReceipt, ExactCiphertext, Expiry, Lane, OpaqueReceiptId,
    OpaqueRouteHandle,
};
use wobbegong_secure_repository::{
    AttemptNonce, AttemptState, CarrierCallBegin, CarrierCallCompletion, CarrierCallOutcome,
    DeliveryAttempt, OutboxIntent, RepositoryMutation, RepositoryTransaction,
};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

fn operation(byte: u8) -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([byte; 32]).unwrap()
}

fn submission(byte: u8) -> SealedSubmission {
    submission_with(byte, 8, 10_000, 9)
}

fn submission_with(
    operation_byte: u8,
    route_byte: u8,
    expiry: u64,
    payload_byte: u8,
) -> SealedSubmission {
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            expiry,
            [route_byte; 32],
            vec![payload_byte; 64],
        )
        .unwrap(),
    )
    .unwrap();
    SealedSubmission::new(
        operation(operation_byte),
        OpaqueRouteHandle::from_opaque_bytes([route_byte; 32]).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(expiry).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn attempt(value: &SealedSubmission) -> DeliveryAttempt {
    DeliveryAttempt::new(
        value.durable_operation_id(),
        1,
        AttemptNonce::from_opaque_bytes([1; 12]).unwrap(),
        value.clone(),
    )
    .unwrap()
}

fn apply(model: &mut RepositoryContractModel, mutations: Vec<RepositoryMutation>) {
    let tx =
        RepositoryTransaction::new_canonical(model.profile(), model.anchor(), mutations).unwrap();
    model.transact(tx).unwrap();
}

fn base(value: &SealedSubmission) -> RepositoryContractModel {
    let mut model = super::super::tests::repository();
    apply(
        &mut model,
        vec![
            RepositoryMutation::PutOutboxIntent(OutboxIntent::new(value.clone(), 1)),
            RepositoryMutation::PutDeliveryAttempt(attempt(value)),
        ],
    );
    model
}

fn resolved(value: &SealedSubmission, evidence: CarrierEvidence) -> RepositoryContractModel {
    let operation = value.durable_operation_id();
    let receipt = CarrierReceipt::new(
        operation,
        OpaqueReceiptId::from_opaque_bytes([7; 32]).unwrap(),
        evidence,
    );
    let outcome = match evidence {
        CarrierEvidence::Accepted => Reconciliation::Accepted(receipt),
        CarrierEvidence::Stored => Reconciliation::Stored(receipt),
        CarrierEvidence::Irreversible => Reconciliation::Irreversible(receipt),
    };
    resolved_outcome(value, outcome)
}

fn resolved_outcome(value: &SealedSubmission, outcome: Reconciliation) -> RepositoryContractModel {
    let mut model = base(value);
    let operation = value.durable_operation_id();
    apply(
        &mut model,
        vec![RepositoryMutation::BeginCarrierCall(
            CarrierCallBegin::new(operation, 1, 0, CarrierCallKind::Submit).unwrap(),
        )],
    );
    let claim = model.carrier_call(operation, 1).unwrap().claim().unwrap();
    apply(
        &mut model,
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(claim, CarrierCallOutcome::Definitive(outcome)).unwrap(),
        )],
    );
    model
}

fn resolved_with_later_attempt(
    value: &SealedSubmission,
    evidence: CarrierEvidence,
) -> RepositoryContractModel {
    let mut model = base(value);
    let later = DeliveryAttempt::new(
        value.durable_operation_id(),
        2,
        AttemptNonce::from_opaque_bytes([2; 12]).unwrap(),
        value.clone(),
    )
    .unwrap();
    apply(
        &mut model,
        vec![RepositoryMutation::PutDeliveryAttempt(later)],
    );
    let operation = value.durable_operation_id();
    apply(
        &mut model,
        vec![RepositoryMutation::BeginCarrierCall(
            CarrierCallBegin::new(operation, 1, 0, CarrierCallKind::Submit).unwrap(),
        )],
    );
    let claim = model.carrier_call(operation, 1).unwrap().claim().unwrap();
    let receipt = CarrierReceipt::new(
        operation,
        OpaqueReceiptId::from_opaque_bytes([7; 32]).unwrap(),
        evidence,
    );
    let outcome = match evidence {
        CarrierEvidence::Accepted => Reconciliation::Accepted(receipt),
        CarrierEvidence::Stored => Reconciliation::Stored(receipt),
        CarrierEvidence::Irreversible => Reconciliation::Irreversible(receipt),
    };
    apply(
        &mut model,
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(claim, CarrierCallOutcome::Definitive(outcome)).unwrap(),
        )],
    );
    model
}

fn snapshot(model: &RepositoryContractModel) -> Vec<u8> {
    wobbegong_secure_repository::encode_snapshot_v1(model)
        .unwrap()
        .as_bytes()
        .to_vec()
}

#[test]
fn accepted_and_stored_exports_require_exact_resolved_original_and_survive_restart() {
    for evidence in [CarrierEvidence::Accepted, CarrierEvidence::Stored] {
        let value = submission(1);
        let model = resolved(&value, evidence);
        let before = snapshot(&model);
        assert!(validate_file_export(&model, model.anchor(), &value, 800).is_ok());
        assert_eq!(snapshot(&model), before);
        let restored =
            wobbegong_secure_repository::decode_snapshot_v1(&before, model.profile()).unwrap();
        assert!(validate_file_export(&restored, restored.anchor(), &value, 800).is_ok());
        assert_eq!(snapshot(&restored), before);
    }
}

#[test]
fn export_refuses_missing_stale_or_changed_inputs_without_mutation() {
    let value = submission(1);
    let mut cases = Vec::new();
    cases.push((base(&value), value.clone(), 800));

    let mut in_flight = base(&value);
    apply(
        &mut in_flight,
        vec![RepositoryMutation::BeginCarrierCall(
            CarrierCallBegin::new(operation(1), 1, 0, CarrierCallKind::Submit).unwrap(),
        )],
    );
    cases.push((in_flight, value.clone(), 800));

    let mut uncertain = base(&value);
    apply(
        &mut uncertain,
        vec![RepositoryMutation::BeginCarrierCall(
            CarrierCallBegin::new(operation(1), 1, 0, CarrierCallKind::Submit).unwrap(),
        )],
    );
    let claim = uncertain
        .carrier_call(operation(1), 1)
        .unwrap()
        .claim()
        .unwrap();
    apply(
        &mut uncertain,
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(claim, CarrierCallOutcome::Ambiguous).unwrap(),
        )],
    );
    cases.push((uncertain, value.clone(), 800));

    let mut cancellation_uncertain = base(&value);
    apply(
        &mut cancellation_uncertain,
        vec![RepositoryMutation::BeginCarrierCall(
            CarrierCallBegin::new(operation(1), 1, 0, CarrierCallKind::Cancel).unwrap(),
        )],
    );
    let claim = cancellation_uncertain
        .carrier_call(operation(1), 1)
        .unwrap()
        .claim()
        .unwrap();
    apply(
        &mut cancellation_uncertain,
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(claim, CarrierCallOutcome::Ambiguous).unwrap(),
        )],
    );
    cases.push((cancellation_uncertain, value.clone(), 800));

    for state in [
        AttemptState::Cancelled,
        AttemptState::Rejected,
        AttemptState::Expired,
        AttemptState::Irreversible(CarrierReceipt::new(
            operation(1),
            OpaqueReceiptId::from_opaque_bytes([7; 32]).unwrap(),
            CarrierEvidence::Irreversible,
        )),
    ] {
        let mut model = base(&value);
        apply(
            &mut model,
            vec![RepositoryMutation::SetAttemptState {
                operation_id: operation(1),
                sequence: 1,
                state,
            }],
        );
        cases.push((model, value.clone(), 800));
    }

    for evidence in [
        CarrierEvidence::Irreversible,
        CarrierEvidence::Accepted,
        CarrierEvidence::Stored,
    ] {
        let model = resolved(&value, evidence);
        let now = if evidence == CarrierEvidence::Irreversible {
            800
        } else {
            10_000
        };
        cases.push((model, value.clone(), now));
    }
    cases.push((
        resolved_with_later_attempt(&value, CarrierEvidence::Accepted),
        value.clone(),
        800,
    ));

    let changed = resolved(&value, CarrierEvidence::Accepted);
    let changed_value = submission(2);
    cases.push((changed, changed_value, 800));

    for (model, candidate, now) in cases {
        let before = snapshot(&model);
        assert!(validate_file_export(&model, model.anchor(), &candidate, now).is_err());
        assert_eq!(snapshot(&model), before);
    }
}

#[test]
fn export_refuses_resolved_terminal_outcomes_before_expiry() {
    let value = submission(1);
    for outcome in [
        Reconciliation::Rejected,
        Reconciliation::Expired,
        Reconciliation::Cancelled,
        Reconciliation::CancellationTooLate,
    ] {
        let model = resolved_outcome(&value, outcome);
        let before = snapshot(&model);
        assert!(validate_file_export(&model, model.anchor(), &value, 800).is_err());
        assert_eq!(snapshot(&model), before);
    }
}

#[test]
fn export_rejects_wrong_anchor_and_expired_original_without_state_change() {
    let value = submission(1);
    let model = resolved(&value, CarrierEvidence::Accepted);
    let before = snapshot(&model);
    let wrong = base(&value).anchor();
    assert!(validate_file_export(&model, wrong, &value, 800).is_err());
    assert!(validate_file_export(&model, model.anchor(), &value, 10_000).is_err());
    assert_eq!(snapshot(&model), before);
}

#[test]
fn export_requires_exact_canonical_payload_route_and_expiry() {
    let original = submission(1);
    let model = resolved(&original, CarrierEvidence::Accepted);
    let before = snapshot(&model);
    for changed in [
        submission_with(1, 9, 10_000, 9),
        submission_with(1, 8, 9_000, 9),
        submission_with(1, 8, 10_000, 10),
    ] {
        assert!(validate_file_export(&model, model.anchor(), &changed, 800).is_err());
    }
    assert_eq!(snapshot(&model), before);
}
