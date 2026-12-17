//! Sealed synthetic model/codec evidence, not physical durability or network execution.

use crate::*;
use wobbegong_carrier_api::{ExactCiphertext, Expiry, Lane, OpaqueReceiptId, OpaqueRouteHandle};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

#[path = "carrier_retry_tests.rs"]
mod retry;

#[path = "carrier_preflight_tests.rs"]
mod preflight;

#[path = "outbox_scan_tests.rs"]
mod outbox_scan;

fn operation(byte: u8) -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([byte; 32]).unwrap()
}

fn receipt(byte: u8, evidence: CarrierEvidence) -> CarrierReceipt {
    CarrierReceipt::new(
        operation(byte),
        OpaqueReceiptId::from_opaque_bytes([91; 32]).unwrap(),
        evidence,
    )
}

fn submission() -> SealedSubmission {
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            [81; 32],
            vec![82; 32],
        )
        .unwrap(),
    )
    .unwrap();
    SealedSubmission::new(
        operation(1),
        OpaqueRouteHandle::from_opaque_bytes([81; 32]).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(10_000).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap()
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

fn unchanged(model: &RepositoryContractModel, before: &[u8], anchor: StoreAnchor) {
    assert_eq!(model.anchor(), anchor);
    assert!(
        snapshot(model) == before,
        "refusal changed synthetic repository"
    );
}

fn restart(model: &RepositoryContractModel) -> RepositoryContractModel {
    let bytes = snapshot(model);
    let restored = decode_snapshot_v1(&bytes, model.profile()).unwrap();
    unchanged(&restored, &bytes, model.anchor());
    restored
}

fn refuse(model: &mut RepositoryContractModel, mutation: RepositoryMutation) {
    let before = snapshot(model);
    let anchor = model.anchor();
    assert_eq!(
        model.transact(transaction(model, vec![mutation])),
        Err(RepositoryError::InvalidCarrierJournal)
    );
    unchanged(model, &before, anchor);
}

fn attempt(sequence: u32) -> DeliveryAttempt {
    DeliveryAttempt::new(
        operation(1),
        sequence,
        AttemptNonce::from_opaque_bytes([u8::try_from(sequence).unwrap(); 12]).unwrap(),
        submission(),
    )
    .unwrap()
}

fn ready(state: AttemptState) -> RepositoryContractModel {
    let mut model = empty();
    let mut mutations = vec![
        RepositoryMutation::PutOutboxIntent(OutboxIntent::new(submission(), 1)),
        RepositoryMutation::PutDeliveryAttempt(attempt(1)),
    ];
    if state != AttemptState::IntentPersisted {
        mutations.push(RepositoryMutation::SetAttemptState {
            operation_id: operation(1),
            sequence: 1,
            state,
        });
    }
    apply(&mut model, mutations);
    restart(&model)
}

fn begin_mutation(sequence: u32, revision: u64, kind: CarrierCallKind) -> RepositoryMutation {
    RepositoryMutation::BeginCarrierCall(
        CarrierCallBegin::new(operation(1), sequence, revision, kind).unwrap(),
    )
}

fn begin(model: &mut RepositoryContractModel, kind: CarrierCallKind) -> CarrierCallClaim {
    let revision = model
        .carrier_call(operation(1), 1)
        .map_or(0, CarrierCallRecord::revision);
    let commit = apply(model, vec![begin_mutation(1, revision, kind)]);
    let record = model.carrier_call(operation(1), 1).unwrap();
    assert_eq!(record.revision(), revision + 1);
    assert_eq!(record.anchor(), commit.anchor());
    let claim = record.claim().unwrap();
    assert_eq!(claim.operation_id(), operation(1));
    assert_eq!(claim.sequence(), 1);
    assert_eq!(claim.revision(), revision + 1);
    assert_eq!(claim.anchor(), commit.anchor());
    assert_eq!(
        model.attempt_state(operation(1), 1),
        Some(AttemptState::Ambiguous)
    );
    assert_eq!(model.verified_device_ack_count(operation(1)), 0);
    claim
}

fn complete(
    model: &mut RepositoryContractModel,
    claim: CarrierCallClaim,
    outcome: CarrierCallOutcome,
) {
    let commit = apply(
        model,
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(claim, outcome).unwrap(),
        )],
    );
    let record = model.carrier_call(operation(1), 1).unwrap();
    assert_eq!(record.revision(), claim.revision() + 1);
    assert_eq!(record.anchor(), commit.anchor());
    assert!(record.claim().is_none());
    assert_eq!(model.verified_device_ack_count(operation(1)), 0);
}

fn reject_completion(
    model: &mut RepositoryContractModel,
    claim: CarrierCallClaim,
    outcome: CarrierCallOutcome,
) {
    let before = snapshot(model);
    let anchor = model.anchor();
    match CarrierCallCompletion::new(claim, outcome) {
        Ok(value) => refuse(model, RepositoryMutation::CompleteCarrierCall(value)),
        Err(error) => assert_eq!(error, RepositoryError::InvalidCarrierJournal),
    }
    unchanged(model, &before, anchor);
}

#[test]
fn submit_claim_and_completion_survive_snapshot_with_exact_bytes_and_no_ack_credit() {
    let mut model = ready(AttemptState::IntentPersisted);
    let outer = model.exact_attempt(operation(1), 1).unwrap().clone();
    let claim = begin(&mut model, CarrierCallKind::Submit);
    assert_eq!(
        model.carrier_call(operation(1), 1).unwrap().phase(),
        CarrierCallPhase::InFlight {
            kind: CarrierCallKind::Submit,
            cancellation_pending: false
        }
    );
    let mut restored = restart(&model);
    assert_eq!(
        restored.carrier_call(operation(1), 1).unwrap().claim(),
        Some(claim)
    );
    complete(
        &mut restored,
        claim,
        CarrierCallOutcome::Definitive(Reconciliation::Accepted(receipt(
            1,
            CarrierEvidence::Accepted,
        ))),
    );
    let restored = restart(&restored);
    assert_eq!(
        restored.carrier_call(operation(1), 1).unwrap().phase(),
        CarrierCallPhase::Resolved
    );
    assert_eq!(
        restored.attempt_state(operation(1), 1),
        Some(AttemptState::CarrierAccepted(receipt(
            1,
            CarrierEvidence::Accepted
        )))
    );
    assert!(
        restored.exact_attempt(operation(1), 1) == Some(&outer),
        "journal changed retained outer"
    );
    assert_eq!(restored.verified_device_ack_count(operation(1)), 0);
}

#[test]
fn cancellation_uncertainty_preserves_prior_receipt_and_never_becomes_resubmittable() {
    for state in [
        AttemptState::IntentPersisted,
        AttemptState::CarrierAccepted(receipt(1, CarrierEvidence::Accepted)),
        AttemptState::CarrierStored(receipt(1, CarrierEvidence::Stored)),
    ] {
        let mut model = ready(state);
        let claim = begin(&mut model, CarrierCallKind::Cancel);
        complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
        assert_eq!(
            model.carrier_call(operation(1), 1).unwrap().phase(),
            CarrierCallPhase::Uncertain {
                cancellation_pending: true
            }
        );
        let backing = if state == AttemptState::IntentPersisted {
            AttemptState::Ambiguous
        } else {
            state
        };
        assert_eq!(model.attempts[&(operation(1), 1)].state, backing);
        let mut model = restart(&model);
        for kind in [CarrierCallKind::Submit, CarrierCallKind::Cancel] {
            refuse(&mut model, begin_mutation(1, 2, kind));
        }
        let reconciliation = begin(&mut model, CarrierCallKind::Reconcile);
        assert_eq!(
            model.carrier_call(operation(1), 1).unwrap().phase(),
            CarrierCallPhase::InFlight {
                kind: CarrierCallKind::Reconcile,
                cancellation_pending: true
            }
        );
        complete(&mut model, reconciliation, CarrierCallOutcome::Ambiguous);
        assert_eq!(
            model.carrier_call(operation(1), 1).unwrap().phase(),
            CarrierCallPhase::Uncertain {
                cancellation_pending: true
            }
        );
        let resolution = begin(&mut model, CarrierCallKind::Reconcile);
        complete(
            &mut model,
            resolution,
            CarrierCallOutcome::Definitive(Reconciliation::Cancelled),
        );
        assert_eq!(
            restart(&model).attempt_state(operation(1), 1),
            Some(AttemptState::Cancelled)
        );
    }
}

#[test]
fn cancellation_only_accepts_matching_strong_terminal_outcomes() {
    for outcome in [
        Reconciliation::Unknown,
        Reconciliation::Pending,
        Reconciliation::Accepted(receipt(1, CarrierEvidence::Accepted)),
        Reconciliation::Stored(receipt(1, CarrierEvidence::Stored)),
        Reconciliation::Rejected,
        Reconciliation::Expired,
        Reconciliation::Irreversible(receipt(2, CarrierEvidence::Irreversible)),
        Reconciliation::Irreversible(receipt(1, CarrierEvidence::Stored)),
    ] {
        let mut model = ready(AttemptState::CarrierAccepted(receipt(
            1,
            CarrierEvidence::Accepted,
        )));
        let claim = begin(&mut model, CarrierCallKind::Cancel);
        reject_completion(&mut model, claim, CarrierCallOutcome::Definitive(outcome));
        complete(
            &mut model,
            claim,
            CarrierCallOutcome::Definitive(Reconciliation::Cancelled),
        );
    }
    for outcome in [
        Reconciliation::Cancelled,
        Reconciliation::CancellationTooLate,
        Reconciliation::Irreversible(receipt(1, CarrierEvidence::Irreversible)),
    ] {
        let mut model = ready(AttemptState::CarrierAccepted(receipt(
            1,
            CarrierEvidence::Accepted,
        )));
        let claim = begin(&mut model, CarrierCallKind::Cancel);
        complete(&mut model, claim, CarrierCallOutcome::Definitive(outcome));
        assert_eq!(
            model.attempt_state(operation(1), 1),
            Some(attempt_state_from_reconciliation(outcome))
        );
    }
}

#[test]
fn legacy_admission_and_inflight_claim_exclusion_are_exact() {
    for state in [AttemptState::IntentPersisted, AttemptState::Ambiguous] {
        let mut model = ready(state);
        let claim = begin(&mut model, CarrierCallKind::Reconcile);
        for kind in [
            CarrierCallKind::Submit,
            CarrierCallKind::Cancel,
            CarrierCallKind::Reconcile,
        ] {
            refuse(&mut model, begin_mutation(1, 2, kind));
        }
        complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
        assert_eq!(
            model.carrier_call(operation(1), 1).unwrap().phase(),
            CarrierCallPhase::Uncertain {
                cancellation_pending: false
            }
        );
    }
    for state in [
        AttemptState::Ambiguous,
        AttemptState::CarrierAccepted(receipt(1, CarrierEvidence::Accepted)),
        AttemptState::CarrierStored(receipt(1, CarrierEvidence::Stored)),
        AttemptState::Irreversible(receipt(1, CarrierEvidence::Irreversible)),
        AttemptState::Rejected,
        AttemptState::Expired,
        AttemptState::Cancelled,
        AttemptState::CancellationTooLate,
    ] {
        let mut model = ready(state);
        refuse(&mut model, begin_mutation(1, 0, CarrierCallKind::Submit));
    }
}

#[test]
fn missing_attempt_wrong_revision_and_foreign_completion_are_atomic() {
    let mut missing = empty();
    refuse(&mut missing, begin_mutation(1, 0, CarrierCallKind::Submit));
    let mut model = ready(AttemptState::IntentPersisted);
    refuse(&mut model, begin_mutation(2, 0, CarrierCallKind::Submit));
    refuse(&mut model, begin_mutation(1, 2, CarrierCallKind::Submit));
    let mut foreign = ready(AttemptState::IntentPersisted);
    foreign.writer_epoch = WriterEpoch::from_opaque_bytes([4; 16]).unwrap();
    let foreign_claim = begin(&mut foreign, CarrierCallKind::Submit);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    assert_eq!(claim.revision(), foreign_claim.revision());
    reject_completion(&mut model, foreign_claim, CarrierCallOutcome::Ambiguous);
    complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
}

#[test]
fn stale_claim_completion_cannot_replace_reconciliation_or_terminal_state() {
    let mut model = ready(AttemptState::IntentPersisted);
    let old = begin(&mut model, CarrierCallKind::Submit);
    complete(&mut model, old, CarrierCallOutcome::Ambiguous);
    let current = begin(&mut model, CarrierCallKind::Reconcile);
    reject_completion(
        &mut model,
        old,
        CarrierCallOutcome::Definitive(Reconciliation::Rejected),
    );
    complete(
        &mut model,
        current,
        CarrierCallOutcome::Definitive(Reconciliation::Accepted(receipt(
            1,
            CarrierEvidence::Accepted,
        ))),
    );
    reject_completion(&mut model, current, CarrierCallOutcome::Ambiguous);
    assert_eq!(model.carrier_call(operation(1), 1).unwrap().revision(), 4);
    assert_eq!(
        model.attempt_state(operation(1), 1),
        Some(AttemptState::CarrierAccepted(receipt(
            1,
            CarrierEvidence::Accepted
        )))
    );
}

#[test]
fn global_cas_and_dropped_preparations_do_not_change_journal_state() {
    let mut model = ready(AttemptState::IntentPersisted);
    let before = snapshot(&model);
    let anchor = model.anchor();
    let pending = transaction(&model, vec![begin_mutation(1, 0, CarrierCallKind::Submit)]);
    let stale = pending.clone();
    drop(pending);
    unchanged(&model, &before, anchor);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    let before = snapshot(&model);
    let anchor = model.anchor();
    assert_eq!(model.transact(stale), Err(RepositoryError::StaleGeneration));
    unchanged(&model, &before, anchor);
    complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
}

#[test]
fn unresolved_other_attempt_blocks_claim_and_legacy_state_mutation_cannot_bypass_journal() {
    let mut model = ready(AttemptState::IntentPersisted);
    apply(
        &mut model,
        vec![RepositoryMutation::PutDeliveryAttempt(attempt(2))],
    );
    let claim = begin(&mut model, CarrierCallKind::Submit);
    for kind in [
        CarrierCallKind::Submit,
        CarrierCallKind::Cancel,
        CarrierCallKind::Reconcile,
    ] {
        refuse(&mut model, begin_mutation(2, 0, kind));
    }
    for state in [
        AttemptState::IntentPersisted,
        AttemptState::Ambiguous,
        AttemptState::CarrierAccepted(receipt(1, CarrierEvidence::Accepted)),
        AttemptState::Cancelled,
    ] {
        refuse(
            &mut model,
            RepositoryMutation::SetAttemptState {
                operation_id: operation(1),
                sequence: 1,
                state,
            },
        );
    }
    complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
    refuse(&mut model, begin_mutation(2, 0, CarrierCallKind::Submit));
    let resolution = begin(&mut model, CarrierCallKind::Reconcile);
    complete(
        &mut model,
        resolution,
        CarrierCallOutcome::Definitive(Reconciliation::Rejected),
    );
    apply(
        &mut model,
        vec![begin_mutation(2, 0, CarrierCallKind::Submit)],
    );
    assert!(
        model
            .carrier_call(operation(1), 2)
            .unwrap()
            .claim()
            .is_some()
    );
}

#[test]
fn mixed_or_duplicate_carrier_mutations_roll_back_every_effect() {
    let mut model = ready(AttemptState::IntentPersisted);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    let completion = RepositoryMutation::CompleteCarrierCall(
        CarrierCallCompletion::new(claim, CarrierCallOutcome::Ambiguous).unwrap(),
    );
    for mutations in [
        vec![
            completion.clone(),
            begin_mutation(1, 2, CarrierCallKind::Reconcile),
        ],
        vec![completion.clone(), completion],
        vec![
            RepositoryMutation::ClaimReplay(
                OpaqueStateHandle::from_opaque_bytes([71; 32]).unwrap(),
            ),
            begin_mutation(1, 2, CarrierCallKind::Submit),
        ],
    ] {
        let before = snapshot(&model);
        let anchor = model.anchor();
        assert_eq!(
            model.transact(transaction(&model, mutations)),
            Err(RepositoryError::InvalidCarrierJournal)
        );
        unchanged(&model, &before, anchor);
    }
    complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
}

#[test]
fn invalid_receipts_and_nondefinitive_results_never_consume_the_valid_claim() {
    for result in [
        Reconciliation::Unknown,
        Reconciliation::Pending,
        Reconciliation::Accepted(receipt(2, CarrierEvidence::Accepted)),
        Reconciliation::Stored(receipt(1, CarrierEvidence::Accepted)),
        Reconciliation::Irreversible(receipt(1, CarrierEvidence::Stored)),
    ] {
        let mut model = ready(AttemptState::IntentPersisted);
        let claim = begin(&mut model, CarrierCallKind::Submit);
        reject_completion(&mut model, claim, CarrierCallOutcome::Definitive(result));
        complete(
            &mut model,
            claim,
            CarrierCallOutcome::Definitive(Reconciliation::Accepted(receipt(
                1,
                CarrierEvidence::Accepted,
            ))),
        );
    }
}

#[test]
fn constructors_bound_sequences_and_debug_redacts_claim_anchors() {
    for sequence in [0, 33, u32::MAX] {
        assert_eq!(
            CarrierCallBegin::new(operation(1), sequence, 0, CarrierCallKind::Submit).err(),
            Some(RepositoryError::InvalidCarrierJournal)
        );
    }
    for revision in [1, 3, u64::MAX - 1, u64::MAX] {
        assert_eq!(
            CarrierCallBegin::new(operation(1), 1, revision, CarrierCallKind::Submit).err(),
            Some(RepositoryError::InvalidCarrierJournal)
        );
    }
    let mut model = ready(AttemptState::IntentPersisted);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    let completion = CarrierCallCompletion::new(claim, CarrierCallOutcome::Ambiguous).unwrap();
    for rendered in [
        format!("{claim:?}"),
        format!("{completion:?}"),
        format!("{:?}", model.carrier_call(operation(1), 1).unwrap()),
    ] {
        assert!(rendered.len() < 320);
        assert!(rendered.to_ascii_lowercase().contains("redacted"));
        assert!(!rendered.contains("81, 81") && !rendered.contains("82, 82"));
        assert!(!rendered.contains("2, 2, 2, 2"));
    }
}

fn length_bytes(output: &mut Vec<u8>, bytes: &[u8]) {
    output.extend(u32::try_from(bytes.len()).unwrap().to_be_bytes());
    output.extend(bytes);
}

fn anchor_bytes(output: &mut Vec<u8>, anchor: StoreAnchor) {
    output.extend(anchor.generation().get().to_be_bytes());
    output.extend(anchor.writer_epoch().as_bytes());
    output.extend(anchor.tip().as_bytes());
}

fn kind_byte(kind: CarrierCallKind) -> u8 {
    match kind {
        CarrierCallKind::Submit => 0,
        CarrierCallKind::Cancel => 1,
        CarrierCallKind::Reconcile => 2,
    }
}

fn begin_bytes(sequence: u32, revision: u64, kind: CarrierCallKind) -> Vec<u8> {
    let mut bytes = operation(1).as_bytes().to_vec();
    bytes.extend(sequence.to_be_bytes());
    bytes.extend(revision.to_be_bytes());
    bytes.push(kind_byte(kind));
    assert_eq!(bytes.len(), 45);
    bytes
}

fn claim_bytes(claim: CarrierCallClaim) -> Vec<u8> {
    let mut bytes = claim.operation_id().as_bytes().to_vec();
    bytes.extend(claim.sequence().to_be_bytes());
    bytes.extend(claim.revision().to_be_bytes());
    anchor_bytes(&mut bytes, claim.anchor());
    assert_eq!(bytes.len(), 100);
    bytes
}

fn attempt_state_bytes(state: AttemptState) -> Vec<u8> {
    let (tag, receipt) = match state {
        AttemptState::IntentPersisted => (0, None),
        AttemptState::Ambiguous => (1, None),
        AttemptState::CarrierAccepted(value) => (2, Some(value)),
        AttemptState::CarrierStored(value) => (3, Some(value)),
        AttemptState::Irreversible(value) => (4, Some(value)),
        AttemptState::Rejected => (5, None),
        AttemptState::Expired => (6, None),
        AttemptState::Cancelled => (7, None),
        AttemptState::CancellationTooLate => (8, None),
    };
    let mut bytes = vec![tag];
    if let Some(value) = receipt {
        bytes.extend(value.operation_id().as_bytes());
        bytes.extend(value.receipt_id().as_bytes());
        bytes.push(match value.evidence() {
            CarrierEvidence::Accepted => 0,
            CarrierEvidence::Stored => 1,
            CarrierEvidence::Irreversible => 2,
        });
    }
    bytes
}

fn completion_bytes(claim: CarrierCallClaim, outcome: CarrierCallOutcome) -> Vec<u8> {
    let mut bytes = claim_bytes(claim);
    match outcome {
        CarrierCallOutcome::Ambiguous => bytes.push(0),
        CarrierCallOutcome::Definitive(result) => {
            bytes.push(1);
            bytes.extend(attempt_state_bytes(attempt_state_from_reconciliation(
                result,
            )));
        }
    }
    bytes
}

// Independently rebuild the enclosing fixed v1 frame and tip; bad payload tests
// must not pass merely because the old encoded hash was left unchanged.
fn frame(model: &RepositoryContractModel, tag: u8, payload: &[u8]) -> Vec<u8> {
    let mut body = 1_u32.to_be_bytes().to_vec();
    body.push(tag);
    length_bytes(&mut body, payload);
    let mut prefix = model.profile().schema_version().to_be_bytes().to_vec();
    prefix.extend(model.profile().wire_profile().to_be_bytes());
    anchor_bytes(&mut prefix, model.anchor());
    assert_eq!(prefix.len(), 60);
    let mut hash = Sha256::new();
    hash.update(b"wobbegong/repository-transaction-tip/v1\0");
    hash.update(&prefix);
    hash.update(u64::try_from(body.len()).unwrap().to_be_bytes());
    hash.update(&body);
    let mut bytes = b"WBGRTX01".to_vec();
    bytes.extend(prefix);
    bytes.extend(hash.finalize());
    bytes.extend(body);
    bytes
}

fn submission_bytes(value: &SealedSubmission) -> Vec<u8> {
    let mut bytes = value.durable_operation_id().as_bytes().to_vec();
    bytes.extend(value.opaque_route_handle().as_bytes());
    bytes.push(0);
    bytes.extend(value.expiry().unix_ms_bucket().to_be_bytes());
    length_bytes(&mut bytes, value.ciphertext().as_bytes());
    bytes
}

// These fixtures contain only outboxes/attempts; independently project their
// original body, including backing state rather than the effective masked view.
fn legacy_snapshot(model: &RepositoryContractModel) -> Vec<u8> {
    assert!(
        model.content.is_empty() && model.ratchets.is_empty() && model.replay_claims.is_empty()
    );
    assert!(
        model.event_commits.is_empty()
            && model.prekey_claims.is_empty()
            && model.state_aead_nonces.is_empty()
    );
    let mut bytes = b"WBGRSP01".to_vec();
    bytes.extend(model.profile().schema_version().to_be_bytes());
    bytes.extend(model.profile().wire_profile().to_be_bytes());
    anchor_bytes(&mut bytes, model.anchor());
    bytes.extend([0; 6 * 4]);
    bytes.extend(u32::try_from(model.outbox.len()).unwrap().to_be_bytes());
    for (id, value) in &model.outbox {
        bytes.extend(id.as_bytes());
        bytes.extend(submission_bytes(value.submission()));
        bytes.extend(value.expected_device_acknowledgements().to_be_bytes());
    }
    bytes.extend(u32::try_from(model.attempts.len()).unwrap().to_be_bytes());
    for ((id, sequence), record) in &model.attempts {
        bytes.extend(id.as_bytes());
        bytes.extend(sequence.to_be_bytes());
        bytes.extend(record.attempt.nonce.as_bytes());
        bytes.extend(submission_bytes(record.attempt.exact_outer()));
        bytes.extend(attempt_state_bytes(record.state));
    }
    bytes.extend([0; 6 * 4]);
    bytes
}

fn record_bytes(model: &RepositoryContractModel, sequence: u32) -> Vec<u8> {
    let record = model.carrier_call(operation(1), sequence).unwrap();
    let mut bytes = operation(1).as_bytes().to_vec();
    bytes.extend(sequence.to_be_bytes());
    bytes.extend(record.revision().to_be_bytes());
    anchor_bytes(&mut bytes, record.anchor());
    assert_eq!(bytes.len(), 100);
    match record.phase() {
        CarrierCallPhase::InFlight {
            kind,
            cancellation_pending,
        } => {
            bytes.extend([0, kind_byte(kind), u8::from(cancellation_pending)]);
        }
        CarrierCallPhase::Uncertain {
            cancellation_pending,
        } => bytes.extend([1, u8::from(cancellation_pending)]),
        CarrierCallPhase::Resolved => bytes.push(2),
    }
    bytes
}

fn tail(base: &[u8], records: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = base.to_vec();
    bytes.push(7);
    bytes.extend(u32::try_from(records.len()).unwrap().to_be_bytes());
    for record in records {
        bytes.extend(record);
    }
    bytes
}

fn assert_snapshot_refused(bytes: &[u8], profile: RepositoryProfile) {
    assert_eq!(
        decode_snapshot_v1(bytes, profile).err(),
        Some(RepositoryError::InvalidSnapshotEncoding)
    );
}

fn assert_frame(
    model: &RepositoryContractModel,
    tag: u8,
    payload: &[u8],
    mutation: RepositoryMutation,
) {
    let expected = frame(model, tag, payload);
    let encoded =
        encode_transaction_v1(model.profile(), &transaction(model, vec![mutation])).unwrap();
    assert!(
        encoded.as_bytes() == expected,
        "journal transaction differs from independent projection"
    );
    let decoded = decode_transaction_v1(&expected, model.profile()).unwrap();
    assert!(
        encode_transaction_v1(model.profile(), &decoded)
            .unwrap()
            .as_bytes()
            == expected,
        "decoded transaction changed canonical bytes"
    );
}

#[test]
fn tags_34_and_35_have_exact_independent_projections() {
    for kind in [
        CarrierCallKind::Submit,
        CarrierCallKind::Cancel,
        CarrierCallKind::Reconcile,
    ] {
        let model = ready(AttemptState::IntentPersisted);
        assert_frame(
            &model,
            34,
            &begin_bytes(1, 0, kind),
            begin_mutation(1, 0, kind),
        );
    }
    for outcome in [
        CarrierCallOutcome::Ambiguous,
        CarrierCallOutcome::Definitive(Reconciliation::Accepted(receipt(
            1,
            CarrierEvidence::Accepted,
        ))),
        CarrierCallOutcome::Definitive(Reconciliation::Stored(receipt(1, CarrierEvidence::Stored))),
        CarrierCallOutcome::Definitive(Reconciliation::Irreversible(receipt(
            1,
            CarrierEvidence::Irreversible,
        ))),
        CarrierCallOutcome::Definitive(Reconciliation::Rejected),
        CarrierCallOutcome::Definitive(Reconciliation::Expired),
        CarrierCallOutcome::Definitive(Reconciliation::Cancelled),
        CarrierCallOutcome::Definitive(Reconciliation::CancellationTooLate),
    ] {
        let mut model = ready(AttemptState::IntentPersisted);
        let claim = begin(&mut model, CarrierCallKind::Submit);
        let completion = CarrierCallCompletion::new(claim, outcome).unwrap();
        assert_frame(
            &model,
            35,
            &completion_bytes(claim, outcome),
            RepositoryMutation::CompleteCarrierCall(completion),
        );
    }
}

#[test]
fn all_legacy_attempt_bytes_and_snapshot_endings_remain_unchanged() {
    let model = empty();
    assert!(
        snapshot(&model) == legacy_snapshot(&model),
        "empty legacy bytes changed"
    );
    for state in [
        AttemptState::IntentPersisted,
        AttemptState::Ambiguous,
        AttemptState::CarrierAccepted(receipt(1, CarrierEvidence::Accepted)),
        AttemptState::CarrierStored(receipt(1, CarrierEvidence::Stored)),
        AttemptState::Irreversible(receipt(1, CarrierEvidence::Irreversible)),
        AttemptState::Rejected,
        AttemptState::Expired,
        AttemptState::Cancelled,
        AttemptState::CancellationTooLate,
    ] {
        let model = ready(state);
        let expected = legacy_snapshot(&model);
        assert!(
            snapshot(&model) == expected,
            "legacy attempt snapshot changed"
        );
        let restored = decode_snapshot_v1(&expected, model.profile()).unwrap();
        assert!(restored.carrier_call(operation(1), 1).is_none());
        assert_eq!(restored.attempt_state(operation(1), 1), Some(state));
        let mut payload = operation(1).as_bytes().to_vec();
        payload.extend(1_u32.to_be_bytes());
        payload.extend(attempt_state_bytes(state));
        assert_frame(
            &model,
            8,
            &payload,
            RepositoryMutation::SetAttemptState {
                operation_id: operation(1),
                sequence: 1,
                state,
            },
        );
    }
}

#[test]
fn snapshot_tail_seven_exactly_represents_all_three_phases() {
    for kind in [
        CarrierCallKind::Submit,
        CarrierCallKind::Cancel,
        CarrierCallKind::Reconcile,
    ] {
        let mut model = ready(AttemptState::IntentPersisted);
        let claim = begin(&mut model, kind);
        for phase in 0..3 {
            let base = legacy_snapshot(&model);
            let entry = record_bytes(&model, 1);
            assert_eq!(entry.len(), [103, 102, 101][phase]);
            let expected = tail(&base, &[entry]);
            assert!(
                snapshot(&model) == expected,
                "tail seven differs from fixed projection"
            );
            let restored = decode_snapshot_v1(&expected, model.profile()).unwrap();
            assert_eq!(
                restored.carrier_call(operation(1), 1).unwrap().phase(),
                model.carrier_call(operation(1), 1).unwrap().phase()
            );
            if phase == 0 {
                complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
            }
            if phase == 1 {
                let current = begin(&mut model, CarrierCallKind::Reconcile);
                complete(
                    &mut model,
                    current,
                    CarrierCallOutcome::Definitive(Reconciliation::Cancelled),
                );
            }
        }
    }
}

#[test]
fn journal_transaction_payloads_reject_truncation_trailing_and_invalid_fixed_fields() {
    let mut model = ready(AttemptState::IntentPersisted);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    for (tag, payload) in [
        (34, begin_bytes(1, 0, CarrierCallKind::Submit)),
        (35, completion_bytes(claim, CarrierCallOutcome::Ambiguous)),
        (
            35,
            completion_bytes(
                claim,
                CarrierCallOutcome::Definitive(Reconciliation::Accepted(receipt(
                    1,
                    CarrierEvidence::Accepted,
                ))),
            ),
        ),
    ] {
        for end in 0..payload.len() {
            assert_eq!(
                decode_transaction_v1(&frame(&model, tag, &payload[..end]), model.profile()).err(),
                Some(RepositoryError::InvalidTransactionEncoding)
            );
        }
        let mut extra = payload.clone();
        extra.push(0);
        assert_eq!(
            decode_transaction_v1(&frame(&model, tag, &extra), model.profile()).err(),
            Some(RepositoryError::InvalidTransactionEncoding)
        );
        let canonical = frame(&model, tag, &payload);
        assert!(decode_transaction_v1(&canonical, model.profile()).is_ok());
    }
    for sequence in [0_u32, 33, u32::MAX] {
        assert_eq!(
            decode_transaction_v1(
                &frame(
                    &model,
                    34,
                    &begin_bytes(sequence, 0, CarrierCallKind::Submit)
                ),
                model.profile()
            )
            .err(),
            Some(RepositoryError::InvalidTransactionEncoding)
        );
    }
    let mut bad_begin = begin_bytes(1, 0, CarrierCallKind::Submit);
    bad_begin[44] = 3;
    assert_eq!(
        decode_transaction_v1(&frame(&model, 34, &bad_begin), model.profile()).err(),
        Some(RepositoryError::InvalidTransactionEncoding)
    );
    let original = completion_bytes(claim, CarrierCallOutcome::Ambiguous);
    for range in [0..32, 32..36, 36..44, 44..52, 52..68, 68..100] {
        let mut malformed = original.clone();
        malformed[range].fill(0);
        assert_eq!(
            decode_transaction_v1(&frame(&model, 35, &malformed), model.profile()).err(),
            Some(RepositoryError::InvalidTransactionEncoding)
        );
    }
    for suffix in [vec![2], vec![1, 0], vec![1, 1], vec![1, 9]] {
        let mut malformed = claim_bytes(claim);
        malformed.extend(suffix);
        assert_eq!(
            decode_transaction_v1(&frame(&model, 35, &malformed), model.profile()).err(),
            Some(RepositoryError::InvalidTransactionEncoding)
        );
    }
}

#[test]
fn snapshot_refuses_empty_overbound_truncated_duplicate_and_reordered_journal_tails() {
    let mut model = ready(AttemptState::IntentPersisted);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    let base = legacy_snapshot(&model);
    let entry = record_bytes(&model, 1);
    assert_snapshot_refused(&tail(&base, &[]), model.profile());
    for end in 0..entry.len() {
        assert_snapshot_refused(&tail(&base, &[entry[..end].to_vec()]), model.profile());
    }
    assert_snapshot_refused(&tail(&base, &[entry.clone(), entry]), model.profile());
    for count in [131_073_u32, u32::MAX] {
        let mut malformed = base.clone();
        malformed.push(7);
        malformed.extend(count.to_be_bytes());
        assert_snapshot_refused(&malformed, model.profile());
    }
    let mut repeated = snapshot(&model);
    repeated.extend([7, 0, 0, 0, 0]);
    assert_snapshot_refused(&repeated, model.profile());
    let mut unknown = snapshot(&model);
    unknown.push(255);
    assert_snapshot_refused(&unknown, model.profile());
    complete(
        &mut model,
        claim,
        CarrierCallOutcome::Definitive(Reconciliation::Rejected),
    );
    apply(
        &mut model,
        vec![RepositoryMutation::PutDeliveryAttempt(attempt(2))],
    );
    apply(
        &mut model,
        vec![begin_mutation(2, 0, CarrierCallKind::Submit)],
    );
    let base = legacy_snapshot(&model);
    let one = record_bytes(&model, 1);
    let two = record_bytes(&model, 2);
    let ordered = tail(&base, &[one.clone(), two.clone()]);
    assert!(snapshot(&model) == ordered, "sorted journal bytes changed");
    assert!(decode_snapshot_v1(&ordered, model.profile()).is_ok());
    assert_snapshot_refused(&tail(&base, &[two, one]), model.profile());
}

#[test]
fn snapshot_checks_phase_parity_scope_anchor_and_attempt_binding() {
    let mut model = ready(AttemptState::IntentPersisted);
    let _claim = begin(&mut model, CarrierCallKind::Submit);
    let base = legacy_snapshot(&model);
    let original = record_bytes(&model, 1);
    let mut cases = Vec::new();
    for range in [0..32, 32..36, 36..44, 44..52, 52..68, 68..100] {
        let mut entry = original.clone();
        entry[range].fill(0);
        cases.push(entry);
    }
    for (offset, value) in [(100, 3), (101, 3), (102, 2), (102, 1)] {
        let mut entry = original.clone();
        entry[offset] = value;
        cases.push(entry);
    }
    for sequence in [2_u32, 33] {
        let mut entry = original.clone();
        entry[32..36].copy_from_slice(&sequence.to_be_bytes());
        cases.push(entry);
    }
    for revision in [2_u64, u64::MAX] {
        let mut entry = original.clone();
        entry[36..44].copy_from_slice(&revision.to_be_bytes());
        cases.push(entry);
    }
    let mut future = original.clone();
    future[44..52].copy_from_slice(&(model.generation().get() + 1).to_be_bytes());
    cases.push(future);
    let mut writer = original.clone();
    writer[52..68].fill(5);
    cases.push(writer);
    let mut unknown_operation = original.clone();
    unknown_operation[..32].fill(2);
    cases.push(unknown_operation);
    let mut resolved_ambiguous = original[..100].to_vec();
    resolved_ambiguous.push(2);
    cases.push(resolved_ambiguous);
    let mut even_phase_odd_revision = original[..100].to_vec();
    even_phase_odd_revision.extend([1, 0]);
    cases.push(even_phase_odd_revision);
    for entry in cases {
        assert_snapshot_refused(&tail(&base, &[entry]), model.profile());
    }
    assert!(decode_snapshot_v1(&tail(&base, &[original]), model.profile()).is_ok());
}

#[test]
fn completion_tokens_from_same_writer_fork_or_other_attempt_are_not_local_claims() {
    let mut model = ready(AttemptState::IntentPersisted);
    let mut fork = ready(AttemptState::IntentPersisted);
    fork.store_tip = AuthenticatedStoreTip::from_opaque_bytes([9; 32]).unwrap();
    let foreign = begin(&mut fork, CarrierCallKind::Submit);
    let local = begin(&mut model, CarrierCallKind::Submit);
    assert_eq!(
        local.anchor().writer_epoch(),
        foreign.anchor().writer_epoch()
    );
    assert_eq!(local.anchor().generation(), foreign.anchor().generation());
    assert_eq!(local.revision(), foreign.revision());
    assert_ne!(local.anchor().tip(), foreign.anchor().tip());
    reject_completion(&mut model, foreign, CarrierCallOutcome::Ambiguous);
    let mut another = ready(AttemptState::IntentPersisted);
    apply(
        &mut another,
        vec![RepositoryMutation::PutDeliveryAttempt(attempt(2))],
    );
    apply(
        &mut another,
        vec![begin_mutation(2, 0, CarrierCallKind::Submit)],
    );
    let cross_attempt = another
        .carrier_call(operation(1), 2)
        .unwrap()
        .claim()
        .unwrap();
    reject_completion(&mut model, cross_attempt, CarrierCallOutcome::Ambiguous);
    complete(&mut model, local, CarrierCallOutcome::Ambiguous);
}

#[test]
fn journal_latest_anchor_cannot_disagree_with_current_snapshot_tip() {
    let mut model = ready(AttemptState::IntentPersisted);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    assert_eq!(claim.anchor(), model.anchor());
    let base = legacy_snapshot(&model);
    let mut entry = record_bytes(&model, 1);
    entry[68..100].fill(93);
    assert_snapshot_refused(&tail(&base, &[entry]), model.profile());
    let current = model.anchor();
    model
        .carrier_calls
        .get_mut(&(operation(1), 1))
        .unwrap()
        .anchor = StoreAnchor::new(
        current.generation(),
        current.writer_epoch(),
        AuthenticatedStoreTip::from_opaque_bytes([93; 32]).unwrap(),
    );
    assert_eq!(
        encode_snapshot_v1(&model).err(),
        Some(RepositoryError::InvalidSnapshotEncoding)
    );
}

#[test]
fn journal_enrolled_operation_blocks_legacy_results_on_other_attempts() {
    let mut model = ready(AttemptState::CarrierAccepted(receipt(
        1,
        CarrierEvidence::Accepted,
    )));
    let claim = begin(&mut model, CarrierCallKind::Cancel);
    apply(
        &mut model,
        vec![RepositoryMutation::PutDeliveryAttempt(attempt(2))],
    );
    for resolved in [false, true] {
        if resolved {
            complete(
                &mut model,
                claim,
                CarrierCallOutcome::Definitive(Reconciliation::Cancelled),
            );
        }
        refuse(
            &mut model,
            RepositoryMutation::SetAttemptState {
                operation_id: operation(1),
                sequence: 2,
                state: AttemptState::CarrierAccepted(receipt(1, CarrierEvidence::Accepted)),
            },
        );
        assert_eq!(
            model.attempt_state(operation(1), 2),
            Some(AttemptState::IntentPersisted)
        );
    }
}

#[test]
fn singleton_journal_updates_cannot_share_a_snapshot_commit_generation() {
    let mut model = ready(AttemptState::IntentPersisted);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    complete(
        &mut model,
        claim,
        CarrierCallOutcome::Definitive(Reconciliation::Rejected),
    );
    apply(
        &mut model,
        vec![RepositoryMutation::PutDeliveryAttempt(attempt(2))],
    );
    apply(
        &mut model,
        vec![begin_mutation(2, 0, CarrierCallKind::Submit)],
    );
    let valid = snapshot(&model);
    let later_anchor = model.carrier_call(operation(1), 2).unwrap().anchor();
    let base = legacy_snapshot(&model);
    let mut first = record_bytes(&model, 1);
    let mut encoded_anchor = Vec::new();
    anchor_bytes(&mut encoded_anchor, later_anchor);
    first[44..100].copy_from_slice(&encoded_anchor);
    let second = record_bytes(&model, 2);
    assert_snapshot_refused(&tail(&base, &[first, second]), model.profile());
    assert!(decode_snapshot_v1(&valid, model.profile()).is_ok());
}
