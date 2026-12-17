//! Synthetic persistence/fencing tests, not endpoint route or ciphertext authentication.
use super::*;
fn ready() -> RepositoryContractModel {
    let mut model = empty();
    apply(&mut model, changes());
    model
}
fn fresh(sequence: u32) -> DeliveryAttempt {
    let byte = u8::try_from(sequence + 100).unwrap();
    let route = [byte; 32];
    let wire = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            10_000,
            route,
            vec![byte; 32],
        )
        .unwrap(),
    )
    .unwrap();
    let submission = SealedSubmission::new(
        operation(20),
        OpaqueRouteHandle::from_opaque_bytes(route).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(10_000).unwrap(),
        ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
    )
    .unwrap();
    DeliveryAttempt::new(
        operation(20),
        sequence,
        AttemptNonce::from_opaque_bytes([byte; 12]).unwrap(),
        submission,
    )
    .unwrap()
}
fn binding(sequence: u32) -> RouteFailoverBindingV1 {
    RouteFailoverBindingV1::new(
        handle(20),
        operation(20),
        sequence,
        nonce(u8::try_from(sequence + 80).unwrap()),
        sealed(90),
    )
    .unwrap()
}
fn failover(sequence: u32) -> Vec<RepositoryMutation> {
    vec![
        RepositoryMutation::ClaimStateAeadNonce(binding(sequence).nonce()),
        RepositoryMutation::PutDeliveryAttempt(fresh(sequence)),
        RepositoryMutation::RecordRouteFailoverV1(binding(sequence)),
    ]
}
fn begin(
    model: &mut RepositoryContractModel,
    sequence: u32,
    kind: CarrierCallKind,
) -> CarrierCallClaim {
    let revision = model
        .carrier_call(operation(20), sequence)
        .map_or(0, CarrierCallRecord::revision);
    apply(
        model,
        vec![RepositoryMutation::BeginCarrierCall(
            CarrierCallBegin::new(operation(20), sequence, revision, kind).unwrap(),
        )],
    );
    model
        .carrier_call(operation(20), sequence)
        .unwrap()
        .claim()
        .unwrap()
}
fn complete(
    model: &mut RepositoryContractModel,
    claim: CarrierCallClaim,
    outcome: CarrierCallOutcome,
) {
    apply(
        model,
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(claim, outcome).unwrap(),
        )],
    );
}
#[test]
fn failover_is_atomic_immutable_sequential_and_restart_safe() {
    let mut model = ready();
    let original = model.exact_attempt(operation(20), 1).unwrap().clone();
    for sequence in 2..=MAX_ATTEMPTS_PER_OPERATION {
        let tx = transaction(&model, failover(sequence));
        let encoded = encode_transaction_v1(model.profile(), &tx).unwrap();
        let decoded = decode_transaction_v1(encoded.as_bytes(), model.profile()).unwrap();
        model.transact(decoded).unwrap();
        model = restart(&model);
        assert_eq!(
            model.route_failover_v1(operation(20), sequence),
            Some(&binding(sequence))
        );
        assert_eq!(model.exact_attempt(operation(20), 1), Some(&original));
    }
    assert!(
        RouteFailoverBindingV1::new(handle(20), operation(20), 33, nonce(120), sealed(90)).is_err()
    );
    refuse(&mut model, failover(2));
    assert!(format!("{:?}", binding(2)).contains("[REDACTED]"));
}
#[test]
fn failover_refuses_missing_capsule_late_binding_wrong_event_and_uncoupled_effects() {
    let mut legacy = empty();
    apply(&mut legacy, event_changes(20, true, 1));
    refuse(&mut legacy, failover(2));
    for mode in 0..7 {
        let mut model = ready();
        let mut changes = failover(2);
        match mode {
            0 => {
                changes.remove(0);
            }
            1 => {
                let mut b = binding(2);
                b.event = handle(99);
                changes[2] = RepositoryMutation::RecordRouteFailoverV1(b);
            }
            2 => {
                changes.push(RepositoryMutation::ClaimReplay(handle(99)));
            }
            3 => {
                changes[1] = RepositoryMutation::PutDeliveryAttempt(
                    DeliveryAttempt::new(
                        operation(20),
                        2,
                        AttemptNonce::from_opaque_bytes([102; 12]).unwrap(),
                        model.exact_attempt(operation(20), 1).unwrap().clone(),
                    )
                    .unwrap(),
                );
            }
            4 => {
                apply(
                    &mut model,
                    vec![RepositoryMutation::PutDeliveryAttempt(fresh(2))],
                );
            }
            5 => {
                changes = failover(3);
            }
            _ => {
                changes[0] = RepositoryMutation::ClaimStateAeadNonce(nonce(70));
                let mut b = binding(2);
                b.nonce = nonce(70);
                changes[2] = RepositoryMutation::RecordRouteFailoverV1(b);
            }
        }
        refuse(&mut model, changes);
    }
}
#[test]
fn failover_refuses_unresolved_calls_and_terminal_cancellation_without_losing_binding() {
    let mut model = ready();
    let claim = begin(&mut model, 1, CarrierCallKind::Submit);
    refuse(&mut model, failover(2));
    complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
    model = restart(&model);
    refuse(&mut model, failover(2));
    let claim = begin(&mut model, 1, CarrierCallKind::Reconcile);
    complete(
        &mut model,
        claim,
        CarrierCallOutcome::Definitive(Reconciliation::Rejected),
    );
    apply(&mut model, failover(2));
    model = restart(&model);
    let claim = begin(&mut model, 2, CarrierCallKind::Submit);
    // A previously committed binding survives subsequent in-flight/uncertain state.
    model = restart(&model);
    refuse(&mut model, failover(3));
    complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
    refuse(&mut model, failover(3));
    for state in [
        AttemptState::Ambiguous,
        AttemptState::Rejected,
        AttemptState::Expired,
        AttemptState::Cancelled,
        AttemptState::CancellationTooLate,
    ] {
        let mut legacy = ready();
        apply(
            &mut legacy,
            vec![RepositoryMutation::SetAttemptState {
                operation_id: operation(20),
                sequence: 1,
                state,
            }],
        );
        refuse(&mut legacy, failover(2));
    }
}
#[test]
fn failover_binding_decode_bounds_and_nonce_integrity() {
    assert!(
        RouteFailoverBindingV1::new(handle(20), operation(20), 1, nonce(82), sealed(90)).is_err()
    );
    assert!(
        RouteFailoverBindingV1::new(
            handle(20),
            operation(20),
            2,
            nonce(82),
            SealedState::from_sealed_bytes(&vec![90; MAX_ROUTE_FAILOVER_BINDING_BYTES_V1 + 1])
                .unwrap()
        )
        .is_err()
    );
    let mut model = ready();
    let tx = transaction(&model, failover(2));
    let encoded = encode_transaction_v1(model.profile(), &tx).unwrap();
    assert!(
        decode_transaction_v1_with_backing_limit(encoded.as_bytes(), model.profile(), 1).is_err()
    );
    model.transact(tx).unwrap();
    let bytes = snapshot(&model);
    assert!(decode_snapshot_v1_with_backing_limit(&bytes, model.profile(), 1).is_err());
    assert!(decode_snapshot_v1(&bytes[..bytes.len() - 1], model.profile()).is_err());
    let mut bad = model.clone();
    bad.route_failovers
        .get_mut(&(operation(20), 2))
        .unwrap()
        .nonce = nonce(70);
    assert!(encode_snapshot_v1(&bad).is_err());
    let mut bad = model.clone();
    bad.route_failovers
        .get_mut(&(operation(20), 2))
        .unwrap()
        .event = handle(99);
    assert!(encode_snapshot_v1(&bad).is_err());
    let mut sparse = Vec::with_capacity(MAX_SEALED_STATE_BYTES);
    sparse.extend_from_slice(&[90; 32]);
    let mut large = failover(2);
    if let RepositoryMutation::RecordRouteFailoverV1(b) = &mut large[2] {
        b.sealed = SealedState::from_owned_sealed_bytes(sparse).unwrap();
    }
    let huge = transaction(&ready(), large);
    assert!(huge.backing_bound_v1().unwrap() >= MAX_SEALED_STATE_BYTES);
    assert!(
        ready()
            .stage_transaction_with_backing_limits(huge, usize::MAX, 1)
            .is_err()
    );
}
