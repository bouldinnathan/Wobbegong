use super::*;

fn populated() -> RepositoryContractModel {
    let mut model = empty();
    let base = submission();
    let mutations = (1..=70)
        .rev()
        .flat_map(|id| {
            let submission = SealedSubmission::new(
                operation(id),
                base.opaque_route_handle(),
                base.lane(),
                base.expiry(),
                base.ciphertext().clone(),
            )
            .unwrap();
            [
                RepositoryMutation::PutOutboxIntent(OutboxIntent::new(submission.clone(), 1)),
                RepositoryMutation::PutDeliveryAttempt(
                    DeliveryAttempt::new(
                        operation(id),
                        1,
                        AttemptNonce::from_opaque_bytes([id; 12]).unwrap(),
                        submission,
                    )
                    .unwrap(),
                ),
            ]
        })
        .collect();
    apply(&mut model, mutations);
    model
}

#[test]
fn bounded_pages_resume_after_snapshot_restore_without_changing_state() {
    let original = populated();
    let bytes = snapshot(&original);
    let first: Vec<_> = original
        .outbox_operations_after_v1(original.anchor(), None, MAX_OUTBOX_SCAN_ROWS_V1)
        .unwrap()
        .collect();
    assert_eq!(first, (1..=64).map(operation).collect::<Vec<_>>());
    let model = restart(&original);
    let second: Vec<_> = model
        .outbox_operations_after_v1(original.anchor(), first.last().copied(), 64)
        .unwrap()
        .collect();
    assert_eq!(second, (65..=70).map(operation).collect::<Vec<_>>());
    assert_eq!(
        model
            .outbox_operations_after_v1(original.anchor(), second.last().copied(), 64)
            .unwrap()
            .count(),
        0
    );
    unchanged(&model, &bytes, original.anchor());
}

#[test]
fn stale_and_forked_anchors_and_invalid_page_limits_refuse() {
    let mut model = ready(AttemptState::IntentPersisted);
    let anchor = model.anchor();
    let _claim = begin(&mut model, CarrierCallKind::Submit);
    assert!(model.outbox_operations_after_v1(anchor, None, 1).is_err());
    let fork = StoreAnchor::new(
        model.anchor().generation(),
        model.anchor().writer_epoch(),
        AuthenticatedStoreTip::from_opaque_bytes([99; 32]).unwrap(),
    );
    assert!(matches!(
        model.outbox_operations_after_v1(fork, None, 1),
        Err(RepositoryError::ForkOrRollback)
    ));
    for limit in [0, MAX_OUTBOX_SCAN_ROWS_V1 + 1, usize::MAX] {
        assert!(matches!(
            model.outbox_operations_after_v1(model.anchor(), None, limit),
            Err(RepositoryError::CapacityExceeded)
        ));
    }
    assert_eq!(
        empty()
            .outbox_operations_after_v1(empty().anchor(), None, 1)
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn discovery_preserves_inflight_uncertainty_and_terminal_records() {
    let mut model = ready(AttemptState::IntentPersisted);
    let claim = begin(&mut model, CarrierCallKind::Submit);
    for expected_phase in [
        CarrierCallPhase::InFlight {
            kind: CarrierCallKind::Submit,
            cancellation_pending: false,
        },
        CarrierCallPhase::Uncertain {
            cancellation_pending: false,
        },
        CarrierCallPhase::Resolved,
    ] {
        if matches!(expected_phase, CarrierCallPhase::Uncertain { .. }) {
            complete(&mut model, claim, CarrierCallOutcome::Ambiguous);
        } else if expected_phase == CarrierCallPhase::Resolved {
            let current = begin(&mut model, CarrierCallKind::Reconcile);
            complete(
                &mut model,
                current,
                CarrierCallOutcome::Definitive(Reconciliation::Rejected),
            );
        }
        let restored = restart(&model);
        let before = snapshot(&restored);
        assert_eq!(
            restored
                .outbox_operations_after_v1(restored.anchor(), None, 1)
                .unwrap()
                .collect::<Vec<_>>(),
            vec![operation(1)]
        );
        assert_eq!(
            restored.carrier_call(operation(1), 1).unwrap().phase(),
            expected_phase
        );
        unchanged(&restored, &before, restored.anchor());
    }
}
