//! Authenticated model source reconstruction; no native queue or dispatch claim.
use super::*;
use crate::integration_evidence::{CarrierOperationId, OwnedOutboxDmSourceV1};

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
fn dispatch_plan(
    case: &Case,
    operation: CarrierOperationId,
    expected: StoreAnchor,
    kind: wobbegong_secure_repository::CarrierCallKind,
) -> Result<crate::integration_evidence::owned_carrier_dispatch::Plan, EndpointError> {
    use crate::integration_evidence::{OwnedCarrierIntentV1, owned_carrier_dispatch, owned_dm};
    let keys = case.kind.keys();
    match &case.owner {
        Owner::First(owner) => {
            let current = owner.unlocked.as_ref().unwrap();
            owned_carrier_dispatch::prepare(
                &case.model, expected, &OwnedCarrierIntentV1::RestoredDm { operation },
                kind, &keys,
                &owned_dm::OwnedSender {
                    account: &current.roles.olm,
                    authorization: &current.roles.authorization,
                    history: &current.history,
                    device: current.roles.device,
                },
            )
        }
        Owner::Recovered(_) => crate::integration_evidence::device_bound_recovery::
            prepare_restored_dm_dispatch_for_test(&case.model, expected, operation, kind, &keys)
                .map_err(|_| EndpointError::AuthorizationRejected),
    }
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[test]
fn restored_dm_dispatch_reuses_original_and_preserves_journal_after_restart() {
    use crate::integration_evidence::{
        OwnedCarrierStateV1, owned_carrier_dispatch::Plan as Dispatch,
    };
    use wobbegong_secure_repository::{CarrierCallCompletion, CarrierCallKind, CarrierCallOutcome};
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let request = case.plan(236, "public request-free original dispatch", true);
        let stale = case.model.anchor();
        let result = case.apply(&request).unwrap();
        let original = result.submissions()[0].clone();
        let operation = original.durable_operation_id();
        drop(result);
        drop(request);
        case.restart();
        let before = snapshot(&case.model);
        let anchor = case.model.anchor();
        let unknown = CarrierOperationId::from_opaque_bytes([253; 32]).unwrap();
        assert!(dispatch_plan(&case, operation, stale, CarrierCallKind::Submit).is_err());
        assert!(dispatch_plan(&case, unknown, anchor, CarrierCallKind::Submit).is_err());
        let Dispatch::Call {
            transaction,
            submission,
            kind: action,
            sequence,
        } = dispatch_plan(&case, operation, anchor, CarrierCallKind::Submit).unwrap()
        else {
            panic!("expected original call claim")
        };
        assert_eq!(submission, original);
        assert_eq!(action, CarrierCallKind::Submit);
        assert_eq!(sequence, 1);
        assert_snapshot_unchanged(&case.model, &before);
        case.model.transact(transaction).unwrap();
        case.restart();
        let before = snapshot(&case.model);
        for action in [
            CarrierCallKind::Submit,
            CarrierCallKind::Cancel,
            CarrierCallKind::Reconcile,
        ] {
            assert!(matches!(
                dispatch_plan(&case, operation, case.model.anchor(), action).unwrap(),
                Dispatch::Cached(OwnedCarrierStateV1::InFlight)
            ));
        }
        assert_snapshot_unchanged(&case.model, &before);
        let claim = case
            .model
            .carrier_call(operation, 1)
            .unwrap()
            .claim()
            .unwrap();
        let tx = RepositoryTransaction::new_canonical(
            case.model.profile(),
            case.model.anchor(),
            vec![RepositoryMutation::CompleteCarrierCall(
                CarrierCallCompletion::new(claim, CarrierCallOutcome::Ambiguous).unwrap(),
            )],
        )
        .unwrap();
        case.model.transact(tx).unwrap();
        case.restart();
        let before = snapshot(&case.model);
        for action in [CarrierCallKind::Submit, CarrierCallKind::Cancel] {
            assert!(matches!(
                dispatch_plan(&case, operation, case.model.anchor(), action).unwrap(),
                Dispatch::Cached(OwnedCarrierStateV1::ReconcileRequired {
                    cancellation_pending: false
                })
            ));
        }
        let Dispatch::Call {
            submission,
            kind: action,
            sequence,
            ..
        } = dispatch_plan(
            &case,
            operation,
            case.model.anchor(),
            CarrierCallKind::Reconcile,
        )
        .unwrap()
        else {
            panic!("expected reconciliation only")
        };
        assert_eq!(submission, original);
        assert_eq!(action, CarrierCallKind::Reconcile);
        assert_eq!(sequence, 1);
        assert_snapshot_unchanged(&case.model, &before);
    }
}
fn restore(
    case: &mut Case,
    operation: CarrierOperationId,
    anchor: StoreAnchor,
) -> Result<OwnedOutboxDmSourceV1, SendError> {
    let keys = case.kind.keys();
    match &mut case.owner {
        Owner::First(o) => o
            .restore_outbox_dm_source_v1(&case.model, anchor, operation, &keys)
            .map_err(SendError::First),
        Owner::Recovered(o) => o
            .restore_outbox_dm_source_v1(&case.model, anchor, operation, &keys)
            .map_err(SendError::Recovered),
    }
}
#[test]
fn both_owners_restore_source_without_original_request_after_restart() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let plan = case.plan(230, "public restored queue source", true);
        let event = plan.event;
        let result = case.apply(&plan).unwrap();
        let operation = result.submissions()[0].durable_operation_id();
        drop(plan);
        drop(result);
        case.restart();
        let before = snapshot(&case.model);
        let anchor = case.model.anchor();
        let ids: Vec<_> = case
            .model
            .outbox_operations_after_v1(anchor, None, 64)
            .unwrap()
            .collect();
        assert!(ids.contains(&operation));
        let source = restore(&mut case, operation, anchor).unwrap();
        assert_eq!(source.operation_id(), operation);
        assert_eq!(source.event_id(), event);
        assert_eq!(
            source.conversation_id(),
            ConversationId::from_bytes([41; 32])
        );
        assert_eq!(
            source.peer_identity(),
            verified(&case.peer.owner).identity_root()
        );
        assert_eq!(source.store_anchor(), anchor);
        assert_eq!(format!("{source:?}"), "OwnedOutboxDmSourceV1([REDACTED])");
        assert_snapshot_unchanged(&case.model, &before);
    }
}
#[test]
fn unknown_operation_and_stale_anchor_fence_without_source_or_write() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let plan = case.plan(231, "public restored queue refusal", true);
        let stale = case.model.anchor();
        let result = case.apply(&plan).unwrap();
        let operation = result.submissions()[0].durable_operation_id();
        let unknown = CarrierOperationId::from_opaque_bytes([254; 32]).unwrap();
        for (id, anchor) in [(operation, stale), (unknown, case.model.anchor())] {
            let before = snapshot(&case.model);
            assert!(restore(&mut case, id, anchor).is_err());
            case.owner.assert_cleared(true);
            assert_snapshot_unchanged(&case.model, &before);
            case.restart();
        }
        let anchor = case.model.anchor();
        assert!(restore(&mut case, operation, anchor).is_ok());
    }
}
#[test]
fn tampered_context_capsule_and_live_catalogue_refuse_source_after_restart() {
    for kind in [Kind::First, Kind::Recovered] {
        for role in 0..3 {
            let (mut case, _) = setup(kind);
            let plan = case.plan(232, "public restored source corruption", true);
            let result = case.apply(&plan).unwrap();
            let operation = result.submissions()[0].durable_operation_id();
            let claim = case
                .model
                .outbox_event_claim_v1(case.model.anchor(), operation)
                .unwrap()
                .unwrap();
            let content = case.model.event_commit(claim).unwrap().content_handle();
            let sealed = match role {
                0 => case
                    .model
                    .sent_event_ack_context(claim)
                    .unwrap()
                    .sealed_context()
                    .as_bytes(),
                1 => case
                    .model
                    .retained_inner_v1(operation)
                    .unwrap()
                    .sealed()
                    .as_bytes(),
                _ => case
                    .model
                    .recovery_catalog_record(content)
                    .unwrap()
                    .sealed_metadata()
                    .as_bytes(),
            }
            .to_vec();
            let mut bytes = snapshot(&case.model);
            let positions: Vec<_> = bytes
                .windows(sealed.len())
                .enumerate()
                .filter_map(|(i, b)| (b == sealed).then_some(i))
                .collect();
            assert_eq!(positions.len(), 1);
            bytes[positions[0] + 13] ^= 1;
            case.model =
                wobbegong_secure_repository::decode_snapshot_v1(&bytes, case.model.profile())
                    .unwrap();
            case.restart();
            let anchor = case.model.anchor();
            let before = snapshot(&case.model);
            assert!(restore(&mut case, operation, anchor).is_err());
            case.owner.assert_cleared(true);
            assert_snapshot_unchanged(&case.model, &before);
        }
    }
}

#[test]
fn foreign_owner_continuity_refuses_source_without_touching_original_store() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let plan = case.plan(233, "public foreign owner source", true);
        let operation = case.apply(&plan).unwrap().submissions()[0].durable_operation_id();
        let (foreign, _) = setup(kind);
        assert_ne!(
            case.owner.manifest().identity_root(),
            foreign.owner.manifest().identity_root()
        );
        case.owner = foreign.owner;
        let anchor = case.model.anchor();
        let before = snapshot(&case.model);
        assert!(restore(&mut case, operation, anchor).is_err());
        case.owner.assert_cleared(true);
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        assert!(restore(&mut case, operation, anchor).is_ok());
    }
}

#[test]
fn erased_content_cannot_be_restored_from_retained_operation_or_capsule() {
    use wobbegong_secure_repository::{
        RepositoryMutation, RepositoryTransaction, SealedState, StateAeadNonce, TombstoneRecord,
    };
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let plan = case.plan(234, "public erased source control", true);
        let result = case.apply(&plan).unwrap();
        let operation = result.submissions()[0].durable_operation_id();
        let content = result.content_handle();
        let anchor = case.model.anchor();
        assert!(restore(&mut case, operation, anchor).is_ok());
        // Synthetic repository erasure, not a deletion-authorization claim.
        // Even a still-retained live catalogue/context/capsule cannot revive it.
        let tombstone =
            TombstoneRecord::new(content, SealedState::from_sealed_bytes(&[99; 32]).unwrap());
        let mutations = match case.model.recovered_object_state_nonce(content) {
            Some(expected_wrapping_nonce) => {
                let tombstone_nonce = StateAeadNonce::from_opaque_bytes([99; 12]).unwrap();
                assert!(!case.model.has_state_aead_nonce(tombstone_nonce));
                vec![
                    RepositoryMutation::ClaimStateAeadNonce(tombstone_nonce),
                    RepositoryMutation::CryptoEraseRecoveredOwned {
                        target: content,
                        expected_wrapping_nonce,
                        tombstone,
                        tombstone_nonce,
                    },
                ]
            }
            None => vec![RepositoryMutation::CryptoEraseOwned {
                target: content,
                tombstone,
            }],
        };
        let transaction =
            RepositoryTransaction::new_canonical(case.model.profile(), anchor, mutations).unwrap();
        case.model.transact(transaction).unwrap();
        assert!(case.model.has_tombstone(content));
        assert!(!case.model.has_content_material(content));
        let page = crate::integration_evidence::owned_outbox::scan(
            &case.model,
            case.model.anchor(),
            &crate::integration_evidence::OutboxDmScanV1::new(64).unwrap(),
        )
        .unwrap();
        assert!(page.operations().any(|id| id == operation));
        assert!(!page.automatic_operations().any(|id| id == operation));
        assert!(case.model.retained_inner_v1(operation).is_some());
        assert!(case.model.outbox_intent(operation).is_some());
        case.restart();
        let anchor = case.model.anchor();
        let before = snapshot(&case.model);
        assert!(restore(&mut case, operation, anchor).is_err());
        case.owner.assert_cleared(true);
        assert_snapshot_unchanged(&case.model, &before);
    }
}

fn extend_peer(
    peer: &Source,
    prior: &wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2,
    action: TransitionAction,
) -> wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2 {
    let held = peer.owner.unlocked.as_ref().unwrap();
    let current = prior.current_manifest().manifest();
    let unsigned = DeviceTransitionV3::from_signed_parts(
        current.identity_root(),
        current.generation() + 1,
        current.manifest_hash(),
        held.roles.device,
        action,
        [0; 64],
        [0; 64],
    );
    let recovery = held
        .roles
        .recovery
        .sign(&device_transition_recovery_signing_bytes_v3(&unsigned))
        .to_bytes();
    let recovered = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        [0; 64],
    );
    let authorization = held
        .roles
        .authorization
        .sign(&device_transition_author_signing_bytes_v3(&recovered))
        .to_bytes();
    let signed = DeviceTransitionV3::from_signed_parts(
        unsigned.identity_root(),
        unsigned.generation(),
        unsigned.predecessor(),
        unsigned.authorizing_device(),
        unsigned.action().clone(),
        recovery,
        authorization,
    );
    let mut transitions = prior.transitions().to_vec();
    transitions.push(signed);
    encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(prior.genesis_manifest()).unwrap(),
        &transitions,
    )
    .unwrap()
}

fn pin_peer_extension(
    case: &mut Case,
    history: &wobbegong_secure_identity_wire::device_bound::CanonicalIdentityHistoryV2,
) {
    let prior = case
        .model
        .pinned_contact_histories()
        .next()
        .unwrap()
        .history_digest();
    let anchor = case.model.anchor();
    retain_pinned_contact_history_v2(
        &mut case.model,
        anchor,
        verified(&case.peer.owner),
        history,
        Some(prior),
        &case.kind.keys(),
    )
    .unwrap();
    case.restart();
}

#[test]
fn authentic_peer_extension_allows_source_but_recipient_revocation_refuses() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let plan = case.plan(235, "public revoked recipient source", true);
        let operation = case.apply(&plan).unwrap().submissions()[0].durable_operation_id();
        let alternate = Source::new();
        let device = alternate.owner.local_device().unwrap();
        let credential = alternate
            .owner
            .manifest()
            .unwrap()
            .device(device)
            .unwrap()
            .credential()
            .clone();
        let enrolled = extend_peer(
            &case.peer,
            case.peer.owner.identity_history().unwrap(),
            TransitionAction::Enroll(Box::new(credential)),
        );
        let active = extend_peer(
            &case.peer,
            &enrolled,
            TransitionAction::SetRecoveryCapable {
                device_id: device,
                capable: true,
            },
        );
        pin_peer_extension(&mut case, &active);
        let anchor = case.model.anchor();
        assert!(restore(&mut case, operation, anchor).is_ok());
        let original = case.route.recipient_device();
        let revoked = extend_peer(&case.peer, &active, TransitionAction::Revoke(original));
        assert!(
            revoked
                .current_manifest()
                .manifest()
                .device(original)
                .unwrap()
                .is_revoked()
        );
        pin_peer_extension(&mut case, &revoked);
        let anchor = case.model.anchor();
        let before = snapshot(&case.model);
        assert!(restore(&mut case, operation, anchor).is_err());
        case.owner.assert_cleared(true);
        assert_snapshot_unchanged(&case.model, &before);
    }
}

#[test]
fn outbox_discovery_limits_empty_page_and_redaction() {
    use crate::integration_evidence::{OutboxDmScanV1, owned_outbox};
    assert!(OutboxDmScanV1::new(0).is_err());
    assert!(OutboxDmScanV1::new(65).is_err());
    for kind in [Kind::First, Kind::Recovered] {
        let (case, _) = setup(kind);
        let before = snapshot(&case.model);
        let query = OutboxDmScanV1::new(64).unwrap();
        let page = owned_outbox::scan(&case.model, case.model.anchor(), &query).unwrap();
        assert!(!page.restart_required());
        assert_eq!(page.operations().count(), 0);
        assert!(page.next_page().is_none());
        assert_eq!(format!("{query:?}"), "OutboxDmScanV1([REDACTED])");
        assert_eq!(format!("{page:?}"), "OutboxDmPageV1([REDACTED])");
        assert_snapshot_unchanged(&case.model, &before);
    }
}

#[test]
fn outbox_discovery_paginates_after_restart_and_signals_stale_cursor() {
    use crate::integration_evidence::{OutboxDmScanV1, owned_outbox};
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let plan = case.plan(240, "public outbox discovery", true);
        let sent = case.apply(&plan).unwrap();
        let mut expected: Vec<_> = sent
            .submissions()
            .iter()
            .map(wobbegong_carrier_api::SealedSubmission::durable_operation_id)
            .collect();
        expected.sort();
        drop(plan);
        drop(sent);
        case.restart();
        let anchor = case.model.anchor();
        let before = snapshot(&case.model);
        let first =
            owned_outbox::scan(&case.model, anchor, &OutboxDmScanV1::new(1).unwrap()).unwrap();
        let stale = first.next_page().unwrap();
        let mut found: Vec<_> = first.operations().collect();
        let mut cursor = first.next_page();
        for _ in 0..=expected.len() {
            let Some(query) = cursor.take() else { break };
            let page = owned_outbox::scan(&case.model, anchor, &query).unwrap();
            assert!(page.operations().count() <= 1);
            found.extend(page.operations());
            cursor = page.next_page();
        }
        assert!(cursor.is_none());
        assert_eq!(found, expected);
        assert_snapshot_unchanged(&case.model, &before);
        let next = case.plan(241, "public later outbox commit", false);
        case.apply(&next).unwrap();
        let after = snapshot(&case.model);
        let restart = owned_outbox::scan(&case.model, case.model.anchor(), &stale).unwrap();
        assert!(restart.restart_required());
        assert_eq!(restart.operations().count(), 0);
        assert!(restart.next_page().is_none());
        assert!(owned_outbox::scan(&case.model, anchor, &stale).is_err());
        let fresh = owned_outbox::scan(
            &case.model,
            case.model.anchor(),
            &OutboxDmScanV1::new(64).unwrap(),
        )
        .unwrap();
        assert!(!fresh.restart_required());
        assert!(fresh.operations().count() > expected.len());
        assert!(
            owned_outbox::scan(&case.model, anchor, &OutboxDmScanV1::new(64).unwrap()).is_err()
        );
        assert_snapshot_unchanged(&case.model, &after);
    }
}

#[test]
fn outbox_discovery_advances_over_non_dm_rows() {
    use crate::integration_evidence::{OutboxDmScanV1, owned_outbox};
    use wobbegong_carrier_api::SealedSubmission;
    use wobbegong_secure_repository::{OutboxIntent, RepositoryMutation, RepositoryTransaction};
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let plan = case.plan(242, "public mixed outbox", true);
        let sent = case.apply(&plan).unwrap();
        let original = sent.submissions()[0].clone();
        let mut expected: Vec<_> = sent
            .submissions()
            .iter()
            .map(SealedSubmission::durable_operation_id)
            .collect();
        expected.sort();
        drop(sent);
        drop(plan);
        let mutations = (1..=3)
            .map(|id| {
                let operation = CarrierOperationId::from_opaque_bytes([id; 32]).unwrap();
                assert!(!expected.contains(&operation));
                let submission = SealedSubmission::new(
                    operation,
                    original.opaque_route_handle(),
                    original.lane(),
                    original.expiry(),
                    original.ciphertext().clone(),
                )
                .unwrap();
                RepositoryMutation::PutOutboxIntent(OutboxIntent::new(submission, 0))
            })
            .collect();
        let tx = RepositoryTransaction::new_canonical(
            case.model.profile(),
            case.model.anchor(),
            mutations,
        )
        .unwrap();
        case.model.transact(tx).unwrap();
        case.restart();
        let before = snapshot(&case.model);
        let mut cursor = Some(OutboxDmScanV1::new(1).unwrap());
        let mut found = Vec::new();
        let mut empty_continuations = 0;
        for _ in 0..expected.len() + 5 {
            let Some(query) = cursor.take() else { break };
            let page = owned_outbox::scan(&case.model, case.model.anchor(), &query).unwrap();
            cursor = page.next_page();
            if page.operations().count() == 0 && cursor.is_some() {
                empty_continuations += 1;
            }
            found.extend(page.operations());
        }
        assert!(cursor.is_none());
        assert_eq!(empty_continuations, 3);
        assert_eq!(found, expected);
        assert_snapshot_unchanged(&case.model, &before);
    }
}

#[test]
fn outbox_rolling_cursor_survives_commits_without_revisiting_prefix() {
    use crate::integration_evidence::{OutboxDmScanV1, owned_outbox};
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let plan = case.plan(244, "public rolling inventory", true);
        let sent = case.apply(&plan).unwrap();
        let mut expected: Vec<_> = sent
            .submissions()
            .iter()
            .map(wobbegong_carrier_api::SealedSubmission::durable_operation_id)
            .collect();
        let later = case.plan(247, "public later rolling inventory", false);
        let later_sent = case.apply(&later).unwrap();
        expected.extend(
            later_sent
                .submissions()
                .iter()
                .map(wobbegong_carrier_api::SealedSubmission::durable_operation_id),
        );
        assert!(expected.len() >= 2);
        expected.sort();
        let first = owned_outbox::scan(
            &case.model,
            case.model.anchor(),
            &OutboxDmScanV1::new(1).unwrap(),
        )
        .unwrap();
        let snapshot_cursor = first.next_page().unwrap();
        let mut rolling = first.rolling_next();
        let mut found: Vec<_> = first.operations().collect();
        let old_anchor = case.model.anchor();
        let tx = RepositoryTransaction::new_canonical(
            case.model.profile(),
            old_anchor,
            vec![RepositoryMutation::ClaimReplay(
                OpaqueStateHandle::from_opaque_bytes([246; 32]).unwrap(),
            )],
        )
        .unwrap();
        case.model.transact(tx).unwrap();
        let before = snapshot(&case.model);
        assert!(
            owned_outbox::scan(&case.model, case.model.anchor(), &snapshot_cursor)
                .unwrap()
                .restart_required()
        );
        assert!(owned_outbox::scan(&case.model, old_anchor, rolling.as_ref().unwrap()).is_err());
        for _ in 0..=expected.len() {
            let Some(query) = rolling.take() else { break };
            let page = owned_outbox::scan(&case.model, case.model.anchor(), &query.copy_request())
                .unwrap();
            assert!(!page.restart_required());
            found.extend(page.operations());
            rolling = page.rolling_next();
        }
        assert!(rolling.is_none());
        assert_eq!(found, expected);
        assert_snapshot_unchanged(&case.model, &before);
    }
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[test]
fn outbox_automatic_candidates_skip_inflight_and_terminal_without_hiding_locators() {
    use crate::integration_evidence::{OutboxDmScanV1, owned_outbox};
    use wobbegong_secure_repository::{CarrierCallCompletion, CarrierCallKind, CarrierCallOutcome};
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        let plan = case.plan(245, "public automatic candidate", true);
        let sent = case.apply(&plan).unwrap();
        let operation = sent.submissions()[0].durable_operation_id();
        let page = owned_outbox::scan(
            &case.model,
            case.model.anchor(),
            &OutboxDmScanV1::new(64).unwrap(),
        )
        .unwrap();
        assert!(page.automatic_operations().any(|id| id == operation));
        let crate::integration_evidence::owned_carrier_dispatch::Plan::Call { transaction, .. } =
            dispatch_plan(
                &case,
                operation,
                case.model.anchor(),
                CarrierCallKind::Submit,
            )
            .unwrap()
        else {
            panic!("expected original invocation");
        };
        case.model.transact(transaction).unwrap();
        let page = owned_outbox::scan(
            &case.model,
            case.model.anchor(),
            &OutboxDmScanV1::new(64).unwrap(),
        )
        .unwrap();
        assert!(page.operations().any(|id| id == operation));
        assert!(!page.automatic_operations().any(|id| id == operation));
        let claim = case
            .model
            .carrier_call(operation, 1)
            .unwrap()
            .claim()
            .unwrap();
        let done = CarrierCallCompletion::new(
            claim,
            CarrierCallOutcome::Definitive(wobbegong_carrier_api::Reconciliation::Rejected),
        )
        .unwrap();
        let tx = RepositoryTransaction::new_canonical(
            case.model.profile(),
            case.model.anchor(),
            vec![RepositoryMutation::CompleteCarrierCall(done)],
        )
        .unwrap();
        case.model.transact(tx).unwrap();
        let before = snapshot(&case.model);
        let page = owned_outbox::scan(
            &case.model,
            case.model.anchor(),
            &OutboxDmScanV1::new(64).unwrap(),
        )
        .unwrap();
        assert!(page.operations().any(|id| id == operation));
        assert!(!page.automatic_operations().any(|id| id == operation));
        assert_snapshot_unchanged(&case.model, &before);
    }
}
