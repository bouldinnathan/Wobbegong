//! Real owner/route/HPKE controls; no native persistence or transport claim.
use super::*;
use crate::integration_evidence::{OwnedRouteFailoverOutcomeV1, OwnedRouteFailoverRequestV1};
fn apply(
    case: &mut Case,
    request: &OwnedRouteFailoverRequestV1,
) -> Result<OwnedRouteFailoverOutcomeV1, SendError> {
    let anchor = case.model.anchor();
    let keys = case.kind.keys();
    match &mut case.owner {
        Owner::First(o) => o
            .prepare_and_commit_route_failover_v1(&mut case.model, anchor, request, &keys)
            .map_err(SendError::First),
        Owner::Recovered(o) => o
            .prepare_and_commit_route_failover_v1(&mut case.model, anchor, request, &keys)
            .map_err(SendError::Recovered),
    }
}
fn request(
    case: &Case,
    event: EventId,
    operation: wobbegong_carrier_api::DurableOperationId,
    prior: u32,
    time: u64,
) -> OwnedRouteFailoverRequestV1 {
    OwnedRouteFailoverRequestV1::new(
        verified(&case.peer.owner),
        ConversationId::from_bytes([41; 32]),
        event,
        operation,
        prior,
        ExpiryBucket::new(time).unwrap(),
    )
    .unwrap()
}
fn recipient_inner(
    case: &Case,
    submission: &wobbegong_carrier_api::SealedSubmission,
) -> Zeroizing<Vec<u8>> {
    let carrier = decode_canonical_v1(
        submission.ciphertext().as_bytes(),
        CarrierDecodeLimits::default(),
    )
    .unwrap();
    let path = decode_canonical_path_hpke_frame_v1(
        carrier.envelope().exact_canonical_ciphertext_bytes(),
        MAX_PATH_HPKE_FRAME_BYTES_V1,
    )
    .unwrap();
    let encapsulated =
        <RouteKem as KemTrait>::EncappedKey::from_bytes(&path.encapsulated_key()).unwrap();
    let held = case.peer.owner.unlocked.as_ref().unwrap();
    Zeroizing::new(
        single_shot_open::<RouteAead, RouteKdf, RouteKem>(
            &OpModeR::Base,
            &held.roles.route,
            &encapsulated,
            &route_info(&case.route),
            path.ciphertext(),
            &route_aad(submission.durable_operation_id(), &case.route),
        )
        .unwrap(),
    )
}

#[test]
fn both_owners_failover_preserves_inner_operation_ratchet_and_exact_retry() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let plan = case.plan(240, "public route failover", true);
        let original = case.apply(&plan).unwrap();
        let original_outer = original.submissions()[0].clone();
        let inner = recipient_inner(&case, &original_outer);
        let operation = original_outer.durable_operation_id();
        let capsule = case.model.retained_inner_v1(operation).unwrap().clone();
        let prior_versions = versions(&case.model);
        case.route.route_handle = OpaqueRouteHandle::from_bytes([74; 32]);
        case.route.route_epoch = 2;
        let encoded = issue(&case, contact);
        let q = query(&case, 800);
        accept(&mut case, encoded.as_bytes(), q).unwrap();
        let req = request(&case, plan.event, operation, 1, 800);
        let result = apply(&mut case, &req).unwrap();
        assert_eq!(result.sequence(), 2);
        assert!(result.contract_commit().is_some());
        assert_eq!(result.submission().durable_operation_id(), operation);
        assert_ne!(result.submission(), &original_outer);
        assert_eq!(
            recipient_inner(&case, result.submission()).as_slice(),
            inner.as_slice()
        );
        assert_eq!(
            case.model.exact_attempt(operation, 1),
            Some(&original_outer)
        );
        assert_eq!(case.model.retained_inner_v1(operation), Some(&capsule));
        assert_eq!(versions(&case.model), prior_versions);
        case.restart();
        let before = snapshot(&case.model);
        let retry = apply(&mut case, &req).unwrap();
        assert!(retry.contract_commit().is_none());
        assert_eq!(retry.submission(), result.submission());
        assert_snapshot_unchanged(&case.model, &before);
        // A new explicit request with the same route is not another failover.
        let same = request(&case, plan.event, operation, 2, 800);
        assert!(apply(&mut case, &same).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        case.route.route_handle = OpaqueRouteHandle::from_bytes([75; 32]);
        case.route.route_epoch = 3;
        let encoded = issue(&case, contact);
        accept(&mut case, encoded.as_bytes(), q).unwrap();
        let third = apply(&mut case, &same).unwrap();
        assert_eq!(third.sequence(), 3);
        assert_eq!(
            recipient_inner(&case, third.submission()).as_slice(),
            inner.as_slice()
        );
        let before = snapshot(&case.model);
        assert!(apply(&mut case, &req).is_err());
        assert_snapshot_unchanged(&case.model, &before);
    }
}
#[test]
fn failover_refuses_missing_route_expiry_and_unresolved_invocation_atomically() {
    use wobbegong_secure_repository::{CarrierCallBegin, CarrierCallKind};
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let plan = case.plan(241, "public failover refusals", true);
        let original = case.apply(&plan).unwrap();
        let operation = original.submissions()[0].durable_operation_id();
        let req = request(&case, plan.event, operation, 1, 800);
        let before = snapshot(&case.model);
        assert!(apply(&mut case, &req).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        case.route.route_handle = OpaqueRouteHandle::from_bytes([76; 32]);
        case.route.route_epoch = 2;
        let encoded = issue(&case, contact);
        let q = query(&case, 800);
        accept(&mut case, encoded.as_bytes(), q).unwrap();
        let expired = request(&case, plan.event, operation, 1, 900);
        let before = snapshot(&case.model);
        assert!(apply(&mut case, &expired).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.restart();
        let transaction = RepositoryTransaction::new_canonical(
            case.model.profile(),
            case.model.anchor(),
            vec![RepositoryMutation::BeginCarrierCall(
                CarrierCallBegin::new(operation, 1, 0, CarrierCallKind::Submit).unwrap(),
            )],
        )
        .unwrap();
        case.model.transact(transaction).unwrap();
        case.restart();
        let before = snapshot(&case.model);
        assert!(apply(&mut case, &req).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        case.owner.assert_cleared(true);
    }
}
#[test]
fn persisted_failover_binding_tamper_refuses_retry_without_mutation() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let plan = case.plan(242, "public binding tamper", true);
        let original = case.apply(&plan).unwrap();
        let operation = original.submissions()[0].durable_operation_id();
        case.route.route_handle = OpaqueRouteHandle::from_bytes([77; 32]);
        case.route.route_epoch = 2;
        let encoded = issue(&case, contact);
        let q = query(&case, 800);
        accept(&mut case, encoded.as_bytes(), q).unwrap();
        let req = request(&case, plan.event, operation, 1, 800);
        apply(&mut case, &req).unwrap();
        let sealed = case
            .model
            .route_failover_v1(operation, 2)
            .unwrap()
            .sealed()
            .as_bytes()
            .to_vec();
        let mut bytes = snapshot(&case.model);
        let offsets: Vec<_> = bytes
            .windows(sealed.len())
            .enumerate()
            .filter_map(|(i, w)| (w == sealed).then_some(i))
            .collect();
        assert_eq!(offsets.len(), 1);
        bytes[offsets[0] + 13] ^= 1;
        case.model =
            wobbegong_secure_repository::decode_snapshot_v1(&bytes, case.model.profile()).unwrap();
        case.restart();
        let before = snapshot(&case.model);
        assert!(apply(&mut case, &req).is_err());
        assert_snapshot_unchanged(&case.model, &before);
    }
}

#[test]
fn failover_refuses_wrong_event_operation_and_lifetime_extension() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let plan = case.plan(243, "public failover authority", true);
        let original = case.apply(&plan).unwrap();
        let operation = original.submissions()[0].durable_operation_id();
        case.route.route_handle = OpaqueRouteHandle::from_bytes([78; 32]);
        case.route.route_epoch = 2;
        let encoded = issue(&case, contact);
        let q = query(&case, 800);
        accept(&mut case, encoded.as_bytes(), q).unwrap();
        let wrong_event = request(&case, EventId::from_bytes([244; 32]), operation, 1, 800);
        let wrong_operation = request(
            &case,
            plan.event,
            wobbegong_carrier_api::DurableOperationId::from_opaque_bytes([245; 32]).unwrap(),
            1,
            800,
        );
        for bad in [wrong_event, wrong_operation] {
            let before = snapshot(&case.model);
            assert!(apply(&mut case, &bad).is_err());
            assert_snapshot_unchanged(&case.model, &before);
            case.owner.assert_cleared(true);
            case.restart();
        }
        // A valid signed current route cannot extend the original operation lifetime.
        case.route.route_epoch = 3;
        case.route.expiry = ExpiryBucket::new(950).unwrap();
        let encoded = issue(&case, contact);
        accept(&mut case, encoded.as_bytes(), q).unwrap();
        let req = request(&case, plan.event, operation, 1, 800);
        let before = snapshot(&case.model);
        assert!(apply(&mut case, &req).is_err());
        assert_snapshot_unchanged(&case.model, &before);
    }
}

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "native_failover_admission_tests.rs"]
mod admission;

#[cfg(all(target_os = "linux", feature = "native-linux-integration-evidence"))]
#[path = "owned_failover_dispatch_tests.rs"]
mod dispatch;
