//! Authenticated planner/journal controls, not native proxy execution.
use super::*;
use crate::integration_evidence::{
    OwnedCarrierStateV1, device_bound_recovery,
    owned_carrier_dispatch::{self, Plan as DispatchPlan},
    owned_dm, owned_routes,
};
use wobbegong_carrier_api::{DurableOperationId, Reconciliation};
use wobbegong_secure_repository::{
    AttemptNonce, AttemptState, CarrierCallBegin, CarrierCallCompletion, CarrierCallKind,
    CarrierCallOutcome, CarrierCallPhase, DeliveryAttempt,
};
fn plan(
    case: &Case,
    request: &OwnedRouteFailoverRequestV1,
    kind: CarrierCallKind,
) -> Result<DispatchPlan, EndpointError> {
    let keys = case.kind.keys();
    match &case.owner {
        Owner::First(o) => {
            let current = o.unlocked.as_ref().unwrap();
            owned_carrier_dispatch::prepare_failover(
                &case.model,
                case.model.anchor(),
                request,
                kind,
                &keys,
                &owned_dm::OwnedSender {
                    account: &current.roles.olm,
                    authorization: &current.roles.authorization,
                    history: &current.history,
                    device: current.roles.device,
                },
                &owned_routes::RouteOwner {
                    history: &current.history,
                    device: current.roles.device,
                    route: &current.roles.route,
                },
            )
        }
        Owner::Recovered(_) => device_bound_recovery::prepare_failover_dispatch_for_test(
            &case.model,
            request,
            kind,
            &keys,
        )
        .map_err(|_| EndpointError::InvalidSessionState),
    }
}
fn ready(
    kind: Kind,
    id: u8,
) -> (
    Case,
    VerifiedContact,
    OwnedRouteFailoverRequestV1,
    DurableOperationId,
) {
    let (mut case, contact) = setup(kind);
    let send = case.plan(id, "public authenticated dispatch", true);
    let original = case.apply(&send).unwrap();
    let op = original.submissions()[0].durable_operation_id();
    case.route.route_handle = OpaqueRouteHandle::from_bytes([80; 32]);
    case.route.route_epoch = 2;
    let encoded = issue(&case, contact);
    let q = query(&case, 800);
    accept(&mut case, encoded.as_bytes(), q).unwrap();
    let request = request(&case, send.event, op, 1, 800);
    apply(&mut case, &request).unwrap();
    case.restart();
    (case, contact, request, op)
}
fn begin(case: &mut Case, request: &OwnedRouteFailoverRequestV1, kind: CarrierCallKind) {
    let before = snapshot(&case.model);
    let DispatchPlan::Call {
        transaction,
        submission,
        kind: actual,
        sequence,
    } = plan(case, request, kind).unwrap()
    else {
        panic!("expected call")
    };
    assert_snapshot_unchanged(&case.model, &before);
    assert_eq!(sequence, 2);
    assert_eq!(actual, kind);
    assert_eq!(
        Some(&submission),
        case.model
            .exact_attempt(submission.durable_operation_id(), 2)
    );
    case.model.transact(transaction).unwrap();
    case.restart();
}
fn complete(case: &mut Case, op: DurableOperationId, sequence: u32, outcome: CarrierCallOutcome) {
    let claim = case
        .model
        .carrier_call(op, sequence)
        .unwrap()
        .claim()
        .unwrap();
    let transaction = RepositoryTransaction::new_canonical(
        case.model.profile(),
        case.model.anchor(),
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(claim, outcome).unwrap(),
        )],
    )
    .unwrap();
    case.model.transact(transaction).unwrap();
    case.restart();
}
#[test]
fn both_owners_dispatch_exact_attempt_and_preserve_uncertain_and_inflight_fences() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, request, op) = ready(kind, 247);
        let original = case.model.exact_attempt(op, 1).unwrap().clone();
        let retained = case.model.exact_attempt(op, 2).unwrap().clone();
        let ratchet = versions(&case.model);
        begin(&mut case, &request, CarrierCallKind::Submit);
        assert!(case.model.carrier_call(op, 1).is_none());
        for action in [
            CarrierCallKind::Submit,
            CarrierCallKind::Cancel,
            CarrierCallKind::Reconcile,
        ] {
            assert!(matches!(
                plan(&case, &request, action).unwrap(),
                DispatchPlan::Cached(OwnedCarrierStateV1::InFlight)
            ));
        }
        complete(&mut case, op, 2, CarrierCallOutcome::Ambiguous);
        assert!(matches!(
            plan(&case, &request, CarrierCallKind::Submit).unwrap(),
            DispatchPlan::Cached(OwnedCarrierStateV1::ReconcileRequired {
                cancellation_pending: false
            })
        ));
        begin(&mut case, &request, CarrierCallKind::Reconcile);
        complete(
            &mut case,
            op,
            2,
            CarrierCallOutcome::Definitive(Reconciliation::Rejected),
        );
        assert!(matches!(
            plan(&case, &request, CarrierCallKind::Submit).unwrap(),
            DispatchPlan::Cached(OwnedCarrierStateV1::Definitive(Reconciliation::Rejected))
        ));
        assert_eq!(case.model.exact_attempt(op, 1), Some(&original));
        assert_eq!(case.model.exact_attempt(op, 2), Some(&retained));
        assert_eq!(versions(&case.model), ratchet);
    }
}
#[test]
fn superseded_route_refuses_submit_but_retained_reconciliation_remains_available() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact, request, op) = ready(kind, 248);
        begin(&mut case, &request, CarrierCallKind::Submit);
        complete(&mut case, op, 2, CarrierCallOutcome::Ambiguous);
        case.route.route_handle = OpaqueRouteHandle::from_bytes([81; 32]);
        case.route.route_epoch = 3;
        let encoded = issue(&case, contact);
        let q = query(&case, 800);
        accept(&mut case, encoded.as_bytes(), q).unwrap();
        let before = snapshot(&case.model);
        assert!(plan(&case, &request, CarrierCallKind::Submit).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        begin(&mut case, &request, CarrierCallKind::Reconcile);
        complete(
            &mut case,
            op,
            2,
            CarrierCallOutcome::Definitive(Reconciliation::Cancelled),
        );
        assert_eq!(
            case.model.attempt_state(op, 2),
            Some(AttemptState::Cancelled)
        );
    }
}
#[test]
fn late_prior_cancellation_and_unbound_attempts_cannot_authorize_dispatch() {
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, request, op) = ready(kind, 249);
        let tx = RepositoryTransaction::new_canonical(
            case.model.profile(),
            case.model.anchor(),
            vec![RepositoryMutation::BeginCarrierCall(
                CarrierCallBegin::new(op, 1, 0, CarrierCallKind::Cancel).unwrap(),
            )],
        )
        .unwrap();
        case.model.transact(tx).unwrap();
        case.restart();
        let before = snapshot(&case.model);
        assert!(plan(&case, &request, CarrierCallKind::Submit).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        complete(
            &mut case,
            op,
            1,
            CarrierCallOutcome::Definitive(Reconciliation::Cancelled),
        );
        assert_eq!(
            case.model.carrier_call(op, 1).unwrap().phase(),
            CarrierCallPhase::Resolved
        );
        assert!(plan(&case, &request, CarrierCallKind::Submit).is_err());
        let (mut case, _) = setup(kind);
        let send = case.plan(250, "public unbound attempt", true);
        let original = case.apply(&send).unwrap();
        let retained = original.submissions()[0].clone();
        let op = retained.durable_operation_id();
        let attempt = DeliveryAttempt::new(
            op,
            2,
            AttemptNonce::from_opaque_bytes([90; 12]).unwrap(),
            retained,
        )
        .unwrap();
        let tx = RepositoryTransaction::new_canonical(
            case.model.profile(),
            case.model.anchor(),
            vec![RepositoryMutation::PutDeliveryAttempt(attempt)],
        )
        .unwrap();
        case.model.transact(tx).unwrap();
        case.restart();
        let request = super::request(&case, send.event, op, 1, 800);
        let before = snapshot(&case.model);
        assert!(plan(&case, &request, CarrierCallKind::Reconcile).is_err());
        assert_snapshot_unchanged(&case.model, &before);
    }
}

#[test]
fn failover_dispatch_requires_its_work_mode_and_rejects_tampered_binding() {
    use crate::integration_evidence::{
        native_carrier_admission::Working,
        native_carrier_admission::tests::{available, isolated},
        native_role_admission,
    };
    if isolated(
        "WOBBEGONG_SYNTHETIC_FAILOVER_DISPATCH_CHILD",
        concat!(
            module_path!(),
            "::failover_dispatch_requires_its_work_mode_and_rejects_tampered_binding"
        ),
        "failover dispatch admission passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, request, op) = ready(kind, 251);
        let before = snapshot(&case.model);
        let ordinary = Working::begin().unwrap();
        assert!(
            ordinary
                .bind_plan(plan(&case, &request, CarrierCallKind::Submit).unwrap())
                .is_err()
        );
        available();
        let working = Working::begin_failover().unwrap();
        let prepared = working
            .bind_plan(plan(&case, &request, CarrierCallKind::Submit).unwrap())
            .unwrap();
        assert!(native_role_admission::working().is_err());
        assert!(matches!(
            prepared.plan_for_test(),
            DispatchPlan::Call { sequence: 2, .. }
        ));
        drop(prepared);
        available();
        assert_snapshot_unchanged(&case.model, &before);
        assert!(request.check_dispatch_time(799).is_err());
        request.check_dispatch_time(800).unwrap();
        let sealed = case
            .model
            .route_failover_v1(op, 2)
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
        for action in [
            CarrierCallKind::Submit,
            CarrierCallKind::Cancel,
            CarrierCallKind::Reconcile,
        ] {
            assert!(plan(&case, &request, action).is_err());
        }
        assert_snapshot_unchanged(&case.model, &before);
        available();
    }
    println!("failover dispatch admission passed");
}
