//! Actual restoration and process-local pool lifetime; no native I/O claim.
use super::*;
use crate::integration_evidence::{
    device_bound_recovery,
    first_device::native_custody,
    native_carrier_admission::tests::{available, cancellation, isolated},
    native_role_admission,
    native_route_admission::{Prepared, Working},
    owned_dm, owned_failover, owned_routes,
};
fn prepare(
    case: &Case,
    request: &OwnedRouteFailoverRequestV1,
    failover: bool,
) -> Result<Prepared<owned_failover::Prepared>, EndpointError> {
    let work = if failover {
        Working::begin_failover()?
    } else {
        Working::begin()?
    };
    let keys = case.kind.keys();
    let value = match case.kind {
        Kind::First => {
            let current =
                native_custody::restore_route_roles(&case.model, case.model.anchor(), &keys, &work)
                    .map_err(|_| EndpointError::InvalidSessionState)?;
            owned_failover::prepare(
                &case.model,
                case.model.anchor(),
                request,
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
            )?
        }
        Kind::Recovered => device_bound_recovery::prepare_native_failover_for_test(
            &case.model,
            request,
            &keys,
            &work,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    };
    work.bind(value)
}
#[test]
fn both_failover_owners_hold_admission_through_commit_retry_and_publication() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_FAILOVER_LIFETIME_CHILD",
        concat!(
            module_path!(),
            "::both_failover_owners_hold_admission_through_commit_retry_and_publication"
        ),
        "failover lifetime passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let plan = case.plan(246, "public native failover admission", true);
        let original = case.apply(&plan).unwrap();
        let operation = original.submissions()[0].durable_operation_id();
        case.route.route_handle = OpaqueRouteHandle::from_bytes([79; 32]);
        case.route.route_epoch = 2;
        let encoded = issue(&case, contact);
        let q = query(&case, 800);
        accept(&mut case, encoded.as_bytes(), q).unwrap();
        let req = request(&case, plan.event, operation, 1, 800);
        let before = snapshot(&case.model);
        // An ordinary route lease cannot bind the larger preparation type.
        assert!(prepare(&case, &req, false).is_err());
        available();
        assert_snapshot_unchanged(&case.model, &before);
        cancellation(|| prepare(&case, &req, true));
        available();
        assert_snapshot_unchanged(&case.model, &before);
        let mut prepared = prepare(&case, &req, true).unwrap();
        assert!(native_role_admission::working().is_err());
        let transaction = prepared.take_transaction().unwrap().unwrap();
        let commit = case.model.transact(transaction).unwrap();
        let committed = prepared.finish(Some(commit), case.model.anchor()).unwrap();
        assert!(native_role_admission::working().is_err());
        let result = committed.publish().unwrap();
        assert!(result.contract_commit().is_some());
        available();
        case.restart();
        let before = snapshot(&case.model);
        let mut retry = prepare(&case, &req, true).unwrap();
        assert!(retry.take_transaction().unwrap().is_none());
        assert!(native_role_admission::working().is_err());
        let result_retry = retry
            .finish(None, case.model.anchor())
            .unwrap()
            .publish()
            .unwrap();
        available();
        assert_eq!(result_retry.submission(), result.submission());
        assert_snapshot_unchanged(&case.model, &before);
    }
    println!("failover lifetime passed");
}
