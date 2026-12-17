//! Genuine restored route preparation and real pools, not native I/O acceptance.
use super::*;
use crate::integration_evidence::{
    device_bound_recovery as recovered_device,
    first_device::native_custody,
    native_carrier_admission::tests::{available, cancellation, isolated},
    native_role_admission,
    native_route_admission::{Prepared, Working},
    owned_routes,
};

fn prepare(
    case: &Case,
    operation: owned_routes::Operation<'_>,
) -> Result<Prepared<owned_routes::Prepared>, EndpointError> {
    let working = Working::begin()?;
    let keys = case.kind.keys();
    let value = match case.kind {
        Kind::First => {
            let current = native_custody::restore_route_roles(
                &case.model,
                case.model.anchor(),
                &keys,
                &working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owned_routes::prepare(
                &case.model,
                case.model.anchor(),
                operation,
                &keys,
                &owned_routes::RouteOwner {
                    history: &current.history,
                    device: current.roles.device,
                    route: &current.roles.route,
                },
            )?
        }
        Kind::Recovered => {
            recovered_device::prepare_native_route_for_test(&case.model, operation, &keys, &working)
                .map_err(|_| EndpointError::InvalidSessionState)?
        }
    };
    working.bind(value)
}

fn install(case: &mut Case, working: &Working) -> Result<(), EndpointError> {
    match &mut case.owner {
        Owner::First(owner) => {
            let roles = native_custody::restore_route_roles(
                &case.model,
                case.model.anchor(),
                &case.kind.keys(),
                working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owner.unlocked = Some(roles);
        }
        Owner::Recovered(owner) => recovered_device::install_native_route_for_test(
            owner,
            &case.model,
            &case.kind.keys(),
            working,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    }
    Ok(())
}

#[test]
fn both_route_owners_hold_work_through_commit_retry_selection_and_publication() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_ROUTE_LIFETIME_CHILD",
        concat!(
            module_path!(),
            "::both_route_owners_hold_work_through_commit_retry_selection_and_publication"
        ),
        "route lifetime passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let bytes = issue(&case, contact);
        let q = query(&case, 800);
        let request = OwnedRouteAcceptRequestV1::new(q, bytes.as_bytes()).unwrap();
        let before = snapshot(&case.model);
        assert!(prepare(&case, owned_routes::Operation::Select(&q)).is_err());
        available();
        cancellation(|| prepare(&case, owned_routes::Operation::Accept(&request)));
        assert_snapshot_unchanged(&case.model, &before);
        let mut prepared = prepare(&case, owned_routes::Operation::Accept(&request)).unwrap();
        let transaction = prepared.take_transaction().unwrap().unwrap();
        assert!(native_role_admission::working().is_err());
        let commit = case.model.transact(transaction).unwrap();
        install(&mut case, prepared.working()).unwrap();
        let committed = prepared.finish(Some(commit), case.model.anchor()).unwrap();
        assert!(native_role_admission::working().is_err());
        let outcome = committed.publish().unwrap();
        assert!(outcome.contract_commit().is_some());
        let same_route = outcome.bundle().route() == &case.route;
        assert!(same_route, "accepted route changed");
        available();
        let after = snapshot(&case.model);
        for operation in [
            owned_routes::Operation::Accept(&request),
            owned_routes::Operation::Select(&q),
        ] {
            cancellation(|| prepare(&case, operation));
            let mut prepared = prepare(&case, operation).unwrap();
            assert!(prepared.take_transaction().unwrap().is_none());
            install(&mut case, prepared.working()).unwrap();
            let committed = prepared.finish(None, case.model.anchor()).unwrap();
            assert!(native_role_admission::working().is_err());
            let selected = committed.publish().unwrap();
            assert!(selected.contract_commit().is_none());
            let same_route = selected.bundle().route() == outcome.bundle().route();
            assert!(same_route, "selected route changed");
            available();
        }
        cancellation(|| {
            let mut prepared = prepare(&case, owned_routes::Operation::Select(&q))?;
            assert!(prepared.take_transaction()?.is_none());
            prepared.finish(None, case.model.anchor())
        });
        let expired = query(&case, 10_000);
        assert!(prepare(&case, owned_routes::Operation::Select(&expired)).is_err());
        available();
        assert_snapshot_unchanged(&case.model, &after);
    }
    println!("route lifetime passed");
}

#[test]
fn both_route_owners_require_real_retained_capacity_before_decode_and_restore() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_ROUTE_CAPACITY_CHILD",
        concat!(
            module_path!(),
            "::both_route_owners_require_real_retained_capacity_before_decode_and_restore"
        ),
        "route capacity passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        let bytes = issue(&case, contact);
        let request = OwnedRouteAcceptRequestV1::new(query(&case, 800), bytes.as_bytes()).unwrap();
        let before = snapshot(&case.model);
        let mut retained = Vec::new();
        for _ in 0..8 {
            retained.push(native_role_admission::opening().unwrap().retained);
        }
        assert!(prepare(&case, owned_routes::Operation::Accept(&request)).is_err());
        available();
        drop(retained.pop());
        let prepared = prepare(&case, owned_routes::Operation::Accept(&request)).unwrap();
        install(&mut case, prepared.working()).unwrap();
        assert!(install(&mut case, prepared.working()).is_err());
        assert!(prepared.finish(None, case.model.anchor()).is_err());
        available();
        drop(retained);
        assert_snapshot_unchanged(&case.model, &before);
    }
    println!("route capacity passed");
}
