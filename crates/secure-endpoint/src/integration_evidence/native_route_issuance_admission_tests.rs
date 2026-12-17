//! Genuine issued ciphertext/prekey claims and real pools, not native I/O proof.
use super::*;
use crate::integration_evidence::{
    device_bound_recovery as recovered_device,
    first_device::native_custody,
    native_carrier_admission::tests::{available, cancellation, isolated},
    native_role_admission,
    native_route_admission::{Prepared, Working},
    restored_roles,
};

fn raw(
    case: &Case,
    operation: owned_route_issuance::Operation<'_>,
    working: &Working,
) -> Result<owned_route_issuance::Prepared, EndpointError> {
    let keys = case.kind.keys();
    match case.kind {
        Kind::First => {
            let current = native_custody::restore_route_roles(
                &case.model,
                case.model.anchor(),
                &keys,
                working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owned_route_issuance::prepare(
                &case.model,
                case.model.anchor(),
                operation,
                &keys,
                &crate::integration_evidence::owned_dm::OwnedSender {
                    account: &current.roles.olm,
                    authorization: &current.roles.authorization,
                    history: &current.history,
                    device: current.roles.device,
                },
            )
        }
        Kind::Recovered => recovered_device::prepare_native_route_issuance_for_test(
            &case.model,
            operation,
            &keys,
            working,
        )
        .map_err(|_| EndpointError::InvalidSessionState),
    }
}

fn prepare(
    case: &Case,
    operation: owned_route_issuance::Operation<'_>,
) -> Result<Prepared<owned_route_issuance::Prepared>, EndpointError> {
    let working = Working::begin()?;
    let value = raw(case, operation, &working)?;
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
fn both_route_issuers_retain_work_through_bootstrap_commit_exact_retry_and_status() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_ROUTE_ISSUANCE_LIFETIME_CHILD",
        concat!(
            module_path!(),
            "::both_route_issuers_retain_work_through_bootstrap_commit_exact_retry_and_status"
        ),
        "route issuance lifetime passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, contact) = setup(kind);
        fill(&mut case, 1, 2);
        let q = query(&case, RouteDirection::Outbound);
        let request = request(q, 0, 1000, RouteBootstrapV1::OneTime);
        let operation = owned_route_issuance::Operation::Issue(&request);
        let before = snapshot(&case.model);
        cancellation(|| prepare(&case, operation));
        assert_snapshot_unchanged(&case.model, &before);
        let mut prepared = prepare(&case, operation).unwrap();
        let transaction = prepared.take_transaction().unwrap().unwrap();
        assert!(native_role_admission::working().is_err());
        let commit = case.model.transact(transaction).unwrap();
        install(&mut case, prepared.working()).unwrap();
        let committed = prepared.finish(Some(commit), case.model.anchor()).unwrap();
        assert!(native_role_admission::working().is_err());
        let owned_route_issuance::Outcome::Issued(issued) = committed.publish().unwrap() else {
            panic!("issued route required");
        };
        available();
        assert!(issued.contract_commit().is_some());
        assert!(open(&case, contact, &issued).bootstrap_prekey().is_some());
        let after = snapshot(&case.model);
        cancellation(|| {
            let mut prepared = prepare(&case, operation)?;
            assert!(prepared.take_transaction()?.is_none());
            prepared.finish(None, case.model.anchor())
        });
        let mut prepared = prepare(&case, operation).unwrap();
        assert!(prepared.take_transaction().unwrap().is_none());
        install(&mut case, prepared.working()).unwrap();
        let committed = prepared.finish(None, case.model.anchor()).unwrap();
        assert!(native_role_admission::working().is_err());
        let owned_route_issuance::Outcome::Issued(retry) = committed.publish().unwrap() else {
            panic!("issued retry required");
        };
        assert!(retry.contract_commit().is_none());
        let same_ciphertext = retry.bundle().as_bytes() == issued.bundle().as_bytes();
        assert!(same_ciphertext, "route retry ciphertext changed");
        assert!(open(&case, contact, &retry).bootstrap_prekey().is_some());
        available();
        let status = owned_route_issuance::Operation::Status(&q);
        cancellation(|| prepare(&case, status));
        let mut prepared = prepare(&case, status).unwrap();
        assert!(prepared.take_transaction().unwrap().is_none());
        install(&mut case, prepared.working()).unwrap();
        let committed = prepared.finish(None, case.model.anchor()).unwrap();
        assert!(native_role_admission::working().is_err());
        let owned_route_issuance::Outcome::Status(status) = committed.publish().unwrap() else {
            panic!("issuance status required");
        };
        assert_eq!(status.epoch(), 1);
        available();
        assert_snapshot_unchanged(&case.model, &after);
    }
    println!("route issuance lifetime passed");
}

#[test]
fn both_route_issuers_require_retained_capacity_and_reject_sparse_ciphertext_capacity() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_ROUTE_ISSUANCE_CAPACITY_CHILD",
        concat!(
            module_path!(),
            "::both_route_issuers_require_retained_capacity_and_reject_sparse_ciphertext_capacity"
        ),
        "route issuance capacity passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        fill(&mut case, 1, 2);
        let q = query(&case, RouteDirection::Outbound);
        let request = request(q, 0, 1000, RouteBootstrapV1::OneTime);
        let operation = owned_route_issuance::Operation::Issue(&request);
        let before = snapshot(&case.model);
        let mut retained = Vec::new();
        for _ in 0..8 {
            retained.push(native_role_admission::opening().unwrap().retained);
        }
        assert!(prepare(&case, operation).is_err());
        available();
        drop(retained.pop());
        let prepared = prepare(&case, operation).unwrap();
        install(&mut case, prepared.working()).unwrap();
        assert!(install(&mut case, prepared.working()).is_err());
        drop(prepared);
        drop(retained);
        available();
        let working = Working::begin().unwrap();
        let mut oversized = raw(&case, operation, &working).unwrap();
        let original = oversized.native_backing_bound().unwrap();
        let limit = restored_roles::route_output_limit().unwrap();
        oversized.reserve_output_for_test(limit);
        assert!(oversized.native_backing_bound().unwrap() > limit);
        assert!(oversized.native_backing_bound().unwrap() > original);
        assert!(working.bind(oversized).is_err());
        available();
        assert_snapshot_unchanged(&case.model, &before);
    }
    println!("route issuance capacity passed");
}

#[test]
fn both_route_issuers_preserve_commit_refusal_and_release_unpublished_work() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_ROUTE_ISSUANCE_REFUSAL_CHILD",
        concat!(
            module_path!(),
            "::both_route_issuers_preserve_commit_refusal_and_release_unpublished_work"
        ),
        "route issuance refusal passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _) = setup(kind);
        fill(&mut case, 1, 2);
        let request = request(
            query(&case, RouteDirection::Outbound),
            0,
            1000,
            RouteBootstrapV1::OneTime,
        );
        let operation = owned_route_issuance::Operation::Issue(&request);
        let before = snapshot(&case.model);
        let prepared = prepare(&case, operation).unwrap();
        assert!(prepared.finish(None, case.model.anchor()).is_err());
        available();
        let mut prepared = prepare(&case, operation).unwrap();
        drop(prepared.take_transaction().unwrap().unwrap());
        assert!(prepared.finish(None, case.model.anchor()).is_err());
        available();
        assert_snapshot_unchanged(&case.model, &before);
    }
    println!("route issuance refusal passed");
}
