//! Real retained DM authentication and shared admission, not native I/O evidence.
use super::*;
use crate::integration_evidence::{
    OwnedCarrierIntentV1, OwnedCarrierStateV1, device_bound_recovery as recovered_device,
    first_device::native_custody,
    native_carrier_admission::{
        Prepared, Working,
        tests::{accept_original, available, cancellation, isolated},
    },
    native_role_admission, owned_carrier_dispatch,
};
use wobbegong_carrier_api::{DurableOperationId, Reconciliation};
use wobbegong_secure_repository::CarrierCallKind;

fn request<'a>(case: &'a Case, plan: &'a Plan) -> Result<OwnedDmRequestV1<'a>, EndpointError> {
    OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        plan.event,
        plan.generation,
        &plan.body,
        verified(&case.peer.owner),
        ExpiryBucket::new(800).unwrap(),
        &plan.routes,
        &plan.bootstrap,
        800,
    )
}

fn prepare(
    case: &Case,
    plan: &Plan,
    operation: DurableOperationId,
    kind: CarrierCallKind,
) -> Result<Prepared, EndpointError> {
    let working = Working::begin()?;
    let keys = case.kind.keys();
    let request = request(case, plan)?;
    let intent = OwnedCarrierIntentV1::Dm {
        request: &request,
        operation,
    };
    let value = match case.kind {
        Kind::First => {
            let current = native_custody::restore_carrier_roles(
                &case.model,
                case.model.anchor(),
                &keys,
                &working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owned_carrier_dispatch::prepare(
                &case.model,
                case.model.anchor(),
                &intent,
                kind,
                &keys,
                &crate::integration_evidence::owned_dm::OwnedSender {
                    account: &current.roles.olm,
                    authorization: &current.roles.authorization,
                    history: &current.history,
                    device: current.roles.device,
                },
            )?
        }
        Kind::Recovered => recovered_device::prepare_native_carrier_for_test(
            &case.model,
            &intent,
            kind,
            &keys,
            &working,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    };
    working.bind_plan(value)
}

fn install(case: &mut Case, working: &Working) -> Result<(), EndpointError> {
    match &mut case.owner {
        Owner::First(owner) => {
            let roles = native_custody::restore_carrier_roles(
                &case.model,
                case.model.anchor(),
                &case.kind.keys(),
                working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owner.unlocked = Some(roles);
        }
        Owner::Recovered(owner) => recovered_device::install_native_carrier_for_test(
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
fn both_dm_owners_hold_original_plan_work_and_restore_capacity_through_cancellation() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CARRIER_DM_WORK_CHILD",
        concat!(
            module_path!(),
            "::both_dm_owners_hold_original_plan_work_and_restore_capacity_through_cancellation"
        ),
        "DM carrier work passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let plan = case.plan(215, "synthetic retained carrier DM", true);
        let missing = DurableOperationId::from_opaque_bytes([31; 32]).unwrap();
        assert!(prepare(&case, &plan, missing, CarrierCallKind::Submit).is_err());
        available();
        let result = case.apply(&plan).unwrap();
        let operation = result.submissions()[0].durable_operation_id();
        let before = snapshot(&case.model);
        cancellation(|| prepare(&case, &plan, operation, CarrierCallKind::Submit));
        let mut retained = Vec::new();
        for _ in 0..8 {
            retained.push(native_role_admission::opening().unwrap().retained);
        }
        assert!(prepare(&case, &plan, operation, CarrierCallKind::Submit).is_err());
        available();
        drop(retained.pop());
        let held = prepare(&case, &plan, operation, CarrierCallKind::Submit).unwrap();
        assert!(native_role_admission::working().is_err());
        install(&mut case, held.working_for_test()).unwrap();
        assert!(install(&mut case, held.working_for_test()).is_err());
        assert_snapshot_unchanged(&case.model, &before);
        accept_original(&mut case.model, &held);
        drop(held);
        drop(retained);
        available();
        let before = snapshot(&case.model);
        for kind in [CarrierCallKind::Submit, CarrierCallKind::Reconcile] {
            let held = prepare(&case, &plan, operation, kind).unwrap();
            assert!(matches!(
                held.plan_for_test(),
                owned_carrier_dispatch::Plan::Cached(OwnedCarrierStateV1::Definitive(
                    Reconciliation::Accepted(_)
                ))
            ));
            assert!(native_role_admission::working().is_err());
            drop(held);
            available();
        }
        cancellation(|| prepare(&case, &plan, operation, CarrierCallKind::Cancel));
        let mut wrong = plan.clone();
        wrong.body.push('!');
        assert!(prepare(&case, &wrong, operation, CarrierCallKind::Submit).is_err());
        available();
        assert_snapshot_unchanged(&case.model, &before);
    }
    println!("DM carrier work passed");
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
fn file(
    case: &Case,
    plan: &Plan,
    operation: DurableOperationId,
) -> Result<crate::integration_evidence::native_carrier_admission::FilePrepared, EndpointError> {
    let working = Working::begin()?;
    let keys = case.kind.keys();
    let request = request(case, plan)?;
    let intent = OwnedCarrierIntentV1::Dm {
        request: &request,
        operation,
    };
    let value = match case.kind {
        Kind::First => {
            let current = native_custody::restore_carrier_roles(
                &case.model,
                case.model.anchor(),
                &keys,
                &working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owned_carrier_dispatch::prepare_file_export(
                &case.model,
                case.model.anchor(),
                &intent,
                &keys,
                &crate::integration_evidence::owned_dm::OwnedSender {
                    account: &current.roles.olm,
                    authorization: &current.roles.authorization,
                    history: &current.history,
                    device: current.roles.device,
                },
                800,
            )?
        }
        Kind::Recovered => recovered_device::prepare_native_carrier_file_for_test(
            &case.model,
            &intent,
            &keys,
            &working,
            800,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    };
    working.bind_file(value)
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
#[test]
fn both_dm_file_outputs_hold_work_until_exact_publication() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CARRIER_DM_FILE_CHILD",
        concat!(
            module_path!(),
            "::both_dm_file_outputs_hold_work_until_exact_publication"
        ),
        "DM file work passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind, true);
        let plan = case.plan(216, "synthetic admitted file DM", true);
        let result = case.apply(&plan).unwrap();
        let expected = &result.submissions()[0];
        let operation = expected.durable_operation_id();
        assert!(file(&case, &plan, operation).is_err());
        available();
        let held = prepare(&case, &plan, operation, CarrierCallKind::Submit).unwrap();
        accept_original(&mut case.model, &held);
        drop(held);
        let before = snapshot(&case.model);
        cancellation(|| file(&case, &plan, operation));
        let output = file(&case, &plan, operation).unwrap();
        install(&mut case, output.working()).unwrap();
        assert!(native_role_admission::working().is_err());
        assert!(
            output.submission().unwrap() == expected,
            "file preparation changed sealed bytes"
        );
        assert!(
            output.publish().unwrap() == *expected,
            "file publication changed sealed bytes"
        );
        available();
        assert_snapshot_unchanged(&case.model, &before);
    }
    println!("DM file work passed");
}
