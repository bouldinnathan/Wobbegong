//! Genuine retained ACK selection with real pools; no native I/O acceptance.
use super::*;
use crate::integration_evidence::{
    OwnedCarrierIntentV1, device_bound_recovery as recovered_device,
    first_device::native_custody,
    native_carrier_admission::{
        Prepared, Working,
        tests::{accept_original, available, cancellation, isolated},
    },
    native_role_admission, owned_carrier_dispatch,
};
use wobbegong_secure_repository::CarrierCallKind;

fn prepare(case: &Case, intent: &Intent) -> Result<Prepared, EndpointError> {
    let working = Working::begin()?;
    let keys = case.kind.keys();
    let request = intent.request()?;
    let intent = OwnedCarrierIntentV1::IncomingAck(&request);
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
                CarrierCallKind::Submit,
                &keys,
                &OwnedSender {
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
            CarrierCallKind::Submit,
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
fn both_ack_owners_hold_authenticated_plan_work_without_requeueing() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CARRIER_ACK_WORK_CHILD",
        concat!(
            module_path!(),
            "::both_ack_owners_hold_authenticated_plan_work_without_requeueing"
        ),
        "ACK carrier work passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        assert!(prepare(&case, &intent).is_err());
        available();
        let queued = queue(&mut case, &intent).unwrap();
        let before = snapshot(&case.model);
        cancellation(|| prepare(&case, &intent));
        let mut retained = Vec::new();
        for _ in 0..8 {
            retained.push(native_role_admission::opening().unwrap().retained);
        }
        assert!(prepare(&case, &intent).is_err());
        available();
        drop(retained.pop());
        let held = prepare(&case, &intent).unwrap();
        let owned_carrier_dispatch::Plan::Call { submission, .. } = held.plan_for_test() else {
            panic!("expected original ACK claim");
        };
        assert!(
            submission == queued.submission(),
            "ACK selection changed sealed bytes"
        );
        install(&mut case, held.working_for_test()).unwrap();
        assert!(install(&mut case, held.working_for_test()).is_err());
        same_snapshot(&case.model, &before);
        drop(held);
        drop(retained);
        available();
        let held = prepare(&case, &intent).unwrap();
        accept_original(&mut case.model, &held);
        drop(held);
        let before = snapshot(&case.model);
        let cached = prepare(&case, &intent).unwrap();
        assert!(matches!(
            cached.plan_for_test(),
            owned_carrier_dispatch::Plan::Cached(_)
        ));
        drop(cached);
        available();
        same_snapshot(&case.model, &before);
        same_queue(&queued, &queue(&mut case, &intent).unwrap());
        same_snapshot(&case.model, &before);
    }
    println!("ACK carrier work passed");
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
fn file(
    case: &Case,
    intent: &Intent,
) -> Result<crate::integration_evidence::native_carrier_admission::FilePrepared, EndpointError> {
    let working = Working::begin()?;
    let keys = case.kind.keys();
    let request = intent.request()?;
    let intent = OwnedCarrierIntentV1::IncomingAck(&request);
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
                &OwnedSender {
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
fn both_ack_file_outputs_keep_exact_ciphertext_and_work_until_publication() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CARRIER_ACK_FILE_CHILD",
        concat!(
            module_path!(),
            "::both_ack_file_outputs_keep_exact_ciphertext_and_work_until_publication"
        ),
        "ACK file work passed",
    ) {
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let (mut case, _, _, _, intent) = consumed(kind);
        let queued = queue(&mut case, &intent).unwrap();
        assert!(file(&case, &intent).is_err());
        available();
        let held = prepare(&case, &intent).unwrap();
        accept_original(&mut case.model, &held);
        drop(held);
        let before = snapshot(&case.model);
        cancellation(|| file(&case, &intent));
        let output = file(&case, &intent).unwrap();
        install(&mut case, output.working()).unwrap();
        assert!(native_role_admission::working().is_err());
        assert!(
            output.submission().unwrap() == queued.submission(),
            "ACK file preparation changed sealed bytes"
        );
        assert!(
            output.publish().unwrap() == *queued.submission(),
            "ACK file publication changed sealed bytes"
        );
        available();
        same_snapshot(&case.model, &before);
    }
    println!("ACK file work passed");
}
