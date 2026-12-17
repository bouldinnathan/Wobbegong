use super::*;
use std::{
    future::Future,
    task::{Context, Waker},
};

pub(in crate::integration_evidence) fn isolated(variable: &str, name: &str, marker: &str) -> bool {
    if std::env::var_os(variable).is_some() {
        return false;
    }
    let result = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            name.strip_prefix("wobbegong_secure_endpoint::").unwrap(),
            "--nocapture",
        ])
        .env(variable, "1")
        .output()
        .unwrap();
    assert!(
        result.status.success(),
        "isolated carrier admission failed: {} {}",
        String::from_utf8_lossy(&result.stdout),
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(String::from_utf8_lossy(&result.stdout).contains(marker));
    true
}

pub(in crate::integration_evidence) fn available() {
    assert!(native_role_admission::working().is_ok());
}

pub(in crate::integration_evidence) fn cancellation<T: Send + 'static>(
    prepare: impl Fn() -> Result<T, EndpointError>,
) {
    let occupied = native_role_admission::working().unwrap();
    assert!(prepare().is_err());
    drop(occupied);
    let value = prepare().unwrap();
    assert!(native_role_admission::working().is_err());
    drop(async move { drop(value) });
    available();
    let value = prepare().unwrap();
    let mut pending = Box::pin(async move {
        std::future::pending::<()>().await;
        drop(value);
    });
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(native_role_admission::working().is_err());
    drop(pending);
    available();
    let value = prepare().unwrap();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        ready_tx.send(()).unwrap();
        release_rx.recv().unwrap();
        drop(value);
    });
    ready_rx.recv().unwrap();
    assert!(native_role_admission::working().is_err());
    release_tx.send(()).unwrap();
    worker.join().unwrap();
    available();
}

pub(in crate::integration_evidence) fn accept_original(
    model: &mut wobbegong_secure_repository::RepositoryContractModel,
    prepared: &Prepared,
) {
    use wobbegong_carrier_api::{CarrierEvidence, CarrierReceipt, OpaqueReceiptId, Reconciliation};
    use wobbegong_secure_repository::{
        CarrierCallCompletion, CarrierCallOutcome, RepositoryMutation, RepositoryTransaction,
    };
    let Plan::Call {
        transaction,
        submission,
        ..
    } = prepared.plan_for_test()
    else {
        panic!("expected original claim plan");
    };
    let operation = submission.durable_operation_id();
    model.transact(transaction.clone()).unwrap();
    let claim = model.carrier_call(operation, 1).unwrap().claim().unwrap();
    let receipt = CarrierReceipt::new(
        operation,
        OpaqueReceiptId::from_opaque_bytes([71; 32]).unwrap(),
        CarrierEvidence::Accepted,
    );
    let complete = RepositoryTransaction::new_canonical(
        model.profile(),
        model.anchor(),
        vec![RepositoryMutation::CompleteCarrierCall(
            CarrierCallCompletion::new(
                claim,
                CarrierCallOutcome::Definitive(Reconciliation::Accepted(receipt)),
            )
            .unwrap(),
        )],
    )
    .unwrap();
    model.transact(complete).unwrap();
    assert_eq!(model.verified_device_ack_count(operation), 0);
}

#[test]
fn fixed_completed_phase_retains_work_until_publication_or_drop() {
    if isolated(
        "WOBBEGONG_SYNTHETIC_CARRIER_PUBLICATION_CHILD",
        concat!(
            module_path!(),
            "::fixed_completed_phase_retains_work_until_publication_or_drop"
        ),
        "carrier publication ownership passed",
    ) {
        return;
    }
    // Private fixed phase fixture only. Genuine commit/custody is exercised by
    // native campaigns; production has no constructor accepting caller state.
    cancellation(|| {
        Ok(Committed {
            value: OwnedCarrierStateV1::InFlight,
            working: Working::begin()?,
        })
    });
    let value = Committed {
        value: OwnedCarrierStateV1::InFlight,
        working: Working::begin().unwrap(),
    };
    assert!(native_role_admission::working().is_err());
    assert_eq!(value.publish().unwrap(), OwnedCarrierStateV1::InFlight);
    available();
    println!("carrier publication ownership passed");
}

#[test]
fn fixed_carrier_phases_cover_full_retry_fanout_and_restore_overlap() {
    restored_roles::check_carrier().unwrap();
    let preparation = restored_roles::carrier_preparation_bound();
    let output = restored_roles::carrier_output_limit().unwrap();
    assert!(
        preparation
            > (super::super::MAX_RECIPIENT_DEVICES + 1) * super::super::MAX_SEALED_DELIVERY_BYTES
    );
    assert!(preparation < restored_roles::WORKING_BYTES);
    assert!(output > super::super::MAX_SEALED_DELIVERY_BYTES + 64 * 1024);
    assert!(check_output::<Prepared>(usize::MAX).is_err());
    assert!(check_output::<Prepared>(output).is_err());
    check_output::<Prepared>(output - size_of::<Prepared>()).unwrap();
    assert_eq!(restored_roles::WORKING_BYTES, 32 * 1024 * 1024);
    assert_eq!(restored_roles::RETAINED_BYTES, 2 * 1024 * 1024);
    println!("Carrier preparation bound {preparation}; output allowance {output}");
}
