//! Genuine incoming cryptography with actual native pools; no SQL/custody claim.
use super::*;
use crate::integration_evidence::{
    device_bound_recovery as recovered_device,
    first_device::native_custody,
    native_incoming_admission::{Prepared, Working},
    native_role_admission,
};
use std::{
    future::Future,
    task::{Context, Waker},
};

fn prepare(case: &Case, input: &Input) -> Result<Prepared, EndpointError> {
    let working = Working::begin()?;
    let keys = case.kind.keys();
    let request = input.request()?;
    owned_receive::preflight(&request, case.owner.device(), case.owner.history())?;
    let value = match case.kind {
        Kind::First => {
            let current = native_custody::restore_incoming_roles(
                &case.model,
                case.model.anchor(),
                &keys,
                &working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owned_receive::prepare_native(
                &case.model,
                case.model.anchor(),
                &request,
                &keys,
                &OwnedSender {
                    account: &current.roles.olm,
                    authorization: &current.roles.authorization,
                    history: &current.history,
                    device: current.roles.device,
                },
                &current.roles.route,
            )?
        }
        Kind::Recovered => recovered_device::prepare_native_incoming_for_test(
            &case.model,
            &request,
            &keys,
            &working,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    };
    working.bind(value)
}

fn install(case: &mut Case, working: &Working) -> Result<(), EndpointError> {
    match &mut case.owner {
        Owner::First(owner) => {
            let roles = native_custody::restore_incoming_roles(
                &case.model,
                case.model.anchor(),
                &case.kind.keys(),
                working,
            )
            .map_err(|_| EndpointError::InvalidSessionState)?;
            owner.unlocked = Some(roles);
        }
        Owner::Recovered(owner) => recovered_device::install_native_incoming_for_test(
            owner,
            &case.model,
            &case.kind.keys(),
            working,
        )
        .map_err(|_| EndpointError::InvalidSessionState)?,
    }
    Ok(())
}

fn available() {
    assert!(native_role_admission::working().is_ok());
}

#[test]
#[allow(clippy::too_many_lines)] // Observe the actual process-wide pools in one isolated child.
fn actual_incoming_work_covers_both_roles_consumption_retry_commit_and_cancellation() {
    const CHILD: &str = "WOBBEGONG_SYNTHETIC_INCOMING_ADMISSION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::actual_incoming_work_covers_both_roles_consumption_retry_commit_and_cancellation"
        );
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                name.strip_prefix("wobbegong_secure_endpoint::").unwrap(),
                "--nocapture",
            ])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "isolated incoming admission failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(
            String::from_utf8_lossy(&result.stdout).contains("actual incoming admission passed")
        );
        return;
    }
    for kind in [Kind::First, Kind::Recovered] {
        let mut case = Case::new(kind);
        let packet = case.send(215, BODY, true);
        let input = case.input(&packet);
        let before = snapshot(&case.model);
        let occupied = native_role_admission::working().unwrap();
        assert!(prepare(&case, &input).is_err());
        drop(occupied);
        let mut retained = Vec::new();
        for _ in 0..8 {
            retained.push(native_role_admission::opening().unwrap().retained);
        }
        assert!(prepare(&case, &input).is_err());
        available();
        drop(retained.pop());
        let prepared = prepare(&case, &input).unwrap();
        assert!(native_role_admission::working().is_err());
        let unpolled = async move { drop(prepared) };
        drop(unpolled);
        available();
        let prepared = prepare(&case, &input).unwrap();
        let mut pending = Box::pin(async move {
            std::future::pending::<()>().await;
            drop(prepared);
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
        let prepared = prepare(&case, &input).unwrap();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            ready_tx.send(()).unwrap();
            release_rx.recv().unwrap();
            drop(prepared);
        });
        ready_rx.recv().unwrap();
        assert!(native_role_admission::working().is_err());
        release_tx.send(()).unwrap();
        worker.join().unwrap();
        available();
        same_snapshot(&case.model, &before);
        assert!(prepare(&case, &input).unwrap().finish(None).is_err());
        available();
        let original_revision = case.model.local_olm_account().unwrap().revision();
        let mut prepared = prepare(&case, &input).unwrap();
        let transaction = prepared.take_transaction().unwrap().unwrap();
        let commit = case.model.transact(transaction).unwrap();
        assert_eq!(
            case.model.local_olm_account().unwrap().revision(),
            original_revision + 1
        );
        assert!(native_role_admission::working().is_err());
        install(&mut case, prepared.working()).unwrap();
        assert!(install(&mut case, prepared.working()).is_err());
        let receipt = prepared.finish(Some(commit)).unwrap();
        assert!(native_role_admission::working().is_err());
        let outcome = receipt.publish().unwrap();
        available();
        assert!(!outcome.is_duplicate());
        case.verify_stored(&packet, &outcome);
        drop(retained);
        case.reopen();
        case.inventory(1, 0);
        let after = snapshot(&case.model);
        let mut retry = prepare(&case, &input).unwrap();
        assert!(retry.take_transaction().unwrap().is_none());
        let receipt = retry.finish(None).unwrap();
        let mut pending = Box::pin(async move {
            std::future::pending::<()>().await;
            receipt.publish()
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
        let mut later = case.input(&packet);
        later.current = ExpiryBucket::new(850).unwrap();
        let mut retry = prepare(&case, &later).unwrap();
        assert!(retry.take_transaction().unwrap().is_none());
        let duplicate = retry.finish(None).unwrap().publish().unwrap();
        assert!(duplicate.is_duplicate());
        assert_eq!(duplicate.contract_commit(), outcome.contract_commit());
        assert_eq!(duplicate.canonical_event_digest(), packet.digest);
        same_snapshot(&case.model, &after);
        let mut damaged = case.input(&packet);
        *damaged.bytes.last_mut().unwrap() ^= 1;
        assert!(prepare(&case, &damaged).is_err());
        same_snapshot(&case.model, &after);
        available();
        // The subsequent genuine message uses the persisted session without
        // consuming or replacing the private prekey account again.
        let next = case.send(216, NEXT_BODY, false);
        let input = case.input(&next);
        let revision = case.model.local_olm_account().unwrap().revision();
        let mut prepared = prepare(&case, &input).unwrap();
        let transaction = prepared.take_transaction().unwrap().unwrap();
        let commit = case.model.transact(transaction).unwrap();
        assert_eq!(case.model.local_olm_account().unwrap().revision(), revision);
        install(&mut case, prepared.working()).unwrap();
        let receipt = prepared.finish(Some(commit)).unwrap();
        assert!(native_role_admission::working().is_err());
        let outcome = receipt.publish().unwrap();
        available();
        case.verify_stored(&next, &outcome);
        case.reopen();
        let after = snapshot(&case.model);
        let mut retry = prepare(&case, &input).unwrap();
        assert!(retry.take_transaction().unwrap().is_none());
        let duplicate = retry.finish(None).unwrap().publish().unwrap();
        assert!(duplicate.is_duplicate());
        assert_eq!(duplicate.contract_commit(), outcome.contract_commit());
        same_snapshot(&case.model, &after);
        case.owner.lock();
        let mut retained = Vec::new();
        for _ in 0..8 {
            retained.push(native_role_admission::opening().unwrap().retained);
        }
        assert!(native_role_admission::opening().is_err());
        drop(retained);
        available();
    }
    println!("actual incoming admission passed");
}
