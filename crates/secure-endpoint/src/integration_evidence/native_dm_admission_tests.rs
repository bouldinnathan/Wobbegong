//! Genuine model preparation with the actual native pools; no SQL/custody claim.
use super::*;
use crate::integration_evidence::{
    first_device::native_custody,
    native_dm_admission::{Prepared, Working},
    native_role_admission,
    owned_dm::{DmOutput, OwnedSender, Preparation},
};
use std::{
    future::Future,
    task::{Context, Waker},
};

fn prepare(case: &Case, plan: &Plan, output: DmOutput) -> Result<Prepared, EndpointError> {
    let working = Working::begin()?;
    let keys = storage_keys();
    let current =
        native_custody::restore_dm_roles(&case.model, case.model.anchor(), &keys, &working)
            .map_err(|_| EndpointError::InvalidSessionState)?;
    let request = OwnedDmRequestV1::new(
        ConversationId::from_bytes([41; 32]),
        plan.event,
        plan.generation,
        &plan.body,
        verified(&case.peer.owner),
        ExpiryBucket::new(800).unwrap(),
        &plan.routes,
        &plan.bootstrap,
        800,
    )?;
    let input = Preparation::Owned(&request);
    let sender = OwnedSender {
        account: &current.roles.olm,
        authorization: &current.roles.authorization,
        history: &current.history,
        device: current.roles.device,
    };
    input.check_native(&case.model, case.model.anchor(), &keys, &sender)?;
    let value = input.prepare(
        &case.model,
        case.model.anchor(),
        &keys,
        &sender,
        &current.roles.route,
    )?;
    let value = output.prepare(value)?;
    drop(current);
    working.bind(value)
}

fn available() {
    assert!(native_role_admission::working().is_ok());
}

#[test]
#[allow(clippy::too_many_lines)] // Observe the real shared pools in one isolated process.
fn actual_dm_work_follows_prepare_commit_restore_publication_and_cancellation() {
    const CHILD: &str = "WOBBEGONG_SYNTHETIC_DM_ADMISSION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::actual_dm_work_follows_prepare_commit_restore_publication_and_cancellation"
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
            "isolated DM admission failed: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert!(String::from_utf8_lossy(&result.stdout).contains("actual DM admission passed"));
        return;
    }
    let mut case = Case::new(Kind::First, true);
    let plan = case.plan(213, "synthetic admitted DM", true);
    let before = snapshot(&case.model);
    let occupied = native_role_admission::working().unwrap();
    assert!(prepare(&case, &plan, DmOutput::Full).is_err());
    drop(occupied);
    let mut retained = Vec::new();
    for _ in 0..8 {
        retained.push(native_role_admission::opening().unwrap().retained);
    }
    // Initial temporary restoration still needs retained capacity before mutation.
    assert!(prepare(&case, &plan, DmOutput::Full).is_err());
    available();
    drop(retained.pop());
    let prepared = prepare(&case, &plan, DmOutput::Full).unwrap();
    assert!(native_role_admission::working().is_err());
    let unpolled = async move { drop(prepared) };
    drop(unpolled);
    available();
    let prepared = prepare(&case, &plan, DmOutput::Full).unwrap();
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
    let prepared = prepare(&case, &plan, DmOutput::Full).unwrap();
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
    assert_snapshot_unchanged(&case.model, &before);
    // An unconsumed real transaction cannot become a receipt.
    assert!(
        prepare(&case, &plan, DmOutput::Full)
            .unwrap()
            .finish(None)
            .is_err()
    );
    available();
    let mut prepared = prepare(&case, &plan, DmOutput::Full).unwrap();
    let transaction = prepared.take_transaction().unwrap().unwrap();
    let committed = case.model.transact(transaction).unwrap();
    assert!(native_role_admission::working().is_err());
    let restored = native_custody::restore_dm_roles(
        &case.model,
        case.model.anchor(),
        &storage_keys(),
        prepared.working(),
    )
    .unwrap();
    // All eight retained slots are now occupied, while the same work is held.
    assert!(
        native_custody::restore_dm_roles(
            &case.model,
            case.model.anchor(),
            &storage_keys(),
            prepared.working(),
        )
        .is_err()
    );
    let receipt = prepared.finish(Some(committed)).unwrap();
    assert!(native_role_admission::working().is_err());
    let Owner::First(owner) = &mut case.owner else {
        unreachable!()
    };
    owner.unlocked = Some(restored);
    let result = receipt.publish().unwrap().into_full().unwrap();
    available();
    case.decrypt_and_verify(&result, &plan);
    drop(retained);
    case.restart();
    let after = snapshot(&case.model);
    let mut retry = prepare(&case, &plan, DmOutput::Full).unwrap();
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
    let mut retry = prepare(&case, &plan, DmOutput::Full).unwrap();
    assert!(retry.take_transaction().unwrap().is_none());
    let duplicate = retry
        .finish(None)
        .unwrap()
        .publish()
        .unwrap()
        .into_full()
        .unwrap();
    assert_eq!(duplicate.submissions(), result.submissions());
    let mut client = prepare(&case, &plan, DmOutput::Client).unwrap();
    assert!(client.take_transaction().unwrap().is_none());
    let receipt = client.finish(None).unwrap();
    assert!(native_role_admission::working().is_err());
    let client = receipt.publish().unwrap().into_client().unwrap();
    assert_eq!(client.contract_commit(), result.contract_commit());
    assert_eq!(
        client.canonical_event_digest(),
        result.canonical_event_digest()
    );
    assert_eq!(client.recipient_count(), 1);
    assert!(!client.may_report_local_durable());
    let mut conflict = plan.clone();
    conflict.body.push('!');
    assert!(prepare(&case, &conflict, DmOutput::Full).is_err());
    assert_snapshot_unchanged(&case.model, &after);
    available();
    // The Client branch also commits a fresh event, retaining only metadata
    // across the await. A later exact Full retry recovers the original bytes.
    let next = case.plan(214, "synthetic admitted client DM", false);
    let mut prepared = prepare(&case, &next, DmOutput::Client).unwrap();
    let transaction = prepared.take_transaction().unwrap().unwrap();
    let committed = case.model.transact(transaction).unwrap();
    let restored = native_custody::restore_dm_roles(
        &case.model,
        case.model.anchor(),
        &storage_keys(),
        prepared.working(),
    )
    .unwrap();
    let receipt = prepared.finish(Some(committed)).unwrap();
    assert!(native_role_admission::working().is_err());
    let Owner::First(owner) = &mut case.owner else {
        unreachable!()
    };
    owner.unlocked = Some(restored);
    let client = receipt.publish().unwrap().into_client().unwrap();
    available();
    let mut retry = prepare(&case, &next, DmOutput::Full).unwrap();
    assert!(retry.take_transaction().unwrap().is_none());
    let duplicate = retry
        .finish(None)
        .unwrap()
        .publish()
        .unwrap()
        .into_full()
        .unwrap();
    assert_eq!(client.contract_commit(), duplicate.contract_commit());
    assert_eq!(
        client.canonical_event_digest(),
        duplicate.canonical_event_digest()
    );
    case.decrypt_and_verify(&duplicate, &next);
    case.owner.lock();
    let mut retained = Vec::new();
    for _ in 0..8 {
        retained.push(native_role_admission::opening().unwrap().retained);
    }
    assert!(native_role_admission::opening().is_err());
    drop(retained);
    available();
    println!("actual DM admission passed");
}
