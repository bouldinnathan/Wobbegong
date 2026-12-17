//! Genuine model exports with native admission; not native SQL/custody acceptance.
use super::super::{export_admission as admission, native_custody};
use super::*;
use crate::integration_evidence::{native_role_admission, restored_roles};
use std::{
    future::Future,
    task::{Context, Waker},
};

#[test]
fn complete_export_work_and_owner_fit_existing_allowance() {
    restored_roles::check_recovery_export().unwrap();
    assert!(std::mem::size_of::<admission::Prepared>() < 32 * 1024);
    println!(
        "export working bound: {}",
        restored_roles::recovery_export_working_bound()
    );
}

fn assert_available() {
    assert!(native_role_admission::working().is_ok());
}

#[test]
#[allow(clippy::too_many_lines)] // One child observes the real process-wide pools throughout.
fn actual_export_capacity_lifetime_and_borrowed_restore_in_isolated_process() {
    const CHILD: &str = "WOBBEGONG_SYNTHETIC_EXPORT_ADMISSION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::actual_export_capacity_lifetime_and_borrowed_restore_in_isolated_process"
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
        assert!(result.status.success(), "isolated export admission failed");
        assert!(String::from_utf8_lossy(&result.stdout).contains("actual export admission passed"));
        return;
    }
    let mut source = Source::new();
    let live = source.live(171, "synthetic export admission live item", true);
    let deleted = source.live(172, "synthetic export admission deleted item", true);
    source.delete(&deleted, handle(172), 173);
    let verified = verified(&source.owner);
    let (mut target, offer, selection) = target();
    let original_device = source.owner.local_device();
    source.owner.unlocked = Some(
        native_custody::restore_roles(
            &source.repository,
            source.repository.anchor(),
            &storage_keys(),
        )
        .unwrap(),
    );
    let known = source.owner.begin_recovery_export().unwrap();
    assert_cleared(&source.owner);
    assert_eq!(source.owner.state(), FirstDeviceUnlockStateV1::Fenced);
    let before = snapshot(&source.repository);
    let prepare = |model: &RepositoryContractModel, bucket, known: &SourceRecoveryViewV2| {
        admission::prepare(
            model,
            model.anchor(),
            bucket,
            &offer,
            Some(&selection),
            &storage_keys(),
            known,
        )
    };
    let occupied = native_role_admission::working().unwrap();
    assert!(matches!(
        prepare(&source.repository, 500, &known),
        Err(FirstDeviceError::InvalidState)
    ));
    assert!(snapshot(&source.repository).eq(&before));
    drop(occupied);
    assert_available();
    assert!(
        admission::prepare(
            &source.repository,
            target.anchor(),
            500,
            &offer,
            Some(&selection),
            &storage_keys(),
            &known,
        )
        .is_err()
    );
    assert!(prepare(&source.repository, 1000, &known).is_err());
    assert_available();
    assert!(snapshot(&source.repository).eq(&before));

    let prepared = prepare(&source.repository, 500, &known).unwrap();
    let unpolled = async move { drop(prepared) };
    assert!(native_role_admission::working().is_err());
    drop(unpolled);
    assert_available();
    let prepared = prepare(&source.repository, 500, &known).unwrap();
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
    assert_available();
    assert!(snapshot(&source.repository).eq(&before));

    let prepared = prepare(&source.repository, 500, &known).unwrap();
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
    assert_available();

    // A receipt cannot escape while its prepared transaction is still owned.
    assert!(
        prepare(&source.repository, 500, &known)
            .unwrap()
            .finish(None)
            .is_err()
    );
    assert_available();
    let mut retained = Vec::new();
    for _ in 0..7 {
        retained.push(native_role_admission::opening().unwrap().retained);
    }
    assert!(native_role_admission::opening().is_err());
    assert_available();
    // Preparation uses workspace; all eight retained slots may already be held.
    let mut prepared = prepare(&source.repository, 500, &known).unwrap();
    let transaction = prepared.take_transaction().unwrap().unwrap();
    let committed = source.repository.transact(transaction).unwrap();
    assert!(native_role_admission::working().is_err());
    assert!(
        prepared
            .restore_roles(
                &source.repository,
                source.repository.anchor(),
                &storage_keys()
            )
            .is_err()
    );
    assert!(native_role_admission::working().is_err());
    drop(retained.pop());
    // Restore succeeds under the existing work owner, with a separate retained slot.
    let restored = prepared
        .restore_roles(
            &source.repository,
            source.repository.anchor(),
            &storage_keys(),
        )
        .unwrap();
    assert!(native_role_admission::working().is_err());
    assert_eq!(restored.roles.device, original_device.unwrap());
    assert_eq!(
        restored.history.current_manifest().manifest().generation(),
        2
    );
    source.owner.unlocked = Some(restored);
    source.owner.state = FirstDeviceUnlockStateV1::Unlocked;
    let exported = prepared.finish(Some(committed)).unwrap();
    assert_available();
    assert_eq!(exported.disposition(), EvidenceEffectDisposition::Applied);
    assert!(!exported.may_report_local_durable());
    assert_eq!(
        source.owner.identity_history(),
        Some(exported.successor_history())
    );
    let chunks = exact_chunks(&exported);
    let anchor = target.anchor();
    let receipt = import_registered_recovery_transfer_v2(
        &mut target,
        anchor,
        500,
        verified,
        &offer,
        &chunks,
        &target_keys(),
    )
    .unwrap();
    assert_eq!(
        (receipt.imported_live_items(), receipt.imported_tombstones()),
        (1, 1)
    );
    assert!(target.pending_recovery_offer().is_none());
    assert_content(&target, handle(171), &live, &target_keys(), true);
    assert!(target.has_tombstone(handle(172)));
    assert!(!target.has_content_material(handle(172)));
    drop(known);
    drop(retained);

    // Expired exact retry reopens authenticated source state, restores real roles
    // and preserves ciphertext without advancing the anchor or taking a new work slot.
    let known = source.owner.begin_recovery_export().unwrap();
    source.repository = reopened(&source.repository);
    let after = snapshot(&source.repository);
    let mut retry = prepare(&source.repository, 10_000, &known).unwrap();
    assert!(retry.take_transaction().unwrap().is_none());
    let restored = retry
        .restore_roles(
            &source.repository,
            source.repository.anchor(),
            &storage_keys(),
        )
        .unwrap();
    let mut pending = Box::pin(async move {
        std::future::pending::<()>().await;
        drop(restored);
        retry.finish(None)
    });
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    assert!(native_role_admission::working().is_err());
    drop(pending);
    assert_available();
    let mut retry = prepare(&source.repository, 10_000, &known).unwrap();
    assert!(retry.take_transaction().unwrap().is_none());
    let restored = retry
        .restore_roles(
            &source.repository,
            source.repository.anchor(),
            &storage_keys(),
        )
        .unwrap();
    source.owner.unlocked = Some(restored);
    source.owner.state = FirstDeviceUnlockStateV1::Unlocked;
    let duplicate = retry.finish(None).unwrap();
    assert_available();
    assert_eq!(
        duplicate.disposition(),
        EvidenceEffectDisposition::Duplicate
    );
    assert!(duplicate.contract_commit().is_none());
    assert!(exact_chunks(&duplicate).eq(&chunks));
    assert_eq!(duplicate.successor_history(), exported.successor_history());
    assert!(snapshot(&source.repository).eq(&after));
    let conflict = encode_recovery_selection_v1(
        &RecoverySelectionV1::new(recovery_claim_v1(&offer).unwrap(), vec![[41; 32]], 301, 500)
            .unwrap(),
    )
    .unwrap();
    assert!(
        admission::prepare(
            &source.repository,
            source.repository.anchor(),
            10_000,
            &offer,
            Some(&conflict),
            &storage_keys(),
            &known,
        )
        .is_err()
    );
    assert_available();
    assert!(snapshot(&source.repository).eq(&after));
    drop(known);
    source.owner.lock();
    // All capacity is recoverable after success, failure and cancellation.
    let mut retained = Vec::new();
    for _ in 0..8 {
        retained.push(native_role_admission::opening().unwrap().retained);
    }
    assert!(native_role_admission::opening().is_err());
    drop(retained);
    assert_available();
    println!("actual export admission passed");
}
