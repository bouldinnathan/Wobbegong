//! Real model imports with the native pool; not native SQL/custody acceptance.
use super::*;
use crate::integration_evidence::{
    native_role_admission,
    recovery_delete::device_bound_recovery::native_import_admission as admission, restored_roles,
};
use std::{
    future::Future,
    task::{Context, Waker},
};

#[test]
fn complete_import_work_and_receipt_fit_the_existing_allowance() {
    restored_roles::check_recovery_import().unwrap();
    assert!(std::mem::size_of::<admission::Prepared>() < 32 * 1024);
    assert!(
        std::mem::size_of::<crate::integration_evidence::RegisteredRecoveryImportCommit>() < 128
    );
    println!(
        "import working bound: {}",
        restored_roles::recovery_import_working_bound()
    );
}

fn assert_available() {
    assert!(native_role_admission::working().is_ok());
}

#[test]
#[allow(clippy::too_many_lines)] // One isolated process observes the actual global pool throughout.
fn actual_import_capacity_and_lifetime_in_isolated_process() {
    const CHILD: &str = "WOBBEGONG_SYNTHETIC_IMPORT_ADMISSION_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::actual_import_capacity_and_lifetime_in_isolated_process"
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
        assert!(result.status.success(), "isolated import admission failed");
        assert!(String::from_utf8_lossy(&result.stdout).contains("actual import admission passed"));
        return;
    }
    let mut source = Source::new();
    source.live(151, "synthetic import admission live item", true);
    let deleted = source.live(152, "synthetic import admission deleted item", true);
    source.delete(&deleted, handle(152), 153);
    let verified_root = verified(&source.owner).identity_root();
    let (mut target, offer, selection) = target();
    let export = source.export(&offer, &selection);
    let chunks = exact_chunks(&export);
    let before = snapshot(&target);
    let prepare = |model: &RepositoryContractModel, bucket| {
        admission::prepare(
            model,
            model.anchor(),
            bucket,
            verified_root,
            &offer,
            &chunks,
            &target_keys(),
        )
    };
    let occupied = native_role_admission::working().unwrap();
    assert!(matches!(
        prepare(&target, 500),
        Err(EndpointError::RecoveryBounds)
    ));
    assert!(snapshot(&target).eq(&before));
    drop(occupied);
    assert_available();
    assert!(
        admission::prepare(
            &target,
            source.repository.anchor(),
            500,
            verified_root,
            &offer,
            &chunks,
            &target_keys()
        )
        .is_err()
    );
    assert!(prepare(&target, 1000).is_err());
    assert!(
        admission::prepare(
            &target,
            target.anchor(),
            500,
            verified_root,
            &offer,
            &[],
            &target_keys()
        )
        .is_err()
    );
    let mut corrupt = chunks.clone();
    *corrupt.last_mut().unwrap().last_mut().unwrap() ^= 1;
    assert!(
        admission::prepare(
            &target,
            target.anchor(),
            500,
            verified_root,
            &offer,
            &corrupt,
            &target_keys()
        )
        .is_err()
    );
    assert!(snapshot(&target).eq(&before));
    assert_available();

    let prepared = prepare(&target, 500).unwrap();
    let unpolled = async move { drop(prepared) };
    assert!(native_role_admission::working().is_err());
    drop(unpolled);
    assert_available();
    let prepared = prepare(&target, 500).unwrap();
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
    assert!(snapshot(&target).eq(&before));

    let prepared = prepare(&target, 500).unwrap();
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

    // No receipt may escape before the prepared transaction has retired.
    assert!(prepare(&target, 500).unwrap().finish(None).is_err());
    assert_available();
    let mut prepared = prepare(&target, 500).unwrap();
    let transaction = prepared.take_transaction().unwrap().unwrap();
    let committed = target.transact(transaction).unwrap();
    assert!(native_role_admission::working().is_err());
    let receipt = prepared.finish(Some(committed)).unwrap();
    assert_available();
    assert_eq!(receipt.disposition(), EvidenceEffectDisposition::Applied);
    assert_eq!(
        (receipt.imported_live_items(), receipt.imported_tombstones()),
        (1, 1)
    );
    assert!(!receipt.may_report_local_durable());
    assert!(target.pending_recovery_offer().is_none());
    assert!(target.has_content_material(handle(151)));
    assert!(!target.has_content_material(handle(152)));
    assert!(target.has_tombstone(handle(152)));
    let target = reopened(&target);
    let after = snapshot(&target);

    // Historical retry remains independent of offer expiry and erased pending
    // roles, but still reserves work until final publication/cancellation.
    let mut retry = prepare(&target, 10_000).unwrap();
    assert!(retry.take_transaction().unwrap().is_none());
    assert!(native_role_admission::working().is_err());
    let mut pending = Box::pin(async move {
        std::future::pending::<()>().await;
        retry.finish(None)
    });
    assert!(
        pending
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    drop(pending);
    assert_available();
    let mut retry = prepare(&target, 10_000).unwrap();
    assert!(retry.take_transaction().unwrap().is_none());
    let duplicate = retry.finish(None).unwrap();
    assert_eq!(
        duplicate.disposition(),
        EvidenceEffectDisposition::Duplicate
    );
    assert_eq!(
        (
            duplicate.imported_live_items(),
            duplicate.imported_tombstones()
        ),
        (1, 1)
    );
    assert!(duplicate.contract_commit().is_none());
    assert_available();
    assert!(snapshot(&target).eq(&after));
    assert!(
        admission::prepare(
            &target,
            target.anchor(),
            10_000,
            verified_root,
            &offer,
            &corrupt,
            &target_keys()
        )
        .is_err()
    );
    assert_available();
    assert!(snapshot(&target).eq(&after));
    println!("actual import admission passed");
}
