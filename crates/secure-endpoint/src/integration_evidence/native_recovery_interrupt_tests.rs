//! Fixed future-cancellation cuts in real native recovery operations.
//! These are not process-death, power-loss or desktop acceptance tests.

use super::*;
use crate::integration_evidence::recovery_faults::{Point, arm};
use std::future::Future;

const INTERRUPT_MARKER: &str = "native-recovery-interruptions.ready";
const INTERRUPT_COMPLETE: &[u8] = b"native-recovery-interruptions-v1:9\n";

#[derive(Clone, Copy)]
enum Operation {
    Offer,
    Export,
    Import,
}

const CASES: [(Point, Operation, bool); 9] = [
    (Point::OfferPrepared, Operation::Offer, true),
    (Point::OfferCommitted, Operation::Offer, false),
    (Point::OfferChecked, Operation::Offer, false),
    (Point::ExportPrepared, Operation::Export, true),
    (Point::ExportCommitted, Operation::Export, false),
    (Point::ExportChecked, Operation::Export, false),
    (Point::ImportPrepared, Operation::Import, true),
    (Point::ImportCommitted, Operation::Import, false),
    (Point::ImportChecked, Operation::Import, false),
];

async fn cancel_at(point: Point, operation: impl Future) {
    let (guard, reached) = arm(point);
    let mut operation = Box::pin(operation);
    checked(timeout(BOUND, async {
        tokio::select! {
            biased;
            _ = &mut operation => panic!("native recovery operation returned before its fixed cut"),
            result = reached => checked(result),
        }
    }).await);
    // The operation owns staged values; drop it before disarming the test hook.
    drop(operation);
    drop(guard);
}

fn assert_disposition(disposition: EvidenceEffectDisposition, prepared: bool) {
    assert_eq!(
        disposition,
        if prepared {
            EvidenceEffectDisposition::Applied
        } else {
            EvidenceEffectDisposition::Duplicate
        }
    );
}

fn native_generation(repository: &LinuxEncryptedRepository) -> u64 {
    repository.anchor().generation().get()
}

async fn assert_source_content(
    repository: &mut LinuxEncryptedRepository,
    event: &DmTextEventV1,
    expected_history: &CanonicalIdentityHistoryV2,
) {
    let expected = repository.anchor();
    checked(
        repository
            .with_endpoint_wrapping_keys(expected, |model, native_keys| {
                let keys = checked(EvidenceStorageKeys::new(
                    native_keys[0],
                    native_keys[1],
                    native_keys[2],
                ));
                assert_eq!(
                    checked(open_identity_history_record_v2(model, &keys)),
                    *expected_history
                );
                let target = checked(OpaqueStateHandle::from_opaque_bytes(
                    event.event_id.to_bytes(),
                ));
                let canonical = encode_dm_text_event(event);
                let (plain, capability) = checked(open_content_for_recovery_digest(
                    target,
                    model.encrypted_content(target).unwrap(),
                    Sha256::digest(&canonical).into(),
                    &keys,
                ));
                assert!(
                    plain.as_slice() == canonical,
                    "native source fixture content changed"
                );
                assert!(
                    *capability == [0x81; 32],
                    "native source fixture capability changed"
                );
                assert!(model.recovery_catalog_record(target).is_some());
                assert!(model.recovery_catalog_is_complete());
                // PutRecoverableEncryptedContent retains the source wrapping
                // nonce too; this map is not limited to imported target records.
                let nonce = model.recovered_object_state_nonce(target).unwrap();
                assert!(model.has_state_aead_nonce(nonce));
            })
            .await,
    );
}

async fn offer_case(root: &Path, id: u8, point: Point, prepared: bool) {
    let config = configuration(root, id);
    let mut target = checked(LinuxEncryptedRepository::create_custodied(config.clone()).await);
    let before = snapshot(&target);
    let old_generation = target.anchor().generation().get();
    let expected = target.anchor().as_store_anchor();
    cancel_at(
        point,
        register_recovery_offer_v2_custodied_native(&mut target, expected, 500, 1_000),
    )
    .await;
    // Target APIs borrow their caller's handle; cancellation alone does not own it.
    drop(target);
    released(id).await;
    let mut target = checked(LinuxEncryptedRepository::open(config).await);
    let expected_offer = if prepared {
        assert_eq!(snapshot(&target), before);
        let model = checked(target.contract_model());
        assert!(model.pending_recovery_offer().is_none());
        assert!(model.identity_state().is_none());
        let expected = target.anchor().as_store_anchor();
        assert!(
            restore_recovery_offer_v2_custodied_native(&mut target, expected)
                .await
                .is_err()
        );
        assert_eq!(snapshot(&target), before);
        let receipt = checked(
            register_recovery_offer_v2_custodied_native(&mut target, expected, 500, 1_000).await,
        );
        assert!(!receipt.may_report_local_durable());
        Some(receipt.offer().clone())
    } else {
        assert_eq!(target.anchor().generation().get(), old_generation + 1);
        None
    };
    assert_eq!(target.anchor().generation().get(), old_generation + 1);
    let committed = snapshot(&target);
    let expected = target.anchor().as_store_anchor();
    let first = checked(restore_recovery_offer_v2_custodied_native(&mut target, expected).await);
    if let Some(expected_offer) = expected_offer {
        assert_eq!(first, expected_offer);
    }
    let second = checked(restore_recovery_offer_v2_custodied_native(&mut target, expected).await);
    assert_eq!(first, second);
    assert_eq!(snapshot(&target), committed);
    let model = checked(target.contract_model());
    let pending = model.pending_recovery_offer().unwrap();
    assert_eq!(
        pending.claim().as_bytes(),
        checked(recovery_claim_v1(&first))
    );
    assert!(model.has_state_aead_nonce(pending.target_secrets_nonce()));
    assert!(model.has_state_aead_nonce(pending.wrapped_key_nonce()));
    assert!(!model.has_retired_recovery_offer(pending.claim()));
    assert!(model.identity_state().is_none());
    drop(target);
    released(id).await;
}

async fn export_case(root: &Path, id: u8, point: Point, prepared: bool) {
    let source_config = configuration(root, id);
    let mut source = NativeFirstDeviceSessionV1::locked();
    checked(source.create(source_config.clone()).await);
    let event = seed_live(&mut source, id).await;
    let old_history = checked(source.identity_history().await);
    let old_device = source.roles.local_device();
    let old_deletion = source.roles.deletion_commitment();
    let before = snapshot(source.repository.as_ref().unwrap());
    let old_generation = native_generation(source.repository.as_ref().unwrap());
    let (target, offer) = reconstructed_target(configuration(root, id + 1), id + 1).await;
    let claim = checked(target.contract_model())
        .pending_recovery_offer()
        .unwrap()
        .claim();
    drop(target);
    released(id + 1).await;
    cancel_at(
        point,
        source.export_selected_history_v2(500, &offer, &selection(&offer)),
    )
    .await;
    assert_eq!(source.state(), FirstDeviceUnlockStateV1::Fenced);
    assert_cleared(&source);
    released(id).await;

    let mut source = NativeFirstDeviceSessionV1::locked();
    checked(source.unlock(source_config.clone()).await);
    assert_eq!(source.roles.local_device(), old_device);
    assert_eq!(source.roles.deletion_commitment(), old_deletion);
    let history = checked(source.identity_history().await);
    if prepared {
        assert_eq!(snapshot(source.repository.as_ref().unwrap()), before);
        assert_eq!(history, old_history);
        assert!(
            checked(source.repository.as_ref().unwrap().contract_model())
                .recovery_export_history(claim)
                .is_none()
        );
    } else {
        let repository = source.repository.as_ref().unwrap();
        assert_eq!(repository.anchor().generation().get(), old_generation + 1);
        assert!(
            checked(repository.contract_model())
                .recovery_export_history(claim)
                .is_some()
        );
        assert_eq!(history.genesis_manifest(), old_history.genesis_manifest());
        assert_eq!(history.transitions().len(), 1);
        assert_eq!(history.current_manifest().manifest().generation(), 2);
        assert_eq!(
            history
                .current_manifest()
                .manifest()
                .device(offer.offer().pending_device())
                .unwrap()
                .credential(),
            offer.offer().pending_credential()
        );
    }
    assert_source_content(source.repository.as_mut().unwrap(), &event, &history).await;
    let before_retry = snapshot(source.repository.as_ref().unwrap());
    let exported = checked(
        source
            .export_selected_history_v2(
                if prepared { 500 } else { 2_000 },
                &offer,
                &selection(&offer),
            )
            .await,
    );
    assert_disposition(exported.disposition(), prepared);
    assert_eq!(exported.contract_commit().is_some(), prepared);
    assert_eq!(
        native_generation(source.repository.as_ref().unwrap()),
        old_generation + 1
    );
    if !prepared {
        assert_eq!(snapshot(source.repository.as_ref().unwrap()), before_retry);
    }
    restart_source_and_retry(&mut source, source_config, id, &offer, &exported).await;
    assert_source_content(
        source.repository.as_mut().unwrap(),
        &event,
        exported.successor_history(),
    )
    .await;
    source.lock();
    released(id).await;
}

async fn import_case(root: &Path, id: u8, point: Point, prepared: bool) {
    let mut source = NativeFirstDeviceSessionV1::locked();
    checked(source.create(configuration(root, id)).await);
    let contact = verified(&source.roles);
    let event = seed_live(&mut source, id).await;
    let target_config = configuration(root, id + 1);
    let (mut target, offer) = reconstructed_target(target_config.clone(), id + 1).await;
    let claim = checked(target.contract_model())
        .pending_recovery_offer()
        .unwrap()
        .claim();
    let exported = checked(
        source
            .export_selected_history_v2(500, &offer, &selection(&offer))
            .await,
    );
    let exact = chunks(&exported);
    let before = snapshot(&target);
    let old_generation = target.anchor().generation().get();
    let expected = target.anchor().as_store_anchor();
    cancel_at(
        point,
        import_registered_recovery_transfer_v2_custodied_native(
            &mut target,
            expected,
            500,
            contact,
            &offer,
            &exact,
        ),
    )
    .await;
    drop(target);
    released(id + 1).await;
    let mut target = checked(LinuxEncryptedRepository::open(target_config.clone()).await);
    if prepared {
        assert_eq!(snapshot(&target), before);
        let model = checked(target.contract_model());
        assert!(model.pending_recovery_offer().is_some());
        assert!(!model.has_retired_recovery_offer(claim));
        assert!(model.identity_state().is_none());
    } else {
        assert_eq!(target.anchor().generation().get(), old_generation + 1);
        let model = checked(target.contract_model());
        assert!(model.pending_recovery_offer().is_none());
        assert!(model.has_retired_recovery_offer(claim));
        assert_imported(&mut target, &event, exported.successor_history()).await;
    }
    let before_retry = snapshot(&target);
    let expected = target.anchor().as_store_anchor();
    let imported = checked(
        import_registered_recovery_transfer_v2_custodied_native(
            &mut target,
            expected,
            if prepared { 500 } else { 2_000 },
            contact,
            &offer,
            &exact,
        )
        .await,
    );
    assert_disposition(imported.disposition(), prepared);
    assert_eq!(imported.contract_commit().is_some(), prepared);
    assert_eq!(imported.imported_live_items(), 1);
    assert_eq!(imported.imported_tombstones(), 0);
    assert!(!imported.may_report_local_durable());
    assert_eq!(target.anchor().generation().get(), old_generation + 1);
    if !prepared {
        assert_eq!(snapshot(&target), before_retry);
    }
    assert_imported(&mut target, &event, exported.successor_history()).await;
    let committed = snapshot(&target);
    drop(target);
    released(id + 1).await;
    let mut target = checked(LinuxEncryptedRepository::open(target_config).await);
    let expected = target.anchor().as_store_anchor();
    let repeated = checked(
        import_registered_recovery_transfer_v2_custodied_native(
            &mut target,
            expected,
            2_000,
            contact,
            &offer,
            &exact,
        )
        .await,
    );
    assert_eq!(repeated.disposition(), EvidenceEffectDisposition::Duplicate);
    assert!(repeated.contract_commit().is_none());
    assert_eq!(snapshot(&target), committed);
    let model = checked(target.contract_model());
    assert!(model.pending_recovery_offer().is_none());
    assert!(model.has_retired_recovery_offer(claim));
    assert_imported(&mut target, &event, exported.successor_history()).await;
    source.lock();
    drop(target);
    released(id).await;
    released(id + 1).await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_recovery_cancellation_cut_matrix() {
    let Some(root) = test_root(INTERRUPT_MARKER) else {
        return;
    };
    let mut completed = 0;
    for (index, (point, operation, prepared)) in CASES.into_iter().enumerate() {
        let id = 40 + 2 * u8::try_from(index).unwrap();
        checked(
            Box::pin(timeout(CASE_BOUND, async {
                match operation {
                    Operation::Offer => offer_case(&root, id, point, prepared).await,
                    Operation::Export => Box::pin(export_case(&root, id, point, prepared)).await,
                    Operation::Import => Box::pin(import_case(&root, id, point, prepared)).await,
                }
            }))
            .await,
        );
        completed += 1;
    }
    assert_eq!(completed, 9);
    complete(&root, INTERRUPT_MARKER, INTERRUPT_COMPLETE);
}
