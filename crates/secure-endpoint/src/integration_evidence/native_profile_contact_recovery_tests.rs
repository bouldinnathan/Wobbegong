//! Actual fresh native owners; account/renderer/desktop admission stays controlled.
#[path = "native_profile_contact_preflight_tests.rs"]
mod preflight_tests;
use super::*;
use crate::integration_evidence::{
    ContactJournalEntryV1, ContactJournalRequestV1, NativeLifecycleControllerV1,
    NativeLifecycleObservationV1, NativeRecoveredLifecycleControllerV1,
};
use fixture::{controls, late_state};
use wobbegong_secure_repository_linux::LinuxEncryptedRepository;

async fn seed(local: &LocalSet, config: &NativeRepositoryConfig, id: u8, applied: bool) -> Stored {
    let (mut f, before) = Box::pin(Live::new(local, config, id)).await;
    let (intake, mut comparison) = f.comparison().await;
    let (confirmation, mut owner) = Box::pin(f.prompt(&intake, &mut comparison)).await;
    owner
        .begin_commit_component(&f.native, &f.intent, renderer())
        .unwrap();
    if applied {
        poll_fn(|cx| owner.poll_commit_component(cx, &f.native, &f.intent))
            .await
            .unwrap();
    } else {
        let (guard, reached) = recovery_faults::arm(Point::ContactIntentCommitted);
        let mut operation = Box::pin(poll_fn(|cx| {
            owner.poll_commit_component(cx, &f.native, &f.intent)
        }));
        tokio::select! {
            _ = &mut operation => panic!("native recovery seed missed its intent commit"),
            observed = tokio::time::timeout(Duration::from_secs(20), reached) => observed.unwrap().unwrap(),
        }
        drop(operation);
        drop(guard);
    }
    refuse(&mut f, &mut owner);
    drop((owner, confirmation, comparison, intake));
    f.close().await;
    assert_stored(
        &before,
        &stored(config, id).await,
        if applied { 2 } else { 1 },
    );
    before
}

async fn fresh(
    local: &LocalSet,
    config: &NativeRepositoryConfig,
) -> (NativeLifecycleControllerV1, NativeLifecycleObserverV1) {
    let (owner, source) =
        NativeLifecycleControllerV1::start_in(local, Duration::from_secs(60)).unwrap();
    source.observe(NativeLifecycleObservationV1::Active);
    owner.unlock(config.clone()).await.unwrap();
    (owner, source)
}

async fn selected(owner: &NativeLifecycleControllerV1) -> ContactJournalEntryV1 {
    let page = owner
        .list_contact_confirmations_v1(ContactJournalRequestV1::first())
        .await
        .unwrap();
    let (mut entries, next) = page.into_parts();
    assert!(next.is_none());
    assert_eq!(entries.len(), 1);
    entries.pop().unwrap()
}

fn abandoned(before: &Stored, after: &Stored) {
    assert_eq!(after.generation, before.generation + 2);
    assert_eq!(after.pins, 0);
    assert_eq!(after.records.len(), 1);
    let record = &after.records[0];
    assert_eq!(record.phase(), ContactConfirmationPhaseV1::Abandoned);
    assert_eq!(
        record.claim().begin_commit().generation().get(),
        before.generation + 1
    );
    assert_eq!(
        record.result_commit().unwrap().generation().get(),
        before.generation + 2
    );
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit private custody and own-build prompt peer; no human/GTK acceptance"]
async fn native_prompt_journal_fresh_reconciliation_preserves_effect_and_original_source_fences() {
    const MARKER: &str = "composed-contact-reconcile.ready";
    let Some(root) = private_root(MARKER) else {
        return;
    };
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            for (id, applied) in [(6, false), (7, true)] {
                let config = configuration(&root, id);
                let before = Box::pin(seed(&local, &config, id, applied)).await;
                let (owner, source) = fresh(&local, &config).await;
                // Capture before first poll. A coalesced active round trip cannot
                // retarget the original read at a later native source revision.
                let stale = owner.list_contact_confirmations_v1(ContactJournalRequestV1::first());
                source.observe(NativeLifecycleObservationV1::SessionLocked);
                source.observe(NativeLifecycleObservationV1::Active);
                assert!(stale.await.is_err());
                owner.shutdown().await;
                released(id).await;
                let (owner, source) = fresh(&local, &config).await;
                let entry = selected(&owner).await;
                let stale = owner.abandon_contact_confirmation_v1(entry);
                source.observe(NativeLifecycleObservationV1::SessionLocked);
                source.observe(NativeLifecycleObservationV1::Active);
                assert!(stale.await.is_err());
                owner.shutdown().await;
                released(id).await;
                assert_stored(
                    &before,
                    &stored(&config, id).await,
                    if applied { 2 } else { 1 },
                );
                let (owner, _source) = fresh(&local, &config).await;
                let entry = selected(&owner).await;
                if applied {
                    assert_eq!(entry.phase(), ContactConfirmationPhaseV1::Applied);
                    assert!(owner.abandon_contact_confirmation_v1(entry).await.is_err());
                } else {
                    assert_eq!(entry.phase(), ContactConfirmationPhaseV1::Prepared);
                    let result = owner.abandon_contact_confirmation_v1(entry).await.unwrap();
                    assert_eq!(result.phase(), ContactConfirmationPhaseV1::Abandoned);
                    let reread = selected(&owner).await;
                    assert!(reread.claim().eq(&result.claim()));
                    assert_eq!(reread.phase(), result.phase());
                    assert_eq!(reread.result_commit(), result.result_commit());
                }
                owner.shutdown().await;
                released(id).await;
                let after = stored(&config, id).await;
                if applied {
                    assert_stored(&before, &after, 2);
                } else {
                    abandoned(&before, &after);
                }
                let again = stored(&config, id).await;
                assert!(again.bytes == after.bytes && again.records == after.records);
                assert!(StoragePoolV1::new().is_ok());
            }
        }))
        .await;
    complete(&root, MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit private custody and own-build prompt peer; no human/GTK acceptance"]
async fn native_prompt_journal_late_abandonment_keeps_uncertainty_until_exact_effect() {
    const MARKER: &str = "composed-contact-abandon-late.ready";
    let Some(root) = private_root(MARKER) else {
        return;
    };
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let config = configuration(&root, 8);
            let before = Box::pin(seed(&local, &config, 8, false)).await;
            let (owner, _source) = fresh(&local, &config).await;
            let entry = selected(&owner).await;
            let proxy = controls().await;
            let generation: u32 = proxy.call("ArmLateWrite", &()).await.unwrap();
            let mut operation = Box::pin(owner.abandon_contact_confirmation_v1(entry));
            tokio::select! {
                _ = &mut operation => panic!("late abandonment unexpectedly completed"),
                () = late_state(&proxy, generation, 2) => (),
            }
            drop(operation);
            owner.shutdown().await;
            released(8).await;
            late_state(&proxy, generation, 3).await;
            let unresolved = LinuxEncryptedRepository::open(config.clone()).await;
            assert!(matches!(unresolved, Err(ref e) if e.code() == "WB-LNX-016"));
            drop(unresolved);
            released(8).await;
            let (blocked, source) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(60)).unwrap();
            source.observe(NativeLifecycleObservationV1::Active);
            assert!(blocked.unlock(config.clone()).await.is_err());
            assert!(
                blocked
                    .list_contact_confirmations_v1(ContactJournalRequestV1::first())
                    .await
                    .is_err()
            );
            blocked.shutdown().await;
            released(8).await;
            let _: () = proxy
                .call("ReleaseLateWrite", &(generation,))
                .await
                .unwrap();
            late_state(&proxy, generation, 4).await;
            let (owner, _source) = fresh(&local, &config).await;
            let result = selected(&owner).await;
            assert_eq!(result.phase(), ContactConfirmationPhaseV1::Abandoned);
            assert!(owner.abandon_contact_confirmation_v1(result).await.is_err());
            owner.shutdown().await;
            released(8).await;
            abandoned(&before, &stored(&config, 8).await);
            assert!(StoragePoolV1::new().is_ok());
        }))
        .await;
    complete(&root, MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit private custody and own-build prompt peer; no human/GTK acceptance"]
async fn native_prompt_journal_recovered_role_rejects_foreign_operation_without_mutation() {
    use crate::integration_evidence::first_device::native_custody::recovery_tests::recovered_native_fixture;
    const MARKER: &str = "composed-contact-recovered.ready";
    let Some(root) = private_root(MARKER) else {
        return;
    };
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let config = configuration(&root, 9);
            Box::pin(seed(&local, &config, 9, false)).await;
            let (first, _source) = fresh(&local, &config).await;
            let foreign = selected(&first).await;
            first.shutdown().await;
            released(9).await;
            let (config, _, _, before) = Box::pin(recovered_native_fixture(&root, 52)).await;
            let (owner, source) =
                NativeRecoveredLifecycleControllerV1::start_in(&local, Duration::from_secs(60))
                    .unwrap();
            source.observe(NativeLifecycleObservationV1::Active);
            owner.unlock(config.clone()).await.unwrap();
            let page = owner
                .list_contact_confirmations_v1(ContactJournalRequestV1::first())
                .await
                .unwrap();
            assert!(page.entries().is_empty());
            assert!(
                owner
                    .abandon_contact_confirmation_v1(foreign)
                    .await
                    .is_err()
            );
            owner.shutdown().await;
            let mut repository = LinuxEncryptedRepository::open(config).await.unwrap();
            repository
                .verify_secure_state(repository.anchor())
                .await
                .unwrap();
            let after = wobbegong_secure_repository::encode_snapshot_v1(
                repository.contract_model().unwrap(),
            )
            .unwrap();
            assert!(before.as_slice().eq(after.as_bytes()));
            drop(repository);
            assert!(StoragePoolV1::new().is_ok());
        }))
        .await;
    complete(&root, MARKER);
}
