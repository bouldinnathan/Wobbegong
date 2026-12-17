//! Actual private storage/custody; synthetic account, renderer and comparison admission.
use super::*;

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit private custody and own-build prompt peer; no human/GTK acceptance"]
async fn native_prompt_journal_preflight_is_read_only_and_refuses_changed_or_terminal_storage() {
    const MARKER: &str = "composed-contact-preflight.ready";
    let Some(root) = private_root(MARKER) else {
        return;
    };
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let config = configuration(&root, 10);
            Box::pin(seed(&local, &config, 10, false)).await;
            let before = stored(&config, 10).await;
            let (owner, _source) = fresh(&local, &config).await;
            let original = selected(&owner).await;
            let claim = original.claim();
            let binding = original.binding();
            let checked = owner.check_contact_abandonment_v1(original).await.unwrap();
            assert!(checked.entry().claim() == claim && checked.entry().binding() == binding);
            assert_eq!(
                checked.entry().phase(),
                ContactConfirmationPhaseV1::Prepared
            );
            assert!(checked.entry().result_commit().is_none());
            let reread = selected(&owner).await;
            owner.check_contact_abandonment_v1(reread).await.unwrap();
            owner.shutdown().await;
            let after = stored(&config, 10).await;
            assert!(before.bytes == after.bytes && before.records == after.records);
            assert_eq!(before.generation, after.generation);
            assert_eq!(before.pins, after.pins);
            // A later real mutation invalidates an earlier selection. The check does
            // not turn immutable historical data into a reusable mutation capability.
            let (owner, _source) = fresh(&local, &config).await;
            let stale = selected(&owner).await;
            let current = selected(&owner).await;
            owner
                .abandon_contact_confirmation_v1(current)
                .await
                .unwrap();
            assert!(owner.check_contact_abandonment_v1(stale).await.is_err());
            owner.shutdown().await;
            let after = stored(&config, 10).await;
            assert_eq!(after.generation, before.generation + 1);
            assert_eq!(after.pins, 0);
            let (owner, _source) = fresh(&local, &config).await;
            let terminal = selected(&owner).await;
            assert_eq!(terminal.phase(), ContactConfirmationPhaseV1::Abandoned);
            assert!(owner.check_contact_abandonment_v1(terminal).await.is_err());
            owner.shutdown().await;
            assert!(after.bytes.eq(&stored(&config, 10).await.bytes));
            let config = configuration(&root, 11);
            Box::pin(seed(&local, &config, 11, true)).await;
            let before = stored(&config, 11).await;
            let (owner, _source) = fresh(&local, &config).await;
            let terminal = selected(&owner).await;
            assert_eq!(terminal.phase(), ContactConfirmationPhaseV1::Applied);
            assert!(owner.check_contact_abandonment_v1(terminal).await.is_err());
            owner.shutdown().await;
            assert!(before.bytes.eq(&stored(&config, 11).await.bytes));
            assert!(StoragePoolV1::new().is_ok());
        }))
        .await;
    complete(&root, MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit private custody and own-build prompt peer; no human/GTK acceptance"]
async fn native_prompt_journal_preflight_retains_original_source_deadline_and_cancellation() {
    const MARKER: &str = "composed-contact-preflight-fences.ready";
    let Some(root) = private_root(MARKER) else {
        return;
    };
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local.run_until(Box::pin(async {
        let config = configuration(&root, 12);
        Box::pin(seed(&local, &config, 12, false)).await;
        let before = stored(&config, 12).await;
        for cut in 0..5 {
            let (owner, source) = fresh(&local, &config).await;
            let entry = selected(&owner).await;
            let operation = owner.check_contact_abandonment_v1(entry);
            match cut {
                0 => {
                    source.observe(NativeLifecycleObservationV1::SessionLocked);
                    source.observe(NativeLifecycleObservationV1::Active);
                    assert!(operation.await.is_err());
                }
                1 => {
                    // Expire the invocation deadline before first poll; the
                    // sixty-second idle ceiling is still later than this wait.
                    tokio::time::pause();
                    tokio::time::advance(Duration::from_secs(30)).await;
                    assert!(operation.await.is_err());
                    tokio::time::resume();
                }
                2 => {
                    let (guard, reached) = recovery_faults::arm(Point::ContactReadBegun);
                    let mut operation = Box::pin(operation);
                    tokio::select! {
                        _ = &mut operation => panic!("preflight missed read boundary"),
                        observed = tokio::time::timeout(Duration::from_secs(20), reached) => observed.unwrap().unwrap(),
                    }
                    drop(operation);
                    drop(guard);
                }
                3 => {
                    let (guard, reached) = recovery_faults::revoke_checked_contact_read(source.clone());
                    assert!(operation.await.is_err());
                    reached.await.unwrap();
                    drop(guard);
                }
                4 => {
                    owner.shutdown().await;
                    assert!(operation.await.is_err());
                    assert!(before.bytes.eq(&stored(&config, 12).await.bytes));
                    continue;
                }
                _ => unreachable!(),
            }
            owner.shutdown().await;
            assert!(before.bytes.eq(&stored(&config, 12).await.bytes));
        }
        assert!(StoragePoolV1::new().is_ok());
    })).await;
    complete(&root, MARKER);
}

async fn seed_recovered_prepared(config: &NativeRepositoryConfig) -> Vec<u8> {
    use crate::integration_evidence::{
        ClientContactCandidateV1, ClientContactComparisonV1, EvidenceStorageKeys, client_contact,
        contact_confirmation_intent::{self, Identity},
        device_bound_history::open_identity_history_record_v2,
    };

    let mut repository = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    let expected = repository.anchor();
    // Test-only synthetic Prepared record sealed with the recovered store's
    // real wrapping keys. This establishes no original ceremony or GUI grant.
    let transaction = repository
        .with_endpoint_wrapping_keys(expected, |model, native_keys| {
            let keys =
                EvidenceStorageKeys::new(native_keys[0], native_keys[1], native_keys[2]).unwrap();
            let local = open_identity_history_record_v2(model, &keys).unwrap();
            let (invite, history) = inputs();
            let candidate = ClientContactCandidateV1::from_canonical(&invite, &history).unwrap();
            let verified = candidate.verify_at(InviteDirectionV1::Offer, 800).unwrap();
            let current = client_contact::inspect(
                model,
                expected.as_store_anchor(),
                &candidate,
                InviteDirectionV1::Offer,
                800,
                &keys,
            )
            .unwrap();
            let comparison = ClientContactComparisonV1::from_current(candidate, current);
            let mut plan = contact_confirmation_intent::prepare_start(
                model,
                expected.as_store_anchor(),
                &local,
                &comparison,
                verified,
                Identity::fresh([67; 32]).unwrap(),
                &keys,
            )
            .unwrap();
            plan.take_transaction().unwrap()
        })
        .await
        .unwrap();
    repository
        .commit_transaction(expected, transaction)
        .await
        .unwrap();
    let before =
        wobbegong_secure_repository::encode_snapshot_v1(repository.contract_model().unwrap())
            .unwrap();
    drop(repository);
    before.as_bytes().to_vec()
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit private custody; recovered journal seed is synthetic, no human/GTK acceptance"]
async fn native_prompt_journal_preflight_recovered_custody_checks_exact_snapshot() {
    use crate::integration_evidence::first_device::native_custody::recovery_tests::recovered_native_fixture;
    const MARKER: &str = "composed-contact-preflight-recovered.ready";
    let Some(root) = private_root(MARKER) else {
        return;
    };
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let foreign_config = configuration(&root, 13);
            Box::pin(seed(&local, &foreign_config, 13, false)).await;
            let (owner, _source) = fresh(&local, &foreign_config).await;
            let foreign = selected(&owner).await;
            owner.shutdown().await;
            released(13).await;
            let (config, _, _, _) = Box::pin(recovered_native_fixture(&root, 60)).await;
            let before = seed_recovered_prepared(&config).await;
            let (owner, source) =
                NativeRecoveredLifecycleControllerV1::start_in(&local, Duration::from_secs(60))
                    .unwrap();
            source.observe(NativeLifecycleObservationV1::Active);
            owner.unlock(config.clone()).await.unwrap();
            let (mut entries, next) = owner
                .list_contact_confirmations_v1(ContactJournalRequestV1::first())
                .await
                .unwrap()
                .into_parts();
            assert!(next.is_none());
            assert_eq!(entries.len(), 1);
            let checked = owner
                .check_contact_abandonment_v1(entries.pop().unwrap())
                .await
                .unwrap();
            assert_eq!(
                checked.entry().phase(),
                ContactConfirmationPhaseV1::Prepared
            );
            assert!(checked.entry().result_commit().is_none());
            assert!(owner.check_contact_abandonment_v1(foreign).await.is_err());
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
