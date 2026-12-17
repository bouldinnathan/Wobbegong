//! Actual encrypted core/prompt/native-store join. Authentication and renderer
//! admission remain controlled; no ordinary GTK or installed-keyring acceptance.
use super::*;
use crate::integration_evidence::first_device::native_custody::recovery_tests::test_root;
use crate::integration_evidence::recovery_faults::{self, Point};
use crate::integration_evidence::{FirstDeviceUnlockStateV1, NativeContactPromptProgressV1};
use std::future::poll_fn;
use wobbegong_secure_repository::ContactConfirmationPhaseV1;

#[path = "native_profile_contact_native_fixture.rs"]
mod fixture;
#[path = "native_profile_contact_recovery_tests.rs"]
mod recovery_tests;
use fixture::{Live, Stored, configuration, released, stored};

fn private_root(marker: &str) -> Option<PathBuf> {
    let root = test_root(marker)?;
    assert_eq!(
        std::env::var_os("WOBBEGONG_RUN_LINUX_SECRET_SERVICE_TEST").as_deref(),
        Some(std::ffi::OsStr::new("1"))
    );
    assert_eq!(
        std::env::var_os("WOBBEGONG_NATIVE_CUSTODY_FIXTURE").as_deref(),
        Some(std::ffi::OsStr::new("1"))
    );
    Some(root)
}

fn complete(root: &Path, marker: &str) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(root.join(marker))
        .unwrap();
    file.write_all(b"native-contact-journal-ok\n").unwrap();
    file.sync_all().unwrap();
}

fn assert_stored(before: &Stored, after: &Stored, commits: u64) {
    assert_eq!(after.generation, before.generation + commits);
    assert_eq!(after.pins, usize::from(commits == 2));
    if commits == 0 {
        assert!(after.records.is_empty() && after.bytes == before.bytes);
    } else {
        assert_eq!(after.records.len(), 1);
        let record = &after.records[0];
        assert_eq!(
            record.claim().begin_commit().generation().get(),
            before.generation + 1
        );
        assert_eq!(
            record.phase(),
            if commits == 1 {
                ContactConfirmationPhaseV1::Prepared
            } else {
                ContactConfirmationPhaseV1::Applied
            }
        );
        assert_eq!(
            record.result_commit().map(|v| v.generation().get()),
            (commits == 2).then_some(before.generation + 2)
        );
    }
}

fn refuse(f: &mut Live, owner: &mut NativeProfileContactPromptV1) {
    owner.cancel();
    assert!(matches!(
        event(&mut f.core, &mut f.client),
        PeerRequestEventV1::Terminal {
            request_number: 8,
            command: CommandKindV1::ConfirmContact,
            completion: CompletionV1::Refused,
            effect: EffectDispositionV1::Indeterminate,
            refusal: Some(RefusalV1::Indeterminate),
            ..
        }
    ));
    assert_eq!(f.client.consume_view(8), Ok(ViewControlResultV1::NoView));
    ack(&mut f.core, &mut f.client, 7);
    ack(&mut f.core, &mut f.client, 8);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit private custody plus dedicated own-build prompt peer required"]
async fn native_prompt_journal_commits_twice_and_reopens_exact_applied_record() {
    const MARKER: &str = "composed-contact-success.ready";
    let Some(root) = private_root(MARKER) else {
        return;
    };
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let config = configuration(&root, 1);
            let (mut f, before) = Box::pin(Live::new(&local, &config, 1)).await;
            let (intake, mut comparison) = f.comparison().await;
            let (confirmation, mut owner) = Box::pin(f.prompt(&intake, &mut comparison)).await;
            owner
                .begin_commit_component(&f.native, &f.intent, renderer())
                .unwrap();
            let started = RealInstant::now();
            let result = poll_fn(|cx| owner.poll_commit_component(cx, &f.native, &f.intent)).await;
            if result.is_err() {
                let elapsed = started.elapsed().as_millis();
                let state = f.native.state();
                drop((owner, confirmation, comparison, intake));
                f.close().await;
                let after = stored(&config, 1).await;
                panic!("fixed native join refused: elapsed_ms={elapsed}, state={state:?}, generation_delta={}, records={}, pins={}",
                    after.generation - before.generation, after.records.len(), after.pins);
            }
            assert_eq!(f.native.state(), FirstDeviceUnlockStateV1::Unlocked);
            for _ in 0..4 {
                f.core.poll_once().unwrap();
            }
            assert!(f.client.with_next_event(|_| ()).unwrap().is_none());
            refuse(&mut f, &mut owner);
            drop((owner, confirmation, comparison, intake));
            f.close().await;
            let after = stored(&config, 1).await;
            assert_stored(&before, &after, 2);
            let again = stored(&config, 1).await;
            assert!(again.bytes == after.bytes && again.records == after.records);
            assert!(StoragePoolV1::new().is_ok());
        }))
        .await;
    complete(&root, MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit private custody plus dedicated own-build prompt peer required"]
async fn native_prompt_journal_interruptions_preserve_actual_commit_boundaries() {
    const MARKER: &str = "composed-contact-interruption.ready";
    let Some(root) = private_root(MARKER) else {
        return;
    };
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local.run_until(Box::pin(async {
        for (id, point, commits) in [(2, Point::ContactPinPrepared, 0), (3, Point::ContactIntentCommitted, 1), (4, Point::ContactPinCommitted, 2)] {
            let config = configuration(&root, id);
            let (mut f, before) = Box::pin(Live::new(&local, &config, id)).await;
            let (intake, mut comparison) = f.comparison().await;
            let (confirmation, mut owner) = Box::pin(f.prompt(&intake, &mut comparison)).await;
            let (guard, reached) = recovery_faults::arm(point);
            owner.begin_commit_component(&f.native, &f.intent, renderer()).unwrap();
            let mut operation = Box::pin(poll_fn(|cx| owner.poll_commit_component(cx, &f.native, &f.intent)));
            tokio::select! {
                _ = &mut operation => panic!("native contact missed its actual storage cut"),
                // Real custody performs multiple authenticated storage round trips.
                // This test backstop does not extend the original request clocks.
                observed = tokio::time::timeout(Duration::from_secs(20), reached) => observed.expect("actual native journal cut was not reached").unwrap(),
            }
            drop(operation);
            if commits != 0 {
                f.source.observe(crate::integration_evidence::NativeLifecycleObservationV1::SessionLocked);
                f.source.observe(crate::integration_evidence::NativeLifecycleObservationV1::Active);
                owner.cancel();
                // The delivered comparison's output fence is also revoked.
                // Existing transport policy closes instead of sending a terminal
                // over a connection whose original private view is no longer live.
                assert!(f.core.poll_once().is_err());
            } else {
                refuse(&mut f, &mut owner);
            }
            assert!(poll_fn(|cx| owner.poll_commit_component(cx, &f.native, &f.intent)).await.is_err());
            drop(guard);
            released(id).await;
            drop((owner, confirmation, comparison, intake));
            f.close().await;
            let after = stored(&config, id).await;
            assert_stored(&before, &after, commits);
            let again = stored(&config, id).await;
            assert!(again.bytes == after.bytes && again.records == after.records);
            assert!(StoragePoolV1::new().is_ok());
        }
    })).await;
    complete(&root, MARKER);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "explicit private custody plus dedicated own-build prompt peer required"]
async fn native_prompt_journal_late_intent_refuses_early_reopen_and_retains_prepared_record() {
    use fixture::{controls, late_state};
    use wobbegong_secure_repository_linux::LinuxEncryptedRepository;
    const MARKER: &str = "composed-contact-late.ready";
    let Some(root) = private_root(MARKER) else {
        return;
    };
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let config = configuration(&root, 5);
            let (mut f, before) = Box::pin(Live::new(&local, &config, 5)).await;
            let (intake, mut comparison) = f.comparison().await;
            let (confirmation, mut owner) = Box::pin(f.prompt(&intake, &mut comparison)).await;
            let proxy = controls().await;
            let generation: u32 = proxy.call("ArmLateWrite", &()).await.unwrap();
            owner
                .begin_commit_component(&f.native, &f.intent, renderer())
                .unwrap();
            let mut operation = Box::pin(poll_fn(|cx| {
                owner.poll_commit_component(cx, &f.native, &f.intent)
            }));
            tokio::select! {
                _ = &mut operation => panic!("late native intent unexpectedly completed"),
                () = late_state(&proxy, generation, 2) => (),
            }
            drop(operation);
            refuse(&mut f, &mut owner);
            assert!(
                poll_fn(|cx| owner.poll_commit_component(cx, &f.native, &f.intent))
                    .await
                    .is_err()
            );
            released(5).await;
            late_state(&proxy, generation, 3).await;
            drop((owner, confirmation, comparison, intake));
            f.close().await;
            let unresolved = LinuxEncryptedRepository::open(config.clone()).await;
            assert!(
                matches!(unresolved, Err(ref error) if error.code() == "WB-LNX-016"),
                "accepted external write did not preserve exact unresolved classification"
            );
            drop(unresolved);
            released(5).await;
            let _: () = proxy
                .call("ReleaseLateWrite", &(generation,))
                .await
                .unwrap();
            late_state(&proxy, generation, 4).await;
            let after = stored(&config, 5).await;
            assert_stored(&before, &after, 1);
            let again = stored(&config, 5).await;
            assert!(again.bytes == after.bytes && again.records == after.records);
            assert!(StoragePoolV1::new().is_ok());
        }))
        .await;
    complete(&root, MARKER);
}
