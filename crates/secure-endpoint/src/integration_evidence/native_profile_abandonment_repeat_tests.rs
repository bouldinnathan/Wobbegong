//! Two distinct persisted operations; same actual child, native owner and host.
//! Initial account, consent, logind and desktop remain controlled fixtures.
use super::*;
#[path = "native_profile_abandonment_dispatch_tests.rs"]
mod dispatch_tests;
use crate::integration_evidence::first_device::native_custody::lifecycle::client_content::Contents;
use wobbegong_secure_client_session::CoreConversationListHandoffV1;
use wobbegong_secure_repository::{
    RepositoryMutation, RepositoryTransaction, StoreAnchor, StoreGeneration,
};
async fn seed_second(config: &NativeRepositoryConfig) {
    let peer = identity_fixture(64, 65, 66, 72, [82; 32]);
    let root = peer.manifest.identity_root();
    let history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap();
    let direction = InviteDirectionV1::Offer;
    let statement = expiring_contact_invite_statement_v1(root, [72; 32], 900, direction).unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [72; 32],
        900,
        direction,
        signing(64).sign(&statement).to_bytes(),
    )
    .unwrap();
    let verified =
        verify_expiring_contact_v1(root, root.safety_code(), &invite, direction, 800).unwrap();
    let invite = encode_canonical_contact_invite_v1(&invite);
    let candidate =
        ClientContactCandidateV1::from_canonical(invite.as_bytes(), history.as_bytes()).unwrap();
    let mut repository = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    let anchor = repository.anchor();
    let mut plan = repository
        .with_endpoint_wrapping_keys(anchor, |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2]).unwrap();
            let current =
                client_contact::inspect(model, model.anchor(), &candidate, direction, 800, &keys)
                    .unwrap();
            let comparison = ClientContactComparisonV1::from_current(candidate, current);
            let local = open_identity_history_record_v2(model, &keys).unwrap();
            contact_confirmation_intent::prepare_start(
                model,
                model.anchor(),
                &local,
                &comparison,
                verified,
                contact_confirmation_intent::Identity::fresh([0x99; 32]).unwrap(),
                &keys,
            )
            .unwrap()
        })
        .await
        .unwrap();
    repository
        .commit_transaction(anchor, plan.take_transaction().unwrap())
        .await
        .unwrap();
    drop(repository);
    released().await;
}

struct Stored {
    anchor: StoreAnchor,
    profile: RepositoryProfile,
    generation: u64,
    records: Vec<ContactConfirmationRecordV1>,
    authenticated: Vec<ContactJournalEntryV1>,
    bytes: Vec<u8>,
}
async fn stored(config: &NativeRepositoryConfig) -> Stored {
    released().await;
    let mut repository = LinuxEncryptedRepository::open(config.clone())
        .await
        .unwrap();
    repository
        .verify_secure_state(repository.anchor())
        .await
        .unwrap();
    let authenticated = repository
        .with_endpoint_wrapping_keys(repository.anchor(), |model, keys| {
            let keys = EvidenceStorageKeys::new(keys[0], keys[1], keys[2]).unwrap();
            let page = contact_confirmation_intent::recovery::read(
                model,
                model.anchor(),
                &ContactJournalRequestV1::first(),
                &keys,
            )
            .unwrap();
            let (entries, cursor) = page.into_parts();
            assert!(entries.len() == 2 && cursor.is_none());
            entries
        })
        .await
        .unwrap();
    let model = repository.contract_model().unwrap();
    assert_eq!(model.contact_confirmations().count(), 2);
    assert_eq!(model.pinned_contact_histories().count(), 0);
    let result = Stored {
        anchor: model.anchor(),
        profile: model.profile(),
        generation: model.anchor().generation().get(),
        records: model.contact_confirmations().cloned().collect(),
        authenticated,
        bytes: wobbegong_secure_repository::encode_snapshot_v1(model)
            .unwrap()
            .as_bytes()
            .to_vec(),
    };
    drop(repository);
    released().await;
    result
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn operation(
    child: &mut LinuxClientAttachmentV1,
    native: &mut NativeProfileLifecycleV1,
    host: &mut HostOwner,
    intent: &CoreUnlockIntentV1,
    desktop: &TrustedDesktopWaylandV1,
    catalogue: &CoreConversationListHandoffV1,
    root: &std::path::Path,
    round: u32,
    fault: &str,
    end: Instant,
) -> bool {
    let mut journal = child
        .install_contact_journal_handoff(catalogue, desktop)
        .unwrap();
    let mut preview = child
        .install_contact_abandonment_preview_handoff(&journal, desktop)
        .unwrap();
    let mut confirmation = child
        .install_contact_abandonment_confirmation_handoff(&preview, desktop)
        .unwrap();
    let work = loop {
        host.check(child).unwrap();
        child.poll_once().unwrap();
        host.check(child).unwrap();
        if let Some(value) = journal.take_request().unwrap() {
            break value;
        }
        pause(end).await;
    };
    let mut read = native
        .begin_client_contact_journal_v1(child, intent, work, desktop)
        .unwrap();
    let mut cx = Context::from_waker(Waker::noop());
    let mut page = loop {
        if let Poll::Ready(value) = read.poll_checked(&mut cx, child, native, intent, desktop) {
            break value.unwrap();
        }
        pause(end).await;
    };
    page.record_completion(child, native, intent, desktop)
        .unwrap();
    let work = loop {
        host.check(child).unwrap();
        child.poll_once().unwrap();
        host.check(child).unwrap();
        if let Some(value) = preview.take_request().unwrap() {
            break value;
        }
        pause(end).await;
    };
    let mut read = page
        .begin_abandonment_preflight_v1(child, native, intent, work, desktop)
        .unwrap();
    let mut checked = loop {
        if let Poll::Ready(value) = read.poll_checked(&mut cx, child, native, intent, desktop) {
            break value.unwrap();
        }
        pause(end).await;
    };
    checked
        .record_completion(child, native, intent, desktop)
        .unwrap();
    let work = loop {
        host.check(child).unwrap();
        child.poll_once().unwrap();
        host.check(child).unwrap();
        if let Some(value) = confirmation.take_request().unwrap() {
            break value;
        }
        pause(end).await;
    };
    let original_end = Instant::now() + work.remaining().unwrap();
    let started = Instant::now();
    let mut owner = checked
        .begin_confirmation(child, native, intent, desktop, work)
        .unwrap();
    stage(4);
    std::fs::write(
        root.join(if round == 0 { "ready" } else { "ready-2" }),
        b"ready\n",
    )
    .unwrap();
    owner
        .begin_fresh_authentication(child, native, intent, desktop)
        .unwrap();
    let end = original_end;
    while !owner
        .poll_fresh_authentication(child, native, intent, desktop)
        .unwrap()
    {
        pause(end).await;
    }
    stage(5);
    eprintln!(
        "repeat phase: round={round}, phase=authenticated, elapsed_ms={}",
        started.elapsed().as_millis()
    );
    owner
        .begin_output_retirement(child, native, intent, desktop)
        .unwrap();
    while !owner
        .poll_output_retirement(child, native, intent, desktop)
        .unwrap()
    {
        pause(end).await;
    }
    drop(page);
    stage(6);
    eprintln!(
        "repeat phase: round={round}, phase=drained, elapsed_ms={}",
        started.elapsed().as_millis()
    );
    owner.begin_commit(child, native, intent, desktop).unwrap();
    loop {
        if let Poll::Ready(result) =
            owner.poll_commit_checked(&mut cx, child, native, intent, desktop)
        {
            result.unwrap();
            break;
        }
        pause(end).await;
    }
    assert_eq!(
        attempts::fixture_counts(false),
        (round + 1, round + 1, round + 1)
    );
    eprintln!(
        "repeat phase: round={round}, phase=committed, elapsed_ms={}",
        started.elapsed().as_millis()
    );
    owner
        .record_completion(child, native, intent, desktop)
        .unwrap();
    eprintln!(
        "repeat phase: round={round}, phase=recorded, elapsed_ms={}",
        started.elapsed().as_millis()
    );
    while owner.is_core_current().unwrap() {
        if matches!(
            owner.poll_commit_checked(&mut cx, child, native, intent, desktop),
            Poll::Ready(Err(_))
        ) {
            eprintln!(
                "repeat native refused: round={round}, elapsed_ms={}, remaining_ms={}, exited={:?}",
                started.elapsed().as_millis(),
                end.saturating_duration_since(Instant::now()).as_millis(),
                child.poll_exit().unwrap().map(|status| status.success())
            );
            panic!("repeat native refused");
        }
        if child.poll_once().is_err() {
            eprintln!(
                "repeat output refused: round={round}, elapsed_ms={}, remaining_ms={}, exited={:?}",
                started.elapsed().as_millis(),
                end.saturating_duration_since(Instant::now()).as_millis(),
                child.poll_exit().unwrap().map(|status| status.success())
            );
            panic!("repeat output refused");
        }
        pause(end).await;
    }
    // Active output is checked by the fixed native poll and each constrained
    // actual write above. Once collected, ordinary host supervision must permit
    // scheduling exact disposal without advancing the old expired work.
    host.check(child).unwrap();
    assert!(host.has_request());
    let strong = (fault == "custody-finish-strong").then(|| host.fixture_request_alias());
    let weak =
        (fault == "custody-finish-weak").then(|| Rc::downgrade(&host.fixture_request_alias()));
    if fault == "custody-finish-locked" {
        native.controller.as_ref().unwrap().lock().await.unwrap();
        assert_eq!(
            native.state(),
            crate::integration_evidence::FirstDeviceUnlockStateV1::Locked
        );
    }
    if fault != "custody-repeat" {
        assert!(
            owner
                .retire_completed(child, native, intent, desktop)
                .is_err()
        );
        assert!(host.has_request() && host.check(child).is_err());
        if let Some(alias) = &strong {
            assert!(alias.borrow_mut().check_scheduled().is_err());
        }
        drop((strong, weak));
        return false;
    }
    owner
        .retire_completed(child, native, intent, desktop)
        .unwrap();
    assert!(!host.has_request() && host.check(child).unwrap());
    assert!(child.poll_exit().unwrap().is_none());
    native.check_unlock_intent(child, intent, None).unwrap();
    drop((checked, read, confirmation, preview, journal));
    true
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "exact private repeat counter/custody namespace wrapper only"]
#[allow(clippy::too_many_lines)]
async fn helper_native_abandonment_repeat() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "repeat fixture stage={} assertion at {}:{}",
                STAGE.load(std::sync::atomic::Ordering::Relaxed),
                location.file(),
                location.line()
            );
        }
    }));
    let fault = std::env::var("WBG_PEER_FAULT").unwrap();
    assert!(matches!(
        fault.as_str(),
        "custody-repeat"
            | "custody-dispatch"
            | "custody-finish-strong"
            | "custody-finish-weak"
            | "custody-finish-locked"
    ));
    let dispatched = fault == "custody-dispatch";
    let repeated = fault == "custody-repeat" || dispatched;
    assert_ne!(rustix::process::getuid().as_raw(), 0);
    let socket = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    let root = socket.parent().unwrap().join("custody");
    let _serial = PROFILE_TEST.lock().unwrap();
    attempts::fixture_counts(true);
    let peer = artifact("wobbegong-client-abandonment-repeat-peer-fixture");
    let host_exe = artifact("wobbegong-authentication-ceremony-host");
    let prompt = artifact("wobbegong-authentication-abandonment-peer-fixture");
    let worker = artifact("wobbegong-native-authentication-worker");
    let exec = artifact("wobbegong-authentication-ceremony-host");
    let config = NativeRepositoryConfig::new(
        root.join("tests/one.db"),
        SecretStoreHandle::from_opaque_bytes([0x97; 32]).unwrap(),
        RepositoryProfile::new(1, 1).unwrap(),
    )
    .unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            stage(1);
            Box::pin(seed(&config)).await;
            seed_second(&config).await;
            let before = stored(&config).await;
            assert!(
                before
                    .records
                    .iter()
                    .all(|record| record.phase() == ContactConfirmationPhaseV1::Prepared)
            );
            let registry = NativeProfileRegistryV1::new([
                Some((config.clone(), ProfileSlotIntentV1::OpenExisting)),
                None,
                None,
                None,
            ])
            .unwrap();
            stage(2);
            let desktop = TrustedDesktopWaylandV1::new("/synthetic-unopened-display").unwrap();
            let mut peer =
                LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(peer, &desktop).unwrap();
            let pid = peer
                .peer_credentials()
                .unwrap()
                .pid
                .as_raw_nonzero()
                .get()
                .unsigned_abs();
            let source = Source::new(pid).await;
            let mut pool = StoragePoolV1::new().unwrap();
            let mut child = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
                peer,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            child.require_peer_renderer_startup().unwrap();
            let mut host = HostOwner::default();
            host.start(
                &mut child,
                host_exe,
                prompt,
                worker,
                exec,
                &desktop,
                ([1; 32], [2; 32]),
            )
            .unwrap();
            host.configure_service(
                NativeAuthenticationAttemptServiceV1::from_directory(
                    File::open(socket.parent().unwrap()).unwrap(),
                    "socket",
                )
                .unwrap(),
            )
            .unwrap();
            let end = Instant::now() + Duration::from_secs(8);
            while !host.check(&mut child).unwrap() {
                pause(end).await;
            }
            let mut selection = loop {
                child.poll_once().unwrap();
                if child.peer_renderer_setup_received().unwrap() {
                    assert_eq!(
                        child.accept_peer_renderer_setup().unwrap(),
                        ProtocolQueueResultV1::Queued
                    );
                }
                if let Some(value) = child.take_profile_selection().unwrap() {
                    break value;
                }
                pause(end).await;
            };
            let attachment = selection.take_attachment().unwrap().unwrap();
            let (native, observer) = NativeProfileLifecycleV1::prepare(
                &local,
                Duration::from_secs(120),
                attachment,
                ProfileSlotV1::One,
            )
            .unwrap();
            let (mut native, ready) = NativeProfileLifecycleV1::bind_fixture(
                &local,
                native,
                observer,
                source.connection().await,
                source.uid(),
            );
            ready.await.unwrap().unwrap();
            native.authentication_host = host.link();
            selection.complete_selected().unwrap();
            let intent = loop {
                child.poll_once().unwrap();
                if let Some(value) = child.take_unlock_intent().unwrap() {
                    break value;
                }
                pause(end).await;
            };
            // Native custody is real; initial account/renderer completion is controlled.
            native
                .controller
                .as_ref()
                .unwrap()
                .unlock_selected(
                    &native.binding.as_ref().unwrap().attachment,
                    std::time::Instant::now() + Duration::from_secs(5),
                )
                .await
                .unwrap();
            child
                .record_owned_unlock_completion(
                    &intent,
                    &native.binding.as_ref().unwrap().attachment,
                    &desktop,
                )
                .unwrap();
            let scope = loop {
                child.poll_once().unwrap();
                if let Some(value) = native
                    .take_completed_unlock_scope(&mut child, &intent, &desktop)
                    .unwrap()
                {
                    break value;
                }
                pause(end).await;
            };
            stage(3);
            let (catalogue, mut contents) = if dispatched {
                (
                    None,
                    Some(Contents::install(scope, &mut child, &desktop).unwrap()),
                )
            } else {
                (
                    Some(
                        child
                            .install_conversation_list_handoff(scope, &desktop)
                            .unwrap(),
                    ),
                    None,
                )
            };
            let end = Instant::now() + Duration::from_secs(100);
            let count = if repeated { 2 } else { 1 };
            if let Some(contents) = &mut contents {
                dispatch_tests::drive(
                    contents,
                    &mut child,
                    &mut native,
                    &host,
                    &intent,
                    &desktop,
                    &root,
                    end,
                )
                .await;
            }
            for round in 0..if dispatched { 0 } else { count } {
                stage(10 + u8::try_from(round).unwrap());
                let finished = operation(
                    &mut child,
                    &mut native,
                    &mut host,
                    &intent,
                    &desktop,
                    catalogue.as_ref().unwrap(),
                    &root,
                    round,
                    &fault,
                    end,
                )
                .await;
                assert_eq!(finished, repeated);
                if !finished {
                    break;
                }
                assert_eq!(
                    native.state(),
                    crate::integration_evidence::FirstDeviceUnlockStateV1::Unlocked
                );
            }
            stage(20);
            // All work is finished. Observe only this exact peer's successful exit;
            // EOF before waitable exit never resumes failed protocol work.
            loop {
                if let Some(status) = child.poll_exit().unwrap() {
                    assert_eq!(status.success(), repeated);
                    break;
                }
                let progressed =
                    child.poll_once().is_ok() && (!repeated || host.check(&mut child).is_ok());
                if !progressed {
                    // Either supervisor can observe peer exit before waitpid.
                    // All jobs are already finished: observe only exact reaping
                    // and never resume work after either supervision refusal.
                    loop {
                        if let Some(status) = child.poll_exit().unwrap() {
                            assert_eq!(status.success(), repeated);
                            break;
                        }
                        pause(end).await;
                    }
                    break;
                }
                pause(end).await;
            }
            drop((contents, catalogue, intent));
            let cleanup_result = native.wait_for_cleanup(Duration::from_secs(3)).await;
            let cleanup = native.cleanup.as_ref().unwrap();
            let binding = native.binding.as_ref().unwrap();
            assert!(cleanup.controller.is_none() && cleanup.source.is_none());
            assert_eq!(cleanup.controller_result, Some(true));
            assert!(Rc::strong_count(binding) == 1 && binding.check().is_ok());
            assert!(cleanup.finished_at.is_some_and(|at| at < cleanup.deadline));
            let (source_error, quiescence_error) = Source::last_exit().unwrap();
            assert!(quiescence_error.is_none() && source.released());
            if source_error.is_none() {
                assert_eq!(cleanup.source_result, Some(true));
                cleanup_result.unwrap();
            } else {
                assert_eq!(source_error, Some(NativeLogindErrorV1::SourceLost));
                assert_eq!(cleanup.source_result, Some(false));
                assert!(cleanup_result.is_err());
            }
            assert_eq!(host.has_request(), !repeated);
            host.begin_cleanup();
            let end = Instant::now() + Duration::from_secs(3);
            while !host.poll_cleanup() {
                pause(end).await;
            }
            assert!(!host.late() && !host.has_request());
            assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
            drop((native, host, child, pool, registry));
            stage(21);
            let after = stored(&config).await;
            assert_eq!(after.generation, before.generation + u64::from(count));
            let mut committed = Vec::new();
            for original in &before.records {
                let result = after
                    .records
                    .iter()
                    .find(|record| record.claim() == original.claim())
                    .unwrap();
                assert_eq!(result.intent().binding(), original.intent().binding());
                let original_entry = before
                    .authenticated
                    .iter()
                    .find(|entry| entry.claim() == original.claim())
                    .unwrap();
                let result_entry = after
                    .authenticated
                    .iter()
                    .find(|entry| entry.claim() == original.claim())
                    .unwrap();
                assert_eq!(original_entry.phase(), ContactConfirmationPhaseV1::Prepared);
                assert!(original_entry.result_commit().is_none());
                assert_eq!(result_entry.binding(), original_entry.binding());
                assert_eq!(result_entry.phase(), result.phase());
                assert_eq!(result_entry.result_commit(), result.result_commit());
                if result.phase() == ContactConfirmationPhaseV1::Abandoned {
                    committed.push(result);
                } else {
                    assert!(!repeated && result == original);
                }
            }
            // The final authenticated read is at a later snapshot than the
            // first terminal record. Reconstruct both exact canonical commits
            // in recorded order instead of pretending they share one anchor.
            assert_eq!(committed.len(), usize::try_from(count).unwrap());
            committed.sort_by_key(|record| record.result_commit().unwrap().generation().get());
            let mut expected = before.anchor;
            for record in committed {
                let transaction = RepositoryTransaction::new_canonical(
                    before.profile,
                    expected,
                    vec![RepositoryMutation::AbandonContactConfirmation(
                        record.claim(),
                    )],
                )
                .unwrap();
                expected = StoreAnchor::new(
                    StoreGeneration::new(expected.generation().get() + 1).unwrap(),
                    expected.writer_epoch(),
                    transaction.new_store_tip(),
                );
                assert_eq!(record.result_commit().unwrap().anchor(), expected);
            }
            assert_eq!(after.anchor, expected);
            assert_eq!(after.profile, before.profile);
            let again = stored(&config).await;
            assert!(again.bytes == after.bytes && again.records == after.records);
            assert!(again.authenticated.iter().all(|entry| {
                after
                    .authenticated
                    .iter()
                    .any(|prior| prior.same_snapshot(entry))
            }));
            assert_eq!(attempts::fixture_counts(false), (count, count, count));
            assert!(StoragePoolV1::new().is_ok());
            std::fs::write(
                root.join("complete"),
                if repeated {
                    b"reopened-two-abandoned\n".as_slice()
                } else {
                    b"reopened-one-abandoned\n".as_slice()
                },
            )
            .unwrap();
        }))
        .await;
}
