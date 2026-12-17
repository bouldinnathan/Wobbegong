//! Actual selected `SQLCipher` owner; account, consent and desktop remain controlled.
use super::*;
#[path = "native_profile_abandonment_repeat_tests.rs"]
mod repeat_tests;
use crate::integration_evidence::{
    ClientContactCandidateV1, ClientContactComparisonV1, ContactJournalEntryV1,
    ContactJournalRequestV1, EvidenceStorageKeys, NativeFirstDeviceSessionV1, NativeLogindErrorV1,
    client_contact, contact_confirmation_intent,
    device_bound_history::open_identity_history_record_v2,
    encode_canonical_contact_invite_v1,
    recovery_faults::{self, Point},
    tests::{identity_fixture, signing},
};
use ed25519_dalek::Signer;
use wobbegong_secure_identity::{
    DeviceBoundManifestV1, ExpiringContactInviteV1, InviteDirectionV1,
    expiring_contact_invite_statement_v1, verify_expiring_contact_v1,
};
use wobbegong_secure_identity_wire::device_bound::encode_identity_history_v2;
use wobbegong_secure_repository::{ContactConfirmationPhaseV1, ContactConfirmationRecordV1};
use wobbegong_secure_repository_linux::LinuxEncryptedRepository;

static STAGE: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(0);
fn stage(value: u8) {
    STAGE.store(value, std::sync::atomic::Ordering::Relaxed);
}

async fn released() {
    let connection = zbus::Connection::session().await.unwrap();
    let bus = zbus::fdo::DBusProxy::new(&connection).await.unwrap();
    let name = format!("org.wobbegong.Repository.h{}", "97".repeat(32));
    let end = Instant::now() + Duration::from_secs(5);
    while bus
        .name_has_owner(name.as_str().try_into().unwrap())
        .await
        .unwrap()
    {
        pause(end).await;
    }
}

// A deliberately controlled Prepared seed, sealed using this actual repository's
// native keys. It creates no account receipt, consent or runtime mutation permit.
async fn seed(config: &NativeRepositoryConfig) {
    let mut first = NativeFirstDeviceSessionV1::locked();
    first.create(config.clone()).await.unwrap();
    first.lock();
    drop(first);
    released().await;
    let peer = identity_fixture(61, 62, 63, 71, [81; 32]);
    let root = peer.manifest.identity_root();
    let history = encode_identity_history_v2(
        &DeviceBoundManifestV1::from_genesis(&peer.manifest).unwrap(),
        &[],
    )
    .unwrap();
    let direction = InviteDirectionV1::Offer;
    let statement = expiring_contact_invite_statement_v1(root, [71; 32], 900, direction).unwrap();
    let invite = ExpiringContactInviteV1::from_signed_parts(
        root,
        [71; 32],
        900,
        direction,
        signing(61).sign(&statement).to_bytes(),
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
                contact_confirmation_intent::Identity::fresh([0x98; 32]).unwrap(),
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
    generation: u64,
    record: ContactConfirmationRecordV1,
    authenticated: ContactJournalEntryV1,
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
            let (mut entries, cursor) = page.into_parts();
            assert!(entries.len() == 1 && cursor.is_none());
            entries.pop().unwrap()
        })
        .await
        .unwrap();
    let model = repository.contract_model().unwrap();
    assert_eq!(model.contact_confirmations().count(), 1);
    assert_eq!(model.pinned_contact_histories().count(), 0);
    let result = Stored {
        generation: model.anchor().generation().get(),
        record: model.contact_confirmations().next().unwrap().clone(),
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

#[tokio::test(flavor = "current_thread")]
#[ignore = "exact private counter/custody namespace wrapper only"]
#[allow(clippy::too_many_lines)]
async fn helper_native_abandonment_custody() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "custody fixture stage={} assertion at {}:{}",
                STAGE.load(std::sync::atomic::Ordering::Relaxed),
                location.file(),
                location.line()
            );
        }
    }));
    let fault = std::env::var("WBG_PEER_FAULT").unwrap();
    assert!(matches!(
        fault.as_str(),
        "custody-first"
            | "custody-before-write"
            | "custody-after-write"
            | "custody-outcome"
            | "custody-outcome-drop"
            | "custody-outcome-account"
    ));
    assert_ne!(rustix::process::getuid().as_raw(), 0);
    let socket = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    let root = socket.parent().unwrap().join("custody");
    let _serial = PROFILE_TEST.lock().unwrap();
    attempts::fixture_counts(true);
    let outcome_case = fault.starts_with("custody-outcome");
    let peer = artifact(if outcome_case {
        "wobbegong-client-abandonment-outcome-peer-fixture"
    } else {
        "wobbegong-client-abandonment-peer-fixture"
    });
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
            let before = stored(&config).await;
            assert_eq!(before.record.phase(), ContactConfirmationPhaseV1::Prepared);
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
                Duration::from_secs(60),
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
            let catalogue = child
                .install_conversation_list_handoff(scope, &desktop)
                .unwrap();
            let mut journal = child
                .install_contact_journal_handoff(&catalogue, &desktop)
                .unwrap();
            let mut preview = child
                .install_contact_abandonment_preview_handoff(&journal, &desktop)
                .unwrap();
            let mut confirmation = child
                .install_contact_abandonment_confirmation_handoff(&preview, &desktop)
                .unwrap();
            let work = loop {
                child.poll_once().unwrap();
                if let Some(value) = journal.take_request().unwrap() {
                    break value;
                }
                pause(end).await;
            };
            let mut read = native
                .begin_client_contact_journal_v1(&mut child, &intent, work, &desktop)
                .unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            let mut page = loop {
                if let Poll::Ready(value) =
                    read.poll_checked(&mut cx, &mut child, &native, &intent, &desktop)
                {
                    break value.unwrap();
                }
                pause(end).await;
            };
            page.record_completion(&mut child, &native, &intent, &desktop)
                .unwrap();
            let work = loop {
                child.poll_once().unwrap();
                if let Some(value) = preview.take_request().unwrap() {
                    break value;
                }
                pause(end).await;
            };
            let mut read = page
                .begin_abandonment_preflight_v1(&mut child, &native, &intent, work, &desktop)
                .unwrap();
            let mut checked = loop {
                if let Poll::Ready(value) =
                    read.poll_checked(&mut cx, &mut child, &native, &intent, &desktop)
                {
                    break value.unwrap();
                }
                pause(end).await;
            };
            checked
                .record_completion(&mut child, &native, &intent, &desktop)
                .unwrap();
            let work = loop {
                child.poll_once().unwrap();
                if let Some(value) = confirmation.take_request().unwrap() {
                    break value;
                }
                pause(end).await;
            };
            let original_end = Instant::now() + work.remaining().unwrap();
            let mut owner = checked
                .begin_confirmation(&mut child, &native, &intent, &desktop, work)
                .unwrap();
            stage(4);
            std::fs::write(root.join("ready"), b"ready\n").unwrap();
            owner
                .begin_fresh_authentication(&mut child, &mut native, &intent, &desktop)
                .unwrap();
            let end = original_end;
            while !owner
                .poll_fresh_authentication(&mut child, &mut native, &intent, &desktop)
                .unwrap()
            {
                pause(end).await;
            }
            stage(5);
            owner
                .begin_output_retirement(&mut child, &native, &intent, &desktop)
                .unwrap();
            while !owner
                .poll_output_retirement(&mut child, &mut native, &intent, &desktop)
                .unwrap()
            {
                pause(end).await;
            }
            drop(page);
            stage(6);
            let mut cut = match fault.as_str() {
                "custody-before-write" => Some(recovery_faults::arm(Point::ContactPinPrepared)),
                "custody-after-write" => Some(recovery_faults::arm(Point::ContactPinCommitted)),
                _ => None,
            };
            let before_queries = source.lookups();
            let before_snapshot = native
                .controller
                .as_ref()
                .unwrap()
                .snapshot
                .upgrade()
                .unwrap()
                .get();
            owner
                .begin_commit(&mut child, &native, &intent, &desktop)
                .unwrap();
            let observe_at = Instant::now() + Duration::from_secs(1);
            let mut progress_logged = false;
            loop {
                let result =
                    owner.poll_commit_checked(&mut cx, &mut child, &mut native, &intent, &desktop);
                if let Some((_, reached)) = &mut cut {
                    assert!(
                        result.is_pending(),
                        "native operation missed its actual storage cut"
                    );
                    if reached.try_recv().is_ok() {
                        owner.refuse_unavailable().unwrap();
                        assert!(matches!(
                            owner.poll_commit_checked(
                                &mut cx,
                                &mut child,
                                &mut native,
                                &intent,
                                &desktop
                            ),
                            Poll::Ready(Err(_))
                        ));
                        break;
                    }
                }
                if matches!(result, Poll::Ready(Err(_)))
                    || (!progress_logged && Instant::now() >= observe_at)
                {
                    progress_logged = true;
                    let controller = native.controller.as_ref().unwrap();
                    eprintln!(
                        "custody commit progress: queued={}, entered={}, source_queries={}",
                        controller.requests.capacity() == 0,
                        controller.snapshot.upgrade().unwrap().get() != before_snapshot,
                        source.lookups() - before_queries
                    );
                }
                if let Poll::Ready(value) = result {
                    value.unwrap();
                    break;
                }
                pause(end).await;
            }
            drop(cut);
            if fault == "custody-first" {
                assert_eq!(
                    native.state(),
                    crate::integration_evidence::FirstDeviceUnlockStateV1::Unlocked
                );
            }
            assert_eq!(attempts::fixture_counts(false), (1, 1, 1));
            // The legacy campaign intentionally refuses its private result. Only
            // the dedicated peer may acknowledge the full outcome transcript.
            stage(7);
            if fault == "custody-first" {
                owner.refuse_unavailable().unwrap();
            }
            let mut owner = Some(owner);
            if outcome_case {
                owner
                    .as_mut()
                    .unwrap()
                    .record_completion(&mut child, &native, &intent, &desktop)
                    .unwrap();
                assert!(owner.as_ref().unwrap().is_core_current().unwrap());
                if fault == "custody-outcome-drop" {
                    drop(owner.take());
                    assert!(child.poll_once().is_err());
                } else if fault == "custody-outcome-account" {
                    // Permit actual bounded output progress, then change the
                    // controlled original account while the result is retained.
                    child.poll_once().unwrap();
                    source.change_account();
                    loop {
                        if matches!(
                            owner.as_mut().unwrap().poll_commit_checked(
                                &mut cx,
                                &mut child,
                                &mut native,
                                &intent,
                                &desktop,
                            ),
                            Poll::Ready(Err(_))
                        ) {
                            break;
                        }
                        pause(end).await;
                    }
                    assert!(child.poll_once().is_err());
                }
                loop {
                    if let Some(status) = child.poll_exit().unwrap() {
                        assert_eq!(status.success(), fault == "custody-outcome");
                        break;
                    }
                    if fault == "custody-outcome" {
                        let owner = owner.as_mut().unwrap();
                        let current = owner.is_core_current();
                        let supervision = if current == Ok(true) {
                            owner.poll_commit_checked(
                                &mut cx,
                                &mut child,
                                &mut native,
                                &intent,
                                &desktop,
                            )
                        } else {
                            Poll::Ready(current.map(|_| ()))
                        };
                        let supervised = !matches!(supervision, Poll::Ready(Err(_)));
                        let progressed = supervised && child.poll_once().is_ok();
                        if !progressed {
                            // EOF can precede waitable exit, even when the peer
                            // keeps its transport until process::exit. Observe
                            // only exact reaping, within the original deadline;
                            // never resume failed protocol or native work.
                            loop {
                                if let Some(status) = child.poll_exit().unwrap() {
                                    assert!(status.success());
                                    break;
                                }
                                pause(end).await;
                            }
                            break;
                        }
                    }
                    pause(end).await;
                }
            }
            drop(owner);
            drop((checked, confirmation, preview, journal, catalogue, intent));
            stage(8);
            // Stop the native source while its observed renderer and outstanding
            // authentication monitor still exist. Their teardown is separate.
            let cleanup_result = native.wait_for_cleanup(Duration::from_secs(3)).await;
            let cleanup = native.cleanup.as_ref().unwrap();
            let binding = native.binding.as_ref().unwrap();
            assert!(cleanup.controller.is_none() && cleanup.source.is_none());
            assert_eq!(cleanup.controller_result, Some(true));
            assert!(std::rc::Rc::strong_count(binding) == 1 && binding.check().is_ok());
            assert!(cleanup.finished_at.is_some_and(|at| at < cleanup.deadline));
            let (source_error, quiescence_error) = Source::last_exit().unwrap();
            assert!(quiescence_error.is_none(), "actual custody must quiesce");
            if fault == "custody-first" || source_error.is_none() {
                assert!(source_error.is_none());
                assert_eq!(cleanup.source_result, Some(true));
                cleanup_result.unwrap();
            } else {
                // An interrupted membership query may observe original-source
                // loss. Preserve the refused facade cleanup receipt; separately
                // require actual joins and successful inhibitor quiescence. No
                // attachment is detached or resumed from this refused result.
                assert_eq!(source_error, Some(NativeLogindErrorV1::SourceLost));
                assert_eq!(cleanup.source_result, Some(false));
                assert!(cleanup_result.is_err());
            }
            assert!(source.released());
            assert!(host.has_request());
            host.begin_cleanup();
            let end = Instant::now() + Duration::from_secs(3);
            while !host.poll_cleanup() {
                pause(end).await;
            }
            assert!(!host.late() && !host.has_request());
            assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
            drop((native, host, child, pool, registry));
            stage(9);
            let after = stored(&config).await;
            let changed = fault != "custody-before-write";
            assert_eq!(after.generation, before.generation + u64::from(changed));
            assert!(after.record.claim().eq(&before.record.claim()));
            assert!(
                after
                    .record
                    .intent()
                    .binding()
                    .eq(&before.record.intent().binding())
            );
            if changed {
                assert!(before.authenticated.matches_abandoned(&after.authenticated));
                assert_eq!(after.record.phase(), ContactConfirmationPhaseV1::Abandoned);
                assert_eq!(
                    after.record.result_commit().unwrap().generation().get(),
                    after.generation
                );
            } else {
                assert!(before.authenticated.same_snapshot(&after.authenticated));
                assert_eq!(after.record.phase(), ContactConfirmationPhaseV1::Prepared);
                assert!(after.record.result_commit().is_none() && after.bytes == before.bytes);
            }
            let again = stored(&config).await;
            assert!(again.bytes == after.bytes && again.record == after.record);
            assert!(after.authenticated.same_snapshot(&again.authenticated));
            assert!(StoragePoolV1::new().is_ok());
            std::fs::write(
                root.join("complete"),
                if changed {
                    b"reopened-abandoned\n".as_slice()
                } else {
                    b"reopened-prepared\n".as_slice()
                },
            )
            .unwrap();
        }))
        .await;
}
