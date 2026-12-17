//! Actual child/source/counter/host; manual custody and false account are NOT acceptance.
use super::*;
#[path = "native_profile_abandonment_custody_tests.rs"]
mod custody_tests;
use crate::integration_evidence::NativeAuthenticationAttemptServiceV1;
use crate::integration_evidence::first_device::native_custody::lifecycle::{
    credential_host::HostOwner, logind::fixture_tests::abandonment_source::Source,
    unlock_attempt as attempts,
};
use sha2::{Digest, Sha256};
use std::{fs::File, io::Read};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientAttachmentV1, LinuxClientChildV1, LinuxClientExecutableV1,
    TrustedDesktopWaylandV1,
};

fn artifact(name: &str) -> LinuxClientExecutableV1 {
    let exe = std::env::current_exe().unwrap();
    let path = exe.parent().unwrap().parent().unwrap().join(name);
    let mut bytes = Vec::new();
    File::open(&path)
        .unwrap()
        .take(64 * 1024 * 1024 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= 64 * 1024 * 1024);
    LinuxClientExecutableV1::stage_authorized_local_build(
        File::open(path).unwrap(),
        Sha256::digest(bytes).into(),
    )
    .unwrap()
}
async fn pause(end: Instant) {
    assert!(Instant::now() < end, "bounded fresh composition step");
    tokio::time::sleep(Duration::from_millis(1)).await;
}

// Concrete host consent and actual child/source, but a manually dispatched sealed
// model. No installed keyring, filesystem persistence or native custody is claimed.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
async fn exercise_commit(
    fault: &str,
    mut owner: NativeProfileAbandonmentConfirmationV1,
    child: &mut LinuxClientAttachmentV1,
    native: &mut NativeProfileLifecycleV1,
    intent: &CoreUnlockIntentV1,
    desktop: &TrustedDesktopWaylandV1,
    replies: &mut Manual,
    source: &mut Source,
    model: &mut RepositoryContractModel,
    ceiling: Instant,
    end: Instant,
    pidfd: &rustix::fd::OwnedFd,
) {
    use crate::integration_evidence::first_device::native_custody::lifecycle::contact_recovery::CommittedAbandonment;
    let native_weak = Rc::downgrade(native.binding.as_ref().unwrap());
    let native_leases = native_weak.strong_count();
    let before_dispatch_observation = source.lookups();
    owner.begin_commit(child, native, intent, desktop).unwrap();
    assert_eq!(native_weak.strong_count(), native_leases);
    assert!(!owner.is_core_current().unwrap());
    let mut cx = Context::from_waker(Waker::noop());
    if fault == "commit-before-account" {
        source.change_account();
        loop {
            if matches!(
                owner.poll_commit_checked(&mut cx, child, native, intent, desktop),
                Poll::Ready(Err(_))
            ) {
                break;
            }
            pause(end).await;
        }
        replies.assert_contact_queue_drained();
        return;
    }
    if fault == "commit-repeat" {
        assert!(owner.begin_commit(child, native, intent, desktop).is_err());
        assert!(
            owner
                .poll_commit_checked(&mut cx, child, native, intent, desktop)
                .is_ready()
        );
        replies.assert_contact_queue_drained();
        return;
    }
    while !replies.confirmed_abandonment_queued() {
        assert!(
            owner
                .poll_commit_checked(&mut cx, child, native, intent, desktop)
                .is_pending()
        );
        pause(end).await;
    }
    let request = replies.take_confirmed_abandonment_before(ceiling);
    assert!(source.lookups() > before_dispatch_observation);
    let Command::AbandonConfirmedContact(confirmed) = request.command else {
        unreachable!()
    };
    confirmed.check().unwrap();
    // Exact compiled native futures, unpolled locked sessions: sizing only.
    let mut first = crate::integration_evidence::NativeFirstDeviceSessionV1::locked();
    let first_future = first.abandon_confirmed_contact(&confirmed);
    confirmed
        .check_operation_backing(std::mem::size_of_val(&first_future))
        .unwrap();
    drop(first_future);
    let mut recovered = crate::integration_evidence::NativeRecoveredDeviceSessionV1::locked();
    let recovered_future = recovered.abandon_confirmed_contact(&confirmed);
    confirmed
        .check_operation_backing(std::mem::size_of_val(&recovered_future))
        .unwrap();
    drop(recovered_future);
    let before = model.anchor();
    if fault == "commit-queued-drop" {
        drop(owner);
        assert!(request.reply.is_closed());
        assert!(confirmed.check().is_err());
        assert!(!replies.enter_confirmed_snapshot(&confirmed).await);
        assert_eq!(model.anchor(), before);
        return;
    }
    if fault == "commit-queued-account" {
        source.change_account();
    }
    if fault == "commit-dead-child" {
        rustix::process::pidfd_send_signal(pidfd, rustix::process::Signal::KILL).unwrap();
    }
    if fault == "commit-queued-snapshot" {
        let snapshot = native
            .controller
            .as_ref()
            .unwrap()
            .snapshot
            .upgrade()
            .unwrap();
        snapshot.set(snapshot.get().unwrap().checked_add(1));
    }
    if matches!(
        fault,
        "commit-queued-account" | "commit-queued-snapshot" | "commit-dead-child"
    ) {
        loop {
            if matches!(
                owner.poll_commit_checked(&mut cx, child, native, intent, desktop),
                Poll::Ready(Err(_))
            ) {
                break;
            }
            pause(end).await;
        }
        assert!(!replies.enter_confirmed_snapshot(&confirmed).await);
        assert!(request.reply.is_closed());
        assert_eq!(model.anchor(), before);
        return;
    }
    if fault == "commit-foreign-snapshot" {
        let foreign = crate::integration_evidence::first_device::native_custody::lifecycle::snapshot::Owner::new();
        assert!(confirmed.begin_snapshot(&foreign).is_err());
        assert!(!replies.enter_confirmed_snapshot(&confirmed).await);
        assert_eq!(model.anchor(), before);
        return;
    }
    assert!(replies.enter_confirmed_snapshot(&confirmed).await);
    confirmed.check_entered().unwrap();
    if fault == "commit-changed-store" {
        model
            .transact(
                wobbegong_secure_repository::RepositoryTransaction::new_canonical(
                    model.profile(),
                    model.anchor(),
                    vec![
                        wobbegong_secure_repository::RepositoryMutation::ClaimReplay(
                            crate::integration_evidence::opaque_state_handle().unwrap(),
                        ),
                    ],
                )
                .unwrap(),
            )
            .unwrap();
        assert!(
            confirmed
                .prepare(model, model.anchor(), &storage_keys())
                .is_err()
        );
        assert!(
            request
                .reply
                .send(Err(NativeLifecycleErrorV1::Interrupted))
                .is_ok()
        );
        loop {
            if matches!(
                owner.poll_commit_checked(&mut cx, child, native, intent, desktop),
                Poll::Ready(Err(_))
            ) {
                break;
            }
            pause(end).await;
        }
        return;
    }
    let mut plan = confirmed.prepare(model, before, &storage_keys()).unwrap();
    let commit = model.transact(plan.take_transaction().unwrap()).unwrap();
    let mut entry = plan.finish(Some(commit)).unwrap();
    confirmed.check_outcome(&entry).unwrap();
    assert!(
        confirmed
            .prepare(model, model.anchor(), &storage_keys())
            .is_err()
    );
    if fault == "commit-wrong-entry" {
        let (entries, _) = recovery::read(
            model,
            model.anchor(),
            &crate::integration_evidence::ContactJournalRequestV1::first(),
            &storage_keys(),
        )
        .unwrap()
        .into_parts();
        let different = entries
            .into_iter()
            .find(|v| {
                v.phase() == wobbegong_secure_repository::ContactConfirmationPhaseV1::Abandoned
                    && v.claim() != entry.claim()
            })
            .unwrap();
        assert_ne!(different.claim(), entry.claim());
        entry = different;
        assert!(confirmed.check_outcome(&entry).is_err());
    }
    let response = if fault == "commit-uncharged-reply" {
        Response::ContactAbandoned(Box::new(entry))
    } else {
        Response::ContactAbandonmentCommitted(Box::new(CommittedAbandonment {
            entry,
            original: Rc::clone(&confirmed),
        }))
    };
    assert!(request.reply.send(Ok(response)).is_ok());
    if fault == "commit-buffered-drop" {
        drop(owner);
        assert!(confirmed.check().is_err());
        assert_eq!(model.anchor(), commit.anchor());
        return;
    }
    if fault == "commit-buffered-account" {
        source.change_account();
    }
    if fault == "commit-buffered-snapshot" {
        let snapshot = native
            .controller
            .as_ref()
            .unwrap()
            .snapshot
            .upgrade()
            .unwrap();
        snapshot.set(snapshot.get().unwrap().checked_add(1));
    }
    let before_result_observation = source.lookups();
    loop {
        if let Poll::Ready(result) =
            owner.poll_commit_checked(&mut cx, child, native, intent, desktop)
        {
            if fault.starts_with("commit-buffered-")
                || matches!(fault, "commit-uncharged-reply" | "commit-wrong-entry")
            {
                assert!(result.is_err());
            } else {
                result.unwrap();
                assert!(source.lookups() > before_result_observation);
            }
            break;
        }
        pause(end).await;
    }
    if fault == "commit-after-success" {
        assert!(owner.begin_commit(child, native, intent, desktop).is_err());
        assert!(confirmed.check().is_err());
    }
    assert_eq!(model.anchor(), commit.anchor());
    replies.assert_contact_queue_drained();
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "exact owned two-identity counter fixture subprocess only"]
#[allow(clippy::too_many_lines)]
async fn helper_native_abandonment_composition() {
    std::panic::set_hook(Box::new(|info| {
        if let Some(location) = info.location() {
            eprintln!(
                "fresh fixture assertion at {}:{}",
                location.file(),
                location.line()
            );
        }
    }));
    let fault = std::env::var("WBG_PEER_FAULT").unwrap();
    assert!(matches!(
        fault.as_str(),
        "admitted"
            | "retired"
            | "retired-lock"
            | "retired-account"
            | "retired-borrow"
            | "retired-snapshot"
            | "retiring-page-drop"
            | "pending-retirement"
            | "commit-success"
            | "commit-repeat"
            | "commit-queued-drop"
            | "commit-queued-account"
            | "commit-queued-snapshot"
            | "commit-changed-store"
            | "commit-buffered-drop"
            | "commit-buffered-account"
            | "commit-buffered-snapshot"
            | "commit-after-success"
            | "commit-foreign-snapshot"
            | "commit-dead-child"
            | "commit-uncharged-reply"
            | "commit-wrong-entry"
            | "commit-before-account"
            | "legacy-account"
            | "checked-lock"
            | "checked-account"
            | "pending-drop"
            | "pending-lock"
            | "pending-account"
            | "pending-storage"
            | "pending-source"
            | "pending-child"
            | "pending-foreign-child"
            | "pending-foreign-desktop"
            | "post-debit-lock"
            | "cooldown"
            | "expiry"
    ));
    let socket = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    assert_ne!(rustix::process::getuid().as_raw(), 0);
    let _serial = PROFILE_TEST.lock().unwrap();
    attempts::fixture_counts(true);
    // Admit every own-build artifact before the fixed child/native clocks start.
    let peer = artifact("wobbegong-client-abandonment-peer-fixture");
    let foreign_exe = (fault == "pending-foreign-child")
        .then(|| artifact("wobbegong-client-abandonment-peer-fixture"));
    let host_exe = artifact("wobbegong-authentication-ceremony-host");
    let prompt = artifact(if fault == "legacy-account" {
        "wobbegong-authentication-prompt-peer-fixture"
    } else {
        "wobbegong-authentication-abandonment-peer-fixture"
    });
    let worker = artifact("wobbegong-native-authentication-worker");
    let exec = artifact("wobbegong-authentication-ceremony-host");
    let files = Files::new();
    let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
    let local = LocalSet::new();
    let replies = local
        .run_until(Box::pin(async {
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
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(peer.process_event_fd().unwrap(), 3).unwrap();
            let mut source = Source::new(pid).await;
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
            let end = Instant::now() + Duration::from_secs(4);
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
            let (mut native, _original_observer) = NativeProfileLifecycleV1::prepare(
                &local,
                Duration::from_secs(60),
                attachment,
                ProfileSlotV1::One,
            )
            .unwrap();
            let mut replies = Manual::new(&local);
            replies.replace_io(native.controller.as_mut().unwrap());
            let observer = NativeLifecycleObserverV1 {
                sender: native
                    .controller
                    .as_ref()
                    .unwrap()
                    .lock_source
                    .upgrade()
                    .unwrap(),
            };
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
            // Explicit synthetic completion; never PAM or native-custody evidence.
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
            // Upper bracket for comparing independently sampled BOOTTIME/Instant
            // clocks. Runtime authority still checks the original BOOTTIME deadline.
            let remaining = work.remaining().unwrap();
            let ceiling = Instant::now() + remaining;
            let mut read = native
                .begin_client_contact_journal_v1(&mut child, &intent, work, &desktop)
                .unwrap();
            let mut model = journal_model(4);
            let mut cx = Context::from_waker(Waker::noop());
            assert!(
                read.poll_checked(&mut cx, &mut child, &native, &intent, &desktop)
                    .is_pending()
            );
            assert!(replies.respond_journal_model_before(ceiling, &model).1);
            let Poll::Ready(Ok(mut page)) =
                read.poll_checked(&mut cx, &mut child, &native, &intent, &desktop)
            else {
                panic!("journal reply")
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
            assert!(
                read.poll_checked(&mut cx, &mut child, &native, &intent, &desktop)
                    .is_pending()
            );
            let request = replies.take_abandonment_before(ceiling);
            let Command::CheckContactAbandonment(job) = request.command else {
                unreachable!()
            };
            let checked =
                recovery::check_abandonment(&model, model.anchor(), &job.entry, &storage_keys())
                    .unwrap();
            assert!(
                request
                    .reply
                    .send(Ok(Response::ContactAbandonmentChecked(Box::new(
                        job.finish(checked)
                    ))))
                    .is_ok()
            );
            let Poll::Ready(Ok(mut checked)) =
                read.poll_checked(&mut cx, &mut child, &native, &intent, &desktop)
            else {
                panic!("preflight reply")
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
            let mut owner = checked
                .begin_confirmation(&mut child, &native, &intent, &desktop, work)
                .unwrap();
            let mut retained_page = Some(page);
            owner
                .begin_fresh_authentication(&mut child, &mut native, &intent, &desktop)
                .unwrap();
            assert!(host.has_request());
            let committing = fault.starts_with("commit-");
            let started_host = committing
                || matches!(
                    fault.as_str(),
                    "admitted"
                        | "checked-lock"
                        | "checked-account"
                        | "retired"
                        | "retired-lock"
                        | "retired-account"
                        | "retired-borrow"
                        | "retired-snapshot"
                        | "retiring-page-drop"
                );
            let end = Instant::now() + Duration::from_secs(8);
            if !matches!(fault.as_str(), "cooldown" | "expiry" | "legacy-account") {
                loop {
                    let ready = owner
                        .poll_fresh_authentication(&mut child, &mut native, &intent, &desktop)
                        .unwrap();
                    if if started_host {
                        ready
                    } else {
                        socket.parent().unwrap().join("phase").exists()
                    } {
                        break;
                    }
                    pause(end).await;
                }
                let before = source.lookups();
                while source.lookups() < before + 2 {
                    assert_eq!(
                        owner
                            .poll_fresh_authentication(&mut child, &mut native, &intent, &desktop)
                            .unwrap(),
                        started_host
                    );
                    pause(end).await;
                }
                assert_eq!(
                    attempts::fixture_counts(false),
                    (1, u32::from(started_host), u32::from(started_host))
                );
            }
            let retirement =
                committing || fault.starts_with("retired") || fault == "retiring-page-drop";
            if retirement {
                owner
                    .begin_output_retirement(&mut child, &native, &intent, &desktop)
                    .unwrap();
                if fault == "retiring-page-drop" {
                    drop(retained_page.take());
                    assert!(
                        owner
                            .poll_output_retirement(&mut child, &mut native, &intent, &desktop)
                            .is_err()
                    );
                } else {
                    while !owner
                        .poll_output_retirement(&mut child, &mut native, &intent, &desktop)
                        .unwrap()
                    {
                        pause(end).await;
                    }
                    // The exact original source owner may now die. Original
                    // native/account/snapshot clocks and concrete receipt persist.
                    drop(retained_page.take());
                    while !owner
                        .poll_output_retirement(&mut child, &mut native, &intent, &desktop)
                        .unwrap()
                    {
                        pause(end).await;
                    }
                    assert!(host.check(&mut child).unwrap());
                    if fault == "retired-borrow" {
                        let mut exposed = false;
                        assert!(
                            owner
                                .with_prepared_entry(&mut child, &native, &intent, &desktop, |_| {
                                    exposed = true;
                                })
                                .is_err()
                        );
                        assert!(!exposed);
                    }
                    if fault == "retired-snapshot" {
                        let snapshot = native
                            .controller
                            .as_ref()
                            .unwrap()
                            .snapshot
                            .upgrade()
                            .unwrap();
                        snapshot.set(snapshot.get().unwrap().checked_add(1));
                    }
                }
            }
            if fault == "pending-retirement" {
                assert!(
                    owner
                        .begin_output_retirement(&mut child, &native, &intent, &desktop)
                        .is_err()
                );
            }
            if committing {
                Box::pin(exercise_commit(
                    &fault,
                    owner,
                    &mut child,
                    &mut native,
                    &intent,
                    &desktop,
                    &mut replies,
                    &mut source,
                    &mut model,
                    ceiling,
                    end,
                    &pidfd,
                ))
                .await;
            } else {
                match fault.as_str() {
                    "checked-lock" | "pending-lock" | "post-debit-lock" | "retired-lock" => {
                        source.lock();
                    }
                    "checked-account" | "pending-account" | "retired-account" => {
                        source.change_account();
                    }
                    "pending-source" => source.disconnect(),
                    "pending-storage" => pool.close(),
                    "pending-child" => {
                        rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL)
                            .unwrap();
                    }
                    "pending-foreign-desktop" => {
                        let other =
                            TrustedDesktopWaylandV1::new("/different-unopened-display").unwrap();
                        assert!(
                            owner
                                .poll_fresh_authentication(&mut child, &mut native, &intent, &other)
                                .is_err()
                        );
                    }
                    "pending-foreign-child" => {
                        let peer = LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(
                            foreign_exe.unwrap(),
                            &desktop,
                        )
                        .unwrap();
                        let mut other = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
                            peer,
                            pool.attach().unwrap(),
                            registry.attach().unwrap(),
                        );
                        assert!(
                            owner
                                .poll_fresh_authentication(
                                    &mut other,
                                    &mut native,
                                    &intent,
                                    &desktop
                                )
                                .is_err()
                        );
                        assert_eq!(other.shutdown(), ClientChildStopV1::DirectChildReaped);
                    }
                    _ => (),
                }
                if !matches!(fault.as_str(), "admitted" | "pending-drop" | "retired") {
                    loop {
                        let result = if retirement {
                            owner.poll_output_retirement(&mut child, &mut native, &intent, &desktop)
                        } else {
                            owner.poll_fresh_authentication(
                                &mut child,
                                &mut native,
                                &intent,
                                &desktop,
                            )
                        };
                        if result.is_err() {
                            break;
                        }
                        pause(end).await;
                    }
                }
                drop(owner);
            }
            assert!(
                host.has_request(),
                "caller drop retains actual work backing"
            );
            assert!(host.check(&mut child).is_err());
            host.begin_cleanup();
            let end = Instant::now() + Duration::from_secs(3);
            while !host.poll_cleanup() {
                pause(end).await;
            }
            assert!(!host.late());
            assert!(!host.has_request());
            assert_eq!(
                attempts::fixture_counts(false),
                (1, 1, u32::from(started_host || fault == "legacy-account"))
            );
            assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
            replies.assert_contact_queue_drained();
            drop((
                checked,
                retained_page,
                confirmation,
                preview,
                journal,
                catalogue,
                intent,
            ));
            // The deliberately inert custody fixture cannot acknowledge source cleanup.
            // Still retain and join both tasks; report the unconfirmed outcome honestly.
            assert!(
                native
                    .wait_for_cleanup(Duration::from_secs(3))
                    .await
                    .is_err()
            );
            let cleanup = native.cleanup.as_ref().unwrap();
            assert!(cleanup.controller.is_none() && cleanup.source.is_none());
            assert!(source.released());
            drop(native);
            drop(host);
            replies
        }))
        .await;
    replies.finish(&local).await;
    local.run_until(drive_cleanup()).await;
}
