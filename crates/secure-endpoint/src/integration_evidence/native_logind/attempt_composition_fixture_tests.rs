//! Actual retained native request plus separately mapped encrypted counter peer.
//! The held credential process receives no password and never authenticates.
#![allow(clippy::await_holding_lock)]
use super::super::super::{
    profiles::tests::{Files, PROFILE_TEST, registry},
    unlock_attempt as attempts, unlock_context, unlock_prompt as prompts,
};
use super::unlock_context_tests::{SOURCE_EXITS, artifact};
use super::*;
use crate::integration_evidence::NativeAuthenticationAttemptServiceV1;
use std::{fs::File, os::unix::process::ExitStatusExt};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientAttachmentV1, LinuxClientChildV1, StoragePoolV1,
    TrustedDesktopWaylandV1,
};
use wobbegong_secure_repository_linux::{ProfileSlotIntentV1, ProfileSlotV1};

#[tokio::test(flavor = "current_thread")]
#[ignore = "exact owned two-identity counter fixture subprocess only"]
#[allow(clippy::too_many_lines)]
async fn helper_native_attempt_composition() {
    let fault = std::env::var("WBG_PEER_FAULT").unwrap();
    assert!(matches!(
        fault.as_str(),
        "admitted"
            | "prompt-lock"
            | "prompt-account"
            | "pending-borrow"
            | "pending-lock"
            | "pending-account"
            | "pending-storage"
            | "pending-source"
            | "pending-child"
            | "post-debit-lock"
            | "cooldown"
            | "expiry"
    ));
    let socket = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    assert_ne!(rustix::process::getuid().as_raw(), 0);
    let _serial = PROFILE_TEST.lock().unwrap();
    unlock_context::fixture_counts(true);
    prompts::fixture_counts(true);
    attempts::fixture_counts(true);
    SOURCE_EXITS.with(|exits| exits.borrow_mut().clear());
    let local = LocalSet::new();
    local.run_until(Box::pin(async {
        let files = Files::new();
        let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting),
            (1, "two.db", ProfileSlotIntentV1::OpenExisting)]);
        let mut competitor = registry.attach().unwrap();
        let bootstrap_bus = PrivateBus::start().await;
        let source_bus = PrivateBus::start().await;
        let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
        let (source_service, source, source_uid) = service(&source_bus).await;
        let mut source_service = Some(source_service);
        let (controller, guard, started) = start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
        started.await.unwrap().unwrap();
        let desktop = TrustedDesktopWaylandV1::new("/synthetic-unopened-display").unwrap();
        let mut child = LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(
            artifact("wobbegong-client-unlock-context-peer-fixture"), &desktop).unwrap();
        let pid = child.peer_credentials().unwrap().pid.as_raw_nonzero().get().unsigned_abs();
        let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
        bootstrap.client_pid.store(pid, Ordering::SeqCst);
        source.client_pid.store(pid, Ordering::SeqCst);
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
            child, pool.attach().unwrap(), registry.attach().unwrap());
        attachment.check_launch_desktop(&desktop.clone()).unwrap();
        let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
        supervisor.configure_unlock_attempt_service(NativeAuthenticationAttemptServiceV1::from_directory(
            File::open(socket.parent().unwrap()).unwrap(), "socket").unwrap()).unwrap();
        supervisor.configure_unlock_prompt(
            artifact("wobbegong-authentication-held-prompt-fixture"),
            artifact("wobbegong-client-profile-peer-fixture"),
            artifact("wobbegong-client-session-peer-fixture"),
            desktop,
            ([8; 32], [9; 32])).unwrap();
        let mut drive = Box::pin(supervisor.run_fixture(&local, Duration::from_secs(10),
            (source_bus.connect().await, source_uid), None));
        let started_prompt = matches!(fault.as_str(), "admitted" | "prompt-lock" | "prompt-account");
        if !matches!(fault.as_str(), "cooldown" | "expiry") {
            tokio::select! {
                result = &mut drive => panic!("driver ended before controlled phase {fault}: {result:?}"),
                () = wait_until(|| if started_prompt { prompts::fixture_counts(false).0 == 1 }
                    else { socket.parent().unwrap().join("phase").exists() }) => (),
            }
            assert_eq!(unlock_context::fixture_counts(false), (1, 0));
            assert_eq!(attempts::fixture_counts(false).0, 1);
            assert_eq!(prompts::fixture_counts(false).0, u32::from(started_prompt));
            // Counter work can remain blocked while real native membership
            // requests continue on the same current-thread supervisor runtime.
            let lookups = source.client_lookups.load(Ordering::SeqCst);
            tokio::select! {
                result = &mut drive => panic!("driver ended before live refresh {fault}: {result:?}"),
                () = wait_until(|| source.client_lookups.load(Ordering::SeqCst) >= lookups + 2) => (),
            }
            assert_eq!(unlock_context::fixture_counts(false), (1, 0));
            assert!(!source.released(0));
            assert!(competitor.select(ProfileSlotV1::One).is_err());
        }
        match fault.as_str() {
            "prompt-lock" | "pending-lock" | "post-debit-lock" => source.locked.store(true, Ordering::SeqCst),
            "prompt-account" | "pending-account" => source.account_case.store(1, Ordering::SeqCst),
            "pending-storage" => pool.close(),
            "pending-source" => { drop(source_service.take()); },
            "pending-child" => rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).unwrap(),
            _ => (),
        }
        if !matches!(fault.as_str(), "admitted" | "pending-borrow") {
            assert!(timeout(Duration::from_secs(8), &mut drive).await.expect("bounded fault retirement").is_err());
        }
        drop(drive);
        drop(supervisor.wait_cleanup(Duration::from_secs(5))); // Unpolled borrow retains worker.
        let cleanup = supervisor.wait_cleanup(Duration::from_secs(5)).await.unwrap();
        let exits = SOURCE_EXITS.with(|exits| exits.borrow().clone());
        assert_eq!(exits.len(), 2);
        assert!(exits.iter().all(|(source, cleanup)| cleanup.is_none()
            && matches!(source, None | Some(NativeLogindErrorV1::SourceLost))), "unclassified source retirement: {exits:?}");
        let refusal = matches!(fault.as_str(), "cooldown" | "expiry");
        let expected = if refusal || exits.iter().any(|(source, _)| source.is_some()) {
            NativeProfileCleanupStateV1::CleanupFailed
        } else { NativeProfileCleanupStateV1::Joined };
        assert_eq!(cleanup, expected, "{fault}");
        assert_eq!(attempts::fixture_counts(false), (1, 1, u32::from(started_prompt)), "exact worker joined/consumed {fault}");
        let started = u32::from(started_prompt);
        assert_eq!(prompts::fixture_counts(false), (started, started, started), "exact prompt killed/reaped {fault}");
        if started_prompt { assert!(prompts::fixture_account_matches()); }
        drop(supervisor);
        assert!(attachment.is_closed());
        assert_eq!(unlock_context::fixture_counts(false), (1, 1));
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        let status = attachment.poll_exit().unwrap().unwrap();
        assert!(!status.success());
        assert!(status.signal() == Some(9) || status.code() == Some(71));
        wait_until(|| bootstrap.released(0) && source.released(0)).await;
        wait_until(|| competitor.select(ProfileSlotV1::One).is_ok()).await;
        competitor.deselect().unwrap();
        drop(source_service);
        drop(bootstrap_service);
    })).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "exact owned two-identity counter fixture subprocess only"]
#[allow(clippy::too_many_lines)]
async fn helper_native_attempt_desktop_configuration_refusal() {
    let fault = std::env::var("WBG_PEER_FAULT").unwrap();
    assert!(matches!(
        fault.as_str(),
        "different" | "missing" | "child-exit" | "storage" | "deadline" | "closed" | "progressed"
    ));
    let socket = PathBuf::from(std::env::var_os("WBG_PEER_SOCKET").unwrap());
    assert_ne!(rustix::process::getuid().as_raw(), 0);
    let _serial = PROFILE_TEST.lock().unwrap();
    unlock_context::fixture_counts(true);
    prompts::fixture_counts(true);
    attempts::fixture_counts(true);
    SOURCE_EXITS.with(|exits| exits.borrow_mut().clear());
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            // Own-build staging precedes the real attachment deadline; none of
            // these test-only file reads belongs inside the observed window.
            let prompt = artifact("wobbegong-authentication-held-prompt-fixture");
            let worker = artifact("wobbegong-client-profile-peer-fixture");
            let exec = artifact("wobbegong-client-session-peer-fixture");
            let peer = artifact(if fault == "missing" {
                "wobbegong-client-profile-peer-fixture"
            } else {
                "wobbegong-client-unlock-context-peer-fixture"
            });
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let bus = PrivateBus::start().await;
            let (service, source, uid) = service(&bus).await;
            let (controller, guard, ready) = start_fixture(&local, bus.connect().await, uid);
            ready.await.unwrap().unwrap();
            let desktop = TrustedDesktopWaylandV1::new("/synthetic-unopened-display").unwrap();
            let mut child = if fault == "missing" {
                // The separate empty-env peer remains waiting for bootstrap. Its
                // missing selection must refuse without depending on entry failure.
                LinuxClientChildV1::spawn_authorized_local_peer(peer).unwrap()
            } else {
                LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(peer, &desktop).unwrap()
            };
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            if fault != "missing" {
                // Equal values, not the same caller object. This is only launch
                // selection consistency; neither fixture opens a compositor.
                attachment.check_launch_desktop(&desktop.clone()).unwrap();
            }
            assert!(attachment.poll_exit().unwrap().is_none());
            match fault.as_str() {
                "child-exit" => {
                    rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL)
                        .unwrap();
                    wait_until(|| attachment.poll_exit().unwrap().is_some()).await;
                }
                "storage" => pool.close(),
                "deadline" => {
                    // Keep the exact child alive past the attachment clock. A
                    // successful repeat check must not restart its original budget.
                    rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::STOP)
                        .unwrap();
                    tokio::time::sleep(Duration::from_millis(2500)).await;
                    attachment.check_launch_desktop(&desktop).unwrap();
                    tokio::time::sleep(Duration::from_millis(2600)).await;
                    assert!(attachment.poll_exit().unwrap().is_none());
                }
                "closed" => attachment.request_stop(),
                "progressed" => {
                    assert!(attachment.poll_once().is_ok());
                    assert!(!attachment.is_closed());
                }
                _ => (),
            }
            let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
            supervisor
                .configure_unlock_attempt_service(
                    NativeAuthenticationAttemptServiceV1::from_directory(
                        File::open(socket.parent().unwrap()).unwrap(),
                        "socket",
                    )
                    .unwrap(),
                )
                .unwrap();
            let expected = if fault == "different" {
                TrustedDesktopWaylandV1::new("/synthetic-unopened-display-other").unwrap()
            } else {
                desktop.clone()
            };
            assert!(
                supervisor
                    .configure_unlock_prompt(prompt, worker, exec, expected, ([8; 32], [9; 32]))
                    .is_err(),
                "configuration must refuse: {fault}"
            );
            assert!(supervisor.fixture_attachment_closed());
            drop(supervisor.wait_cleanup(Duration::from_secs(5)));
            assert_eq!(
                supervisor
                    .wait_cleanup(Duration::from_secs(5))
                    .await
                    .unwrap(),
                NativeProfileCleanupStateV1::Joined
            );
            assert_eq!(
                SOURCE_EXITS.with(|exits| exits.borrow().clone()),
                vec![(None, None)]
            );
            assert_eq!(unlock_context::fixture_counts(false), (0, 0));
            assert_eq!(attempts::fixture_counts(false), (0, 0, 0));
            assert_eq!(prompts::fixture_counts(false), (0, 0, 0));
            drop(supervisor);
            assert!(
                attachment.check_launch_desktop(&desktop).is_err(),
                "refusal is sticky"
            );
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            wait_until(|| source.released(0)).await;
            drop(service);
        }))
        .await;
}
