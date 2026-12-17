//! Actual child/core/host plus private login1; no human/PAM/GUI acceptance.
#![allow(clippy::await_holding_lock)]
use super::super::super::{
    profiles::tests::{Files, PROFILE_TEST, registry},
    unlock_context::fixture_counts,
};
use super::unlock_context_tests::{SOURCE_EXITS, artifact};
use super::*;
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientAttachmentV1, LinuxClientChildV1, StoragePoolV1,
    TrustedDesktopWaylandV1,
};
use wobbegong_secure_repository_linux::{ProfileSlotIntentV1, ProfileSlotV1};

#[derive(Clone, Copy, Debug)]
enum Cut {
    Unpolled,
    Active,
    SourceLost,
    StorageLost,
    WrongDesktop,
    Repeat,
    WrongHost,
}

#[allow(clippy::too_many_lines)] // Actual before-fault witness and exact owner cleanup stay together.
async fn run(cut: Cut) {
    assert!(
        opted_in(),
        "private login1 fixture requires explicit opt-in"
    );
    let _serial = PROFILE_TEST.lock().unwrap();
    fixture_counts(true);
    SOURCE_EXITS.with(|exits| exits.borrow_mut().clear());
    let local = LocalSet::new();
    local.run_until(Box::pin(async {
        let files = Files::new();
        let registry = registry(&files, &[
            (0, "one.db", ProfileSlotIntentV1::OpenExisting),
            (1, "two.db", ProfileSlotIntentV1::OpenExisting),
        ]);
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
        bootstrap.client_pid.store(pid, Ordering::SeqCst);
        source.client_pid.store(pid, Ordering::SeqCst);
        let mut pool = StoragePoolV1::new().unwrap();
        let mut attachment = LinuxClientAttachmentV1::start_with_unlock_intent_handoff(
            child, pool.attach().unwrap(), registry.attach().unwrap());
        let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
        let mut configure = |wrong_desktop: bool, wrong_host: bool| supervisor.configure_credential_host(
            artifact(if wrong_host { "wobbegong-native-authentication-worker" } else { "wobbegong-authentication-ceremony-host" }),
            artifact("wobbegong-authentication-prompt-peer-fixture"),
            artifact("wobbegong-native-authentication-worker"),
            artifact("wobbegong-authentication-ceremony-host"),
            &if wrong_desktop { TrustedDesktopWaylandV1::new("/different-unopened-display").unwrap() } else { desktop.clone() },
            ([1; 32], [2; 32]));
        let configured = configure(matches!(cut, Cut::WrongDesktop), matches!(cut, Cut::WrongHost));
        if matches!(cut, Cut::WrongDesktop) {
            assert!(configured.is_err());
        } else if !matches!(cut, Cut::WrongHost) {
            configured.unwrap();
        }
        if matches!(cut, Cut::Repeat) { assert!(configure(false, false).is_err()); }
        if matches!(cut, Cut::WrongDesktop | Cut::Repeat) {
            assert!(supervisor.fixture_attachment_closed());
            assert_eq!(fixture_counts(false), (0, 0));
        } else {
            let mut drive = Box::pin(supervisor.run_fixture(&local, Duration::from_secs(10),
                (source_bus.connect().await, source_uid), None));
            if matches!(cut, Cut::Unpolled) {
                drop(drive);
                assert_eq!(source.count(), 0);
            } else if matches!(cut, Cut::WrongHost) {
                assert!(timeout(Duration::from_secs(8), &mut drive).await.unwrap().is_err());
                drop(drive);
                assert_eq!(fixture_counts(false), (0, 0));
                assert_eq!(source.count(), 0, "unpaired host cannot start selected native work");
            } else {
                tokio::select! {
                    result = &mut drive => panic!("driver ended before host/core/native context join: {result:?}"),
                    () = wait_until(|| fixture_counts(false) == (1, 0)) => (),
                }
                // This requires actual core startup with the original host charge,
                // real protocol requests and selected-source membership, not an
                // accounting-only constructor or a synthetic ready flag.
                assert_eq!(source.count(), 1);
                assert!(competitor.select(ProfileSlotV1::One).is_err());
                match cut {
                    Cut::SourceLost => drop(source_service.take()),
                    Cut::StorageLost => pool.close(),
                    Cut::Active => (),
                    _ => unreachable!(),
                }
                if !matches!(cut, Cut::Active) {
                    assert!(timeout(Duration::from_secs(8), &mut drive).await.unwrap().is_err());
                }
                drop(drive);
                assert_eq!(fixture_counts(false), (1, 1));
            }
        }
        drop(supervisor.wait_cleanup(Duration::from_secs(5)));
        let cleanup = supervisor.wait_cleanup(Duration::from_secs(5)).await.unwrap();
        // Source retirement and observed host/storage failure stay failures.
        // Continue observing every owned child and task; never accept lateness.
        assert!(matches!(cleanup, NativeProfileCleanupStateV1::Joined | NativeProfileCleanupStateV1::CleanupFailed));
        assert_eq!(supervisor.cleanup_state(), cleanup);
        assert!(supervisor.fixture_cleanup_complete(), "failure observations alone do not prove all joins/reaping finished");
        assert!(supervisor.fixture_cleanup_timely(), "failed cleanup must not conceal a late join");
        let exits = SOURCE_EXITS.with(|exits| exits.borrow().clone());
        let selected = matches!(cut, Cut::Active | Cut::SourceLost | Cut::StorageLost);
        assert_eq!(exits.len(), if selected { 2 } else { 1 });
        assert!(exits.iter().all(|(_, cleanup)| cleanup.is_none()));
        drop(supervisor);
        assert!(attachment.is_closed());
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        wait_until(|| bootstrap.released(0)).await;
        if selected { wait_until(|| source.released(0)).await; }
        wait_until(|| competitor.select(ProfileSlotV1::One).is_ok()).await;
        competitor.deselect().unwrap();
        drop(source_service);
        drop(bootstrap_service);
    })).await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires own-build host/chat and explicit private-login1 fixtures"]
async fn credential_host_supervisor_unpolled_run_retains_cleanup() {
    run(Cut::Unpolled).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires own-build host/chat and explicit private-login1 fixtures"]
async fn credential_host_supervisor_core_transfer_and_cancel_reap_host() {
    run(Cut::Active).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires own-build host/chat and explicit private-login1 fixtures"]
async fn credential_host_supervisor_source_loss_retires_host() {
    run(Cut::SourceLost).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires own-build host/chat and explicit private-login1 fixtures"]
async fn credential_host_supervisor_storage_loss_retires_host() {
    run(Cut::StorageLost).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires own-build host/chat and explicit private-login1 fixtures"]
async fn credential_host_supervisor_wrong_desktop_closes_before_spawn() {
    run(Cut::WrongDesktop).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires own-build host/chat and explicit private-login1 fixtures"]
async fn credential_host_supervisor_reconfiguration_preserves_original_cleanup() {
    run(Cut::Repeat).await;
}
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires own-build host/chat and explicit private-login1 fixtures"]
async fn credential_host_supervisor_unpaired_host_cannot_start_selection() {
    run(Cut::WrongHost).await;
}
