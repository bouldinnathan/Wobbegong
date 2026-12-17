//! Actual fixed-script child joined to native profile selection on a separate bus.
//! Dummy profile files establish topology only; no store or keyring is opened.
#![allow(clippy::await_holding_lock)]

use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs::File,
    io::Read,
    os::{unix::fs::PermissionsExt, unix::process::ExitStatusExt},
    sync::atomic::Ordering,
    time::Duration,
};
use wobbegong_secure_client_session::{
    ClientChildStopV1, CoreClosureNoticeV1, LinuxClientAttachmentV1, LinuxClientExecutableV1,
    StoragePoolV1,
};
use wobbegong_secure_repository_linux::{
    ProfileRegistryErrorV1, ProfileSlotIntentV1, ProfileSlotV1,
};

use super::super::super::super::{
    attached_profiles::{
        fixture_counts, fixture_detach_counts, fixture_membership_queries,
        fixture_retirement_waits, reset_fixture_counts,
    },
    profiles::tests::{Files, PROFILE_TEST, registry},
};

fn profile_child() -> wobbegong_secure_client_session::LinuxClientChildV1 {
    let test = std::env::current_exe().unwrap();
    let build = test.parent().unwrap().parent().unwrap();
    let file = File::open(build.join("wobbegong-client-profile-peer-fixture")).unwrap();
    let mut reader = file.try_clone().unwrap();
    let mut digest = Sha256::new();
    let mut buffer = [0_u8; 16 * 1024];
    let mut total = 0_u64;
    loop {
        let count = reader.read(&mut buffer).unwrap();
        if count == 0 {
            break;
        }
        total += count as u64;
        assert!(
            total <= 64 * 1024 * 1024,
            "profile peer exceeds fixture bound"
        );
        digest.update(&buffer[..count]);
    }
    assert!(total >= 64, "profile peer is not an executable fixture");
    drop(reader);
    let artifact =
        LinuxClientExecutableV1::stage_authorized_local_build(file, digest.finalize().into())
            .unwrap();
    wobbegong_secure_client_session::LinuxClientChildV1::spawn_authorized_local_peer(artifact)
        .unwrap()
}

fn set_client(data: &Fixture, child: &mut wobbegong_secure_client_session::LinuxClientChildV1) {
    data.client_pid.store(
        child
            .peer_credentials()
            .unwrap()
            .pid
            .as_raw_nonzero()
            .get()
            .unsigned_abs(),
        Ordering::SeqCst,
    );
}

// Keep the fixed fault, custody and cleanup matrix together.
#[allow(clippy::too_many_lines)]
#[tokio::test(flavor = "current_thread")]
#[ignore = "requires opted-in private login1 buses and the actual profile peer"]
async fn configured_profile_roles_supervise_mixed_slots_and_refuse_reconfiguration() {
    use crate::integration_evidence::NativeProfileRoleV1::{FirstDevice, RecoveredDevice};
    assert!(opted_in());
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in ["none", "missing", "repeat", "empty", "started"] {
        reset_fixture_counts();
        let local = LocalSet::new();
        local
            .run_until(Box::pin(async {
                let files = Files::new();
                let registry = registry(
                    &files,
                    &[
                        (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                        (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                    ],
                );
                let bootstrap_bus = PrivateBus::start().await;
                let source_bus = PrivateBus::start().await;
                let (_bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
                let (_source_service, source, source_uid) = service(&source_bus).await;
                source
                    .require_prior_inhibitors_released
                    .store(true, Ordering::SeqCst);
                let (controller, guard, started) =
                    start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
                started.await.unwrap().unwrap();
                let mut child = profile_child();
                set_client(&bootstrap, &mut child);
                set_client(&source, &mut child);
                let connection = source_bus.connect().await;
                let mut pool = StoragePoolV1::new().unwrap();
                let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                    child,
                    pool.attach().unwrap(),
                    registry.attach().unwrap(),
                );
                let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
                let roles = [Some(FirstDevice), Some(RecoveredDevice), None, None];
                match fault {
                    "empty" => assert!(supervisor.configure_profile_roles([None; 4]).is_err()),
                    "repeat" => {
                        supervisor.configure_profile_roles(roles).unwrap();
                        assert!(
                            supervisor
                                .configure_profile_roles([Some(FirstDevice); 4])
                                .is_err()
                        );
                    }
                    "started" => {
                        supervisor.configure_profile_roles(roles).unwrap();
                        drop(supervisor.run_fixture(
                            &local,
                            Duration::from_secs(10),
                            (connection.clone(), source_uid),
                            None,
                        ));
                        assert!(supervisor.configure_profile_roles(roles).is_err());
                    }
                    "none" | "missing" => {
                        let configured = if fault == "missing" {
                            [Some(FirstDevice), None, None, None]
                        } else {
                            roles
                        };
                        supervisor.configure_profile_roles(configured).unwrap();
                        let result = tokio::time::timeout(
                            Duration::from_secs(30),
                            supervisor.run_fixture(
                                &local,
                                Duration::from_secs(10),
                                (connection.clone(), source_uid),
                                None,
                            ),
                        )
                        .await
                        .unwrap();
                        assert_eq!(result.is_ok(), fault == "none");
                        assert_eq!(fixture_counts().0, if fault == "none" { 2 } else { 1 });
                    }
                    _ => unreachable!(),
                }
                assert_eq!(
                    supervisor
                        .wait_cleanup(Duration::from_secs(5))
                        .await
                        .unwrap(),
                    NativeProfileCleanupStateV1::Joined
                );
                assert!(supervisor.configure_profile_roles(roles).is_err());
                assert!(bootstrap.released(0));
                for index in 0..source.count() {
                    assert!(source.released(index));
                }
                drop(supervisor);
                assert!(attachment.is_closed());
                let notice = attachment.closure_notice();
                assert_eq!(notice, Some(CoreClosureNoticeV1::Unavailable));
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(attachment.closure_notice(), notice);
                attachment.request_stop();
                assert_eq!(attachment.closure_notice(), notice);
            }))
            .await;
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum RetainedSelectedCut {
    Startup,
    Membership,
    SwitchDrain,
    DetachDrain,
}

#[tokio::test(flavor = "current_thread")]
async fn retained_selected_startup_cancellation_keeps_actual_source_and_lease() {
    retained_selected_cancellation(RetainedSelectedCut::Startup).await;
}

#[tokio::test(flavor = "current_thread")]
async fn retained_selected_membership_cancellation_preserves_failed_join() {
    retained_selected_cancellation(RetainedSelectedCut::Membership).await;
}

#[tokio::test(flavor = "current_thread")]
async fn retained_selected_switch_drain_cancellation_preserves_old_owner() {
    retained_selected_cancellation(RetainedSelectedCut::SwitchDrain).await;
}

#[tokio::test(flavor = "current_thread")]
async fn retained_selected_detach_drain_cancellation_preserves_old_owner() {
    retained_selected_cancellation(RetainedSelectedCut::DetachDrain).await;
}

// The fixed child and real private sources are unchanged. These cuts hold an
// actual login1 method, never a substitute join result or cleanup permission.
#[allow(clippy::too_many_lines)] // Keep exact owners and the cancellation/release witnesses together.
async fn retained_selected_cancellation(cut: RetainedSelectedCut) {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    reset_fixture_counts();
    reset_protocol_polls();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[
                    (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                    (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                ],
            );
            let mut competitor = registry.attach().unwrap();
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            let (controller, guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let bootstrap_native = controller.task.as_ref().unwrap().abort_handle();
            let bootstrap_source = guard.task.as_ref().unwrap().abort_handle();
            let mut child = profile_child();
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            set_client(&bootstrap, &mut child);
            set_client(&source, &mut child);
            source.pause_owner_lookup.store(cut == RetainedSelectedCut::Startup, Ordering::SeqCst);
            source.pause_client_lookup.store(cut == RetainedSelectedCut::Membership, Ordering::SeqCst);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
            let mut drive = Box::pin(supervisor.run_fixture(
                &local,
                Duration::from_secs(10),
                (source_bus.connect().await, source_uid),
                None,
            ));
            match cut {
                RetainedSelectedCut::Startup | RetainedSelectedCut::Membership => {
                    tokio::select! {
                        result = &mut drive => panic!("retained driver ended before selected cut {cut:?}: {result:?}"),
                        () = wait_until(|| {
                            if cut == RetainedSelectedCut::Startup {
                                source.owner_lookups.load(Ordering::SeqCst) == 1
                            } else {
                                source.client_lookups.load(Ordering::SeqCst) == 1
                            }
                        }) => (),
                    }
                    assert_eq!(fixture_counts(), (0, 0));
                }
                RetainedSelectedCut::SwitchDrain | RetainedSelectedCut::DetachDrain => {
                    let completed = if cut == RetainedSelectedCut::SwitchDrain { 1 } else { 2 };
                    tokio::select! {
                        result = &mut drive => panic!("retained driver ended before selection {completed}: {result:?}"),
                        () = wait_until(|| fixture_counts().0 == completed) => (),
                    }
                    hold_peer(&pidfd).await;
                    let baseline = source.client_lookups.load(Ordering::SeqCst);
                    source.pause_client_lookup.store(true, Ordering::SeqCst);
                    tokio::select! {
                        result = &mut drive => panic!("retained driver ended before held refresh: {result:?}"),
                        () = wait_until(|| source.client_lookups.load(Ordering::SeqCst) > baseline) => (),
                    }
                    assert_eq!(source.client_lookups.load(Ordering::SeqCst), baseline + 1);
                    rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::CONT).unwrap();
                    tokio::select! {
                        result = &mut drive => panic!("retained driver ended before drain {cut:?}: {result:?}"),
                        () = wait_until(|| {
                            if cut == RetainedSelectedCut::SwitchDrain {
                                fixture_counts() == (1, 1)
                            } else {
                                fixture_detach_counts() == (1, 0)
                            }
                        }) => (),
                    }
                }
            }
            // An observed stopped, unreaped exact child cannot finish its script
            // normally while the following cancellation/cleanup is measured.
            hold_peer(&pidfd).await;
            let slot = if cut == RetainedSelectedCut::DetachDrain {
                ProfileSlotV1::Two
            } else {
                ProfileSlotV1::One
            };
            let inhibitors = match cut {
                RetainedSelectedCut::Startup => 0,
                RetainedSelectedCut::Membership | RetainedSelectedCut::SwitchDrain => 1,
                RetainedSelectedCut::DetachDrain => 2,
            };
            assert_eq!(source.count(), inhibitors);
            if inhibitors > 0 {
                assert!(!source.released(inhibitors - 1));
            }
            assert!(matches!(competitor.select(slot), Err(ProfileRegistryErrorV1::Busy)));
            let polls = protocol_polls();
            let queries = fixture_membership_queries();
            let selections = fixture_counts();
            let detaches = fixture_detach_counts();
            drop(drive);
            // No task yield separates the run-future destructor from these
            // assertions: core closure precedes selected source/lease release.
            assert!(supervisor.fixture_attachment_closed());
            assert_eq!(supervisor.cleanup_state(), NativeProfileCleanupStateV1::CleanupPending);
            assert!(matches!(competitor.select(slot), Err(ProfileRegistryErrorV1::Busy)));
            if inhibitors > 0 {
                assert!(!source.released(inhibitors - 1));
            }

            drop(supervisor.wait_cleanup(Duration::from_secs(1)));
            let mut cancelled = Box::pin(supervisor.wait_cleanup(Duration::from_secs(1)));
            assert!(std::future::poll_fn(|cx| std::task::Poll::Ready(
                std::future::Future::poll(cancelled.as_mut(), cx).is_pending()
            )).await);
            drop(cancelled);
            for _ in 0..2 {
                assert!(matches!(
                    supervisor.wait_cleanup(Duration::from_millis(20)).await.unwrap(),
                    NativeProfileCleanupStateV1::CleanupPending | NativeProfileCleanupStateV1::CleanupFailed
                ));
                assert!(supervisor.fixture_attachment_closed());
                assert!(matches!(competitor.select(slot), Err(ProfileRegistryErrorV1::Busy)));
                assert_eq!(source.count(), inhibitors);
                if inhibitors > 0 {
                    assert!(!source.released(inhibitors - 1));
                }
            }
            tokio::time::timeout(Duration::from_secs(1), wait_until(|| {
                bootstrap_native.is_finished() && bootstrap_source.is_finished()
            })).await.expect("bootstrap did not finish while selected source was held");
            assert!(bootstrap.released(0));
            assert!(matches!(competitor.select(slot), Err(ProfileRegistryErrorV1::Busy)));
            assert!(matches!(supervisor.cleanup_state(),
                NativeProfileCleanupStateV1::CleanupPending | NativeProfileCleanupStateV1::CleanupFailed));
            assert_eq!(protocol_polls(), polls);
            assert_eq!(fixture_membership_queries(), queries);

            source.pause_owner_lookup.store(false, Ordering::SeqCst);
            source.pause_client_lookup.store(false, Ordering::SeqCst);
            let expected = if cut == RetainedSelectedCut::Startup {
                NativeProfileCleanupStateV1::Joined
            } else {
                // The held membership's real PID-fd/status/reply checks refuse
                // after cancellation. Actual task teardown must not erase that
                // source failure or manufacture a successful join observation.
                NativeProfileCleanupStateV1::CleanupFailed
            };
            assert_eq!(supervisor.wait_cleanup(Duration::from_secs(3)).await.unwrap(), expected);
            assert_eq!(supervisor.wait_cleanup(Duration::from_millis(20)).await.unwrap(), expected);
            assert_eq!(supervisor.cleanup_state(), expected);
            assert_eq!(source.count(), inhibitors, "cleanup started a replacement source");
            if inhibitors > 0 {
                assert!(source.released(inhibitors - 1));
            }
            // The retirement slot releases its binding only after both real
            // selected handles were joined, including the failing-source cuts.
            assert_eq!(competitor.select(slot).unwrap().slot(), slot);
            competitor.deselect().unwrap();
            assert_eq!(fixture_counts(), selections);
            assert_eq!(fixture_detach_counts(), detaches);
            assert_eq!(fixture_membership_queries(), queries);
            assert_eq!(protocol_polls(), polls);
            drop(supervisor);
            assert!(attachment.is_closed());
            let notice = attachment.closure_notice();
            assert_eq!(notice, Some(CoreClosureNoticeV1::Unavailable));
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(attachment.closure_notice(), notice);
            attachment.request_stop();
            assert_eq!(attachment.closure_notice(), notice);
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            assert!(attachment.finish_profile_retirement().is_err());
            drop(source_service);
            drop(bootstrap_service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)] // Observe the same retained owner before and after its unpolled operation.
async fn unpolled_retained_profile_operations_keep_exact_cleanup_owned() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for operation in ["run", "wait", "zero", "oversized"] {
        reset_fixture_counts();
        reset_protocol_polls();
        let local = LocalSet::new();
        local
            .run_until(Box::pin(async {
                let files = Files::new();
                let registry =
                    registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
                let mut competitor = registry.attach().unwrap();
                let bootstrap_bus = PrivateBus::start().await;
                let source_bus = PrivateBus::start().await;
                let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
                let (source_service, source, source_uid) = service(&source_bus).await;
                let (controller, guard, started) =
                    start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
                started.await.unwrap().unwrap();
                let requests = controller.requests.downgrade();
                let status = controller.status.clone();
                let controller_task = controller.task.as_ref().unwrap().abort_handle();
                let source_task = guard.task.as_ref().unwrap().abort_handle();
                assert_eq!(bootstrap.count(), 1);
                assert!(!bootstrap.released(0));
                let mut child = profile_child();
                let pidfd =
                    rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
                set_client(&bootstrap, &mut child);
                set_client(&source, &mut child);
                hold_peer(&pidfd).await;
                let connection = source_bus.connect().await;
                let mut pool = StoragePoolV1::new().unwrap();
                let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                    child,
                    pool.attach().unwrap(),
                    registry.attach().unwrap(),
                );
                let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
                assert_eq!(
                    supervisor.cleanup_state(),
                    NativeProfileCleanupStateV1::Ready
                );
                if operation == "run" {
                    drop(supervisor.run_fixture(
                        &local,
                        Duration::from_secs(10),
                        (connection.clone(), source_uid),
                        None,
                    ));
                } else if operation == "wait" {
                    // Even an unpolled cleanup observation starts the stop
                    // synchronously; it must not leave a runnable Ready owner.
                    drop(supervisor.wait_cleanup(Duration::from_secs(1)));
                } else {
                    let budget = if operation == "zero" {
                        Duration::ZERO
                    } else {
                        Duration::from_secs(61)
                    };
                    assert_eq!(
                        supervisor.wait_cleanup(budget).await,
                        Err(NativeLogindErrorV1::CleanupUnconfirmed),
                    );
                }
                assert_eq!(
                    supervisor.cleanup_state(),
                    NativeProfileCleanupStateV1::CleanupPending
                );
                assert!(
                    !bootstrap.released(0),
                    "source cleanup ran without a task yield"
                );
                assert_eq!(protocol_polls(), 0);
                assert!(competitor.select(ProfileSlotV1::One).is_ok());
                competitor.deselect().unwrap();
                let cleanup = tokio::time::timeout(
                    Duration::from_secs(5),
                    supervisor.wait_cleanup(Duration::from_secs(3)),
                )
                .await
                .expect("retained cleanup observation exceeded test bound")
                .unwrap();
                assert_eq!(cleanup, NativeProfileCleanupStateV1::Joined);
                assert_eq!(
                    supervisor.cleanup_state(),
                    NativeProfileCleanupStateV1::Joined
                );
                assert!(source_task.is_finished());
                assert!(controller_task.is_finished());
                assert!(requests.upgrade().is_none_or(|sender| sender.is_closed()));
                assert!(status.has_changed().is_err());
                assert!(bootstrap.released(0));
                assert!(
                    supervisor
                        .run_fixture(
                            &local,
                            Duration::from_secs(10),
                            (connection, source_uid),
                            None,
                        )
                        .await
                        .is_err()
                );
                assert_eq!(
                    supervisor.cleanup_state(),
                    NativeProfileCleanupStateV1::Joined
                );
                assert_eq!(
                    supervisor
                        .wait_cleanup(Duration::from_millis(20))
                        .await
                        .unwrap(),
                    NativeProfileCleanupStateV1::Joined
                );
                assert_eq!(protocol_polls(), 0);
                assert_eq!(bootstrap.client_lookups.load(Ordering::SeqCst), 0);
                assert_eq!(source.client_lookups.load(Ordering::SeqCst), 0);
                assert_eq!(source.count(), 0);
                assert_eq!(fixture_counts(), (0, 0));
                assert_eq!(fixture_detach_counts(), (0, 0));
                assert_eq!(fixture_membership_queries(), 0);
                drop(supervisor);
                assert!(requests.upgrade().is_none());
                assert!(attachment.is_closed());
                assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert!(attachment.finish_profile_retirement().is_err());
                drop(source_service);
                drop(bootstrap_service);
            }))
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)] // Keep the actual source join, held wrapper and retained observations in one lifetime.
async fn retained_profile_partial_join_resumes_without_renewal_or_error_erasure() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for outcome in ["joined", "late", "failed"] {
        reset_fixture_counts();
        let local = LocalSet::new();
        local
            .run_until(Box::pin(async {
                let files = Files::new();
                let registry = registry(
                    &files,
                    &[
                        (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                        (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                    ],
                );
                let mut competitor = registry.attach().unwrap();
                let bootstrap_bus = PrivateBus::start().await;
                let source_bus = PrivateBus::start().await;
                let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
                let (source_service, source, source_uid) = service(&source_bus).await;
                source.require_prior_inhibitors_released.store(true, Ordering::SeqCst);
                let (controller, mut guard, started) =
                    start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
                started.await.unwrap().unwrap();
                let requests = controller.requests.downgrade();
                let status = controller.status.clone();
                let controller_task = controller.task.as_ref().unwrap().abort_handle();
                let original_source = guard.task.take().unwrap();
                let original_source_task = original_source.abort_handle();
                let original_source_ok = std::rc::Rc::new(std::cell::Cell::new(false));
                let observed_source = std::rc::Rc::clone(&original_source_ok);
                let (release, released) = oneshot::channel();
                guard.task = Some(local.spawn_local(async move {
                    // The source must really stop and join successfully before
                    // only its final join result is held for the test's cut.
                    assert_eq!(original_source.await.unwrap(), Ok(()));
                    observed_source.set(true);
                    released.await.unwrap();
                    if outcome == "failed" {
                        Err(NativeLogindErrorV1::CleanupUnconfirmed)
                    } else {
                        Ok(())
                    }
                }));
                let wrapper_task = guard.task.as_ref().unwrap().abort_handle();
                let mut child = profile_child();
                set_client(&bootstrap, &mut child);
                set_client(&source, &mut child);
                let connection = source_bus.connect().await;
                let mut pool = StoragePoolV1::new().unwrap();
                let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                    child,
                    pool.attach().unwrap(),
                    registry.attach().unwrap(),
                );
                let mut supervisor = guard.retain_profile_supervisor(controller, &mut attachment);
                assert_eq!(supervisor.cleanup_state(), NativeProfileCleanupStateV1::Ready);
                let mut run = Box::pin(supervisor.run_fixture(
                    &local,
                    Duration::from_secs(10),
                    (connection.clone(), source_uid),
                    None,
                ));
                tokio::time::timeout(Duration::from_secs(30), async {
                    while !original_source_ok.get() {
                        tokio::select! {
                            result = &mut run => panic!("run ended before held real-source join: {result:?}"),
                            () = tokio::time::sleep(Duration::from_millis(10)) => (),
                        }
                    }
                })
                .await
                .expect("fixed profile script did not reach the held cleanup join");
                let cleanup_observed_at = tokio::time::Instant::now();
                assert!(original_source_task.is_finished());
                assert!(controller_task.is_finished());
                assert!(!wrapper_task.is_finished());
                assert!(bootstrap.released(0));
                assert_eq!(fixture_counts().0, 2);
                assert_eq!(fixture_detach_counts().1, 1);
                assert_eq!(source.count(), 2);
                assert!(source.released(0) && source.released(1));
                drop(run);
                assert_eq!(supervisor.cleanup_state(), NativeProfileCleanupStateV1::CleanupPending);
                let mut observation = Box::pin(supervisor.wait_cleanup(Duration::from_secs(1)));
                assert!(std::future::poll_fn(|cx| std::task::Poll::Ready(
                    std::future::Future::poll(observation.as_mut(), cx).is_pending()
                )).await);
                drop(observation);
                assert_eq!(supervisor.cleanup_state(), NativeProfileCleanupStateV1::CleanupPending);
                assert!(!wrapper_task.is_finished());
                assert_eq!(supervisor.wait_cleanup(Duration::from_millis(20)).await.unwrap(), NativeProfileCleanupStateV1::CleanupPending);
                let bootstrap_queries = bootstrap.client_lookups.load(Ordering::SeqCst);
                let source_queries = source.client_lookups.load(Ordering::SeqCst);
                let membership_queries = fixture_membership_queries();
                // A refused restart still observes pending cleanup. Cancel that
                // observation after one poll; do not spend its five-second wait
                // while this test deliberately retains the wrapper's release.
                let mut redrive = Box::pin(supervisor.run_fixture(
                    &local,
                    Duration::from_secs(10),
                    (connection.clone(), source_uid),
                    None,
                ));
                assert!(std::future::poll_fn(|cx| std::task::Poll::Ready(
                    std::future::Future::poll(redrive.as_mut(), cx).is_pending()
                )).await);
                drop(redrive);
                assert_eq!(supervisor.cleanup_state(), NativeProfileCleanupStateV1::CleanupPending);
                if outcome == "late" {
                    // Re-observe near the first stop's deadline, then release
                    // after that original five-second limit. The short wait
                    // cannot grant a fresh five seconds or an orderly run result.
                    tokio::time::sleep_until(cleanup_observed_at + Duration::from_millis(4500)).await;
                    assert_eq!(supervisor.wait_cleanup(Duration::from_millis(20)).await.unwrap(), NativeProfileCleanupStateV1::CleanupPending);
                    tokio::time::sleep_until(cleanup_observed_at + Duration::from_millis(5100)).await;
                }
                release.send(()).unwrap();
                let expected = match outcome {
                    "joined" => NativeProfileCleanupStateV1::Joined,
                    "late" => NativeProfileCleanupStateV1::JoinedAfterDeadline,
                    "failed" => NativeProfileCleanupStateV1::CleanupFailed,
                    _ => unreachable!(),
                };
                assert_eq!(supervisor.wait_cleanup(Duration::from_secs(3)).await.unwrap(), expected);
                assert_eq!(supervisor.cleanup_state(), expected);
                assert!(wrapper_task.is_finished());
                assert!(requests.upgrade().is_none_or(|sender| sender.is_closed()));
                assert!(status.has_changed().is_err());
                // Already joined tasks must not be polled twice, nor may a
                // second observation erase failure or turn a late join timely.
                assert_eq!(supervisor.wait_cleanup(Duration::from_millis(20)).await.unwrap(), expected);
                assert!(supervisor.run_fixture(
                    &local,
                    Duration::from_secs(10),
                    (connection, source_uid),
                    None,
                ).await.is_err());
                assert_eq!(supervisor.cleanup_state(), expected);
                assert_eq!(bootstrap.client_lookups.load(Ordering::SeqCst), bootstrap_queries);
                assert_eq!(source.client_lookups.load(Ordering::SeqCst), source_queries);
                assert_eq!(fixture_membership_queries(), membership_queries);
                assert_eq!(fixture_counts().0, 2);
                assert_eq!(fixture_detach_counts().1, 1);
                assert_eq!(source.count(), 2);
                assert_eq!(competitor.select(ProfileSlotV1::Two).unwrap().slot(), ProfileSlotV1::Two);
                competitor.deselect().unwrap();
                drop(supervisor);
                assert!(requests.upgrade().is_none());
                assert!(attachment.is_closed());
                assert!(attachment.poll_exit().unwrap().unwrap().success());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert!(attachment.finish_profile_retirement().is_err());
                drop(source_service);
                drop(bootstrap_service);
            }))
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)] // Keep the actual script and both joined-worker observations together.
async fn composed_profile_shutdown_joins_bootstrap_and_preserves_source_cleanup_error() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for cleanup_error in [false, true] {
        reset_fixture_counts();
        let local = LocalSet::new();
        local
            .run_until(Box::pin(async {
                let files = Files::new();
                let registry = registry(
                    &files,
                    &[
                        (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                        (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                    ],
                );
                let mut competitor = registry.attach().unwrap();
                let bootstrap_bus = PrivateBus::start().await;
                let source_bus = PrivateBus::start().await;
                let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
                let (source_service, source, source_uid) = service(&source_bus).await;
                source
                    .require_prior_inhibitors_released
                    .store(true, Ordering::SeqCst);
                let (controller, mut guard, started) =
                    start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
                started.await.unwrap().unwrap();
                assert_eq!(bootstrap.count(), 1);
                assert!(!bootstrap.released(0));
                let requests = controller.requests.downgrade();
                let status = controller.status.clone();
                let controller_task = controller.task.as_ref().unwrap().abort_handle();
                let original_source_task = guard.task.as_ref().unwrap().abort_handle();
                let original_source_ok = std::rc::Rc::new(std::cell::Cell::new(false));
                let original_source_result = std::rc::Rc::new(std::cell::Cell::new(None));
                // Observe the actual owned source join in both branches. Normal
                // failures remain failures; fault injection still follows actual
                // successful source cleanup, never a substituted ready worker.
                let task = guard.task.take().unwrap();
                let completed = std::rc::Rc::clone(&original_source_ok);
                let observed = std::rc::Rc::clone(&original_source_result);
                guard.task = Some(local.spawn_local(async move {
                    let result = task.await.expect("owned fixture source join failed");
                    observed.set(Some(result));
                    completed.set(result.is_ok());
                    if cleanup_error {
                        assert_eq!(result, Ok(()));
                        Err(NativeLogindErrorV1::CleanupUnconfirmed)
                    } else {
                        result
                    }
                }));
                let joined_source_task = guard.task.as_ref().unwrap().abort_handle();
                let mut child = profile_child();
                set_client(&bootstrap, &mut child);
                set_client(&source, &mut child);
                let mut pool = StoragePoolV1::new().unwrap();
                let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                    child,
                    pool.attach().unwrap(),
                    registry.attach().unwrap(),
                );
                let result = tokio::time::timeout(
                    Duration::from_secs(30),
                    guard.drive_profile_shutdown_fixture(
                        controller,
                        &local,
                        &mut attachment,
                        Duration::from_secs(10),
                        (source_bus.connect().await, source_uid),
                        None,
                    ),
                )
                .await
                .expect("composed fixed profile script exceeded test bound");
                if cleanup_error {
                    assert_eq!(result, Err(NativeLogindErrorV1::CleanupUnconfirmed));
                    assert!(original_source_ok.get());
                } else {
                    assert!(
                        result.is_ok(),
                        "composed shutdown lacked checked exit: {result:?}; original source: {:?}; source finished: {}; controller finished: {}",
                        original_source_result.get(), original_source_task.is_finished(),
                        controller_task.is_finished(),
                    );
                }
                assert_eq!(original_source_result.get(), Some(Ok(())));
                // These are return-boundary observations, not eventual cleanup
                // performed by a separate guard/controller shutdown in the test.
                assert!(original_source_task.is_finished());
                assert!(joined_source_task.is_finished());
                assert!(controller_task.is_finished());
                assert!(requests.upgrade().is_none());
                assert!(status.has_changed().is_err());
                assert_eq!(bootstrap.count(), 1);
                assert!(bootstrap.released(0));
                assert_eq!(fixture_counts().0, 2);
                // A pending monitor refresh is timing-dependent; only its
                // mandatory completed-detach witness is required here.
                assert_eq!(fixture_detach_counts().1, 1);
                assert_eq!(source.count(), 2);
                assert!(source.released(0));
                assert!(source.released(1));
                assert_eq!(
                    competitor.select(ProfileSlotV1::Two).unwrap().slot(),
                    ProfileSlotV1::Two
                );
                competitor.deselect().unwrap();
                assert!(attachment.is_closed());
                assert!(attachment.poll_exit().unwrap().unwrap().success());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert!(attachment.finish_profile_retirement().is_err());
                drop(source_service);
                drop(bootstrap_service);
            }))
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)] // The mismatched controller and original owner each remain explicitly owned.
async fn composed_profile_shutdown_rejects_mismatched_controller_before_child_queries() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    reset_fixture_counts();
    reset_protocol_polls();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let mut competitor = registry.attach().unwrap();
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            let (controller, guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let (wrong_controller, _wrong_observer) =
                NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(10)).unwrap();
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            assert_eq!(wrong_controller.state(), FirstDeviceUnlockStateV1::Locked);
            assert!(guard.task_is_live());
            assert!(!controller.task.as_ref().unwrap().is_finished());
            assert!(!wrong_controller.task.as_ref().unwrap().is_finished());
            assert!(
                guard
                    .owner
                    .upgrade()
                    .unwrap()
                    .same_channel(&controller.requests)
            );
            assert!(!controller.requests.same_channel(&wrong_controller.requests));
            let requests = wrong_controller.requests.downgrade();
            let status = wrong_controller.status.clone();
            let wrong_task = wrong_controller.task.as_ref().unwrap().abort_handle();
            let source_task = guard.task.as_ref().unwrap().abort_handle();
            assert_eq!(bootstrap.count(), 1);
            assert!(!bootstrap.released(0));
            let mut child = profile_child();
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            set_client(&bootstrap, &mut child);
            set_client(&source, &mut child);
            hold_peer(&pidfd).await;
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            let result = tokio::time::timeout(
                Duration::from_secs(3),
                guard.drive_profile_shutdown_fixture(
                    wrong_controller,
                    &local,
                    &mut attachment,
                    Duration::from_secs(10),
                    (source_bus.connect().await, source_uid),
                    None,
                ),
            )
            .await
            .expect("mismatched controller refusal exceeded test bound");
            assert_eq!(result, Err(NativeLogindErrorV1::SourceLost));
            assert_eq!(protocol_polls(), 0);
            assert_eq!(bootstrap.client_lookups.load(Ordering::SeqCst), 0);
            assert_eq!(source.client_lookups.load(Ordering::SeqCst), 0);
            assert_eq!(source.count(), 0);
            assert_eq!(fixture_counts(), (0, 0));
            assert_eq!(fixture_detach_counts(), (0, 0));
            assert_eq!(fixture_membership_queries(), 0);
            assert!(source_task.is_finished());
            assert!(wrong_task.is_finished());
            assert!(requests.upgrade().is_none());
            assert!(status.has_changed().is_err());
            assert!(bootstrap.released(0));
            assert!(attachment.is_closed());
            assert!(attachment.finish_profile_retirement().is_err());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            assert!(competitor.select(ProfileSlotV1::One).is_ok());
            competitor.deselect().unwrap();
            // The original controller was never transferred to the mismatched
            // drive. Its exact task is still this test's cleanup responsibility.
            tokio::time::timeout(Duration::from_secs(3), controller.shutdown())
                .await
                .expect("original controller cleanup exceeded test bound");
            drop(source_service);
            drop(bootstrap_service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn unpolled_composed_profile_shutdown_closes_core_and_retains_exact_cleanup() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    reset_fixture_counts();
    reset_protocol_polls();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let mut competitor = registry.attach().unwrap();
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            let (controller, guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let requests = controller.requests.downgrade();
            let status = controller.status.clone();
            let controller_task = controller.task.as_ref().unwrap().abort_handle();
            let source_task = guard.task.as_ref().unwrap().abort_handle();
            assert_eq!(bootstrap.count(), 1);
            assert!(!bootstrap.released(0));
            let mut child = profile_child();
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            set_client(&bootstrap, &mut child);
            set_client(&source, &mut child);
            hold_peer(&pidfd).await;
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            let drive = guard.drive_profile_shutdown_fixture(
                controller,
                &local,
                &mut attachment,
                Duration::from_secs(10),
                (source_bus.connect().await, source_uid),
                None,
            );
            drop(drive);
            // No future poll, local-task yield, or explicit shutdown precedes
            // this observation of the synchronous core/capability close.
            assert!(attachment.is_closed());
            assert!(!bootstrap.released(0));
            assert!(attachment.finish_profile_retirement().is_err());
            assert!(competitor.select(ProfileSlotV1::One).is_ok());
            competitor.deselect().unwrap();
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            wait_until(|| source_task.is_finished() && controller_task.is_finished()).await;
            assert!(requests.upgrade().is_none());
            assert!(status.has_changed().is_err());
            assert!(bootstrap.released(0));
            assert_eq!(protocol_polls(), 0);
            assert_eq!(bootstrap.client_lookups.load(Ordering::SeqCst), 0);
            assert_eq!(source.client_lookups.load(Ordering::SeqCst), 0);
            assert_eq!(source.count(), 0);
            assert_eq!(fixture_counts(), (0, 0));
            assert_eq!(fixture_detach_counts(), (0, 0));
            assert_eq!(fixture_membership_queries(), 0);
            drop(source_service);
            drop(bootstrap_service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn pending_composed_profile_shutdown_closes_core_before_selected_source_cleanup() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    reset_fixture_counts();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[
                    (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                    (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                ],
            );
            let mut competitor = registry.attach().unwrap();
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            source.pause_client_lookup.store(true, Ordering::SeqCst);
            let (controller, guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let requests = controller.requests.downgrade();
            let status = controller.status.clone();
            let controller_task = controller.task.as_ref().unwrap().abort_handle();
            let source_task = guard.task.as_ref().unwrap().abort_handle();
            let mut child = profile_child();
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            set_client(&bootstrap, &mut child);
            set_client(&source, &mut child);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            let mut drive = Box::pin(guard.drive_profile_shutdown_fixture(
                controller,
                &local,
                &mut attachment,
                Duration::from_secs(10),
                (source_bus.connect().await, source_uid),
                None,
            ));
            tokio::select! {
                result = &mut drive => panic!("composed driver ended before held source query: {result:?}"),
                () = wait_until(|| source.client_lookups.load(Ordering::SeqCst) == 1) => (),
            }
            assert_eq!(source.count(), 1);
            assert!(!source.released(0));
            assert!(matches!(competitor.select(ProfileSlotV1::One), Err(ProfileRegistryErrorV1::Busy)));
            hold_peer(&pidfd).await;
            let queued_membership = fixture_membership_queries();
            assert!(queued_membership > 0);
            drop(drive);
            // The attachment is already closed while the selected adapter still
            // retains its inhibitor and lease. Cleanup has not been driven yet.
            assert!(attachment.is_closed());
            assert!(!source.released(0));
            assert!(matches!(competitor.select(ProfileSlotV1::One), Err(ProfileRegistryErrorV1::Busy)));
            assert!(attachment.finish_profile_retirement().is_err());
            source.pause_client_lookup.store(false, Ordering::SeqCst);
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            wait_until(|| source_task.is_finished() && controller_task.is_finished()).await;
            wait_until(|| source.released(0)).await;
            assert!(requests.upgrade().is_none());
            assert!(status.has_changed().is_err());
            assert_eq!(bootstrap.count(), 1);
            assert!(bootstrap.released(0));
            assert_eq!(source.count(), 1, "cancellation started a replacement source");
            // The single already-enqueued query performs two service lookups;
            // its second lookup may finish during cancellation cleanup. No new
            // membership query may be enqueued after the driver is dropped.
            assert!((1..=2).contains(&source.client_lookups.load(Ordering::SeqCst)));
            assert_eq!(fixture_membership_queries(), queued_membership);
            assert_eq!(fixture_counts().0, 0);
            assert_eq!(fixture_detach_counts(), (0, 0));
            assert_eq!(competitor.select(ProfileSlotV1::One).unwrap().slot(), ProfileSlotV1::One);
            competitor.deselect().unwrap();
            drop(source_service);
            drop(bootstrap_service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn actual_child_lists_selects_switches_and_acks_on_independent_source_bus() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    reset_fixture_counts();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[
                    (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                    (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                ],
            );
            let mut competitor = registry.attach().unwrap();
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            source
                .require_prior_inhibitors_released
                .store(true, Ordering::SeqCst);
            let (controller, mut guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let mut child = profile_child();
            set_client(&bootstrap, &mut child);
            set_client(&source, &mut child);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            let result = tokio::time::timeout(
                Duration::from_secs(30),
                guard.drive_profile_fixture(
                    &local,
                    &mut attachment,
                    Duration::from_secs(10),
                    source_bus.connect().await,
                    source_uid,
                ),
            )
            .await
            .expect("fixed profile peer exceeded test bound");
            assert!(
                result.is_ok(),
                "completed script lacked checked exit: {result:?}"
            );
            assert_eq!(source.count(), 2, "fixed script did not start two sources");
            assert!(source.released(0), "prior selected source remained held");
            assert_eq!(
                fixture_detach_counts().1,
                1,
                "script never completed native detach"
            );
            wait_until(|| source.released(1)).await;
            let selected = competitor.select(ProfileSlotV1::One).unwrap();
            assert_eq!(selected.slot(), ProfileSlotV1::One);
            competitor.deselect().unwrap();
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert!(attachment.poll_exit().unwrap().unwrap().success());
            assert!(
                attachment.finish_profile_retirement().is_err(),
                "exit result was issued twice"
            );
            let _ = guard.shutdown().await;
            controller.shutdown().await;
            drop(source_service);
            drop(bootstrap_service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)] // Keep exact-child ownership and phase labels across both branches.
async fn detach_refresh_drains_or_source_loss_closes_without_completion() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for source_loss in [false, true] {
        reset_fixture_counts();
        let local = LocalSet::new();
        local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[
                    (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                    (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                ],
            );
            let mut competitor = registry.attach().unwrap();
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            let (controller, mut guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let mut child = profile_child();
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            set_client(&bootstrap, &mut child);
            set_client(&source, &mut child);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            let mut drive = Box::pin(guard.drive_profile_fixture(
                &local,
                &mut attachment,
                Duration::from_secs(10),
                source_bus.connect().await,
                source_uid,
            ));
            source.pause_client_after_second_inhibitor.store(true, Ordering::SeqCst);
            tokio::select! {
                result = &mut drive => panic!("profile driver ended before second membership cut: {result:?}"),
                () = wait_until_labeled(|| source.client_after_second_inhibitor_held.load(Ordering::SeqCst),
                    if source_loss { "detach-loss-second-membership" } else { "detach-normal-second-membership" }) => (),
            }
            // The real second-selection membership RPC is held, so the child
            // cannot receive Select4's response or queue Detach6 before STOP.
            hold_peer(&pidfd).await;
            source.pause_client_after_second_inhibitor.store(false, Ordering::SeqCst);
            tokio::select! {
                result = &mut drive => panic!("profile driver ended before second selection: {result:?}"),
                () = wait_until_labeled(|| fixture_counts().0 == 2,
                    if source_loss { "detach-loss-second-selection" } else { "detach-normal-second-selection" }) => (),
            }
            let lookups = source.client_lookups.load(Ordering::SeqCst);
            source.pause_client_lookup.store(true, Ordering::SeqCst);
            tokio::select! {
                result = &mut drive => panic!("detach ended before held refresh: {result:?}"),
                () = wait_until_labeled(|| source.client_lookups.load(Ordering::SeqCst) > lookups,
                    if source_loss { "detach-loss-held-refresh" } else { "detach-normal-held-refresh" }) => (),
            }
            rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::CONT).unwrap();
            tokio::select! {
                result = &mut drive => panic!("detach ended before drain witness: {result:?}"),
                () = wait_until_labeled(|| fixture_detach_counts().0 == 1,
                    if source_loss { "detach-loss-drain-started" } else { "detach-normal-drain-started" }) => (),
            }
            assert_eq!(fixture_detach_counts(), (1, 0));
            assert_eq!(source.count(), 2);
            assert!(!source.released(1));
            assert!(matches!(competitor.select(ProfileSlotV1::Two), Err(ProfileRegistryErrorV1::Busy)));
            source.locked.store(source_loss, Ordering::SeqCst);
            // A held lookup may follow an already-read unlocked snapshot.
            // Emit the real private-bus Lock before that RPC returns as well.
            source.lock_during_lookup.store(source_loss, Ordering::SeqCst);
            source.pause_client_lookup.store(false, Ordering::SeqCst);
            let mut completed_drive = None;
            if !source_loss {
                completed_drive = wait_for_detach_completion_or_exit(drive.as_mut(),
                    || fixture_detach_counts().1 == 1).await;
                assert!(source.released(1), "completion preceded source cleanup");
                assert_eq!(competitor.select(ProfileSlotV1::Two).unwrap().slot(), ProfileSlotV1::Two);
                competitor.deselect().unwrap();
            }
            let result = match completed_drive {
                Some(result) => result,
                None => tokio::time::timeout(Duration::from_secs(3), &mut drive).await.unwrap(),
            };
            if source_loss {
                assert_eq!(result, Err(NativeLogindErrorV1::SourceLost));
            } else {
                assert!(result.is_ok(), "drained detach lacked checked exit: {result:?}");
            }
            assert_eq!(source.lookup_locks_emitted.load(Ordering::SeqCst),
                u32::from(source_loss), "source loss lacked actual Lock emission");
            assert_eq!(fixture_detach_counts(), (1, u32::from(!source_loss)));
            drop(drive);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            let status = attachment.poll_exit().unwrap().unwrap();
            if source_loss {
                assert_eq!(status.signal(), Some(9));
            } else {
                assert!(status.success());
            }
            wait_until_labeled(|| source.released(1),
                if source_loss { "detach-loss-source-released" } else { "detach-normal-source-released" }).await;
            let _ = guard.shutdown().await;
            controller.shutdown().await;
            drop(source_service);
            drop(bootstrap_service);
        }))
        .await;
    }
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)] // Keep exact-child/query ownership across every terminal cut.
async fn sealed_exit_drains_bootstrap_membership_before_final_output_or_refuses() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in ["none", "lock", "cancel", "deadline", "child-exit"] {
        reset_fixture_counts();
        let local = LocalSet::new();
        local.run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[
                (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                (1, "two.db", ProfileSlotIntentV1::OpenExisting),
            ]);
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            let (controller, mut guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let mut child = profile_child();
            let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            set_client(&bootstrap, &mut child);
            set_client(&source, &mut child);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child, pool.attach().unwrap(), registry.attach().unwrap(),
            );
            let mut drive = Box::pin(guard.drive_profile_fixture(
                &local, &mut attachment, Duration::from_secs(10),
                source_bus.connect().await, source_uid,
            ));
            tokio::select! {
                result = &mut drive => panic!("driver ended before second selection: {result:?}"),
                () = wait_until(|| fixture_counts().0 == 2) => (),
            }
            hold_peer(&pidfd).await;
            let lookups = bootstrap.client_lookups.load(Ordering::SeqCst);
            bootstrap.pause_client_lookup.store(true, Ordering::SeqCst);
            tokio::select! {
                result = &mut drive => panic!("driver ended before held bootstrap query: {result:?}"),
                () = wait_until(|| bootstrap.client_lookups.load(Ordering::SeqCst) > lookups) => (),
            }
            let held_at = tokio::time::Instant::now();
            let held_lookups = bootstrap.client_lookups.load(Ordering::SeqCst);
            rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::CONT).unwrap();
            tokio::select! {
                result = &mut drive => panic!("driver ended before sealed query retirement: {result:?}"),
                () = wait_until(|| fixture_retirement_waits() >= 3) => (),
            }
            assert_eq!(fixture_detach_counts().1, 1, "native detach was not complete");
            assert!(source.released(1), "selected source cleanup did not precede sealing");
            let mut events = [rustix::event::PollFd::new(&pidfd, rustix::event::PollFlags::IN)];
            assert_eq!(rustix::event::poll(&mut events, Some(&rustix::time::Timespec {
                tv_sec: 0, tv_nsec: 0,
            })).unwrap(), 0, "child got final receipt before query drained");
            assert_eq!(bootstrap.client_lookups.load(Ordering::SeqCst), held_lookups);
            let sealed_queries = fixture_membership_queries();
            assert!((1..1024).contains(&sealed_queries));
            if fault != "none" {
                // Hold only this owned synthetic child so core-first pipe close
                // cannot race its exit-71 refusal with the intended SIGKILL cut.
                hold_peer(&pidfd).await;
            }

            match fault {
                "none" => bootstrap.pause_client_lookup.store(false, Ordering::SeqCst),
                "lock" => bootstrap.locked.store(true, Ordering::SeqCst),
                "child-exit" => rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).unwrap(),
                "cancel" | "deadline" => (),
                _ => unreachable!(),
            }
            if fault != "cancel" {
                let result = tokio::time::timeout_at(held_at + Duration::from_secs(4), &mut drive)
                    .await.expect("terminal query did not retain its bounded deadline");
                if fault == "none" {
                    assert!(result.is_ok(), "drained bootstrap query refused orderly exit: {result:?}");
                } else {
                    assert_eq!(result, Err(NativeLogindErrorV1::SourceLost));
                }
            }
            drop(drive);
            // Release only this owned fixture service after cancellation/fault;
            // receiver loss is never promoted to a successful completion.
            bootstrap.pause_client_lookup.store(false, Ordering::SeqCst);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            let status = attachment.poll_exit().unwrap().unwrap();
            if fault == "none" {
                assert!(status.success());
            } else {
                assert_eq!(status.signal(), Some(9), "terminal fault {fault}: code {:?}", status.code());
            }
            assert!(attachment.finish_profile_retirement().is_err());
            // Each existing query performs two service lookups. Count actual
            // enqueues, not the pending query's legitimate second lookup.
            assert_eq!(fixture_membership_queries(), sealed_queries,
                "new bootstrap query started after sealed intake");
            let _ = guard.shutdown().await;
            controller.shutdown().await;
            drop(source_service);
            drop(bootstrap_service);
        })).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn switch_waits_for_outstanding_selected_source_refresh_before_replacement() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    reset_fixture_counts();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[
                    (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                    (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                ],
            );
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            let (controller, mut guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let mut child = profile_child();
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            set_client(&bootstrap, &mut child);
            set_client(&source, &mut child);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            let mut drive = Box::pin(guard.drive_profile_fixture(
                &local,
                &mut attachment,
                Duration::from_secs(10),
                source_bus.connect().await,
                source_uid,
            ));

            tokio::select! {
                result = &mut drive => panic!("profile driver ended before first selection: {result:?}"),
                () = wait_until(|| fixture_counts().0 == 1) => (),
            }
            assert_eq!(fixture_counts(), (1, 0));
            assert_eq!(source.client_lookups.load(Ordering::SeqCst), 2);
            assert_eq!(source.count(), 1);
            hold_peer(&pidfd).await;
            source.pause_client_lookup.store(true, Ordering::SeqCst);
            tokio::select! {
                result = &mut drive => panic!("profile driver ended before held refresh: {result:?}"),
                () = wait_until(|| source.client_lookups.load(Ordering::SeqCst) >= 3) => (),
            }
            assert_eq!(source.client_lookups.load(Ordering::SeqCst), 3);
            assert_eq!(source.count(), 1);

            rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::CONT).unwrap();
            tokio::select! {
                result = &mut drive => panic!("profile driver ended before draining switch: {result:?}"),
                () = wait_until(|| fixture_counts().1 == 1) => (),
            }
            assert_eq!(fixture_counts(), (1, 1));
            assert_eq!(source.count(), 1, "replacement source started before refresh drain");
            assert!(!source.released(0), "selected source released before refresh drain");

            source.pause_client_lookup.store(false, Ordering::SeqCst);
            let result = tokio::time::timeout(Duration::from_secs(20), &mut drive).await;
            drop(drive);
            // Retire the exact owned resources before asserting the outcome.
            // Fixed status categories reveal no protocol content or identifiers.
            let stopped = attachment.shutdown();
            let child_exit = attachment.poll_exit().unwrap();
            let source_cleanup = guard.shutdown().await;
            controller.shutdown().await;
            assert!(matches!(result, Ok(Ok(_))),
                "switch outcome {result:?}; stop {stopped:?}; child {:?}; source {source_cleanup:?}",
                child_exit.map(|exit| (exit.code(), exit.signal())));
            assert_eq!(source.count(), 2, "replacement source did not start after drain");
            assert!(source.released(0));
            wait_until(|| source.released(1)).await;
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert!(attachment.poll_exit().unwrap().unwrap().success());
            drop(source_service);
            drop(bootstrap_service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn typed_startup_completion_precedes_fixed_profile_script_progress() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    reset_renderer_completed();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(
                &files,
                &[
                    (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                    (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                ],
            );
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            source
                .require_prior_inhibitors_released
                .store(true, Ordering::SeqCst);
            let (controller, mut guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let mut child = profile_child();
            set_client(&bootstrap, &mut child);
            set_client(&source, &mut child);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            let (request, mut receive) = NativeRendererStartupRequestV1::channel();
            let mut drive = Box::pin(guard.drive_profile_startup_fixture(
                &local,
                &mut attachment,
                Duration::from_secs(10),
                (source_bus.connect().await, source_uid),
                request,
            ));
            let notification = tokio::select! {
                result = &mut drive => panic!("profile driver ended before startup notification: {result:?}"),
                notification = &mut receive => notification.unwrap(),
            };
            assert_eq!(renderer_completed(), 0);
            notification.report_complete().unwrap();
            tokio::select! {
                result = &mut drive => panic!("profile driver ended before guarded startup completion: {result:?}"),
                () = wait_until(|| renderer_completed() == 1) => (),
            }
            assert_eq!(renderer_completed(), 1);
            assert!(tokio::time::timeout(Duration::from_secs(20), &mut drive)
                .await.expect("fixed profile peer exceeded startup test bound").is_ok());
            drop(drive);
            assert_eq!(source.count(), 2, "fixed script did not start two sources");
            assert!(source.released(0));
            wait_until(|| source.released(1)).await;
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert!(attachment.poll_exit().unwrap().unwrap().success());
            let _ = guard.shutdown().await;
            controller.shutdown().await;
            drop(source_service);
            drop(bootstrap_service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)] // Keep each fault and exact-child cleanup in one lifetime.
async fn pending_selected_source_faults_never_start_a_second_profile() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for fault in [
        "cancel",
        "bootstrap-lock",
        "source-lock",
        "source-session",
        "registry",
    ] {
        let local = LocalSet::new();
        local
            .run_until(Box::pin(async {
                let files = Files::new();
                let registry = registry(
                    &files,
                    &[
                        (0, "one.db", ProfileSlotIntentV1::OpenExisting),
                        (1, "two.db", ProfileSlotIntentV1::OpenExisting),
                    ],
                );
                let bootstrap_bus = PrivateBus::start().await;
                let source_bus = PrivateBus::start().await;
                let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
                let (source_service, source, source_uid) = service(&source_bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
                started.await.unwrap().unwrap();
                let mut child = profile_child();
                let pidfd =
                    rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
                set_client(&bootstrap, &mut child);
                set_client(&source, &mut child);
                source.pause_client_lookup.store(true, Ordering::SeqCst);
                let mut pool = StoragePoolV1::new().unwrap();
                let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                    child,
                    pool.attach().unwrap(),
                    registry.attach().unwrap(),
                );
                let mut drive = Box::pin(guard.drive_profile_fixture(
                    &local,
                    &mut attachment,
                    Duration::from_secs(10),
                    source_bus.connect().await,
                    source_uid,
                ));
                tokio::select! {
                    result = &mut drive => panic!("profile driver ended before selected-source lookup: {result:?}"),
                    () = wait_until(|| source.client_lookups.load(Ordering::SeqCst) >= 1) => (),
                }
                assert_eq!(source.client_lookups.load(Ordering::SeqCst), 1);
                assert_eq!(source.count(), 1, "unexpected replacement profile source");
                tokio::select! {
                    result = &mut drive => panic!("profile driver ended while source lookup was held: {result:?}"),
                    () = tokio::time::sleep(Duration::from_millis(100)) => (),
                }
                assert_eq!(source.client_lookups.load(Ordering::SeqCst), 1);
                assert_eq!(source.count(), 1, "held lookup allowed a replacement source");
                hold_peer(&pidfd).await;

                match fault {
                    "cancel" => drop(drive),
                    "bootstrap-lock" => {
                        bootstrap.locked.store(true, Ordering::SeqCst);
                        assert_eq!(
                            tokio::time::timeout(Duration::from_secs(2), &mut drive)
                                .await
                                .unwrap(),
                            Err(NativeLogindErrorV1::SourceLost)
                        );
                        drop(drive);
                    }
                    "source-lock" => {
                        source.locked.store(true, Ordering::SeqCst);
                        source.pause_client_lookup.store(false, Ordering::SeqCst);
                        assert_eq!(
                            tokio::time::timeout(Duration::from_secs(2), &mut drive)
                                .await
                                .unwrap(),
                            Err(NativeLogindErrorV1::SourceLost)
                        );
                        drop(drive);
                    }
                    "source-session" => {
                        source.moved_client.store(true, Ordering::SeqCst);
                        source.pause_client_lookup.store(false, Ordering::SeqCst);
                        assert_eq!(
                            tokio::time::timeout(Duration::from_secs(2), &mut drive)
                                .await
                                .unwrap(),
                            Err(NativeLogindErrorV1::SourceLost)
                        );
                        drop(drive);
                    }
                    "registry" => {
                        std::fs::set_permissions(
                            files.path("one.db"),
                            std::fs::Permissions::from_mode(0o644),
                        )
                        .unwrap();
                        assert_eq!(
                            tokio::time::timeout(Duration::from_secs(2), &mut drive)
                                .await
                                .unwrap(),
                            Err(NativeLogindErrorV1::SourceLost)
                        );
                        drop(drive);
                    }
                    _ => unreachable!(),
                }
                source.pause_client_lookup.store(false, Ordering::SeqCst);
                assert_eq!(source.count(), 1, "fault started a replacement profile source");
                assert!(attachment.is_closed());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
                wait_until(|| source.released(0)).await;
                let _ = guard.shutdown().await;
                controller.shutdown().await;
                drop(source_service);
                drop(bootstrap_service);
            }))
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unpolled_profile_driver_closes_child_and_releases_registry_attachment() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let mut competitor = registry.attach().unwrap();
            let bootstrap_bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
            let (source_service, source, source_uid) = service(&source_bus).await;
            let (controller, mut guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let mut child = profile_child();
            set_client(&bootstrap, &mut child);
            set_client(&source, &mut child);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            let drive = guard.drive_profile_fixture(
                &local,
                &mut attachment,
                Duration::from_secs(10),
                source_bus.connect().await,
                source_uid,
            );
            drop(drive);
            assert!(attachment.is_closed());
            assert!(competitor.select(ProfileSlotV1::One).is_ok());
            competitor.deselect().unwrap();
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(source.client_lookups.load(Ordering::SeqCst), 0);
            let _ = guard.shutdown().await;
            controller.shutdown().await;
            drop(source_service);
            drop(bootstrap_service);
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn profile_and_diagnostic_driver_modes_and_timeout_are_not_interchangeable() {
    if !opted_in() {
        return;
    }
    let _serial = PROFILE_TEST.lock().unwrap();
    for case in [
        "profile-as-diagnostic",
        "diagnostic-as-profile",
        "invalid-timeout",
    ] {
        let local = LocalSet::new();
        local
            .run_until(Box::pin(async {
                let files = Files::new();
                let registry =
                    registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
                let bootstrap_bus = PrivateBus::start().await;
                let source_bus = PrivateBus::start().await;
                let (bootstrap_service, bootstrap, bootstrap_uid) = service(&bootstrap_bus).await;
                let (source_service, source, source_uid) = service(&source_bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
                started.await.unwrap().unwrap();
                let mut child = profile_child();
                set_client(&bootstrap, &mut child);
                set_client(&source, &mut child);
                let mut pool = StoragePoolV1::new().unwrap();
                let mut attachment = if case == "diagnostic-as-profile" {
                    LinuxClientAttachmentV1::start(child, pool.attach().unwrap())
                } else {
                    LinuxClientAttachmentV1::start_with_profile_handoff(
                        child,
                        pool.attach().unwrap(),
                        registry.attach().unwrap(),
                    )
                };
                let result = tokio::time::timeout(Duration::from_secs(2), async {
                    if case == "profile-as-diagnostic" {
                        guard
                            .drive_owned_attachment(&mut attachment)
                            .await
                            .map(|_| ())
                    } else {
                        guard
                            .drive_profile_fixture(
                                &local,
                                &mut attachment,
                                if case == "invalid-timeout" {
                                    Duration::ZERO
                                } else {
                                    Duration::from_secs(10)
                                },
                                source_bus.connect().await,
                                source_uid,
                            )
                            .await
                            .map(|_| ())
                    }
                })
                .await
                .expect("mismatched attachment mode did not refuse promptly");
                assert_eq!(result, Err(NativeLogindErrorV1::SourceLost));
                assert!(attachment.is_closed());
                assert_eq!(source.client_lookups.load(Ordering::SeqCst), 0);
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                let _ = guard.shutdown().await;
                controller.shutdown().await;
                drop(source_service);
                drop(bootstrap_service);
            }))
            .await;
    }
}
