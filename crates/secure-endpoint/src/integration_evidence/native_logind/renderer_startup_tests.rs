//! Typed renderer-startup rendezvous against the private login1 fixture.

use super::*;

const EARLY_LIMIT: Duration = Duration::from_secs(2);
const STARTUP_LIMIT: Duration = Duration::from_secs(5);
const AFTER_STARTUP: Duration = Duration::from_millis(5_100);

fn reset_counts() {
    reset_encrypted_polls();
    reset_protocol_polls();
    reset_renderer_completed();
}

fn set_client(
    data: &Fixture,
    child: &mut wobbegong_secure_client_session::LinuxClientChildV1,
) -> OwnedFd {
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
    rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap()
}

fn attachment(
    child: wobbegong_secure_client_session::LinuxClientChildV1,
) -> (StoragePoolV1, LinuxClientAttachmentV1) {
    let mut pool = StoragePoolV1::new().unwrap();
    let attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    (pool, attachment)
}

#[tokio::test(flavor = "current_thread")]
async fn reported_startup_remains_supervised_past_original_deadline() {
    if !opted_in() {
        return;
    }
    reset_counts();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (controller, mut guard, started) = start_fixture(&local, bus.connect().await, uid);
            started.await.unwrap().unwrap();
            let observer = guard.observer.clone();
            let mut child = child();
            let pidfd = set_client(&data, &mut child);
            let (_pool, mut attachment) = attachment(child);
            let began = Instant::now();
            let (request, mut receive) = NativeRendererStartupRequestV1::channel();
            let mut drive = Box::pin(
                guard.drive_owned_attachment_with_renderer_startup(&mut attachment, request),
            );
            let notification = tokio::select! {
                result = &mut drive => panic!("joined driver ended before renderer notification: {result:?}"),
                notification = &mut receive => notification.unwrap(),
            };
            assert!(encrypted_polls() >= 1);
            assert_eq!(renderer_completed(), 0);
            notification.report_complete().unwrap();
            tokio::select! {
                result = &mut drive => panic!("joined driver ended before consuming completion: {result:?}"),
                () = wait_until(|| renderer_completed() == 1) => (),
            }
            hold_peer(&pidfd).await;
            tokio::select! {
                result = &mut drive => panic!("completed startup stopped at its retired deadline: {result:?}"),
                () = tokio::time::sleep_until(began + AFTER_STARTUP) => (),
            }
            assert!(Instant::now() >= began + STARTUP_LIMIT);
            reset_encrypted_polls();
            tokio::select! {
                result = &mut drive => panic!("post-cutoff encrypted progress refused: {result:?}"),
                () = wait_until(|| encrypted_polls() >= 1) => (),
            }
            assert_eq!(renderer_completed(), 1);
            observer.lock();
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), &mut drive)
                    .await
                    .unwrap(),
                Err(NativeLogindErrorV1::SourceLost)
            );
            drop(drive);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            let _ = guard.shutdown().await;
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn requester_loss_before_poll_and_during_initial_membership_refuses() {
    if !opted_in() {
        return;
    }
    for phase in ["before-poll", "initial-membership"] {
        reset_counts();
        let local = LocalSet::new();
        local
            .run_until(async {
                let bus = PrivateBus::start().await;
                let (_service, data, uid) = service(&bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                let mut child = child();
                let pidfd = set_client(&data, &mut child);
                hold_peer(&pidfd).await;
                let (_pool, mut attachment) = attachment(child);
                let (request, receive) = NativeRendererStartupRequestV1::channel();
                if phase == "initial-membership" {
                    data.pause_client_lookup.store(true, Ordering::SeqCst);
                }
                let began = Instant::now();
                let mut drive = Box::pin(
                    guard.drive_owned_attachment_with_renderer_startup(&mut attachment, request),
                );
                if phase == "initial-membership" {
                    tokio::select! {
                        result = &mut drive => panic!("driver ended before held initial lookup: {result:?}"),
                        () = wait_until(|| data.client_lookups.load(Ordering::SeqCst) == 1) => (),
                    }
                }
                let before_protocol = protocol_polls();
                drop(receive);
                assert_eq!(
                    tokio::time::timeout_at(began + EARLY_LIMIT, &mut drive)
                        .await
                        .unwrap(),
                    Err(NativeLogindErrorV1::SourceLost)
                );
                drop(drive);
                assert!(Instant::now() < began + EARLY_LIMIT);
                assert_eq!(
                    data.client_lookups.load(Ordering::SeqCst),
                    u32::from(phase == "initial-membership")
                );
                assert_eq!(before_protocol, 0);
                assert_eq!(protocol_polls(), before_protocol);
                assert_eq!(encrypted_polls(), 0);
                assert_eq!(renderer_completed(), 0);
                data.pause_client_lookup.store(false, Ordering::SeqCst);
                assert!(attachment.is_closed());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
                let _ = guard.shutdown().await;
                controller.shutdown().await;
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unpolled_joined_driver_drop_revokes_without_notification() {
    if !opted_in() {
        return;
    }
    reset_counts();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (controller, mut guard, started) = start_fixture(&local, bus.connect().await, uid);
            started.await.unwrap().unwrap();
            let mut child = child();
            let pidfd = set_client(&data, &mut child);
            hold_peer(&pidfd).await;
            let (_pool, mut attachment) = attachment(child);
            let (request, receive) = NativeRendererStartupRequestV1::channel();
            let drive =
                guard.drive_owned_attachment_with_renderer_startup(&mut attachment, request);
            drop(drive);
            assert!(receive.await.is_err());
            assert_eq!(data.client_lookups.load(Ordering::SeqCst), 0);
            assert_eq!(protocol_polls(), 0);
            assert_eq!(renderer_completed(), 0);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            let _ = guard.shutdown().await;
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn notification_loss_before_or_after_buffering_revokes() {
    if !opted_in() {
        return;
    }
    for consume in [false, true] {
        reset_counts();
        let local = LocalSet::new();
        local
            .run_until(async {
                let bus = PrivateBus::start().await;
                let (_service, data, uid) = service(&bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                let mut child = child();
                let pidfd = set_client(&data, &mut child);
                let (_pool, mut attachment) = attachment(child);
                let (request, mut receive) = NativeRendererStartupRequestV1::channel();
                let began = Instant::now();
                let mut drive = Box::pin(
                    guard.drive_owned_attachment_with_renderer_startup(&mut attachment, request),
                );
                let before_protocol = if consume {
                    let notification = tokio::select! {
                        result = &mut drive => panic!("driver ended before notification: {result:?}"),
                        notification = &mut receive => notification.unwrap(),
                    };
                    hold_peer(&pidfd).await;
                    let before_protocol = protocol_polls();
                    drop(notification);
                    before_protocol
                } else {
                    tokio::select! {
                        result = &mut drive => panic!("driver ended before buffered notification: {result:?}"),
                        () = wait_until(|| encrypted_polls() >= 1) => (),
                    }
                    hold_peer(&pidfd).await;
                    let before_protocol = protocol_polls();
                    drop(receive);
                    before_protocol
                };
                assert_eq!(
                    tokio::time::timeout_at(began + EARLY_LIMIT, &mut drive)
                        .await
                        .unwrap(),
                    Err(NativeLogindErrorV1::SourceLost)
                );
                drop(drive);
                assert_eq!(protocol_polls(), before_protocol);
                assert_eq!(renderer_completed(), 0);
                assert!(attachment.is_closed());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
                let _ = guard.shutdown().await;
                controller.shutdown().await;
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn late_or_lifecycle_stale_queued_completion_is_not_consumed() {
    if !opted_in() {
        return;
    }
    for fault in ["late", "source-lock"] {
        reset_counts();
        let local = LocalSet::new();
        local
            .run_until(async {
                let bus = PrivateBus::start().await;
                let (_service, data, uid) = service(&bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                let observer = guard.observer.clone();
                let mut child = child();
                let pidfd = set_client(&data, &mut child);
                let (_pool, mut attachment) = attachment(child);
                let began = Instant::now();
                let (request, mut receive) = NativeRendererStartupRequestV1::channel();
                let mut drive = Box::pin(
                    guard.drive_owned_attachment_with_renderer_startup(&mut attachment, request),
                );
                let notification = tokio::select! {
                    result = &mut drive => panic!("driver ended before notification: {result:?}"),
                    notification = &mut receive => notification.unwrap(),
                };
                hold_peer(&pidfd).await;
                if fault == "late" {
                    tokio::time::sleep_until(began + AFTER_STARTUP).await;
                }
                notification.report_complete().unwrap();
                if fault == "source-lock" {
                    observer.lock();
                }
                assert_eq!(drive.as_mut().await, Err(NativeLogindErrorV1::SourceLost));
                drop(drive);
                assert_eq!(renderer_completed(), 0);
                assert!(attachment.is_closed());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
                let _ = guard.shutdown().await;
                controller.shutdown().await;
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn manually_deferred_or_progressed_attachment_is_rejected() {
    if !opted_in() {
        return;
    }
    for state in ["deferred", "progressed"] {
        reset_counts();
        let local = LocalSet::new();
        local
            .run_until(async {
                let bus = PrivateBus::start().await;
                let (_service, data, uid) = service(&bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                let mut child = child();
                let pidfd = set_client(&data, &mut child);
                let (_pool, mut attachment) = attachment(child);
                if state == "deferred" {
                    attachment.defer_renderer_startup().unwrap();
                } else {
                    attachment.poll_once().unwrap();
                }
                hold_peer(&pidfd).await;
                let (request, receive) = NativeRendererStartupRequestV1::channel();
                assert_eq!(
                    guard
                        .drive_owned_attachment_with_renderer_startup(&mut attachment, request)
                        .await,
                    Err(NativeLogindErrorV1::SourceLost)
                );
                assert!(receive.await.is_err());
                assert_eq!(data.client_lookups.load(Ordering::SeqCst), 0);
                assert_eq!(renderer_completed(), 0);
                assert!(attachment.is_closed());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
                let _ = guard.shutdown().await;
                controller.shutdown().await;
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn completed_startup_does_not_bypass_held_later_membership_fault() {
    if !opted_in() {
        return;
    }
    reset_counts();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (controller, mut guard, started) = start_fixture(&local, bus.connect().await, uid);
            started.await.unwrap().unwrap();
            let observer = guard.observer.clone();
            let mut child = child();
            let pidfd = set_client(&data, &mut child);
            let (_pool, mut attachment) = attachment(child);
            let (request, mut receive) = NativeRendererStartupRequestV1::channel();
            let began = Instant::now();
            let mut drive = Box::pin(
                guard.drive_owned_attachment_with_renderer_startup(&mut attachment, request),
            );
            let notification = tokio::select! {
                result = &mut drive => panic!("driver ended before notification: {result:?}"),
                notification = &mut receive => notification.unwrap(),
            };
            hold_peer(&pidfd).await;
            let baseline = data.client_lookups.load(Ordering::SeqCst);
            data.pause_client_lookup.store(true, Ordering::SeqCst);
            tokio::select! {
                result = &mut drive => panic!("driver ended before later membership: {result:?}"),
                () = wait_until(|| data.client_lookups.load(Ordering::SeqCst) > baseline) => (),
            }
            notification.report_complete().unwrap();
            tokio::select! {
                result = &mut drive => panic!("driver ended before completion during pending membership: {result:?}"),
                () = wait_until(|| renderer_completed() == 1) => (),
            }
            observer.lock();
            assert_eq!(
                tokio::time::timeout_at(began + Duration::from_secs(3), &mut drive)
                    .await
                    .unwrap(),
                Err(NativeLogindErrorV1::SourceLost)
            );
            drop(drive);
            data.pause_client_lookup.store(false, Ordering::SeqCst);
            assert_eq!(renderer_completed(), 1);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            let _ = guard.shutdown().await;
            controller.shutdown().await;
        })
        .await;
}
