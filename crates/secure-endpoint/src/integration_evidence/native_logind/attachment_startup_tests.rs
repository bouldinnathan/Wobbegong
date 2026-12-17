//! Initial membership/attachment timing against the private login1 fixture.

use super::*;

const STARTUP_AGE: Duration = Duration::from_secs(3);
const ATTACHMENT_LIMIT: Duration = Duration::from_secs(5);
const ATTACHMENT_UPPER: Duration = Duration::from_millis(5_750);
const EARLY_FAULT_LIMIT: Duration = Duration::from_secs(2);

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

fn attachment(
    child: wobbegong_secure_client_session::LinuxClientChildV1,
) -> (StoragePoolV1, LinuxClientAttachmentV1) {
    let mut pool = StoragePoolV1::new().unwrap();
    let attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    (pool, attachment)
}

#[tokio::test(flavor = "current_thread")]
async fn held_initial_membership_preserves_original_attachment_deadline() {
    if !opted_in() {
        return;
    }
    for deferred in [false, true] {
        reset_encrypted_polls();
        reset_protocol_polls();
        let local = LocalSet::new();
        local
            .run_until(async {
                let bus = PrivateBus::start().await;
                let (_service, data, uid) = service(&bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                let mut child = child();
                set_client(&data, &mut child);
                let pidfd =
                    rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
                hold_peer(&pidfd).await;

                let began = Instant::now();
                let (_pool, mut attachment) = attachment(child);
                if deferred {
                    attachment.defer_renderer_startup().unwrap();
                }
                // Age before constructing the driver. A new membership allowance
                // must not replace this already-running attachment clock.
                sleep(STARTUP_AGE).await;
                data.pause_client_lookup.store(true, Ordering::SeqCst);
                let mut drive = Box::pin(guard.drive_owned_attachment(&mut attachment));
                tokio::select! {
                    result = &mut drive => panic!("initial membership ended before entering fixture: {result:?}"),
                    () = wait_until(|| data.client_lookups.load(Ordering::SeqCst) == 1) => (),
                }
                let result = tokio::time::timeout_at(began + ATTACHMENT_UPPER, &mut drive)
                    .await
                    .expect("original attachment deadline was not bounded");
                assert_eq!(result, Err(NativeLogindErrorV1::SourceLost));
                assert!(Instant::now() >= began + ATTACHMENT_LIMIT);
                assert!(Instant::now() < began + ATTACHMENT_UPPER);
                assert!(data.pause_client_lookup.load(Ordering::SeqCst));
                assert_eq!(data.client_lookups.load(Ordering::SeqCst), 1);
                assert_eq!(protocol_polls(), 0);
                assert_eq!(encrypted_polls(), 0);
                drop(drive);
                data.pause_client_lookup.store(false, Ordering::SeqCst);
                assert!(attachment.is_closed());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
                assert_eq!(guard.observer.sender.borrow().value, Observed::SourceLost);
                let _ = guard.shutdown().await;
                controller.shutdown().await;
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn initial_membership_faults_cancel_before_rpc_timeout_without_protocol_poll() {
    if !opted_in() {
        return;
    }
    for fault in ["owner-drop", "source-lock", "cancel", "child-death"] {
        reset_encrypted_polls();
        reset_protocol_polls();
        let local = LocalSet::new();
        local
            .run_until(async {
                let bus = PrivateBus::start().await;
                let (_service, data, uid) = service(&bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                let mut controller = Some(controller);
                let observer = guard.observer.clone();
                let mut child = child();
                set_client(&data, &mut child);
                let pidfd =
                    rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
                let (_pool, mut attachment) = attachment(child);
                data.pause_client_lookup.store(true, Ordering::SeqCst);
                let began = Instant::now();
                let mut drive = Box::pin(guard.drive_owned_attachment(&mut attachment));
                tokio::select! {
                    result = &mut drive => panic!("initial membership ended before injected fault: {result:?}"),
                    () = wait_until(|| data.client_lookups.load(Ordering::SeqCst) == 1) => (),
                }
                match fault {
                    "owner-drop" => drop(controller.take()),
                    // Explicit private test observer; not an OS lock or a caller
                    // authority seam.
                    "source-lock" => observer.lock(),
                    "cancel" => (),
                    "child-death" => {
                        rustix::process::pidfd_send_signal(
                            &pidfd,
                            rustix::process::Signal::KILL,
                        )
                        .unwrap();
                    }
                    _ => unreachable!(),
                }
                if fault != "cancel" {
                    assert_eq!(
                        tokio::time::timeout_at(began + EARLY_FAULT_LIMIT, &mut drive)
                            .await
                            .expect("initial-membership fault exceeded early bound"),
                        Err(NativeLogindErrorV1::SourceLost)
                    );
                }
                drop(drive);
                assert!(Instant::now() < began + EARLY_FAULT_LIMIT);
                assert_eq!(data.client_lookups.load(Ordering::SeqCst), 1);
                assert_eq!(protocol_polls(), 0);
                assert_eq!(encrypted_polls(), 0);
                data.pause_client_lookup.store(false, Ordering::SeqCst);
                assert!(attachment.is_closed());
                assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
                assert_eq!(guard.observer.sender.borrow().value, Observed::SourceLost);
                let _ = guard.shutdown().await;
                if let Some(controller) = controller {
                    controller.shutdown().await;
                }
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn released_initial_membership_allows_protocol_then_later_source_loss_revokes() {
    if !opted_in() {
        return;
    }
    reset_encrypted_polls();
    reset_protocol_polls();
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (controller, mut guard, started) = start_fixture(&local, bus.connect().await, uid);
            started.await.unwrap().unwrap();
            let observer = guard.observer.clone();
            let mut child = child();
            set_client(&data, &mut child);
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            let (_pool, mut attachment) = attachment(child);
            data.pause_client_lookup.store(true, Ordering::SeqCst);
            let began = Instant::now();
            let mut drive = Box::pin(guard.drive_owned_attachment(&mut attachment));
            tokio::select! {
                result = &mut drive => panic!("initial membership ended before held lookup: {result:?}"),
                () = wait_until(|| data.client_lookups.load(Ordering::SeqCst) == 1) => (),
            }
            assert_eq!(protocol_polls(), 0);
            assert_eq!(encrypted_polls(), 0);
            data.pause_client_lookup.store(false, Ordering::SeqCst);
            tokio::select! {
                result = &mut drive => panic!("driver ended before encrypted progress: {result:?}"),
                () = wait_until(|| encrypted_polls() >= 1) => (),
            }
            assert!(protocol_polls() > 0);
            assert!(Instant::now() < began + Duration::from_secs(2));
            hold_peer(&pidfd).await;
            observer.lock();
            assert_eq!(
                tokio::time::timeout_at(began + Duration::from_secs(3), &mut drive)
                    .await
                    .expect("later source loss was not bounded"),
                Err(NativeLogindErrorV1::SourceLost)
            );
            drop(drive);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
            assert_eq!(guard.observer.sender.borrow().value, Observed::SourceLost);
            let _ = guard.shutdown().await;
            controller.shutdown().await;
        })
        .await;
}
