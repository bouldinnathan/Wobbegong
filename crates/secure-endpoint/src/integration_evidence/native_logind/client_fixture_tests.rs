//! Private bus + own-build live child, never a graphical desktop acceptance.
use super::*;
use sha2::{Digest, Sha256};
use wobbegong_secure_client_session::{
    ClientChildStopV1, LinuxClientChildV1, LinuxClientExecutableV1,
};

fn child() -> LinuxClientChildV1 {
    // Cargo's own feature-required helper next to this build's deps directory.
    // No renderer path, environment override, system utility or source fallback.
    let test = std::env::current_exe().unwrap();
    let build = test.parent().unwrap().parent().unwrap();
    let file = std::fs::File::open(build.join("wobbegong-client-session-peer-fixture")).unwrap();
    let mut reader = file.try_clone().unwrap();
    let mut digest = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = [0; 16_384];
    loop {
        let count = reader.read(&mut buffer).unwrap();
        if count == 0 {
            break;
        }
        total += count as u64;
        assert!(total <= 64 * 1024 * 1024);
        digest.update(&buffer[..count]);
    }
    assert!(total >= 64);
    drop(reader);
    let artifact =
        LinuxClientExecutableV1::stage_authorized_local_build(file, digest.finalize().into())
            .unwrap();
    LinuxClientChildV1::spawn_authorized_local_peer(artifact).unwrap()
}

#[tokio::test(flavor = "current_thread")]
async fn continuous_supervision_rechecks_membership_and_revokes_without_another_caller_check() {
    if !opted_in() {
        return;
    }
    for fault in [
        "child-exit",
        "session",
        "lock",
        "owner-drop",
        "cancel",
        "inflight-child-exit",
    ] {
        let local = LocalSet::new();
        local.run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (controller, mut guard, started) = start_fixture(&local, bus.connect().await, uid);
            started.await.unwrap().unwrap();
            let observation = controller.observations.clone();
            let mut controller = Some(controller);
            let mut child = child();
            data.client_pid.store(child.peer_credentials().unwrap().pid.as_raw_nonzero().get().unsigned_abs(), Ordering::SeqCst);
            let pidfd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            // Before polling the supervisor at all: every membership query,
            // including its pre-lookup RPCs, must start after this instant.
            let before_supervision = tokio::time::Instant::now();
            let mut supervision = Box::pin(guard.supervise_owned_client(&mut child));
            // Drive the actual public future until at least two complete lookup
            // pairs have entered the private service. No synthetic ready permit.
            tokio::select! {
                result = &mut supervision => panic!("supervision stopped before baseline: {result:?}"),
                () = wait_until(|| data.client_lookups.load(Ordering::SeqCst) >= 4) => (),
            }
            assert_eq!(controller.as_ref().unwrap().state(), FirstDeviceUnlockStateV1::Locked);
            let mut interrupted_by = None;
            if fault == "inflight-child-exit" {
                // Hold lookup five, after two lookup pairs. The overall bound
                // starts before ANY client query, not at service-side entry:
                // an ordinary three-second query timeout cannot explain it.
                assert_eq!(data.client_lookups.load(Ordering::SeqCst), 4);
                data.pause_client_lookup.store(true, Ordering::SeqCst);
                tokio::select! {
                    result = &mut supervision => panic!("supervision stopped before in-flight fault: {result:?}"),
                    () = wait_until(|| data.client_lookups.load(Ordering::SeqCst) >= 5) => (),
                }
                assert_eq!(data.client_lookups.load(Ordering::SeqCst), 5);
                assert!(tokio::time::Instant::now() < before_supervision + Duration::from_secs(1));
                assert!(Duration::from_secs(2) < CALL_LIMIT);
                interrupted_by = Some(before_supervision + Duration::from_secs(2));
            }
            match fault {
                "child-exit" | "inflight-child-exit" => rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL).unwrap(),
                "session" => data.moved_client.store(true, Ordering::SeqCst),
                "lock" => data.locked.store(true, Ordering::SeqCst),
                "owner-drop" => drop(controller.take()),
                "cancel" => (),
                _ => unreachable!(),
            }
            if fault != "cancel" {
                let deadline = interrupted_by.unwrap_or_else(|| tokio::time::Instant::now() + Duration::from_secs(2));
                assert_eq!(tokio::time::timeout_at(deadline, &mut supervision).await.unwrap(), Err(NativeLogindErrorV1::SourceLost), "{fault}");
                assert!(tokio::time::Instant::now() < deadline, "{fault}");
            }
            drop(supervision);
            data.pause_client_lookup.store(false, Ordering::SeqCst);
            assert_eq!(observation.borrow().value, Observed::SourceLost);
            assert!(child.bootstrap_fd().is_err());
            assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
            let _ = guard.shutdown().await;
            if let Some(controller) = controller { controller.shutdown().await; }
        }).await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_checks_owned_live_child_then_refuses_membership_replacement() {
    if !opted_in() {
        return;
    }
    let local = LocalSet::new();
    local
        .run_until(async {
            let bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (controller, mut guard, started) = start_fixture(&local, bus.connect().await, uid);
            started.await.unwrap().unwrap();
            let mut child = child();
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
            guard.check_owned_client(&mut child).await.unwrap();
            assert!(child.poll_exit().unwrap().is_none());
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
            data.moved_client.store(true, Ordering::SeqCst);
            assert!(guard.check_owned_client(&mut child).await.is_err());
            assert!(child.bootstrap_fd().is_err());
            assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
            wait_until(|| controller.observations.borrow().value == Observed::SourceLost).await;
            let _ = guard.shutdown().await;
            controller.shutdown().await;
        })
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn private_bus_owned_child_death_and_check_cancellation_keep_cleanup_owned() {
    if !opted_in() {
        return;
    }
    for fault in ["stopping", "death", "cancel"] {
        let local = LocalSet::new();
        local
            .run_until(async {
                let bus = PrivateBus::start().await;
                let (_service, data, uid) = service(&bus).await;
                let (controller, mut guard, started) =
                    start_fixture(&local, bus.connect().await, uid);
                started.await.unwrap().unwrap();
                let mut child = child();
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
                if fault == "cancel" {
                    let mut check = Box::pin(guard.check_owned_client(&mut child));
                    std::future::poll_fn(|cx| {
                        assert!(check.as_mut().poll(cx).is_pending());
                        std::task::Poll::Ready(())
                    })
                    .await;
                    drop(check);
                } else if fault == "stopping" {
                    child.request_stop().unwrap();
                    assert!(guard.check_owned_client(&mut child).await.is_err());
                } else {
                    // Kill only this owned fixture through its pinned descriptor;
                    // do not set the owner's stopping state or reap it first.
                    let fd = rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3)
                        .unwrap();
                    rustix::process::pidfd_send_signal(&fd, rustix::process::Signal::KILL).unwrap();
                    wait_until(|| {
                        let mut poll = [rustix::event::PollFd::new(
                            &fd,
                            rustix::event::PollFlags::IN,
                        )];
                        rustix::event::poll(
                            &mut poll,
                            Some(&rustix::time::Timespec {
                                tv_sec: 0,
                                tv_nsec: 0,
                            }),
                        )
                        .unwrap()
                            == 1
                            && poll[0].revents().contains(rustix::event::PollFlags::IN)
                    })
                    .await;
                    assert!(guard.check_owned_client(&mut child).await.is_err());
                }
                assert!(child.bootstrap_fd().is_err());
                assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(controller.observations.borrow().value, Observed::SourceLost);
                let _ = guard.shutdown().await;
                controller.shutdown().await;
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn startup_status_lag_allows_enqueue_but_requires_acknowledged_reply() {
    if !opted_in() {
        return;
    }
    // Synthetic status/reply channels exercise ordering only, not login1 or a
    // native permit. Keep the real child owner and controller lifetime fences.
    for acknowledge in [false, true] {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, observer) =
                    NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(10)).unwrap();
                let stale = *controller.status.borrow();
                observer.observe(Observed::Active);
                let revision = observer.sender.borrow().revision;
                assert_ne!(stale.revision, revision);
                let (status_sender, status) = watch::channel(stale);
                let (stop, stopped) = oneshot::channel();
                let task = local.spawn_local(async {
                    let _ = stopped.await;
                    Ok(())
                });
                let (client, mut queries) = mpsc::channel(1);
                let mut guard = NativeLogindGuardV1 {
                    observer: observer.clone(),
                    stop: Some(stop),
                    task: Some(task),
                    client,
                    status,
                    owner: controller.requests.downgrade(),
                };
                let mut child = child();
                let mut check = Box::pin(guard.check_owned_client(&mut child));
                std::future::poll_fn(|cx| {
                    assert!(check.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                let query = queries
                    .try_recv()
                    .expect("startup lag must not reject enqueue");
                assert_eq!(query.revision, revision);
                assert_eq!(status_sender.borrow().revision, stale.revision);
                if acknowledge {
                    status_sender.send_modify(|status| status.revision = revision);
                }
                query.answer_fixture_revision(revision);
                assert_eq!(
                    check.await,
                    if acknowledge {
                        Ok(())
                    } else {
                        Err(NativeLogindErrorV1::SourceLost)
                    }
                );
                assert_eq!(child.bootstrap_fd().is_ok(), acknowledge);
                assert_eq!(
                    observer.sender.borrow().value,
                    if acknowledge {
                        Observed::Active
                    } else {
                        Observed::SourceLost
                    }
                );
                assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
                guard.shutdown().await.unwrap();
                controller.shutdown().await;
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread")]
async fn buffered_membership_success_refuses_owner_loss_expiry_and_revocation() {
    if !opted_in() {
        return;
    }
    // Synthetic reply transport, not a login1 source or native authorization.
    // Real owned children exercise cancellation/cleanup; only the reply lifetime
    // is tested here. The private-bus test above establishes the actual query.
    for fault in [
        "owner-drop",
        "owner-task",
        "status-close",
        "revision",
        "epoch",
        "idle",
        "deadline",
    ] {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, observer) =
                    NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(10)).unwrap();
                observer.observe(Observed::Active);
                wait_until(|| {
                    controller.status.borrow().revision == observer.sender.borrow().revision
                })
                .await;
                let (stop, stopped) = oneshot::channel();
                let task = local.spawn_local(async {
                    let _ = stopped.await;
                    Ok(())
                });
                let (client, mut queries) = mpsc::channel(1);
                let (status_sender, test_status) = watch::channel(*controller.status.borrow());
                let synthetic_status = matches!(fault, "status-close" | "epoch" | "idle");
                let mut guard = NativeLogindGuardV1 {
                    observer: observer.clone(),
                    stop: Some(stop),
                    task: Some(task),
                    client,
                    status: if synthetic_status {
                        test_status
                    } else {
                        controller.status.clone()
                    },
                    owner: controller.requests.downgrade(),
                };
                let owner_status = controller.status.clone();
                let mut controller = Some(controller);
                let mut child = child();
                let mut check = Box::pin(guard.check_owned_client(&mut child));
                std::future::poll_fn(|cx| {
                    assert!(check.as_mut().poll(cx).is_pending());
                    std::task::Poll::Ready(())
                })
                .await;
                let query = queries.try_recv().unwrap();
                let revision = query.revision;
                let deadline = query.deadline;
                query.answer_fixture_revision(revision);
                match fault {
                    "owner-drop" => {
                        drop(controller.take());
                        // No scheduler turn: abort has not yet closed the watch.
                        // The weak owner fence must still reject this ready answer.
                        assert!(owner_status.has_changed().is_ok());
                    }
                    "owner-task" => {
                        let task = controller.as_mut().unwrap().task.take().unwrap();
                        task.abort();
                        assert!(task.await.unwrap_err().is_cancelled());
                    }
                    "status-close" => drop(status_sender),
                    "revision" => observer.lock(),
                    "epoch" => status_sender.send_modify(|status| status.epoch += 1),
                    "idle" => status_sender
                        .send_modify(|status| status.idle_deadline = Some(Instant::now())),
                    "deadline" => {
                        tokio::time::pause();
                        tokio::time::advance(deadline - Instant::now()).await;
                        assert_eq!(Instant::now(), deadline);
                    }
                    _ => unreachable!(),
                }
                let result = check.await;
                if fault == "deadline" {
                    tokio::time::resume();
                }
                assert_eq!(result, Err(NativeLogindErrorV1::SourceLost), "{fault}");
                assert!(child.bootstrap_fd().is_err());
                assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
                assert_eq!(observer.sender.borrow().value, Observed::SourceLost);
                guard.shutdown().await.unwrap();
                if let Some(controller) = controller {
                    controller.shutdown().await;
                }
            })
            .await;
    }
}
