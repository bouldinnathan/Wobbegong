//! Actual encrypted GTK controls, owned private compositor and independent login1 buses.
//! Markers sequence this fixture only; no display, human or native admission.
#![forbid(unsafe_code)]
#![allow(clippy::await_holding_lock)]
use super::super::super::super::attached_profiles::{
    fixture_counts, fixture_detach_counts, fixture_membership_queries, fixture_retirement_waits,
    reset_fixture_counts,
};
use super::super::super::super::profiles::tests::{Files, PROFILE_TEST, registry};
use super::*;
use std::{
    fs::OpenOptions,
    future::Future,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path},
    pin::Pin,
};
use wobbegong_secure_client_session::ClientProfileExitV1;
use wobbegong_secure_repository_linux::ProfileSlotIntentV1;

type ProfileDrive<'a> = Pin<
    Box<dyn Future<Output = std::result::Result<ClientProfileExitV1, NativeLogindErrorV1>> + 'a>,
>;

// The elapsed argument is sampled by the owned test driver, never the child.
// Even a completion already ready when timeout is polled must be strictly
// within the original whole-script allowance. Diagnostics are bounded and
// sticky, but do not establish completion or authorize another operation.
fn record_script_milestones(
    milestones: &mut [Option<u16>; 8],
    elapsed: Duration,
    observed: [bool; 8],
) -> std::result::Result<bool, ()> {
    if elapsed >= Duration::from_secs(5) {
        return Err(());
    }
    let elapsed = u16::try_from(elapsed.as_millis()).map_err(|_| ())?;
    for (recorded, seen) in milestones.iter_mut().zip(observed) {
        if seen && recorded.is_none() {
            *recorded = Some(elapsed);
        }
    }
    Ok(observed[7])
}

#[test]
fn script_milestones_are_fixed_sticky_and_never_sufficient_for_completion() {
    let mut milestones = [None; 8];
    assert_eq!(
        record_script_milestones(&mut milestones, Duration::ZERO, [false; 8]),
        Ok(false)
    );
    assert_eq!(milestones, [None; 8]);
    for index in 0..8 {
        let mut seen = [false; 8];
        seen[index] = true;
        assert_eq!(
            record_script_milestones(
                &mut milestones,
                Duration::from_millis(10 + index as u64),
                seen
            ),
            Ok(index == 7)
        );
    }
    let saved = milestones;
    assert_eq!(
        record_script_milestones(&mut milestones, Duration::from_millis(100), [true; 8]),
        Ok(true)
    );
    assert_eq!(milestones, saved);
    // Old timing records cannot replace a current completion witness.
    assert_eq!(
        record_script_milestones(&mut milestones, Duration::from_millis(200), [false; 8]),
        Ok(false)
    );
    assert_eq!(milestones, saved);
}

#[test]
fn script_milestones_refuse_ready_completion_at_and_after_deadline_atomically() {
    for elapsed in [
        Duration::from_secs(5),
        Duration::from_secs(6),
        Duration::MAX,
    ] {
        for complete in [false, true] {
            let mut milestones = [Some(17); 8];
            milestones[4] = None;
            let saved = milestones;
            let mut seen = [true; 8];
            seen[7] = complete;
            assert_eq!(
                record_script_milestones(&mut milestones, elapsed, seen),
                Err(())
            );
            assert_eq!(milestones, saved);
        }
    }
    let mut milestones = [None; 8];
    assert_eq!(
        record_script_milestones(
            &mut milestones,
            Duration::from_secs(5) - Duration::from_nanos(1),
            [true; 8]
        ),
        Ok(true)
    );
    assert_eq!(milestones, [Some(4999); 8]);
}

fn marker(runtime: &Path, name: &str) -> bool {
    runtime.join(name).symlink_metadata().is_ok_and(|info| {
        info.is_file()
            && info.len() == 0
            && info.nlink() == 1
            && info.mode() & 0o7777 == 0o600
            && info.uid() == rustix::process::getuid().as_raw()
    })
}
fn mark(runtime: &Path, name: &str) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(runtime.join(name))
        .expect("fresh private profile fixture marker");
}
fn runtime() -> (&'static Path, &'static str) {
    assert!(opted_in(), "dedicated private-bus runner required");
    let Some(case) = option_env!("WOBBEGONG_TEST_GTK_PROFILE_CASE") else {
        panic!("dedicated profile fixture build required");
    };
    assert!(matches!(
        case,
        "normal"
            | "display-close"
            | "reentrant-display-close"
            | "sensitive-display-close"
            | "poll-display-mismatch"
            | "poll-reentrant-display-close"
            | "poll-reentrant-storage-loss"
            | "source-lock"
            | "detach"
            | "detach-empty"
            | "detach-expired"
            | "detach-source-lock"
            | "close-button"
            | "close-window"
            | "close-busy"
    ));
    let Some(socket) = option_env!("WOBBEGONG_TEST_WAYLAND_SOCKET") else {
        panic!("dedicated private display fixture build required");
    };
    let socket = Path::new(socket);
    assert!(socket.is_absolute() && socket.as_os_str().len() <= 107);
    assert!(!socket.components().any(|part| part == Component::ParentDir));
    assert_eq!(socket.file_name().unwrap(), "wayland-0");
    let runtime = socket.parent().unwrap();
    let directory = runtime.symlink_metadata().unwrap();
    assert!(directory.is_dir());
    assert_eq!(directory.mode() & 0o7777, 0o700);
    assert_eq!(directory.uid(), rustix::process::getuid().as_raw());
    let info = socket.symlink_metadata().unwrap();
    assert!(info.file_type().is_socket());
    assert_eq!(info.uid(), directory.uid());
    for name in [
        "profile-mapped",
        "profile-start",
        "profile-populated",
        "profile-close",
        "profile-close-requested",
        "profile-close-aborted",
        "profile-complete",
        "profile-observed-1",
        "profile-observed-2",
        "profile-refreshed",
        "profile-detaching",
        "profile-detached",
        "profile-display-closed",
        "profile-mapping-refused",
        "profile-storage-lost",
        "profile-retiring",
        "profile-retire-ready",
        "profile-exit-success",
        "profile-detach-closed",
        "profile-detach-expired",
        "profile-detach-revoked",
        "profile-revoked",
        "profile-reaped",
        "complete",
    ] {
        assert!(matches!(runtime.join(name).symlink_metadata(), Err(error)
            if error.kind() == std::io::ErrorKind::NotFound));
    }
    (runtime, case)
}
fn gtk_child(runtime: &Path) -> wobbegong_secure_client_session::LinuxClientChildV1 {
    let test = std::env::current_exe().unwrap();
    let build = test.parent().unwrap().parent().unwrap();
    let file = File::open(build.join("wobbegong-gtk-profile-peer-fixture")).unwrap();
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
        assert!(total <= 64 * 1024 * 1024);
        digest.update(&buffer[..count]);
    }
    assert!(total >= 64);
    drop(reader);
    let artifact =
        LinuxClientExecutableV1::stage_authorized_local_build(file, digest.finalize().into())
            .unwrap();
    let socket = runtime.join("wayland-0");
    let desktop =
        wobbegong_secure_client_session::TrustedDesktopWaylandV1::new(socket.to_str().unwrap())
            .unwrap();
    if std::env::var("WOBBEGONG_TEST_GTK_PROFILE_CASE").as_deref() == Ok("normal") {
        refuse_invalid_desktop_entries(&artifact, &desktop);
    }
    wobbegong_secure_client_session::LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(
        artifact, &desktop,
    )
    .unwrap()
}

// Raw malformed launch contexts are confined to this own-build native fixture.
// No production caller environment interface or reusable permission is added.
#[expect(
    clippy::too_many_lines,
    reason = "Keep malformed launch, timed observation and mandatory cleanup adjacent"
)]
fn refuse_invalid_desktop_entries(
    artifact: &LinuxClientExecutableV1,
    desktop: &wobbegong_secure_client_session::TrustedDesktopWaylandV1,
) {
    use rustix::{
        fd::AsRawFd,
        net::{AddressFamily, SocketFlags, SocketType, socketpair, sockopt},
    };
    use std::process::{Child, Command, Stdio};
    struct Owned(Child);
    impl Owned {
        fn stop(&mut self) -> bool {
            if self.0.try_wait().ok().flatten().is_some() {
                return true;
            }
            let _ = self.0.kill();
            let began = Instant::now();
            while began.elapsed() < Duration::from_secs(2) {
                match self.0.try_wait() {
                    Ok(Some(_)) => return true,
                    Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                    Err(_) => return false,
                }
            }
            false
        }
    }
    impl Drop for Owned {
        fn drop(&mut self) {
            let _ = self.stop();
        }
    }
    for (index, fault) in [
        "missing",
        "empty",
        "relative",
        "dot",
        "oversized",
        "control",
        "DISPLAY",
        "WAYLAND_SOCKET",
        "XDG_RUNTIME_DIR",
        "GDK_BACKEND",
        "GSK_RENDERER",
    ]
    .into_iter()
    .enumerate()
    {
        let (_parent, socket) = socketpair(
            AddressFamily::UNIX,
            SocketType::SEQPACKET,
            SocketFlags::CLOEXEC | SocketFlags::NONBLOCK,
            None,
        )
        .unwrap();
        sockopt::set_socket_passcred(&socket, true).unwrap();
        let mut command = Command::new(format!(
            "/proc/self/fd/{}",
            artifact.executable_fd().as_raw_fd()
        ));
        command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(socket))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let oversized = format!("/{}", "x".repeat(107));
        let value = match fault {
            "missing" => None,
            "empty" => Some(""),
            "relative" => Some("wayland-0"),
            "dot" => Some("/tmp/../wayland-0"),
            "oversized" => Some(oversized.as_str()),
            "control" => Some("/tmp/wayland-0\n"),
            _ => {
                command.env(fault, "1");
                Some(desktop.socket_path())
            }
        };
        if let Some(value) = value {
            command.env("WAYLAND_DISPLAY", value);
        }
        let mut child = Owned(command.spawn().unwrap());
        let began = Instant::now();
        let observed = loop {
            if began.elapsed() >= Duration::from_secs(2) {
                break None;
            }
            match child.0.try_wait() {
                Ok(Some(status)) => break Some(status),
                Err(_) => break None,
                Ok(None) => std::thread::sleep(Duration::from_millis(1)),
            }
        };
        let timely = began.elapsed() < Duration::from_secs(2);
        // Confirm cleanup before asserting refusal or starting another child.
        assert!(
            child.stop(),
            "desktop entry cleanup unconfirmed; campaign stops"
        );
        assert_eq!(
            observed.filter(|_| timely).and_then(|status| status.code()),
            Some(72),
            "entry case {index}"
        );
    }
}
fn exited(pidfd: &OwnedFd) -> bool {
    use rustix::process::{WaitId, WaitIdOptions, waitid};
    waitid(
        WaitId::PidFd(pidfd.as_fd()),
        WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
    )
    .unwrap()
    .is_some()
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires the dedicated GTK profile runner and fresh owned headless compositor"]
#[allow(clippy::too_many_lines)] // One exact child and its two source owners stay in one scope.
async fn gtk_profile_surface_owned_supervision() {
    let (runtime, case) = runtime();
    let ordinary_close = matches!(case, "close-button" | "close-window");
    let selected_detach = case == "detach" || ordinary_close;
    let orderly = selected_detach || case == "detach-empty";
    let _serial = PROFILE_TEST.lock().unwrap();
    reset_renderer_completed();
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
            source
                .require_prior_inhibitors_released
                .store(true, Ordering::SeqCst);
            let (controller, guard, started) =
                start_fixture(&local, bootstrap_bus.connect().await, bootstrap_uid);
            started.await.unwrap().unwrap();
            let mut bootstrap_owners = Some((controller, guard));
            let mut child = gtk_child(runtime);
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            let pid = child
                .peer_credentials()
                .unwrap()
                .pid
                .as_raw_nonzero()
                .get()
                .unsigned_abs();
            bootstrap.client_pid.store(pid, Ordering::SeqCst);
            source.client_pid.store(pid, Ordering::SeqCst);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            #[cfg(not(feature = "native-linux-renderer-startup-evidence"))]
            let (request, notification) = NativeRendererStartupRequestV1::channel();
            let source_connection = (source_bus.connect().await, source_uid);
            let attachment_for_drive = &mut attachment;
            let mut retained_supervisor = None;
            let mut drive: ProfileDrive<'_> = if case == "source-lock" {
                let (controller, guard) = bootstrap_owners.take().unwrap();
                retained_supervisor = Some(
                    guard.retain_profile_supervisor(controller, attachment_for_drive),
                );
                let supervisor = retained_supervisor.as_mut().unwrap();
                assert_eq!(supervisor.cleanup_state(), NativeProfileCleanupStateV1::Ready);
                #[cfg(feature = "native-linux-renderer-startup-evidence")]
                { Box::pin(supervisor.run_peer_renderer_fixture(
                    &local, Duration::from_secs(10), source_connection,
                )) }
                #[cfg(not(feature = "native-linux-renderer-startup-evidence"))]
                { Box::pin(supervisor.run_fixture(
                    &local,
                    Duration::from_secs(10),
                    source_connection,
                    Some(request),
                )) }
            } else if selected_detach {
                // This case keeps the consuming convenience path. Its successful
                // result must include exact bootstrap and selected workers' joins.
                let (controller, guard) = bootstrap_owners.take().unwrap();
                #[cfg(feature = "native-linux-renderer-startup-evidence")]
                { Box::pin(guard.drive_profile_peer_shutdown_fixture(
                    controller, &local, attachment_for_drive,
                    Duration::from_secs(10), source_connection,
                )) }
                #[cfg(not(feature = "native-linux-renderer-startup-evidence"))]
                { Box::pin(guard.drive_profile_shutdown_fixture(
                    controller,
                    &local,
                    attachment_for_drive,
                    Duration::from_secs(10),
                    source_connection,
                    Some(request),
                )) }
            } else {
                let (_, guard) = bootstrap_owners.as_mut().unwrap();
                #[cfg(feature = "native-linux-renderer-startup-evidence")]
                { Box::pin(guard.drive_profile_peer_startup_fixture(
                    &local, attachment_for_drive, Duration::from_secs(10), source_connection,
                )) }
                #[cfg(not(feature = "native-linux-renderer-startup-evidence"))]
                { Box::pin(guard.drive_profile_startup_fixture(
                    &local,
                    attachment_for_drive,
                    Duration::from_secs(10),
                    source_connection,
                    request,
                )) }
            };
            #[cfg(not(feature = "native-linux-renderer-startup-evidence"))]
            {
            let notification = tokio::select! {
                result = &mut drive => panic!("profile startup ended early: {result:?}"),
                notification = notification => notification.unwrap(),
            };
            tokio::select! {
                result = &mut drive => panic!("profile renderer ended before mapping: {result:?}"),
                () = wait_until(|| marker(runtime, "profile-mapped")) => (),
            }
            assert_eq!(renderer_completed(), 0);
            notification.report_complete().unwrap();
            }
            // In the new suite this observation follows actual Accepted output
            // drainage/core construction. No marker or in-process completion
            // enters that path; markers below only sequence the fixture script.
            tokio::select! {
                result = &mut drive => panic!("profile mapped startup refused: {result:?}"),
                () = wait_until(|| renderer_completed() == 1) => (),
            }
            #[cfg(feature = "native-linux-renderer-startup-evidence")]
            tokio::select! {
                result = &mut drive => panic!("encrypted renderer ended before mapped witness: {result:?}"),
                () = wait_until(|| marker(runtime, "profile-mapped")) => (),
            }
            assert!(bootstrap.client_lookups.load(Ordering::SeqCst) >= 1);
            assert!(!marker(runtime, "profile-observed-1"));
            assert!(!marker(runtime, "profile-observed-2"));
            mark(runtime, "profile-start");
            if orderly {
                // One fixed bound, with no marker/polling race or pause: the
                // child may finish before the fixture observes any marker.
                let result = timeout(Duration::from_secs(5), &mut drive).await;
                assert!(result.is_ok(),
                    "bounded profile detach: selections={} detaches={} queries={} retirement_waits={} child_live={}",
                    fixture_counts().0, fixture_detach_counts().1,
                    fixture_membership_queries(), fixture_retirement_waits(), !exited(&pidfd));
                assert!(result.unwrap().is_ok(),
                    "completed GTK detach lacked checked exit");
                assert!(marker(runtime, "profile-detaching"));
                assert!(marker(runtime, "profile-detached"));
                assert_eq!(source.count(), usize::from(selected_detach));
                assert_eq!(marker(runtime, "profile-close-requested"), ordinary_close);
                assert!(!marker(runtime, "profile-close-aborted"));
                if selected_detach {
                    assert!(source.released(0), "detach retained selected source");
                    assert_eq!(bootstrap.count(), 1);
                    assert!(bootstrap.released(0), "composed success retained bootstrap inhibitor");
                }
                assert!(!marker(runtime, "profile-retiring"));
            } else if case == "close-busy" {
                tokio::select! {
                    result = &mut drive => panic!("busy close ended before request: {result:?}"),
                    () = wait_until(|| marker(runtime, "profile-close-requested")) => (),
                }
                // Pause this test driver only to observe the actual GUI's local
                // busy-close result before core-requested SIGKILL can mask it.
                // The child does not pump GTK while waiting for this marker, so
                // its queued refresh cannot become an idle/successful request.
                mark(runtime, "profile-close");
                timeout(Duration::from_secs(2), wait_until(|| marker(runtime, "profile-close-aborted")))
                    .await.unwrap();
                assert_eq!(source.count(), 0);
                for name in ["profile-detaching", "profile-detached", "profile-retire-ready", "profile-exit-success"] {
                    assert!(!marker(runtime, name));
                }
                assert_eq!(timeout(Duration::from_secs(2), &mut drive).await.unwrap(),
                    Err(NativeLogindErrorV1::SourceLost));
            } else if matches!(case, "detach-expired" | "detach-source-lock") {
                // The fixture has completed the real Detach/view/receipt and
                // closed GTK, then remains alive without accepting input.
                tokio::select! {
                    result = &mut drive => panic!("fault detach ended before closed witness: {result:?}"),
                    () = wait_until(|| marker(runtime, "profile-detach-closed")) => (),
                }
                let closed_at = tokio::time::Instant::now();
                assert!(!exited(&pidfd), "fault child exited before parent observation");
                assert_eq!(source.count(), 0, "fault case unexpectedly selected a profile");
                if case == "detach-source-lock" {
                    bootstrap.locked.store(true, Ordering::SeqCst);
                    assert_eq!(timeout(Duration::from_secs(2), &mut drive).await.unwrap(),
                        Err(NativeLogindErrorV1::SourceLost));
                    mark(runtime, "profile-detach-revoked");
                } else {
                    let live_until = closed_at + Duration::from_millis(250);
                    tokio::select! {
                        result = &mut drive => panic!("expiry detached child ended too early: {result:?}"),
                        () = tokio::time::sleep_until(live_until) => (),
                    }
                    assert!(!exited(&pidfd), "expiry child exited during liveness window");
                    let expiry_at = closed_at + Duration::from_secs(6);
                    assert_eq!(tokio::time::timeout_at(expiry_at, &mut drive).await.unwrap(),
                        Err(NativeLogindErrorV1::SourceLost));
                    mark(runtime, "profile-detach-expired");
                }
                assert!(!marker(runtime, "profile-retire-ready"));
                assert!(!marker(runtime, "profile-exit-success"));
            } else if matches!(case, "normal" | "source-lock") {
                // Fixed test-only milestones; elapsed durations are diagnostics,
                // never completion witnesses or permission to extend a deadline.
                // Slots: source 1, selection 1, observation 1, relist,
                // source 2, selection 2, observation 2, script complete.
                let script_started = tokio::time::Instant::now();
                let mut milestones = [None; 8];
                tokio::select! {
                    result = &mut drive => panic!("profile widget script ended early: {result:?} milestones_ms={milestones:?}"),
                    result = timeout(Duration::from_secs(5), async {
                        loop {
                            let sources = source.count();
                            let selections = fixture_counts().0;
                            let complete = marker(runtime, "profile-complete");
                            let observed = [
                                sources >= 1,
                                selections >= 1,
                                marker(runtime, "profile-observed-1"),
                                marker(runtime, "profile-refreshed"),
                                sources >= 2,
                                selections >= 2,
                                marker(runtime, "profile-observed-2"),
                                complete,
                            ];
                            if record_script_milestones(&mut milestones, script_started.elapsed(), observed)? {
                                return Ok::<(), ()>(());
                            }
                            tokio::time::sleep(Duration::from_millis(10)).await;
                        }
                    }) => assert!(matches!(result, Ok(Ok(()))) && script_started.elapsed() < Duration::from_secs(5),
                        "bounded profile script: sources={} prior_released={} next_released={} child_live={} selections={} detaches={} queries={} retirement_waits={} milestones_ms={milestones:?}",
                        source.count(), source.released(0), source.released(1), !exited(&pidfd),
                        fixture_counts().0, fixture_detach_counts().1,
                        fixture_membership_queries(), fixture_retirement_waits()),
                }
                assert_eq!(source.count(), 2, "two actual profile sources required");
                assert!(source.released(0), "old selected source remained held");
                assert!(!source.released(1));
            } else {
                tokio::select! {
                    result = &mut drive => panic!("profile list ended before populated controls: {result:?}"),
                    () = wait_until(|| marker(runtime, "profile-populated")) => (),
                }
                mark(runtime, "profile-close");
                // Deliberate test-only retirement pause. No protocol polls or effects
                // occur after this boundary. Keep the exact owner until child exit so
                // a close-before-exit SIGKILL cannot mask GTK's own display-loss check.
                let mapping_poll = matches!(case,
                    "poll-display-mismatch" | "poll-reentrant-display-close" | "poll-reentrant-storage-loss");
                let witness = if mapping_poll {
                    "profile-mapping-refused"
                } else {
                    "profile-display-closed"
                };
                timeout(
                    Duration::from_secs(2),
                    wait_until(|| marker(runtime, witness)),
                )
                .await
                .unwrap();
                assert_eq!(marker(runtime, "profile-mapping-refused"), mapping_poll);
                assert_eq!(marker(runtime, "profile-storage-lost"),
                    case == "poll-reentrant-storage-loss");
                assert_eq!(marker(runtime, "profile-display-closed"),
                    matches!(case, "display-close" | "reentrant-display-close" | "sensitive-display-close" | "poll-reentrant-display-close"));
                assert_eq!(source.count(), 0);
                assert!(!marker(runtime, "profile-complete"));
            }
            // The child emits these only after the real selected/observation-ACK
            // label and fixed sensitivity checks. They do not authorize a source
            // or stand in for the native driver's existing cleanup/exit evidence.
            let two_observations = matches!(case, "normal" | "source-lock");
            assert_eq!(marker(runtime, "profile-observed-1"),
                two_observations || selected_detach);
            assert_eq!(marker(runtime, "profile-observed-2"), two_observations);
            if case == "source-lock" {
                // Stop only this exact live peer; normal return cannot masquerade
                // as selected-source revocation. This is not real OS lock.
                hold_peer(&pidfd).await;
                // Make the actual selected-source failure deterministic: hold
                // one refresh, then change the fixture's lock observation before
                // that exact query resumes. Do not substitute a join result.
                let baseline = source.client_lookups.load(Ordering::SeqCst);
                source.pause_client_lookup.store(true, Ordering::SeqCst);
                tokio::select! {
                    result = &mut drive => panic!("profile ended before held lock refresh: {result:?}"),
                    () = wait_until(|| source.client_lookups.load(Ordering::SeqCst) > baseline) => (),
                }
                assert_eq!(source.client_lookups.load(Ordering::SeqCst), baseline + 1);
                source.locked.store(true, Ordering::SeqCst);
                source.pause_client_lookup.store(false, Ordering::SeqCst);
                assert_eq!(timeout(Duration::from_secs(2), &mut drive).await.unwrap(),
                    Err(NativeLogindErrorV1::CleanupUnconfirmed));
                mark(runtime, "profile-revoked");
                assert!(!marker(runtime, "profile-retire-ready"));
                assert!(!marker(runtime, "profile-retiring"));
            } else if !orderly && !matches!(case, "detach-expired" | "detach-source-lock" | "close-busy") {
                mark(runtime, "profile-retiring");
                timeout(Duration::from_secs(2), wait_until(|| exited(&pidfd)))
                    .await.unwrap();
                assert!(marker(runtime, "profile-retire-ready"));
            }
            // Cancellation retains the closed core/child for checked cleanup. This is
            // not Quiesced, a production shutdown protocol or a permit.
            // The normal detach cases drive through real GUI Detach and child
            // exit; fault cases intentionally end in checked SIGKILL cleanup.
            drop(drive);
            if let Some(supervisor) = &mut retained_supervisor {
                assert_eq!(case, "source-lock");
                // A completed run error already drove checked owned-worker cleanup;
                // later observation cannot turn that rejected run into success.
                assert_eq!(supervisor.cleanup_state(), NativeProfileCleanupStateV1::CleanupFailed);
                assert_eq!(
                    supervisor.wait_cleanup(Duration::from_secs(5)).await.unwrap(),
                    NativeProfileCleanupStateV1::CleanupFailed,
                );
                assert_eq!(supervisor.cleanup_state(), NativeProfileCleanupStateV1::CleanupFailed);
                assert_eq!(bootstrap.count(), 1);
                assert!(bootstrap.released(0), "retained cleanup kept bootstrap inhibitor");
                assert!(source.released(1), "retained cleanup kept selected inhibitor");
                // Cleanup observes the selected pair too, without hiding its
                // real failed result or issuing a GUI retirement receipt.
            }
            drop(retained_supervisor);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            let exit = attachment.poll_exit().unwrap().unwrap();
            if matches!(case, "source-lock" | "detach-expired" | "detach-source-lock" | "close-busy") {
                assert_eq!(exit.signal(), Some(9));
                mark(runtime, "profile-reaped");
            } else {
                assert!(exit.success());
                if orderly {
                    assert!(marker(runtime, "profile-retire-ready"));
                    mark(runtime, "profile-exit-success");
                }
            }
            if matches!(case, "normal" | "source-lock") {
                wait_until(|| source.released(1)).await;
            }
            if let Some((controller, guard)) = bootstrap_owners.take() {
                assert!(!selected_detach && case != "source-lock",
                    "owning driver left duplicate cleanup owners");
                let _ = guard.shutdown().await;
                controller.shutdown().await;
            } else {
                assert!(selected_detach || case == "source-lock",
                    "borrowed driver lost its cleanup owners");
                assert!(bootstrap.released(0));
            }
            wait_until(|| bootstrap.released(0)).await;
            drop(source_service);
            drop(bootstrap_service);
            mark(runtime, "complete");
        }))
        .await;
}
