//! Execute the actual nonscripted GTK client with owned synthetic launch inputs.
//! No test selector, marker, fixture operation or private bus reaches that binary.
#![forbid(unsafe_code)]
#![allow(clippy::await_holding_lock)]

use super::super::super::super::attached_profiles::{fixture_counts, reset_fixture_counts};
use super::super::super::super::profiles::tests::{Files, PROFILE_TEST, registry};
use super::*;
use std::{
    collections::BTreeSet,
    fs::OpenOptions,
    future::Future,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path},
    pin::Pin,
};
use wobbegong_secure_client_session::{
    ClientProfileExitV1, LinuxClientChildV1, TrustedDesktopWaylandV1,
};
use wobbegong_secure_repository_linux::ProfileSlotIntentV1;

fn runtime() -> (&'static Path, &'static str) {
    assert!(opted_in(), "dedicated private-bus runner required");
    // Normal feature builds must compile without runner-only selectors; an
    // explicitly invoked ignored test refuses their absence at execution.
    let Some(case) = option_env!("WOBBEGONG_TEST_GTK_CLIENT_CASE") else {
        panic!("dedicated client build required");
    };
    assert!(matches!(
        case,
        "startup" | "source-lock" | "legacy-suite" | "missing-bootstrap" | "invalid-entry"
    ));
    let Some(socket) = option_env!("WOBBEGONG_TEST_WAYLAND_SOCKET") else {
        panic!("owned display build required");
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
    let metadata = socket.symlink_metadata().unwrap();
    assert!(metadata.file_type().is_socket());
    assert_eq!(metadata.uid(), directory.uid());
    assert!(
        matches!(runtime.join("client-complete").symlink_metadata(), Err(error)
        if error.kind() == std::io::ErrorKind::NotFound)
    );
    (runtime, case)
}

fn entries(runtime: &Path) -> BTreeSet<std::ffi::OsString> {
    runtime
        .read_dir()
        .unwrap()
        .take(16)
        .map(|entry| entry.unwrap().file_name())
        .collect()
}

fn artifact() -> LinuxClientExecutableV1 {
    let test = std::env::current_exe().unwrap();
    let build = test.parent().unwrap().parent().unwrap();
    let file = File::open(build.join("wobbegong-encrypted-profile-client")).unwrap();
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
            "own-build artifact exceeds unchanged bound"
        );
        digest.update(&buffer[..count]);
    }
    assert!(total >= 64);
    drop(reader);
    // Only this own-build test artifact is authorized here. A digest from a
    // download service or arbitrary configured path is NOT execution authority.
    LinuxClientExecutableV1::stage_authorized_local_build(file, digest.finalize().into()).unwrap()
}

fn desktop(runtime: &Path) -> TrustedDesktopWaylandV1 {
    TrustedDesktopWaylandV1::new(runtime.join("wayland-0").to_str().unwrap()).unwrap()
}

// No bootstrap is sent. The actual client's original GUI clock must retire its
// real GTK main loop with its parent still alive; a parent kill cannot pass.
async fn missing_bootstrap(runtime: &Path) {
    let executable = artifact();
    // Observe before spawning: the child's clock can start before spawn returns.
    let began = Instant::now();
    let mut child =
        LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(executable, &desktop(runtime))
            .unwrap();
    let observed = timeout(Duration::from_secs(8), async {
        loop {
            if let Some(status) = child.poll_exit().unwrap() {
                break status;
            }
            sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    let elapsed = began.elapsed();
    // Always observe cleanup before judging timing or the native exit outcome.
    assert_eq!(child.shutdown(), ClientChildStopV1::DirectChildReaped);
    let status = observed.expect("client did not retire on its original startup clock");
    assert!(elapsed >= Duration::from_secs(5) && elapsed < Duration::from_secs(8));
    assert_eq!(
        status.code(),
        Some(0),
        "local retirement is not startup success"
    );
}

fn invalid_entries(runtime: &Path) {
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
            let began = std::time::Instant::now();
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
    let executable = artifact();
    let desktop = desktop(runtime);
    for fault in ["missing", "relative", "extra", "argument", "cwd", "stdin"] {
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
            executable.executable_fd().as_raw_fd()
        ));
        command
            .env_clear()
            .current_dir("/")
            .stdin(Stdio::from(socket))
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        if fault != "missing" {
            command.env(
                "WAYLAND_DISPLAY",
                if fault == "relative" {
                    "wayland-0"
                } else {
                    desktop.socket_path()
                },
            );
        }
        match fault {
            "extra" => {
                command.env("WOBBEGONG_TEST_GTK_CLIENT_CASE", "startup");
            }
            "argument" => {
                command.arg("--test-api");
            }
            "cwd" => {
                command.current_dir(runtime);
            }
            "stdin" => {
                command.stdin(Stdio::null());
            }
            _ => (),
        }
        let mut child = Owned(command.spawn().unwrap());
        let began = std::time::Instant::now();
        let result = loop {
            if began.elapsed() >= Duration::from_secs(2) {
                break None;
            }
            match child.0.try_wait() {
                Ok(Some(status)) => break Some(status),
                Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                Err(_) => break None,
            }
        };
        let timely = began.elapsed() < Duration::from_secs(2);
        assert!(child.stop(), "entry cleanup unconfirmed; stop campaign");
        assert_eq!(
            result.filter(|_| timely).and_then(|status| status.code()),
            Some(1)
        );
    }
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires dedicated GTK client runner and fresh owned headless compositor"]
async fn dedicated_encrypted_profile_client() {
    let (runtime, case) = runtime();
    let initial_entries = entries(runtime);
    assert!(initial_entries.len() < 16);
    let _serial = PROFILE_TEST.lock().unwrap();
    reset_renderer_completed();
    reset_encrypted_polls();
    reset_fixture_counts();
    if case == "invalid-entry" {
        invalid_entries(runtime);
    } else if case == "missing-bootstrap" {
        missing_bootstrap(runtime).await;
    } else {
        supervised(runtime, case).await;
    }
    // No child-side marker protocol or scripted profile operation exists.
    assert_eq!(fixture_counts(), (0, 0));
    assert!(
        entries(runtime) == initial_entries,
        "client changed fixture directory"
    );
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(runtime.join("client-complete"))
        .unwrap();
}

type Drive<'a> = Pin<
    Box<dyn Future<Output = std::result::Result<ClientProfileExitV1, NativeLogindErrorV1>> + 'a>,
>;

async fn join_native_tasks(
    source_task: &mut tokio::task::JoinHandle<std::result::Result<(), NativeLogindErrorV1>>,
    controller_task: &mut tokio::task::JoinHandle<()>,
) {
    controller_task.abort();
    let mut source_joined = false;
    let mut controller_joined = false;
    let mut outcomes_expected = false;
    let joined = timeout(Duration::from_secs(5), async {
        let source_result = (&mut *source_task).await;
        source_joined = true;
        let controller_result = (&mut *controller_task).await;
        controller_joined = true;
        outcomes_expected = matches!(
            source_result,
            Ok(Ok(()) | Err(NativeLogindErrorV1::SourceLost))
        ) && (controller_result.is_ok()
            || controller_result.is_err_and(|error| error.is_cancelled()));
    })
    .await;
    if joined.is_err() {
        source_task.abort();
        controller_task.abort();
        // Failed cleanup remains failure even if the final owned abort joins.
        // This final observation is bounded too; neither its success nor
        // a detached handle after expiry can turn failed cleanup green.
        let _ = timeout(Duration::from_secs(2), async {
            if !source_joined {
                let _ = (&mut *source_task).await;
            }
            if !controller_joined {
                let _ = (&mut *controller_task).await;
            }
        })
        .await;
        panic!("dedicated client native cleanup exceeded original bound");
    }
    assert!(source_joined && controller_joined);
    assert!(outcomes_expected, "unexpected native worker outcome");
    assert!(source_task.is_finished() && controller_task.is_finished());
}

async fn supervised(runtime: &Path, case: &str) {
    let local = LocalSet::new();
    local
        .run_until(Box::pin(async {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one.db", ProfileSlotIntentV1::OpenExisting)]);
            let bus = PrivateBus::start().await;
            let source_bus = PrivateBus::start().await;
            let (_service, data, uid) = service(&bus).await;
            let (_source_service, source, source_uid) = service(&source_bus).await;
            let (mut controller, mut guard, started) =
                start_fixture(&local, bus.connect().await, uid);
            started.await.unwrap().unwrap();
            let mut child = LinuxClientChildV1::spawn_authorized_trusted_desktop_peer(
                artifact(),
                &desktop(runtime),
            )
            .unwrap();
            let pid = child
                .peer_credentials()
                .unwrap()
                .pid
                .as_raw_nonzero()
                .get()
                .unsigned_abs();
            let pidfd =
                rustix::io::fcntl_dupfd_cloexec(child.process_event_fd().unwrap(), 3).unwrap();
            data.client_pid.store(pid, Ordering::SeqCst);
            source.client_pid.store(pid, Ordering::SeqCst);
            let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start_with_profile_handoff(
                child,
                pool.attach().unwrap(),
                registry.attach().unwrap(),
            );
            let source_connection = (source_bus.connect().await, source_uid);
            let mut drive: Drive<'_> = if case == "legacy-suite" {
                Box::pin(guard.drive_profile_fixture(
                    &local,
                    &mut attachment,
                    Duration::from_secs(10),
                    source_connection.0,
                    source_connection.1,
                ))
            } else {
                Box::pin(guard.drive_profile_peer_startup_fixture(
                    &local,
                    &mut attachment,
                    Duration::from_secs(10),
                    source_connection,
                ))
            };
            if case == "legacy-suite" {
                assert!(
                    timeout(Duration::from_secs(5), &mut drive)
                        .await
                        .expect("suite refusal bound")
                        .is_err()
                );
                assert_eq!(renderer_completed(), 0);
                assert_eq!(encrypted_polls(), 0);
            } else {
                tokio::select! {
                    result = &mut drive => panic!("dedicated GTK startup ended early: {result:?}"),
                    () = wait_until(|| renderer_completed() == 1 && encrypted_polls() >= 5
                        && data.client_lookups.load(Ordering::SeqCst) >= 2) => (),
                }
                assert_eq!(renderer_completed(), 1);
                // Freeze this exact synthetic child only after actual Report/Accepted.
                // Subsequent kill/reap is cancellation evidence, not graceful UI close.
                hold_peer(&pidfd).await;
                if case == "source-lock" {
                    data.locked.store(true, Ordering::SeqCst);
                    assert_eq!(
                        timeout(Duration::from_secs(2), &mut drive)
                            .await
                            .expect("source revocation bound"),
                        Err(NativeLogindErrorV1::SourceLost)
                    );
                }
            }
            drop(drive);
            assert!(attachment.is_closed());
            assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
            let exit = attachment.poll_exit().unwrap().unwrap();
            if case != "legacy-suite" {
                assert_eq!(exit.signal(), Some(9));
            }
            assert!(attachment.poll_once().is_err());
            // Retain both exact task handles until they are joined, not merely
            // source/inhibitor counters. No selected task was started by this client.
            guard.revoke_and_stop();
            let mut source_task = guard.task.take().unwrap();
            let mut controller_task = controller.task.take().unwrap();
            join_native_tasks(&mut source_task, &mut controller_task).await;
            wait_until(|| data.released(0)).await;
            assert_eq!(source.count(), 0, "no automatic profile selection");
            assert_eq!(fixture_counts(), (0, 0));
        }))
        .await;
}

#[tokio::test(flavor = "current_thread")]
async fn native_joins_require_both_owned_tasks_and_expected_source_exit() {
    for result in [Ok(()), Err(NativeLogindErrorV1::SourceLost)] {
        let mut source = tokio::spawn(async move { result });
        let mut controller = tokio::spawn(std::future::pending());
        join_native_tasks(&mut source, &mut controller).await;
        assert!(source.is_finished() && controller.is_finished());
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_joins_refuse_panicked_source_or_controller() {
    use futures_util::FutureExt;
    for source_panics in [true, false] {
        let mut source = tokio::spawn(async move {
            assert!(!source_panics, "synthetic source fault");
            Ok(())
        });
        let mut controller = tokio::spawn(async move {
            assert!(source_panics, "synthetic controller fault");
            std::future::pending::<()>().await;
        });
        tokio::task::yield_now().await;
        let refused = std::panic::AssertUnwindSafe(join_native_tasks(&mut source, &mut controller))
            .catch_unwind()
            .await;
        assert!(refused.is_err());
        assert!(source.is_finished() && controller.is_finished());
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn native_joins_timeout_stays_failed_after_final_abort_completes() {
    use futures_util::FutureExt;
    let mut source = tokio::spawn(std::future::pending());
    let mut controller = tokio::spawn(std::future::pending());
    let began = Instant::now();
    let refused = std::panic::AssertUnwindSafe(join_native_tasks(&mut source, &mut controller))
        .catch_unwind()
        .await;
    assert!(refused.is_err());
    assert!(began.elapsed() >= Duration::from_secs(5));
    assert!(began.elapsed() <= Duration::from_secs(7));
    assert!(source.is_finished() && controller.is_finished());
}
