//! Separately selected actual GTK mapping with the SAME continuously driven
//! attachment. Private synthetic login1 only; never OS/display admission.
#![forbid(unsafe_code)]
use super::*;
use std::{
    fs::OpenOptions,
    os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path},
};

fn marker(runtime: &Path, name: &str) -> bool {
    runtime.join(name).symlink_metadata().is_ok_and(|info| {
        info.is_file()
            && info.len() == 0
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
        .expect("fresh private fixture marker");
}

fn gtk_child() -> wobbegong_secure_client_session::LinuxClientChildV1 {
    // Fixed own-build sibling, not a caller command/path or installed artifact.
    let test = std::env::current_exe().unwrap();
    let build = test.parent().unwrap().parent().unwrap();
    let file = File::open(build.join("wobbegong-gtk-window-peer-fixture")).unwrap();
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
    wobbegong_secure_client_session::LinuxClientChildV1::spawn_authorized_local_peer(artifact)
        .unwrap()
}

fn runtime() -> &'static Path {
    assert!(opted_in(), "dedicated private-bus runner required");
    assert_eq!(
        option_env!("WOBBEGONG_TEST_GTK_CASE"),
        Some("startup-ready")
    );
    let Some(socket) = option_env!("WOBBEGONG_TEST_WAYLAND_SOCKET") else {
        panic!("dedicated fixture build required");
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
        "phase-encrypted",
        "phase-mapped",
        "phase-cycles",
        "phase-retired",
        "retiring",
        "retire-ready",
        "startup-completed",
        "startup-supervised",
        "startup-revoked",
        "startup-reaped",
        "complete",
    ] {
        assert!(matches!(runtime.join(name).symlink_metadata(), Err(error)
            if error.kind() == std::io::ErrorKind::NotFound));
    }
    runtime
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires separately built GTK peer and fresh private Weston; use startup-supervised runner"]
async fn actual_mapped_renderer_startup_remains_lifecycle_supervised() {
    let runtime = runtime();
    reset_encrypted_polls();
    reset_renderer_completed();
    let local = LocalSet::new();
    local.run_until(async {
        let bus = PrivateBus::start().await;
        let (_service, data, uid) = service(&bus).await;
        let (controller, mut guard, started) = start_fixture(&local, bus.connect().await, uid);
        started.await.unwrap().unwrap();
        let observer = guard.observer.clone();
        let mut child = gtk_child();
        let pid = child.peer_credentials().unwrap().pid.as_raw_nonzero().get().unsigned_abs();
        data.client_pid.store(pid, Ordering::SeqCst);
        let mut pool = StoragePoolV1::new().unwrap();
            let mut attachment = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
            let began = Instant::now();
        let (request, notification) = NativeRendererStartupRequestV1::channel();
        let mut drive = Box::pin(guard.drive_owned_attachment_with_renderer_startup(&mut attachment, request));
        let notification = tokio::select! {
            result = &mut drive => panic!("supervisor stopped before renderer setup: {result:?}"),
            notification = notification => notification.unwrap(),
        };
        assert!(encrypted_polls() >= 1);
        assert!(data.client_lookups.load(Ordering::SeqCst) >= 1);
        tokio::select! {
            result = &mut drive => panic!("supervisor stopped before actual mapping: {result:?}"),
            () = wait_until(|| marker(runtime, "phase-mapped")) => (),
        }
        assert_eq!(renderer_completed(), 0);
        notification.report_complete().unwrap();
        tokio::select! {
            result = &mut drive => panic!("renderer completion rejected: {result:?}"),
            () = wait_until(|| renderer_completed() == 1) => (),
        }
        assert!(Instant::now() < began + Duration::from_secs(5));
        mark(runtime, "startup-completed");
        tokio::select! {
            result = &mut drive => panic!("encrypted GTK diagnostics stopped: {result:?}"),
            () = wait_until(|| marker(runtime, "phase-cycles") && marker(runtime, "retiring")) => (),
        }
        // Keep GTK pumping at its existing retirement barrier. Never release it
        // into ordinary close, which could mask whether this driver revoked it.
        let lookups = data.client_lookups.load(Ordering::SeqCst);
            tokio::select! {
                result = &mut drive => panic!("completed startup did not survive original cutoff: {result:?}"),
                () = tokio::time::sleep_until(began + Duration::from_millis(5500)) => (),
            }
            // A timer win alone can precede the driver's next poll. Require
            // successful encrypted progress AFTER the original cutoff, before
            // injecting lock, so deadline failure cannot masquerade as lock.
            reset_encrypted_polls();
            tokio::select! {
                result = &mut drive => panic!("post-cutoff encrypted progress refused: {result:?}"),
                () = wait_until(|| encrypted_polls() >= 1) => (),
            }
        assert_eq!(renderer_completed(), 1);
        assert!(data.client_lookups.load(Ordering::SeqCst) > lookups);
        mark(runtime, "startup-supervised");
        observer.lock(); // Synthetic revocation, NOT real OS lock acceptance.
        let result = timeout(Duration::from_secs(1), &mut drive).await.unwrap();
        assert_eq!(result, Err(NativeLogindErrorV1::SourceLost));
        drop(drive);
        assert!(attachment.is_closed());
        assert!(attachment.poll_once().is_err());
        mark(runtime, "startup-revoked");
        assert_eq!(attachment.shutdown(), ClientChildStopV1::DirectChildReaped);
        assert_eq!(attachment.poll_exit().unwrap().unwrap().signal(), Some(9));
        mark(runtime, "startup-reaped");
        assert!(!marker(runtime, "phase-retired"));
        assert!(!marker(runtime, "retire-ready"));
        let _ = guard.shutdown().await;
        controller.shutdown().await;
        mark(runtime, "complete");
    }).await;
}
