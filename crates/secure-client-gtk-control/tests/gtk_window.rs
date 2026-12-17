//! Real GTK widget/Wayland composition, never production display admission.
#![cfg(all(target_os = "linux", feature = "linux-gtk-window-tests"))]
#![forbid(unsafe_code)]
use session::{
    ClientAttachmentProgressV1, ClientChildStopV1, LinuxClientAttachmentV1, LinuxClientChildV1,
    LinuxClientExecutableV1, StoragePoolV1,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::Read,
    os::unix::fs::MetadataExt,
    path::Path,
    thread,
    time::{Duration, Instant},
};

#[path = "support/parent-loss.rs"]
mod parent_loss;
#[path = "support/startup.rs"]
mod startup;

fn marker(path: &Path) -> bool {
    let (Ok(info), Some(parent)) = (path.symlink_metadata(), path.parent()) else {
        return false;
    };
    info.is_file()
        && info.len() == 0
        && info.mode() & 0o7777 == 0o600
        && parent
            .metadata()
            .is_ok_and(|directory| info.uid() == directory.uid())
}

fn artifact() -> LinuxClientExecutableV1 {
    let source = File::open(env!("CARGO_BIN_EXE_wobbegong-gtk-window-peer-fixture")).unwrap();
    let mut read = source.try_clone().unwrap();
    let mut hash = Sha256::new();
    let mut buffer = [0; 16_384];
    let mut length = 0;
    loop {
        let count = read.read(&mut buffer).unwrap();
        if count == 0 {
            break;
        }
        length += count;
        assert!(
            length <= 64 * 1024 * 1024,
            "fixture exceeds executable limit"
        );
        hash.update(&buffer[..count]);
    }
    LinuxClientExecutableV1::stage_authorized_local_build(source, hash.finalize().into()).unwrap()
}

fn fixture_case() -> &'static str {
    let case = option_env!("WOBBEGONG_TEST_GTK_CASE").unwrap_or("normal");
    assert!(matches!(
        case,
        "normal"
            | "display-close"
            | "pending-display-close"
            | "reentrant-display-close"
            | "close-notify-display-loss"
            | "drop-notify-display-loss"
            | "toplevel-notify-display-loss"
            | "compositor-exit"
            | "parent-exit"
            | "startup-ready"
            | "startup-timeout"
            | "startup-cancel"
            | "owned-mapping"
    ));
    case
}

fn require_pristine(runtime: &Path) {
    for name in ["retiring", "retire-ready", "complete"] {
        assert!(
            !runtime.join(name).try_exists().unwrap(),
            "fresh fixture required"
        );
    }
}

fn require_normal_exit(status: std::process::ExitStatus, runtime: &Path) {
    if !status.success() {
        use std::os::unix::process::ExitStatusExt;
        let name = match status.signal() {
            Some(11) => "phase-peer-segfault",
            Some(6) => "phase-peer-aborted",
            Some(9) => "phase-peer-killed",
            Some(_) => "phase-peer-signaled",
            None => "phase-peer-failed",
        };
        startup::mark(runtime, name);
    }
    assert!(status.success(), "GTK fixture failed its required trace");
}

#[test]
#[ignore = "requires a fresh private Weston display and compiled fixture selector; use the dedicated runner"]
fn actual_wayland_window_completes_encrypted_diagnostics_and_teardown() {
    let Some(socket) = option_env!("WOBBEGONG_TEST_WAYLAND_SOCKET") else {
        panic!("dedicated build required");
    };
    let runtime = Path::new(socket).parent().unwrap();
    let case = fixture_case();
    if matches!(case, "startup-timeout" | "startup-cancel") {
        startup::stalled(Path::new(socket), case);
        return;
    }
    if case == "parent-exit" {
        assert!(
            parent_loss::run(runtime).is_ok(),
            "parent-loss fixture failed"
        );
        return;
    }
    require_pristine(runtime);
    let executable = artifact();
    let mut pool = StoragePoolV1::new().unwrap();
    let began = Instant::now();
    let child = LinuxClientChildV1::spawn_authorized_local_peer(executable).unwrap();
    let mut owner = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    let mut startup_pending = case == "startup-ready";
    if startup_pending {
        owner.defer_renderer_startup().unwrap();
    }
    let mut encrypted = false;
    let mut retiring = false;
    let mut withhold_bootstrap = case == "owned-mapping";
    loop {
        if let Some(status) = owner.poll_exit().unwrap() {
            if case == "compositor-exit" {
                use std::os::unix::fs::OpenOptionsExt;
                assert!(
                    encrypted
                        && retiring
                        && marker(&runtime.join("fault-ready"))
                        && marker(&runtime.join("fault-observed"))
                );
                assert!(
                    !marker(&runtime.join("complete")),
                    "child cleanup cannot run after native _exit"
                );
                assert_eq!(
                    status.code(),
                    Some(1),
                    "must observe native exit, not parent fallback"
                );
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(runtime.join("complete"))
                    .unwrap();
                break;
            }
            require_normal_exit(status, runtime);
            break;
        }
        if !retiring && marker(&runtime.join("retiring")) {
            use std::os::unix::fs::OpenOptionsExt;
            assert!(encrypted);
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(runtime.join("retire-ready"))
                .unwrap();
            retiring = true;
        }
        if !retiring {
            if !withhold_bootstrap || marker(&runtime.join("phase-mapped-before-encryption")) {
                withhold_bootstrap = false;
                match owner.poll_once() {
                    Ok(ClientAttachmentProgressV1::Encrypted) => encrypted = true,
                    Ok(ClientAttachmentProgressV1::Starting) | Err(_) => (),
                }
            }
            if startup_pending && encrypted && marker(&runtime.join("phase-mapped")) {
                owner.complete_renderer_startup().unwrap();
                startup::mark(runtime, "startup-completed");
                startup_pending = false;
            }
        }
        assert!(
            began.elapsed() < Duration::from_secs(20),
            "GTK fixture deadline"
        );
        thread::sleep(Duration::from_millis(1));
    }
    assert!(encrypted, "no encrypted core progress witnessed");
    assert!(
        !withhold_bootstrap,
        "pre-encryption mapping control never completed"
    );
    assert!(!startup_pending, "renderer startup never completed");
    assert!(retiring && marker(&runtime.join("complete")));
    assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
    assert!(owner.is_closed());
}
