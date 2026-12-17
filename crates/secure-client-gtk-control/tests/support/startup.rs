//! Exact owned GTK child blocked in native Wayland startup; no ambient display.
use super::{artifact, marker};
use session::{
    ClientAttachmentProgressV1, ClientChildStopV1, LinuxClientAttachmentV1, LinuxClientChildV1,
    StoragePoolV1,
};
use std::{
    fs::OpenOptions,
    io::{ErrorKind, Read},
    os::unix::{fs::OpenOptionsExt, net::UnixListener, process::ExitStatusExt},
    path::Path,
    thread,
    time::{Duration, Instant},
};

pub(super) fn mark(runtime: &Path, name: &str) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(runtime.join(name))
        .expect("fresh synthetic marker required");
}

fn word(bytes: &[u8]) -> u32 {
    u32::from_ne_bytes(bytes.try_into().unwrap())
}

pub(super) fn stalled(socket: &Path, case: &str) {
    assert!(matches!(case, "startup-timeout" | "startup-cancel"));
    let runtime = socket.parent().unwrap();
    for name in [
        "wayland-0",
        "complete",
        "startup-request-observed",
        "startup-reaped",
    ] {
        assert!(!runtime.join(name).try_exists().unwrap());
    }
    // The parent owns this freshly bound private socket and its accepted stream.
    // It never sends a byte. A stalled native GDK roundtrip therefore cannot
    // complete, while independent parent polling can revoke the exact child.
    let listener = UnixListener::bind(socket).unwrap();
    listener.set_nonblocking(true).unwrap();
    let mut connection = None;
    let mut requests = [0_u8; 24];
    let mut used = 0;
    let mut observed = false;
    let mut pool = StoragePoolV1::new().unwrap();
    let child = LinuxClientChildV1::spawn_authorized_local_peer(artifact()).unwrap();
    let began = Instant::now();
    let mut owner = LinuxClientAttachmentV1::start(child, pool.attach().unwrap());
    owner.defer_renderer_startup().unwrap();
    // Distinguish the enclosing deadline from a fresh allowance starting at
    // encrypted-core construction. These elapsed-time bounds are native test
    // observations without suspend; the actual clock uses checked BOOTTIME.
    if case == "startup-timeout" {
        thread::sleep(Duration::from_secs(2));
    }
    let mut encrypted_at = None;
    loop {
        assert!(
            began.elapsed() < Duration::from_secs(7),
            "startup fixture deadline"
        );
        assert!(
            owner.poll_exit().unwrap().is_none(),
            "renderer exited before cancellation"
        );
        match owner.poll_once() {
            Ok(ClientAttachmentProgressV1::Encrypted) => {
                encrypted_at.get_or_insert_with(Instant::now);
            }
            Ok(ClientAttachmentProgressV1::Starting) => (),
            Err(_) => {
                assert_eq!(case, "startup-timeout");
                assert!(observed && encrypted_at.is_some());
                assert!(began.elapsed() >= Duration::from_secs(5));
                assert!(began.elapsed() < Duration::from_secs(6));
                assert!(encrypted_at.unwrap().elapsed() < Duration::from_secs(4));
                assert!(owner.is_closed());
                assert!(owner.complete_renderer_startup().is_err());
                mark(runtime, "startup-expired");
                break;
            }
        }
        if connection.is_none() {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(true).unwrap();
                    connection = Some(stream);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => (),
                Err(error) => panic!("private display accept refused: {:?}", error.kind()),
            }
        }
        if used < requests.len()
            && let Some(stream) = connection.as_mut()
        {
            match stream.read(&mut requests[used..]) {
                Ok(0) => panic!("renderer disconnected before cancellation"),
                Ok(count) => used += count,
                Err(error) if error.kind() == ErrorKind::WouldBlock => (),
                Err(error) => panic!("private display observation refused: {:?}", error.kind()),
            }
        }
        if used == requests.len() && !observed {
            // wl_display.get_registry and wl_display.sync: public object 1,
            // 12-byte native-endian requests, distinct nonzero new object IDs.
            assert_eq!(word(&requests[0..4]), 1);
            assert_eq!(word(&requests[4..8]), (12 << 16) | 1);
            assert_eq!(word(&requests[12..16]), 1);
            assert_eq!(word(&requests[16..20]), 12 << 16);
            assert!(word(&requests[8..12]) > 1 && word(&requests[20..24]) > 1);
            assert_ne!(word(&requests[8..12]), word(&requests[20..24]));
            assert!(encrypted_at.is_some() && marker(&runtime.join("phase-encrypted")));
            assert!(marker(&runtime.join("phase-no-default-display")));
            mark(runtime, "startup-request-observed");
            observed = true;
        }
        if observed && case == "startup-cancel" {
            assert!(began.elapsed() < Duration::from_secs(4));
            owner.request_stop();
            assert!(owner.is_closed());
            mark(runtime, "startup-cancelled");
            break;
        }
        thread::sleep(Duration::from_millis(1));
    }
    finish_stalled(&mut owner, runtime);
}

fn finish_stalled(owner: &mut LinuxClientAttachmentV1, runtime: &Path) {
    let stopping = Instant::now();
    loop {
        if let Some(status) = owner.poll_exit().unwrap() {
            assert_eq!(
                status.signal(),
                Some(9),
                "exact core-requested stop required"
            );
            break;
        }
        assert!(stopping.elapsed() < Duration::from_secs(2));
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(owner.shutdown(), ClientChildStopV1::DirectChildReaped);
    for name in [
        "phase-display-opened",
        "phase-display",
        "phase-widgets",
        "phase-mapped",
        "phase-cycles",
        "phase-retired",
        "startup-completed",
        "complete",
    ] {
        assert!(
            !runtime.join(name).try_exists().unwrap(),
            "stalled startup must not complete"
        );
    }
    mark(runtime, "startup-reaped");
    mark(runtime, "complete");
}
