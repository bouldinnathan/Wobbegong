//! Private-bus protocol probe. Emits fixed labels, never selected paths.
use std::{
    io::{self, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use wobbegong_linux_native_picker::{Failure, retain_open};

fn report(label: &str) {
    println!("{label}");
    io::stdout().flush().unwrap();
}

fn main() {
    assert_eq!(
        std::env::var("WBG_PRIVATE_PICKER_PROBE").as_deref(),
        Ok("1")
    );
    let mode = std::env::args().nth(1).expect("fixed mode required");
    assert!(["normal", "cancel", "expiry", "owner-after"].contains(&mode.as_str()));
    let stop = Arc::new(AtomicBool::new(false));
    let worker_stop = stop.clone();
    let (sender, receiver) = mpsc::sync_channel(1);
    let start = Instant::now();
    let deadline = start + Duration::from_millis(if mode == "expiry" { 250 } else { 5000 });
    let worker = std::thread::spawn(move || {
        futures_lite::future::block_on(retain_open(
            &worker_stop,
            deadline,
            "wayland:synthetic-parent",
            &sender,
        ))
    });
    let mut selected = false;
    loop {
        match receiver.recv_timeout(Duration::from_millis(10)) {
            Ok(path) => {
                assert!(!selected);
                assert_eq!(path, PathBuf::from("/tmp/synthetic-attachment.txt"));
                selected = true;
                report("SELECTED");
                if mode != "owner-after" {
                    stop.store(true, Ordering::Release);
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => {}
        }
        if mode == "cancel" && start.elapsed() >= Duration::from_millis(200) {
            stop.store(true, Ordering::Release);
        }
        assert!(start.elapsed() < Duration::from_secs(8));
    }
    match worker.join().unwrap() {
        Ok(()) => report("COMPLETED"),
        Err(Failure::Unavailable) => report("UNAVAILABLE"),
        Err(Failure::CleanupUnconfirmed) => report("CLEANUP_UNCONFIRMED"),
    }
    report("TERMINAL");
}
