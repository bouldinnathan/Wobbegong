//! Two-operation test-only abandonment outcome consumer; exit zero requires the full transcript.
#![forbid(unsafe_code)]
#[cfg(target_os = "linux")]
#[path = "fixtures/client-abandonment-outcome-peer.rs"]
mod linux;

#[cfg(target_os = "linux")]
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    match std::panic::catch_unwind(|| linux::run(true)) {
        Ok(Ok(_owners)) => std::process::exit(0),
        _ => std::process::exit(71),
    }
}

#[cfg(not(target_os = "linux"))]
fn main() {
    std::process::exit(78);
}
