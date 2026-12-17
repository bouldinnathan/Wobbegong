//! Explicit test-only peer. Never part of default or production launch payloads.
#![forbid(unsafe_code)]

// Share the exact diagnostic fixture rather than creating a runtime bootstrap
// implementation. Parent-only helpers are deliberately unused in this binary.
#[cfg(all(target_os = "linux", feature = "linux-process-tests"))]
#[allow(dead_code, unused_imports)]
#[path = "../process_diagnostics.rs"]
mod evidence;

fn main() {
    #[cfg(all(target_os = "linux", feature = "linux-process-tests"))]
    std::process::exit(if evidence::peer_entry().is_ok() {
        0
    } else {
        71
    });
    #[cfg(not(all(target_os = "linux", feature = "linux-process-tests")))]
    std::process::exit(78);
}
