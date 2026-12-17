//! Test-only refusal peer for an independently admitted native desktop launcher.
#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", feature = "linux-process-tests"))]
#[allow(dead_code, unused_imports)]
#[path = "../process_diagnostics.rs"]
mod evidence;

fn main() {
    #[cfg(all(target_os = "linux", feature = "linux-process-tests"))]
    std::process::exit(
        if evidence::closure_notice_tests::desktop_peer_entry().is_ok() {
            0
        } else {
            71
        },
    );
    #[cfg(not(all(target_os = "linux", feature = "linux-process-tests")))]
    std::process::exit(78);
}
