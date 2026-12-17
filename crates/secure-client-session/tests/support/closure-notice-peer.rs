//! Dedicated own-build send-refusal fixture, never a production entrypoint.
#![forbid(unsafe_code)]

#[cfg(all(target_os = "linux", feature = "linux-process-tests"))]
#[allow(dead_code, unused_imports)]
#[path = "../process_diagnostics.rs"]
mod evidence;

fn main() {
    #[cfg(all(target_os = "linux", feature = "linux-process-tests"))]
    std::process::exit(if evidence::closure_notice_tests::peer_entry().is_ok() {
        0
    } else {
        71
    });
    #[cfg(not(all(target_os = "linux", feature = "linux-process-tests")))]
    std::process::exit(78);
}
