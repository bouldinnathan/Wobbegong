//! Fixed test-only encrypted Unlock request; no authentication or native permit.
#![forbid(unsafe_code)]

#[cfg(all(
    target_os = "linux",
    feature = "native-linux-core-unlock-context-tests"
))]
#[allow(dead_code)] // Reuse protocol helpers; the other fixture's entry is not run.
#[path = "client-profile-peer-fixture.rs"]
mod profile;

fn main() {
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-core-unlock-context-tests"
    ))]
    std::process::exit(if profile::run_unlock_context_fixture().is_ok() {
        0
    } else {
        71
    });
    #[cfg(not(all(
        target_os = "linux",
        feature = "native-linux-core-unlock-context-tests"
    )))]
    std::process::exit(78);
}
