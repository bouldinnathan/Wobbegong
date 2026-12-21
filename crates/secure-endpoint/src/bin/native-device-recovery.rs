//! Explicit local device-bound recovery for the private Linux candidate.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
#[allow(dead_code)] // Recovery uses the same profile document as the desktop launcher.
#[path = "../integration_evidence/native_profile_configuration/format.rs"]
mod format;

// The source installer includes the native launcher. Share its no-clobber
// replacement preparation without making it available in the CLI-only build.
#[cfg(all(
    target_os = "linux",
    feature = "native-device-recovery-desktop",
    feature = "native-linux-client-launcher-evidence"
))]
use format as config;
#[cfg(all(
    target_os = "linux",
    feature = "native-device-recovery-desktop",
    feature = "native-linux-client-launcher-evidence"
))]
#[path = "native-profile-launcher/prepare.rs"]
mod prepare;

#[cfg(all(target_os = "linux", feature = "native-device-recovery-desktop"))]
#[path = "native-device-recovery/desktop.rs"]
mod desktop;
#[cfg(target_os = "linux")]
#[path = "native-device-recovery/workflow.rs"]
mod workflow;

#[cfg(all(target_os = "linux", feature = "native-device-recovery-quic-evidence"))]
#[path = "native-device-recovery/private_paths.rs"]
mod private_revocation_paths;

#[cfg(target_os = "linux")]
#[path = "native-device-recovery/linux.rs"]
mod linux;

fn main() -> std::process::ExitCode {
    #[cfg(target_os = "linux")]
    return linux::run();

    #[cfg(not(target_os = "linux"))]
    {
        eprintln!("Device recovery requires the Linux native profile backend.");
        std::process::ExitCode::FAILURE
    }
}
