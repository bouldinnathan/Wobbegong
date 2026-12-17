//! Isolated GTK4 Rust control candidate; no production client or display admission.
#![forbid(unsafe_code)]

/// This candidate is never a production-enable path.
pub const PRODUCTION_GTK_CONTROL_ENABLED: bool = false;

#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]
mod diagnostics;
#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]
mod surface;
#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]
pub use surface::{GtkControlErrorV1, GtkDiagnosticSurfaceV1, GtkSurfaceMappingV1};

#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]
mod trusted_desktop;
#[cfg(all(target_os = "linux", feature = "linux-gtk-control-evidence"))]
pub use trusted_desktop::open_trusted_desktop_wayland_v1;

#[cfg(all(target_os = "linux", feature = "linux-gtk-profile-evidence"))]
mod profile_retired_notice;
#[cfg(all(target_os = "linux", feature = "linux-gtk-profile-evidence"))]
mod profile_surface;
#[cfg(all(target_os = "linux", feature = "linux-gtk-profile-evidence"))]
pub use profile_retired_notice::{GtkProfileClosureNoticeV1, GtkProfileClosureSurfaceV1};
#[cfg(all(target_os = "linux", feature = "linux-gtk-profile-evidence"))]
mod profiles;
#[cfg(all(target_os = "linux", feature = "linux-gtk-profile-evidence"))]
pub use profile_surface::GtkProfileSurfaceV1;

#[cfg(all(
    target_os = "linux",
    feature = "linux-gtk-authentication-prompt-evidence"
))]
mod authentication_prompt;
#[cfg(all(
    target_os = "linux",
    feature = "linux-gtk-authentication-prompt-evidence"
))]
pub use authentication_prompt::GtkAuthenticationPromptV1;

#[cfg(all(target_os = "linux", feature = "linux-gtk-contact-prompt-client"))]
mod contact_prompt;
#[cfg(all(target_os = "linux", feature = "linux-gtk-contact-prompt-client"))]
pub use contact_prompt::GtkContactComparisonPromptV1;

#[cfg(all(target_os = "linux", feature = "linux-gtk-recovery-ceremony"))]
mod recovery_ceremony;
#[cfg(all(target_os = "linux", feature = "linux-gtk-recovery-ceremony"))]
pub use recovery_ceremony::{GtkRecoveryApprovalV1, GtkRecoveryCeremonyV1, GtkRecoveryStatusV1};

#[cfg(test)]
mod tests {
    #[test]
    fn production_remains_disabled() {
        assert!(!std::hint::black_box(super::PRODUCTION_GTK_CONTROL_ENABLED));
    }
}
