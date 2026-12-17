//! Certificate-pinned TLS control/data pairing, not secure-client admission.
//!
//! No transport API exists by default. `tls-pair-evidence` enables a manual,
//! bounded TLS engine, never a listener, launcher, profile or native dispatcher.
//! `linux-pipe-owner-evidence` adds a driven Linux fd/deadline owner, not admission.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc = include_str!("../README.md")]

/// TLS evidence does not enable a secure-client runtime or native admission.
pub const SECURE_CLIENT_CHANNEL_RUNTIME_ENABLED: bool = false;
/// Fresh transport credentials do not authorize a launcher, process or native work.
pub const SECURE_CLIENT_ISSUER_RUNTIME_ENABLED: bool = false;

#[cfg(feature = "tls-material-issuer-evidence")]
mod issuer;
#[cfg(feature = "tls-material-issuer-evidence")]
pub use issuer::{IssuedTlsMaterialV1, LocalTlsIdentityV1, TlsIssuerErrorV1, TlsPublicIdentityV1};

#[cfg(feature = "tls-pair-evidence")]
extern crate std;
#[cfg(feature = "tls-pair-evidence")]
mod tls;
#[cfg(feature = "tls-pair-evidence")]
pub use tls::{
    DecryptedApplicationV1, SecureClientTlsPairV1, TlsChannelErrorV1, TlsLaneV1, TlsPeerMaterialV1,
    TlsQueueResultV1,
};

#[cfg(feature = "tls-display-pair-v2-evidence")]
pub use tls::DisplayTlsPairV2;

#[cfg(feature = "tls-authentication-pair-v1-evidence")]
pub use tls::AuthenticationTlsPairV1;

#[cfg(feature = "tls-contact-confirmation-pair-v1-evidence")]
pub use tls::ContactConfirmationTlsPairV1;

#[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
mod linux_owner;
#[cfg(all(target_os = "linux", feature = "linux-pipe-owner-evidence"))]
pub use linux_owner::{
    ApplicationReadFenceV1, LinuxPipeDescriptorsV1, LinuxPipeOwnerV1, TlsOutputConstraintV1,
};

#[cfg(all(target_os = "linux", feature = "linux-display-pipe-owner-v2-evidence"))]
pub use linux_owner::LinuxDisplayPipeOwnerV2;

#[cfg(all(
    target_os = "linux",
    feature = "linux-authentication-pipe-owner-v1-evidence"
))]
pub use linux_owner::LinuxAuthenticationPipeOwnerV1;

#[cfg(all(
    target_os = "linux",
    feature = "linux-contact-confirmation-pipe-owner-v1-evidence"
))]
pub use linux_owner::LinuxContactConfirmationPipeOwnerV1;

#[cfg(test)]
mod tests {
    #[test]
    fn channel_evidence_cannot_enable_runtime() {
        assert!(!core::hint::black_box(
            super::SECURE_CLIENT_ISSUER_RUNTIME_ENABLED
        ));
        assert!(!core::hint::black_box(
            super::SECURE_CLIENT_CHANNEL_RUNTIME_ENABLED
        ));
    }
}
