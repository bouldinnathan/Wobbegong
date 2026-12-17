//! Conservative view-age accounting, not a secure-client runtime.
//!
//! The default build has no clock or age API. Linux evidence is explicitly
//! opt-in. No wire codec, authentication, payload, resource registry, network,
//! native endpoint access, key custody or GUI adapter is supplied.
#![no_std]
#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![doc = include_str!("../README.md")]

/// Age evidence cannot enable a secure-client runtime.
pub const SECURE_CLIENT_AGE_RUNTIME_ENABLED: bool = false;

#[cfg(all(target_os = "linux", feature = "linux-view-age-evidence"))]
extern crate std;
#[cfg(all(target_os = "linux", feature = "linux-view-age-evidence"))]
mod linux;
#[cfg(all(target_os = "linux", feature = "linux-view-age-evidence"))]
pub use linux::{
    ClientViewAgeV1, CoreViewAgeV1, LinuxViewAgeClockV1, PendingViewConsumeV1,
    UntrustedViewAgeBudgetV1, UntrustedViewScopeV1, ViewAgeErrorV1,
};

#[cfg(test)]
mod tests {
    #[test]
    fn age_evidence_does_not_enable_runtime() {
        assert!(!core::hint::black_box(
            super::SECURE_CLIENT_AGE_RUNTIME_ENABLED
        ));
    }
}
