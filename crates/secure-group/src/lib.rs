//! `OpenMLS` profile staging for secure v1 groups.
//!
//! This crate deliberately contains no group construction, leaf state, epoch
//! secrets, persistence, or test-only feature gate. It pins the reviewed input
//! versions and exposes immutable metadata for the one RFC 9420 cipher suite
//! selected by the Linux secure text v1 plan.
//!
//! The resolved dependency graph can contain ML-KEM/X-Wing implementation
//! crates through upstream unconditional dependencies. No Wobbegong PQ or
//! draft feature is enabled, no PQ cipher suite is exposed here, and that
//! transitive code presence is not authorization for a PQ wire profile.

use core::fmt;

use openmls::prelude::Ciphersuite;

/// Immutable metadata for the sole staged group profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StagedGroupProfile {
    name: &'static str,
    ietf_ciphersuite: u16,
    status: GroupProfileStatus,
}

impl StagedGroupProfile {
    /// Returns the human-readable RFC cipher-suite name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        self.name
    }

    /// Returns the RFC 9420 cipher-suite registry value (`0x0001`).
    ///
    /// It intentionally contains no `OpenMLS` or provider version.
    #[must_use]
    pub const fn ietf_ciphersuite(self) -> u16 {
        self.ietf_ciphersuite
    }

    /// Returns the production-gate state.
    #[must_use]
    pub const fn status(self) -> GroupProfileStatus {
        self.status
    }
}

/// Production status of a group profile.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupProfileStatus {
    /// Dependency/profile metadata exists, but group operations remain unavailable.
    StagedOnly,
}

/// Implementation pins. These are audit metadata, not interoperable profile IDs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GroupImplementationPins {
    /// Exact `OpenMLS` library line.
    pub openmls: &'static str,
    /// Exact `RustCrypto` provider line.
    pub rust_crypto_provider: &'static str,
    /// Exact basic-credential provider line.
    pub basic_credential_provider: &'static str,
    /// Whether any direct OpenMLS/provider Cargo feature is enabled.
    pub direct_features_enabled: bool,
    /// Whether transitive PQ code presence enables a Wobbegong PQ wire profile.
    pub post_quantum_wire_profile_enabled: bool,
}

/// `MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519` staged metadata.
pub const MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519: StagedGroupProfile = StagedGroupProfile {
    name: "MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519",
    ietf_ciphersuite: 0x0001,
    status: GroupProfileStatus::StagedOnly,
};

/// Exact implementation pins, intentionally separate from wire/profile metadata.
pub const IMPLEMENTATION_PINS: GroupImplementationPins = GroupImplementationPins {
    openmls: "0.9.0",
    rust_crypto_provider: "openmls_rust_crypto/0.6.0",
    basic_credential_provider: "openmls_basic_credential/0.6.0",
    direct_features_enabled: false,
    post_quantum_wire_profile_enabled: false,
};

/// Opaque future group state. It has no public constructor, state access, `Debug`, or `Clone`.
pub struct GroupHandle {
    _openmls: core::marker::PhantomData<openmls::group::MlsGroup>,
    _provider: core::marker::PhantomData<openmls_rust_crypto::OpenMlsRustCrypto>,
    _credential: core::marker::PhantomData<openmls_basic_credential::SignatureKeyPair>,
    _traits: core::marker::PhantomData<openmls_traits::types::Ciphersuite>,
}

/// Bounded, non-secret group staging errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum GroupError {
    /// Group creation and persistent MLS state are not reviewed or enabled.
    ProductionGateClosed,
}

impl fmt::Display for GroupError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "secure group error: {self:?}")
    }
}

impl std::error::Error for GroupError {}

/// Attempts to create a group.
///
/// This function is unconditionally closed. There is no Cargo feature, fixture
/// permit, environment variable, or alternate public constructor that enables it.
///
/// # Errors
///
/// Always returns [`GroupError::ProductionGateClosed`] in this milestone.
pub const fn create_group() -> Result<GroupHandle, GroupError> {
    Err(GroupError::ProductionGateClosed)
}

/// Confirms that the pinned `OpenMLS` API maps the staged name to RFC value `0x0001`.
///
/// This performs no key generation and creates no MLS state.
#[must_use]
pub const fn implementation_matches_staged_profile() -> bool {
    Ciphersuite::MLS_128_DHKEMX25519_AES128GCM_SHA256_Ed25519 as u16
        == MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519.ietf_ciphersuite
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn selected_profile_matches_rfc_and_openmls() {
        assert!(implementation_matches_staged_profile());
        assert_eq!(
            MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519.ietf_ciphersuite(),
            1
        );
        assert_eq!(
            MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519.status(),
            GroupProfileStatus::StagedOnly
        );
    }

    #[test]
    fn versions_are_audit_metadata_not_profile_identity() {
        assert!(
            !MLS_128_DHKEMX25519_AES128GCM_SHA256_ED25519
                .name()
                .contains("0.9.0")
        );
        assert_eq!(IMPLEMENTATION_PINS.openmls, "0.9.0");
        assert_eq!(
            IMPLEMENTATION_PINS.rust_crypto_provider,
            "openmls_rust_crypto/0.6.0"
        );
        assert!(!std::hint::black_box(
            IMPLEMENTATION_PINS.direct_features_enabled
        ));
        assert!(!std::hint::black_box(
            IMPLEMENTATION_PINS.post_quantum_wire_profile_enabled
        ));
    }

    #[test]
    fn production_group_constructor_is_closed() {
        assert!(matches!(
            create_group(),
            Err(GroupError::ProductionGateClosed)
        ));
    }
}
