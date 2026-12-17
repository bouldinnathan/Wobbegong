//! Production-disabled Quinn profile and an opt-in private development path.

#[cfg(feature = "experimental-private-network")]
pub mod private_path;

use wobbegong_carrier_api::{Lane, MAX_WHOLE_WIRE_BYTES_V1};

/// Exact staged Quinn crate version.
pub const QUINN_VERSION: &str = "0.11.11";
/// Quinn default features are disabled in `Cargo.toml`.
pub const QUINN_DEFAULT_FEATURES_ENABLED: bool = false;
/// Explicit staged runtime feature.
pub const QUINN_RUNTIME_FEATURE: &str = "runtime-tokio";
/// Explicit staged TLS/crypto feature.
pub const QUINN_TLS_FEATURE: &str = "rustls-ring";
/// This crate does not expose a carrier adapter.
pub const CARRIER_ADAPTER_IMPLEMENTED: bool = false;
/// No socket/network I/O is available to the default carrier.
pub const NETWORK_IO_AVAILABLE: bool = false;
/// No route credential can be installed in the default carrier.
pub const CREDENTIAL_INSTALLATION_AVAILABLE: bool = false;
/// No production remote submission is available.
pub const PRODUCTION_REMOTE_SEND_ENABLED: bool = false;

// This compile-time-only type reference proves the pinned Quinn dependency is
// built. It neither constructs nor re-exports a Quinn networking type.
const _: usize = core::mem::size_of::<Option<quinn::Endpoint>>();

/// How a future adapter must obtain route authentication without IPC key fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PinnedRouteCredentialPolicy {
    /// Resolve inside the isolated carrier from the random opaque route handle.
    OpaqueHandleResolutionOnly,
}

/// Future direct-carrier authentication relationship.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerAuthenticationPolicy {
    /// Each route must pin its expected peer; ambient Web PKI is insufficient.
    RouteSpecificPinnedPeer,
}

/// Immutable metadata for review; this is not an activation permit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StagedQuicProfileV1 {
    lane: Lane,
    max_whole_wire_bytes: usize,
    full_duplex: bool,
    ordered_streams: bool,
    carrier_acknowledgement_only: bool,
    route_credentials: PinnedRouteCredentialPolicy,
    peer_authentication: PeerAuthenticationPolicy,
}

impl StagedQuicProfileV1 {
    /// Returns static review metadata. No network state is created.
    #[must_use]
    pub const fn metadata() -> Self {
        Self {
            lane: Lane::Standard,
            max_whole_wire_bytes: MAX_WHOLE_WIRE_BYTES_V1,
            full_duplex: true,
            ordered_streams: true,
            carrier_acknowledgement_only: true,
            route_credentials: PinnedRouteCredentialPolicy::OpaqueHandleResolutionOnly,
            peer_authentication: PeerAuthenticationPolicy::RouteSpecificPinnedPeer,
        }
    }

    /// Returns the single nonsemantic secure-v1 lane.
    #[must_use]
    pub const fn lane(self) -> Lane {
        self.lane
    }

    /// Returns the complete canonical sealed-envelope ceiling.
    #[must_use]
    pub const fn max_whole_wire_bytes(self) -> usize {
        self.max_whole_wire_bytes
    }

    /// Returns the future transport duplex declaration.
    #[must_use]
    pub const fn full_duplex(self) -> bool {
        self.full_duplex
    }

    /// Returns whether the future profile uses ordered streams.
    #[must_use]
    pub const fn ordered_streams(self) -> bool {
        self.ordered_streams
    }

    /// Returns whether all transport evidence remains carrier-only.
    #[must_use]
    pub const fn carrier_acknowledgement_only(self) -> bool {
        self.carrier_acknowledgement_only
    }

    /// Returns the credential-resolution policy without credential material.
    #[must_use]
    pub const fn route_credentials(self) -> PinnedRouteCredentialPolicy {
        self.route_credentials
    }

    /// Returns the future pinned-peer requirement.
    #[must_use]
    pub const fn peer_authentication(self) -> PeerAuthenticationPolicy {
        self.peer_authentication
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_activation_gates_are_closed() {
        assert!(!std::hint::black_box(CARRIER_ADAPTER_IMPLEMENTED));
        assert!(!std::hint::black_box(NETWORK_IO_AVAILABLE));
        assert!(!std::hint::black_box(CREDENTIAL_INSTALLATION_AVAILABLE));
        assert!(!std::hint::black_box(PRODUCTION_REMOTE_SEND_ENABLED));
    }

    #[test]
    fn staged_profile_requires_opaque_resolution_and_route_pin() {
        let profile = StagedQuicProfileV1::metadata();
        assert_eq!(profile.lane(), Lane::Standard);
        assert_eq!(profile.max_whole_wire_bytes(), MAX_WHOLE_WIRE_BYTES_V1);
        assert!(profile.full_duplex());
        assert!(profile.ordered_streams());
        assert!(profile.carrier_acknowledgement_only());
        assert_eq!(
            profile.route_credentials(),
            PinnedRouteCredentialPolicy::OpaqueHandleResolutionOnly
        );
        assert_eq!(
            profile.peer_authentication(),
            PeerAuthenticationPolicy::RouteSpecificPinnedPeer
        );
    }

    #[test]
    fn manifest_pins_minimal_explicit_quinn_features() {
        let manifest = include_str!("../Cargo.toml");
        assert!(manifest.contains("version = \"=0.11.11\""));
        assert!(manifest.contains("default-features = false"));
        assert!(manifest.contains("\"runtime-tokio\", \"rustls-ring\""));
        assert!(!manifest.contains("platform-verifier"));
        assert!(!manifest.contains("rustls-aws-lc-rs"));
    }

    #[test]
    fn source_has_no_adapter_or_network_enable_implementation() {
        let source = include_str!("lib.rs");
        let production_source = source
            .split_once("#[cfg(test)]")
            .expect("test module marker")
            .0;
        assert!(!production_source.contains("impl CarrierAdapterV1 for"));
        assert!(!production_source.contains("pub fn connect"));
        assert!(!production_source.contains("pub fn listen"));
        assert!(!production_source.contains("pub fn submit"));
        assert!(!production_source.contains("pub fn open"));
        assert!(!production_source.contains("pub fn install_credential"));
    }
}
