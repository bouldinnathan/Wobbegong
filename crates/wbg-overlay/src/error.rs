//! Error types for the `wbg-overlay` sealed-envelope transport and onion router.
//!
//! Error messages intentionally omit cryptographic keys, route addresses,
//! capabilities, account identifiers, and inner message payloads.

use thiserror::Error;

/// Result alias for `wbg-overlay` operations.
pub type Result<T> = std::result::Result<T, OverlayError>;

/// Errors returned by `SealedEnvelope` framing, onion routing, and `OverlayNode` I/O.
#[derive(Debug, Error)]
pub enum OverlayError {
    /// Wire frame byte length is not an exact member of `ENVELOPE_BUCKETS`.
    #[error("envelope frame length ({0} bytes) is not a canonical bucket size")]
    InvalidBucketLength(usize),

    /// Wire frame does not begin with the `"WBG0"` suite magic tag.
    #[error("envelope frame magic does not match WBG0")]
    InvalidMagic,

    /// Header `bucket_code` does not correspond to the frame byte length.
    #[error("envelope bucket code does not match wire frame length")]
    BucketCodeMismatch,

    /// Payload exceeds the largest available `ENVELOPE_BUCKETS` capacity.
    #[error("payload length ({0} bytes) exceeds maximum sealed envelope capacity")]
    PayloadTooLarge(usize),

    /// Outer or inner `XChaCha20-Poly1305` AEAD authentication failed.
    #[error("sealed envelope AEAD authentication failed")]
    AuthenticationFailed,

    /// Low-order `X25519` public key produced an all-zero shared secret.
    #[error("rejected non-contributory X25519 key agreement")]
    NonContributoryKeyAgreement,

    /// Decrypted inner length prefix or trailing zero padding is malformed.
    #[error("decrypted sealed envelope inner framing or padding is invalid")]
    MalformedInnerFraming,

    /// Route hop list is empty or exceeds `MAX_ROUTE_HOPS`.
    #[error("invalid onion route hop count ({0})")]
    InvalidRouteLength(usize),

    /// Onion forwarding target address is empty or invalid.
    #[error("invalid onion forwarding target address")]
    InvalidPeerAddress,

    /// Peer public descriptor failed pinned hop-key verification or challenge check.
    #[error("sealed bootstrap peer verification failed")]
    BootstrapVerificationFailed,

    /// The advertised relay lacks connection-scoped tunnel registration.
    #[error("update this relay to use fresh tunnel registration")]
    RelayUpgradeRequired,

    /// Relay forwarding was requested on a node with `relay_enabled == false`.
    #[error("blind relay forwarding is disabled on this node")]
    RelayDisabled,

    /// Local peer permissions denied this connection or submission.
    #[error("private mesh requires an approved node identity")]
    MeshAccessDenied,

    /// The node already has the allowed number of outgoing relay tunnels.
    #[error("outgoing relay connection limit reached")]
    OutboundRelayLimit,

    /// CBOR or string token encoding/decoding failed.
    #[error("overlay serialization error: {0}")]
    Serialization(&'static str),

    /// Correlated `AppCall` timed out or lost its response channel.
    #[error("overlay RPC call timed out or channel closed")]
    RpcTimeout,

    /// A connection attempt failed. Keep only the kind, never the address or OS message.
    #[error("TCP connection failed ({0})")]
    TcpConnect(std::io::ErrorKind),

    /// Connection establishment or an exchange exceeded its deadline.
    #[error("network operation timed out")]
    TransportTimeout,

    /// A peer stopped responding partway through a frame.
    #[error("network frame transfer interrupted")]
    FrameInterrupted,

    /// Underlying socket, stream, or QUIC transport error.
    #[error("overlay network transport failure: {0}")]
    Transport(&'static str),

    /// System CSPRNG failed.
    #[error("cryptographic random number generator failure")]
    Csprng,
}
