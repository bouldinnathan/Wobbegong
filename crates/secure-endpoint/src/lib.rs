//! Production-disabled secure endpoint contract for Linux secure text v1.
//!
//! Pairwise ratchets are pinned to Vodozemac Olm and route wrapping is pinned
//! to RFC 9180 Base mode with X25519/HKDF-SHA-256/AES-128-GCM. Provider
//! versions are implementation policy, never interoperable wire identifiers.
//! No public API can construct an enabled endpoint in this milestone.

/// Explicitly opt-in, read-only device-recovery review projection.
///
/// This feature is disabled by default and does not enable a product endpoint,
/// recovery transfer, or local durability claim.
#[cfg(feature = "device-recovery-review")]
pub mod device_recovery_review;
#[cfg(feature = "integration-evidence")]
pub mod integration_evidence;
#[cfg(feature = "native-linux-integration-evidence")]
mod native_device_recovery_review;
#[cfg(feature = "device-recovery-review")]
pub use device_recovery_review::{
    RegisteredRecoveryCandidateV2, RegisteredRecoveryReviewV2, review_recovery_candidate_v2,
    review_registered_recovery_v2,
};
#[cfg(any(
    feature = "native-device-recovery-review",
    feature = "native-device-recovery-operations",
    feature = "native-linux-integration-evidence"
))]
pub use native_device_recovery_review::{
    NativeDeviceRecoveryReviewError, review_recovery_candidate_v2_custodied_native,
    review_registered_recovery_v2_custodied_native,
};
/// Default-disabled native device-recovery operations for the client candidate.
///
/// Enabling this feature exposes recovery operations backed by Linux native
/// custody. It does not enable a default product endpoint, account unlock, or
/// release readiness.
#[cfg(feature = "native-device-recovery-operations")]
pub mod native_device_recovery_operations;

use core::fmt;
use zeroize::Zeroizing;
#[cfg(test)]
mod secret_lifetime_tests;
#[cfg(test)]
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
use hpke::{Deserializable, OpModeS, Serializable, kem::Kem as KemTrait, single_shot_seal};
#[cfg(test)]
use sha2::{Digest, Sha256};
#[cfg(test)]
use vodozemac::olm::Session;
use wobbegong_secure_identity::{DeviceId, IdentityRoot};
pub use wobbegong_secure_wire::Lane;
#[cfg(test)]
use wobbegong_secure_wire::{
    CarrierEnvelopeV1, DecodeLimits, WireProfileId, decode_canonical_v1, encode_v1,
};

/// Maximum UTF-8 DM text body size in secure v1.
pub const MAX_TEXT_BODY_BYTES: usize = 8 * 1024;
/// Maximum complete sealed delivery size accepted by the endpoint contract.
pub const MAX_SEALED_DELIVERY_BYTES: usize = 64 * 1024;
/// Maximum recipient-device fanout for one endpoint operation.
pub const MAX_RECIPIENT_DEVICES: usize = 32;

// These are RFC/IANA algorithm identifiers, not library-version identifiers.
#[cfg(test)]
const ROUTE_PROFILE_ID: u16 = 1;
#[cfg(test)]
const ROUTE_KEM_ID_X25519_HKDF_SHA256: u16 = 0x0020;
#[cfg(test)]
const ROUTE_KDF_ID_HKDF_SHA256: u16 = 0x0001;
#[cfg(test)]
const ROUTE_AEAD_ID_AES_128_GCM: u16 = 0x0001;
#[cfg(test)]
const ROUTE_INFO_DOMAIN: &[u8] = b"wobbegong.secure-v1.route-info\0";
#[cfg(test)]
const ROUTE_AAD_DOMAIN: &[u8] = b"wobbegong.secure-v1.route-aad\0";
#[cfg(test)]
const LOGICAL_DM_DOMAIN: &[u8] = b"wobbegong.secure-v1.logical-dm\0";
#[cfg(test)]
const LOGICAL_ACK_DOMAIN: &[u8] = b"wobbegong.secure-v1.device-ack\0";
#[cfg(test)]
const LOGICAL_DELETE_DOMAIN: &[u8] = b"wobbegong.secure-v1.delete-owned\0";

macro_rules! redacted_debug {
    ($name:ident) => {
        impl fmt::Debug for $name {
            fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str(concat!(stringify!($name), "([redacted])"))
            }
        }
    };
}

/// A semantic conversation identifier which is encrypted before carrier handoff.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ConversationId([u8; 32]);

impl ConversationId {
    /// Constructs an identifier decoded inside the endpoint trust boundary.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns its endpoint-internal representation.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

redacted_debug!(ConversationId);

/// A semantic event identifier which is encrypted before carrier handoff.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EventId([u8; 32]);

impl EventId {
    /// Constructs an identifier decoded inside the endpoint trust boundary.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns its endpoint-internal representation.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

redacted_debug!(EventId);

/// A repository-stable operation identifier exposed to a carrier.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DurableOperationId([u8; 32]);

impl DurableOperationId {
    /// Constructs an identifier recovered from authenticated repository state.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the carrier-facing fixed-width value.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

redacted_debug!(DurableOperationId);

/// A random route handle with no semantic identity meaning.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OpaqueRouteHandle([u8; 32]);

impl OpaqueRouteHandle {
    /// Constructs an authenticated random route handle.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the carrier-facing fixed-width value.
    #[must_use]
    pub const fn to_bytes(self) -> [u8; 32] {
        self.0
    }
}

redacted_debug!(OpaqueRouteHandle);

type RouteKem = hpke::kem::X25519HkdfSha256;
#[cfg(test)]
type RouteKdf = hpke::kdf::HkdfSha256;
#[cfg(test)]
type RouteAead = hpke::aead::AesGcm128;

/// Direction bound into HPKE `info` so a wrapper cannot change direction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum RouteDirection {
    /// An endpoint-originated path wrapper.
    Outbound = 1,
    /// An endpoint-received path wrapper.
    Inbound = 2,
}

/// A coarse expiry bucket visible to a carrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExpiryBucket(u64);

impl ExpiryBucket {
    /// Creates a nonzero expiry bucket.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::InvalidExpiry`] when `bucket` is zero.
    pub const fn new(bucket: u64) -> Result<Self, EndpointError> {
        if bucket == 0 {
            Err(EndpointError::InvalidExpiry)
        } else {
            Ok(Self(bucket))
        }
    }

    /// Returns the coarse bucket value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// An authenticated route target supplied by the encrypted route bundle.
#[derive(Clone, PartialEq, Eq)]
pub struct RecipientRoute {
    recipient_device: DeviceId,
    recipient_prekey: [u8; 32],
    route_epoch: u64,
    direction: RouteDirection,
    route_handle: OpaqueRouteHandle,
    lane: Lane,
    expiry: ExpiryBucket,
}

impl RecipientRoute {
    /// Parses a bounded route descriptor and validates its RFC 9180 public key.
    ///
    /// # Errors
    ///
    /// Returns [`EndpointError::InvalidRoute`] for a zero epoch/handle or invalid prekey.
    pub fn from_parts(
        recipient_device: DeviceId,
        recipient_prekey: [u8; 32],
        route_epoch: u64,
        direction: RouteDirection,
        route_handle: OpaqueRouteHandle,
        lane: Lane,
        expiry: ExpiryBucket,
    ) -> Result<Self, EndpointError> {
        use hpke::Deserializable;

        if route_epoch == 0
            || route_handle.0 == [0; 32]
            || recipient_prekey == [0; 32]
            || <RouteKem as hpke::Kem>::PublicKey::from_bytes(&recipient_prekey).is_err()
        {
            return Err(EndpointError::InvalidRoute);
        }
        Ok(Self {
            recipient_device,
            recipient_prekey,
            route_epoch,
            direction,
            route_handle,
            lane,
            expiry,
        })
    }

    /// Returns the intended recipient device.
    #[must_use]
    pub const fn recipient_device(&self) -> DeviceId {
        self.recipient_device
    }

    /// Returns the route HPKE public prekey.
    #[must_use]
    pub const fn recipient_prekey(&self) -> [u8; 32] {
        self.recipient_prekey
    }

    /// Returns the monotonic route epoch.
    #[must_use]
    pub const fn route_epoch(&self) -> u64 {
        self.route_epoch
    }

    /// Returns the bound direction.
    #[must_use]
    pub const fn direction(&self) -> RouteDirection {
        self.direction
    }

    /// Returns the random carrier route handle.
    #[must_use]
    pub const fn route_handle(&self) -> OpaqueRouteHandle {
        self.route_handle
    }

    /// Returns the carrier lane.
    #[must_use]
    pub const fn lane(&self) -> Lane {
        self.lane
    }

    /// Returns the coarse expiry bucket.
    #[must_use]
    pub const fn expiry(&self) -> ExpiryBucket {
        self.expiry
    }
}

impl fmt::Debug for RecipientRoute {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("RecipientRoute")
            .field("recipient_device", &self.recipient_device)
            .field("recipient_prekey", &"[redacted]")
            .field("route_epoch", &self.route_epoch)
            .field("direction", &self.direction)
            .field("route_handle", &self.route_handle)
            .field("lane", &self.lane)
            .field("expiry", &self.expiry)
            .finish()
    }
}

/// A bounded logical DM. It is canonically encoded once, then independently ratcheted.
#[derive(Clone, PartialEq, Eq)]
pub struct DmTextEventV1 {
    conversation_id: ConversationId,
    event_id: EventId,
    author_identity: IdentityRoot,
    author_device: DeviceId,
    author_manifest_generation: u64,
    body: Zeroizing<String>,
    authorization_signature: [u8; 64],
}

impl DmTextEventV1 {
    /// Constructs a signed but not yet authenticated v1 text event.
    ///
    /// # Errors
    ///
    /// Returns a bounded error for a zero manifest generation, empty text, or
    /// text greater than 8 KiB. Evidence and production receive paths must
    /// independently verify the signature against the named manifest. This
    /// constructor validates shape only and deliberately makes no verification claim.
    pub fn from_signed_parts(
        conversation_id: ConversationId,
        event_id: EventId,
        author_identity: IdentityRoot,
        author_device: DeviceId,
        author_manifest_generation: u64,
        body: String,
        authorization_signature: [u8; 64],
    ) -> Result<Self, EndpointError> {
        let body = Zeroizing::new(body);
        if body.is_empty() || body.len() > MAX_TEXT_BODY_BYTES {
            return Err(EndpointError::TextBounds);
        }
        if author_manifest_generation == 0 || authorization_signature == [0; 64] {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(Self {
            conversation_id,
            event_id,
            author_identity,
            author_device,
            author_manifest_generation,
            body,
            authorization_signature,
        })
    }

    /// Returns the endpoint-visible text body.
    #[must_use]
    pub fn body(&self) -> &str {
        &self.body
    }
}

impl fmt::Debug for DmTextEventV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DmTextEventV1")
            .field("conversation_id", &self.conversation_id)
            .field("event_id", &self.event_id)
            .field("author_identity", &self.author_identity)
            .field("author_device", &self.author_device)
            .field(
                "author_manifest_generation",
                &self.author_manifest_generation,
            )
            .field("body", &"[redacted]")
            .field("body_bytes", &self.body.len())
            .field("authorization_signature", &"[redacted]")
            .finish()
    }
}

/// A signed-but-unverified schema-11 acknowledgement; never a carrier receipt.
#[derive(Clone, PartialEq, Eq)]
pub struct DeviceAckEventV1 {
    ack_event_id: EventId,
    acknowledged_event_id: EventId,
    acknowledging_identity: IdentityRoot,
    acknowledging_device: DeviceId,
    acknowledging_manifest_generation: u64,
    authorization_signature: [u8; 64],
}

impl DeviceAckEventV1 {
    /// Declared acknowledgement event ID, not a replay/deduplication decision.
    #[must_use]
    pub const fn ack_event_id(&self) -> EventId {
        self.ack_event_id
    }
    /// Declared target; the endpoint must bind it to a retained operation.
    #[must_use]
    pub const fn acknowledged_event_id(&self) -> EventId {
        self.acknowledged_event_id
    }
    /// Declared identity; not authenticated by shape construction.
    #[must_use]
    pub const fn acknowledging_identity(&self) -> IdentityRoot {
        self.acknowledging_identity
    }
    /// Declared acknowledging device.
    #[must_use]
    pub const fn acknowledging_device(&self) -> DeviceId {
        self.acknowledging_device
    }
    /// Declared nonzero device-manifest generation.
    #[must_use]
    pub const fn acknowledging_manifest_generation(&self) -> u64 {
        self.acknowledging_manifest_generation
    }
    /// Unverified device-authorization signature.
    #[must_use]
    pub const fn authorization_signature(&self) -> [u8; 64] {
        self.authorization_signature
    }

    /// Constructs a signed but not yet authenticated acknowledgement event.
    ///
    /// # Errors
    ///
    /// Rejects a zero generation or reserved all-zero signature. Conversation
    /// binding comes from the retained target operation, not an unsigned field.
    pub fn from_signed_parts(
        ack_event_id: EventId,
        acknowledged_event_id: EventId,
        acknowledging_identity: IdentityRoot,
        acknowledging_device: DeviceId,
        acknowledging_manifest_generation: u64,
        authorization_signature: [u8; 64],
    ) -> Result<Self, EndpointError> {
        if acknowledging_manifest_generation == 0 || authorization_signature == [0; 64] {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(Self {
            ack_event_id,
            acknowledged_event_id,
            acknowledging_identity,
            acknowledging_device,
            acknowledging_manifest_generation,
            authorization_signature,
        })
    }
}

impl fmt::Debug for DeviceAckEventV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeviceAckEventV1")
            .field("ack_event_id", &self.ack_event_id)
            .field("acknowledged_event_id", &self.acknowledged_event_id)
            .field("acknowledging_identity", &self.acknowledging_identity)
            .field("acknowledging_device", &self.acknowledging_device)
            .field(
                "acknowledging_manifest_generation",
                &self.acknowledging_manifest_generation,
            )
            .field("authorization_signature", &"[redacted]")
            .finish()
    }
}

/// A cooperative author-owned delete request carried as an E2EE logical event.
#[derive(Clone, PartialEq, Eq)]
pub struct DeleteOwnedEventV1 {
    delete_event_id: EventId,
    target_event_id: EventId,
    author_identity: IdentityRoot,
    requesting_device: DeviceId,
    author_manifest_generation: u64,
    delete_owned_content_capability_commitment: [u8; 32],
    authorization_signature: [u8; 64],
}

impl DeleteOwnedEventV1 {
    /// Constructs a signed but not yet authenticated owned-delete event.
    ///
    /// # Errors
    ///
    /// Rejects zero generations, capability commitments, and signatures.
    pub fn from_signed_parts(
        delete_event_id: EventId,
        target_event_id: EventId,
        author_identity: IdentityRoot,
        requesting_device: DeviceId,
        author_manifest_generation: u64,
        delete_owned_content_capability_commitment: [u8; 32],
        authorization_signature: [u8; 64],
    ) -> Result<Self, EndpointError> {
        if author_manifest_generation == 0
            || delete_owned_content_capability_commitment == [0; 32]
            || authorization_signature == [0; 64]
        {
            return Err(EndpointError::AuthorizationRejected);
        }
        Ok(Self {
            delete_event_id,
            target_event_id,
            author_identity,
            requesting_device,
            author_manifest_generation,
            delete_owned_content_capability_commitment,
            authorization_signature,
        })
    }
}

impl fmt::Debug for DeleteOwnedEventV1 {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeleteOwnedEventV1")
            .field("delete_event_id", &self.delete_event_id)
            .field("target_event_id", &self.target_event_id)
            .field("author_identity", &self.author_identity)
            .field("requesting_device", &self.requesting_device)
            .field(
                "author_manifest_generation",
                &self.author_manifest_generation,
            )
            .field("delete_owned_content_capability_commitment", &"[redacted]")
            .field("authorization_signature", &"[redacted]")
            .finish()
    }
}

/// The only object handed to a carrier after repository durability succeeds.
#[derive(Clone, PartialEq, Eq)]
pub struct DurableSealedDelivery {
    durable_operation_id: DurableOperationId,
    opaque_route_handle: OpaqueRouteHandle,
    lane: Lane,
    expiry: ExpiryBucket,
    exact_canonical_ciphertext_bytes: Vec<u8>,
}

impl DurableSealedDelivery {
    /// Returns the idempotency and reconciliation identifier.
    #[must_use]
    pub const fn durable_operation_id(&self) -> DurableOperationId {
        self.durable_operation_id
    }

    /// Returns the random, semantically opaque route handle.
    #[must_use]
    pub const fn opaque_route_handle(&self) -> OpaqueRouteHandle {
        self.opaque_route_handle
    }

    /// Returns the carrier lane.
    #[must_use]
    pub const fn lane(&self) -> Lane {
        self.lane
    }

    /// Returns the coarse carrier expiry bucket.
    #[must_use]
    pub const fn expiry(&self) -> ExpiryBucket {
        self.expiry
    }

    /// Returns the exact immutable bytes to persist and submit.
    #[must_use]
    pub fn exact_canonical_ciphertext_bytes(&self) -> &[u8] {
        &self.exact_canonical_ciphertext_bytes
    }
}

impl fmt::Debug for DurableSealedDelivery {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DurableSealedDelivery")
            .field("durable_operation_id", &self.durable_operation_id)
            .field("opaque_route_handle", &self.opaque_route_handle)
            .field("lane", &self.lane)
            .field("expiry", &self.expiry)
            .field("ciphertext", &"[redacted]")
            .field(
                "ciphertext_bytes",
                &self.exact_canonical_ciphertext_bytes.len(),
            )
            .finish()
    }
}

/// Result of a receive operation only after the repository records its application effect.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DurableReceive {
    operation_id: DurableOperationId,
    disposition: ReceiveDisposition,
}

impl DurableReceive {
    /// Returns the durable receive operation.
    #[must_use]
    pub const fn operation_id(self) -> DurableOperationId {
        self.operation_id
    }

    /// Returns whether the operation was first-applied or a duplicate.
    #[must_use]
    pub const fn disposition(self) -> ReceiveDisposition {
        self.disposition
    }
}

/// Idempotent application disposition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReceiveDisposition {
    /// The authenticated event produced its one application effect.
    Applied,
    /// The authenticated event was already durably applied.
    Duplicate,
}

/// Bounded redacted endpoint errors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum EndpointError {
    /// Endpoint cryptography and production sending are not reviewed or enabled.
    ProductionGateClosed,
    /// A text body was empty or exceeded 8 KiB.
    TextBounds,
    /// Recipient fanout was empty, duplicated, or exceeded its bound.
    RecipientBounds,
    /// A route prekey, epoch, direction, or recipient binding was invalid.
    InvalidRoute,
    /// An expiry bucket was zero, already expired, or exceeded its authorization.
    InvalidExpiry,
    /// No pairwise Olm session exists for an authorized recipient device.
    MissingPairwiseSession,
    /// Vodozemac rejected ratchet encryption.
    RatchetFailure,
    /// RFC 9180 route wrapping rejected the requested operation.
    RouteWrapFailure,
    /// A complete sealed delivery exceeded 64 KiB.
    EnvelopeBounds,
    /// Strict canonical carrier-envelope construction or encoding failed.
    CanonicalEnvelopeFailure,
    /// An operation was not found in durable outbox state.
    UnknownOperation,
    /// The requested failover changed recipient identity.
    FailoverRecipientMismatch,
    /// A recipient device or its role-separated keys were not currently authorized.
    AuthorizationRejected,
    /// A recipient manifest rolled back or forked relative to retained ratchet state.
    AuthorizationRollback,
    /// Imported pairwise session state was invalid, duplicated, or inconsistently bound.
    InvalidSessionState,
    /// A required storage protection key was the reserved all-zero value.
    InvalidStorageKey,
    /// Content or ratchet state could not be sealed under the registered profile.
    StateSealFailure,
    /// Operating-system entropy was unavailable or repeatedly returned a reserved value.
    EntropyUnavailable,
    /// The atomic generation-CAS repository transaction failed closed.
    RepositoryCommitFailure,
    /// The signed logical event identifier was already consumed.
    EventReplay,
    /// The authenticated recipient one-time prekey was already consumed.
    PrekeyAlreadyConsumed,
    /// A retained state-encryption nonce collided and the transaction was rejected.
    StateNonceReuse,
    /// A recovery selection, history item count, or transfer size exceeded its bound.
    RecoveryBounds,
    /// A recovery offer, pending-device proof, manifest, or enrollment binding was rejected.
    RecoveryOfferRejected,
    /// A one-use recovery challenge was already consumed.
    RecoveryChallengeUsed,
    /// A sealed recovery transfer was malformed, unauthentic, expired, or misbound.
    RecoveryTransferRejected,
    /// The delete request did not authenticate the owned target and current requesting device.
    DeleteTargetRejected,
    /// The expected account deletion-capability commitment did not match.
    DeletionCapabilityRejected,
    /// No currently authorized recovery-capable source device was available.
    RecoveryUnavailable,
}

impl EndpointError {
    /// Returns a stable, bounded support code containing no identifiers or content.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::ProductionGateClosed => "WB-END-001",
            Self::TextBounds => "WB-END-002",
            Self::RecipientBounds => "WB-END-003",
            Self::InvalidRoute => "WB-END-004",
            Self::InvalidExpiry => "WB-END-005",
            Self::MissingPairwiseSession => "WB-END-006",
            Self::RatchetFailure => "WB-END-007",
            Self::RouteWrapFailure => "WB-END-008",
            Self::EnvelopeBounds => "WB-END-009",
            Self::CanonicalEnvelopeFailure => "WB-END-010",
            Self::UnknownOperation => "WB-END-011",
            Self::FailoverRecipientMismatch => "WB-END-012",
            Self::AuthorizationRejected => "WB-END-013",
            Self::AuthorizationRollback => "WB-END-014",
            Self::InvalidSessionState => "WB-END-015",
            Self::InvalidStorageKey => "WB-END-016",
            Self::StateSealFailure => "WB-END-017",
            Self::EntropyUnavailable => "WB-END-018",
            Self::RepositoryCommitFailure => "WB-END-019",
            Self::EventReplay => "WB-END-020",
            Self::PrekeyAlreadyConsumed => "WB-END-021",
            Self::StateNonceReuse => "WB-END-022",
            Self::RecoveryBounds => "WB-END-023",
            Self::RecoveryOfferRejected => "WB-END-024",
            Self::RecoveryChallengeUsed => "WB-END-025",
            Self::RecoveryTransferRejected => "WB-END-026",
            Self::DeleteTargetRejected => "WB-END-027",
            Self::DeletionCapabilityRejected => "WB-END-028",
            Self::RecoveryUnavailable => "WB-END-029",
        }
    }
}

impl fmt::Display for EndpointError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "secure endpoint failed ({})", self.code())
    }
}

impl std::error::Error for EndpointError {}

#[cfg(test)]
struct AttemptRecord {
    recipient_device: DeviceId,
    inner_olm_ciphertext: Vec<u8>,
    delivery: DurableSealedDelivery,
}

/// Endpoint state. It has no public enabled constructor and does not implement `Debug` or `Clone`.
pub struct SecureEndpoint {
    _provider_binding: core::marker::PhantomData<fn() -> vodozemac::olm::Session>,
    #[cfg(test)]
    sessions: BTreeMap<DeviceId, Session>,
    #[cfg(test)]
    outbox: BTreeMap<DurableOperationId, AttemptRecord>,
    #[cfg(test)]
    synthetic_fixture: bool,
    #[cfg(test)]
    next_operation: u64,
    #[cfg(test)]
    logical_encode_count: usize,
}

impl SecureEndpoint {
    /// Creates only a locked endpoint handle. It cannot encrypt, receive, or send.
    #[must_use]
    pub fn locked() -> Self {
        Self {
            _provider_binding: core::marker::PhantomData,
            #[cfg(test)]
            sessions: BTreeMap::new(),
            #[cfg(test)]
            outbox: BTreeMap::new(),
            #[cfg(test)]
            synthetic_fixture: false,
            #[cfg(test)]
            next_operation: 0,
            #[cfg(test)]
            logical_encode_count: 0,
        }
    }
}

impl Default for SecureEndpoint {
    fn default() -> Self {
        Self::locked()
    }
}

/// Canonically encodes one logical DM and ratchets it once per recipient device.
///
/// Production always returns `ProductionGateClosed` in this milestone.
///
/// # Errors
///
/// Returns [`EndpointError::ProductionGateClosed`] in production; crate-internal
/// fixtures also return bounded recipient, ratchet, route, and envelope errors.
pub fn prepare_dm(
    endpoint: &mut SecureEndpoint,
    event: DmTextEventV1,
    recipients: Vec<RecipientRoute>,
) -> Result<Vec<DurableSealedDelivery>, EndpointError> {
    #[cfg(test)]
    {
        if endpoint.synthetic_fixture {
            let canonical = canonical_dm(&event);
            endpoint.logical_encode_count += 1;
            return prepare_canonical(endpoint, &canonical, recipients);
        }
    }
    let _ = (endpoint, event, recipients);
    Err(EndpointError::ProductionGateClosed)
}

/// Encrypts a verified device acknowledgement for each authorized recipient device.
///
/// Carrier acceptance of the result is never equivalent to this E2EE acknowledgement.
///
/// # Errors
///
/// Returns [`EndpointError::ProductionGateClosed`] in production; crate-internal
/// fixtures also return bounded recipient, ratchet, route, and envelope errors.
pub fn prepare_device_ack(
    endpoint: &mut SecureEndpoint,
    event: DeviceAckEventV1,
    recipients: Vec<RecipientRoute>,
) -> Result<Vec<DurableSealedDelivery>, EndpointError> {
    #[cfg(test)]
    {
        if endpoint.synthetic_fixture {
            let canonical = canonical_ack(&event);
            endpoint.logical_encode_count += 1;
            return prepare_canonical(endpoint, &canonical, recipients);
        }
    }
    let _ = (endpoint, event, recipients);
    Err(EndpointError::ProductionGateClosed)
}

/// Encrypts a cooperative author-owned deletion event for authorized recipients.
///
/// # Errors
///
/// Returns [`EndpointError::ProductionGateClosed`] in production; crate-internal
/// fixtures also return bounded recipient, ratchet, route, and envelope errors.
pub fn request_owned_delete(
    endpoint: &mut SecureEndpoint,
    event: DeleteOwnedEventV1,
    recipients: Vec<RecipientRoute>,
) -> Result<Vec<DurableSealedDelivery>, EndpointError> {
    #[cfg(test)]
    {
        if endpoint.synthetic_fixture {
            let canonical = canonical_delete(&event);
            endpoint.logical_encode_count += 1;
            return prepare_canonical(endpoint, &canonical, recipients);
        }
    }
    let _ = (endpoint, event, recipients);
    Err(EndpointError::ProductionGateClosed)
}

/// Processes a sealed receive only when endpoint and repository integration is reviewed.
///
/// # Errors
///
/// Always returns [`EndpointError::ProductionGateClosed`] in this milestone.
pub const fn receive(
    _endpoint: &mut SecureEndpoint,
    _exact_canonical_ciphertext_bytes: &[u8],
) -> Result<DurableReceive, EndpointError> {
    Err(EndpointError::ProductionGateClosed)
}

/// Returns the exact previously persisted bytes for an idempotent retry.
///
/// # Errors
///
/// Returns [`EndpointError::ProductionGateClosed`] in production. Internal
/// fixtures return [`EndpointError::UnknownOperation`] for an absent record.
pub fn retry_exact(
    endpoint: &SecureEndpoint,
    operation_id: DurableOperationId,
) -> Result<DurableSealedDelivery, EndpointError> {
    #[cfg(test)]
    {
        if endpoint.synthetic_fixture {
            return endpoint
                .outbox
                .get(&operation_id)
                .map(|attempt| attempt.delivery.clone())
                .ok_or(EndpointError::UnknownOperation);
        }
    }
    let _ = (endpoint, operation_id);
    Err(EndpointError::ProductionGateClosed)
}

/// Creates a fresh HPKE wrapper for route failover while retaining exact inner Olm bytes.
///
/// # Errors
///
/// Returns [`EndpointError::ProductionGateClosed`] in production. Internal
/// fixtures also reject missing operations, recipient changes, and wrap failures.
pub fn prepare_route_failover(
    endpoint: &mut SecureEndpoint,
    previous_operation_id: DurableOperationId,
    new_route: RecipientRoute,
) -> Result<DurableSealedDelivery, EndpointError> {
    #[cfg(test)]
    {
        if endpoint.synthetic_fixture {
            let previous = endpoint
                .outbox
                .get(&previous_operation_id)
                .ok_or(EndpointError::UnknownOperation)?;
            if previous.recipient_device != new_route.recipient_device {
                return Err(EndpointError::FailoverRecipientMismatch);
            }
            let inner = previous.inner_olm_ciphertext.clone();
            return create_attempt(endpoint, &new_route, inner);
        }
    }
    let _ = (endpoint, previous_operation_id, new_route);
    Err(EndpointError::ProductionGateClosed)
}

#[cfg(test)]
fn validate_recipients(recipients: &[RecipientRoute]) -> Result<(), EndpointError> {
    if recipients.is_empty() || recipients.len() > MAX_RECIPIENT_DEVICES {
        return Err(EndpointError::RecipientBounds);
    }
    let unique = recipients
        .iter()
        .map(RecipientRoute::recipient_device)
        .collect::<BTreeSet<_>>();
    if unique.len() != recipients.len() {
        return Err(EndpointError::RecipientBounds);
    }
    if recipients
        .iter()
        .any(|route| route.direction != RouteDirection::Outbound)
    {
        return Err(EndpointError::InvalidRoute);
    }
    Ok(())
}

#[cfg(test)]
fn canonical_dm(event: &DmTextEventV1) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(LOGICAL_DM_DOMAIN);
    bytes.extend_from_slice(&event.conversation_id.0);
    bytes.extend_from_slice(&event.event_id.0);
    bytes.extend_from_slice(&event.author_identity.to_bytes());
    bytes.extend_from_slice(&event.author_device.to_bytes());
    bytes.extend_from_slice(&event.author_manifest_generation.to_be_bytes());
    append_len_prefixed(&mut bytes, event.body.as_bytes());
    bytes.extend_from_slice(&event.authorization_signature);
    bytes
}

#[cfg(test)]
fn canonical_ack(event: &DeviceAckEventV1) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(LOGICAL_ACK_DOMAIN);
    bytes.extend_from_slice(&event.ack_event_id.0);
    bytes.extend_from_slice(&event.acknowledged_event_id.0);
    bytes.extend_from_slice(&event.acknowledging_identity.to_bytes());
    bytes.extend_from_slice(&event.acknowledging_device.to_bytes());
    bytes.extend_from_slice(&event.acknowledging_manifest_generation.to_be_bytes());
    bytes.extend_from_slice(&event.authorization_signature);
    bytes
}

#[cfg(test)]
fn canonical_delete(event: &DeleteOwnedEventV1) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(LOGICAL_DELETE_DOMAIN);
    bytes.extend_from_slice(&event.delete_event_id.0);
    bytes.extend_from_slice(&event.target_event_id.0);
    bytes.extend_from_slice(&event.author_identity.to_bytes());
    bytes.extend_from_slice(&event.requesting_device.to_bytes());
    bytes.extend_from_slice(&event.author_manifest_generation.to_be_bytes());
    bytes.extend_from_slice(&event.delete_owned_content_capability_commitment);
    bytes.extend_from_slice(&event.authorization_signature);
    bytes
}

#[cfg(test)]
fn append_len_prefixed(bytes: &mut Vec<u8>, value: &[u8]) {
    let len = u16::try_from(value.len()).expect("bounded endpoint values fit u16");
    bytes.extend_from_slice(&len.to_be_bytes());
    bytes.extend_from_slice(value);
}

#[cfg(test)]
fn prepare_canonical(
    endpoint: &mut SecureEndpoint,
    canonical: &[u8],
    recipients: Vec<RecipientRoute>,
) -> Result<Vec<DurableSealedDelivery>, EndpointError> {
    validate_recipients(&recipients)?;
    let mut deliveries = Vec::with_capacity(recipients.len());
    for route in recipients {
        let session = endpoint
            .sessions
            .get_mut(&route.recipient_device)
            .ok_or(EndpointError::MissingPairwiseSession)?;
        let message = session
            .encrypt(canonical)
            .map_err(|_| EndpointError::RatchetFailure)?;
        let (message_type, native_bytes) = message.to_parts();
        let mut inner = Vec::with_capacity(1 + 4 + native_bytes.len());
        inner.push(u8::try_from(message_type).map_err(|_| EndpointError::RatchetFailure)?);
        inner.extend_from_slice(
            &u32::try_from(native_bytes.len())
                .map_err(|_| EndpointError::EnvelopeBounds)?
                .to_be_bytes(),
        );
        inner.extend_from_slice(&native_bytes);
        deliveries.push(create_attempt(endpoint, &route, inner)?);
    }
    Ok(deliveries)
}

#[cfg(test)]
fn create_attempt(
    endpoint: &mut SecureEndpoint,
    route: &RecipientRoute,
    inner_olm_ciphertext: Vec<u8>,
) -> Result<DurableSealedDelivery, EndpointError> {
    let operation_id = next_synthetic_operation_id(endpoint, route.recipient_device);
    let path_ciphertext = wrap_route(operation_id, route, &inner_olm_ciphertext)?;
    let envelope = CarrierEnvelopeV1::new(
        WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
        route.lane,
        route.expiry.0,
        route.route_handle.0,
        path_ciphertext,
    )
    .map_err(|_| EndpointError::CanonicalEnvelopeFailure)?;
    let canonical = encode_v1(&envelope).map_err(|_| EndpointError::CanonicalEnvelopeFailure)?;
    let ciphertext = canonical.as_bytes().to_vec();
    if ciphertext.len() > MAX_SEALED_DELIVERY_BYTES {
        return Err(EndpointError::EnvelopeBounds);
    }
    let delivery = DurableSealedDelivery {
        durable_operation_id: operation_id,
        opaque_route_handle: route.route_handle,
        lane: route.lane,
        expiry: route.expiry,
        exact_canonical_ciphertext_bytes: ciphertext,
    };
    endpoint.outbox.insert(
        operation_id,
        AttemptRecord {
            recipient_device: route.recipient_device,
            inner_olm_ciphertext,
            delivery: delivery.clone(),
        },
    );
    Ok(delivery)
}

#[cfg(test)]
fn next_synthetic_operation_id(
    endpoint: &mut SecureEndpoint,
    recipient_device: DeviceId,
) -> DurableOperationId {
    endpoint.next_operation += 1;
    let mut hash = Sha256::new();
    hash.update(b"wobbegong.synthetic-test-operation-only\0");
    hash.update(endpoint.next_operation.to_be_bytes());
    hash.update(recipient_device.to_bytes());
    DurableOperationId(hash.finalize().into())
}

#[cfg(test)]
fn wrap_route(
    operation_id: DurableOperationId,
    route: &RecipientRoute,
    inner: &[u8],
) -> Result<Vec<u8>, EndpointError> {
    use hpke::Deserializable;

    let public_key = <RouteKem as hpke::Kem>::PublicKey::from_bytes(&route.recipient_prekey)
        .map_err(|_| EndpointError::InvalidRoute)?;
    let info = route_info(route);
    let aad = route_aad(operation_id, route);
    let (encapped, ciphertext) = single_shot_seal::<RouteAead, RouteKdf, RouteKem>(
        &OpModeS::Base,
        &public_key,
        &info,
        inner,
        &aad,
    )
    .map_err(|_| EndpointError::RouteWrapFailure)?;
    let encapped = encapped.to_bytes();
    let mut output = Vec::with_capacity(1 + 2 + encapped.len() + 4 + ciphertext.len());
    output.push(1);
    output.extend_from_slice(
        &u16::try_from(encapped.len())
            .map_err(|_| EndpointError::EnvelopeBounds)?
            .to_be_bytes(),
    );
    output.extend_from_slice(encapped.as_slice());
    output.extend_from_slice(
        &u32::try_from(ciphertext.len())
            .map_err(|_| EndpointError::EnvelopeBounds)?
            .to_be_bytes(),
    );
    output.extend_from_slice(&ciphertext);
    Ok(output)
}

#[cfg(test)]
fn route_info(route: &RecipientRoute) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(ROUTE_INFO_DOMAIN);
    info.extend_from_slice(&ROUTE_PROFILE_ID.to_be_bytes());
    info.extend_from_slice(&ROUTE_KEM_ID_X25519_HKDF_SHA256.to_be_bytes());
    info.extend_from_slice(&ROUTE_KDF_ID_HKDF_SHA256.to_be_bytes());
    info.extend_from_slice(&ROUTE_AEAD_ID_AES_128_GCM.to_be_bytes());
    info.extend_from_slice(&route.recipient_prekey);
    info.extend_from_slice(&route.route_epoch.to_be_bytes());
    info.push(route.direction as u8);
    info.extend_from_slice(&route.expiry.0.to_be_bytes());
    info
}

#[cfg(test)]
fn route_aad(operation_id: DurableOperationId, route: &RecipientRoute) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(ROUTE_AAD_DOMAIN);
    aad.extend_from_slice(&operation_id.0);
    aad.extend_from_slice(&route.route_handle.0);
    aad.push(route.lane as u8);
    aad.extend_from_slice(&route.expiry.0.to_be_bytes());
    aad
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use hpke::{OpModeR, single_shot_open};
    use vodozemac::olm::{Account, OlmMessage, SessionConfig};

    type RoutePrivateKey = <RouteKem as KemTrait>::PrivateKey;

    fn identity_root() -> IdentityRoot {
        IdentityRoot::from_bytes(SigningKey::from_bytes(&[77; 32]).verifying_key().to_bytes())
            .expect("valid Ed25519 identity root")
    }

    fn text_event() -> DmTextEventV1 {
        DmTextEventV1::from_signed_parts(
            ConversationId::from_bytes([1; 32]),
            EventId::from_bytes([2; 32]),
            identity_root(),
            DeviceId::from_bytes([3; 32]),
            1,
            "canonical once".to_owned(),
            [4; 64],
        )
        .unwrap()
    }

    fn outbound_session(sender: &Account, recipient: &mut Account) -> Session {
        recipient.generate_one_time_keys(1);
        let one_time_key = *recipient
            .one_time_keys()
            .values()
            .next()
            .expect("one-time key");
        sender
            .create_outbound_session(
                SessionConfig::version_1(),
                recipient.curve25519_key(),
                one_time_key,
            )
            .expect("valid independent Olm session")
    }

    fn route(device_byte: u8, handle_byte: u8, epoch: u64) -> (RecipientRoute, RoutePrivateKey) {
        let (private_key, public_key) = RouteKem::gen_keypair();
        let serialized = public_key.to_bytes();
        let mut prekey = [0_u8; 32];
        prekey.copy_from_slice(serialized.as_slice());
        let route = RecipientRoute::from_parts(
            DeviceId::from_bytes([device_byte; 32]),
            prekey,
            epoch,
            RouteDirection::Outbound,
            OpaqueRouteHandle::from_bytes([handle_byte; 32]),
            Lane::Standard,
            ExpiryBucket::new(900).unwrap(),
        )
        .unwrap();
        (route, private_key)
    }

    fn synthetic_endpoint(
        sessions: impl IntoIterator<Item = (DeviceId, Session)>,
    ) -> SecureEndpoint {
        SecureEndpoint {
            _provider_binding: core::marker::PhantomData,
            sessions: sessions.into_iter().collect(),
            outbox: BTreeMap::new(),
            synthetic_fixture: true,
            next_operation: 0,
            logical_encode_count: 0,
        }
    }

    fn unwrap_route(
        delivery: &DurableSealedDelivery,
        route: &RecipientRoute,
        private_key: &RoutePrivateKey,
    ) -> Result<Vec<u8>, hpke::HpkeError> {
        let carrier = decode_canonical_v1(
            delivery.exact_canonical_ciphertext_bytes(),
            DecodeLimits::default(),
        )
        .expect("strict canonical carrier envelope");
        let envelope = carrier.envelope();
        assert_eq!(envelope.lane(), Lane::Standard);
        let bytes = envelope.exact_canonical_ciphertext_bytes();
        assert_eq!(bytes[0], 1);
        let encapsulated_len = usize::from(u16::from_be_bytes([bytes[1], bytes[2]]));
        let encapsulated_start = 3;
        let encapsulated_end = encapsulated_start + encapsulated_len;
        let ciphertext_len = u32::from_be_bytes(
            bytes[encapsulated_end..encapsulated_end + 4]
                .try_into()
                .expect("four-byte test length"),
        ) as usize;
        let ciphertext_start = encapsulated_end + 4;
        assert_eq!(bytes.len(), ciphertext_start + ciphertext_len);
        let encapsulated = <RouteKem as KemTrait>::EncappedKey::from_bytes(
            &bytes[encapsulated_start..encapsulated_end],
        )
        .expect("valid encapsulated key");
        single_shot_open::<RouteAead, RouteKdf, RouteKem>(
            &OpModeR::Base,
            private_key,
            &encapsulated,
            &route_info(route),
            &bytes[ciphertext_start..],
            &route_aad(delivery.durable_operation_id(), route),
        )
    }

    fn decrypt_first_olm(recipient: &mut Account, sender: &Account, inner: &[u8]) -> Vec<u8> {
        assert!(inner.len() >= 5);
        let message_type = usize::from(inner[0]);
        let message_len = u32::from_be_bytes(inner[1..5].try_into().unwrap()) as usize;
        assert_eq!(inner.len(), 5 + message_len);
        let message =
            OlmMessage::from_parts(message_type, &inner[5..]).expect("native Olm encoding");
        let OlmMessage::PreKey(prekey) = message else {
            panic!("first fixture message must establish a prekey session");
        };
        recipient
            .create_inbound_session(SessionConfig::version_1(), sender.curve25519_key(), &prekey)
            .expect("independent recipient decrypts Vodozemac Olm")
            .plaintext
    }

    #[test]
    fn every_public_operation_remains_closed_on_locked_endpoint() {
        let mut endpoint = SecureEndpoint::locked();
        let event = text_event();
        assert_eq!(
            prepare_dm(&mut endpoint, event, Vec::new()),
            Err(EndpointError::ProductionGateClosed)
        );
        assert_eq!(
            retry_exact(&endpoint, DurableOperationId::from_bytes([1; 32])),
            Err(EndpointError::ProductionGateClosed)
        );
        assert_eq!(
            receive(&mut endpoint, &[1, 2, 3]),
            Err(EndpointError::ProductionGateClosed)
        );
    }

    #[test]
    fn logical_dm_is_encoded_once_and_independently_ratcheted_per_device() {
        let sender = Account::new();
        let mut bob = Account::new();
        let mut carol = Account::new();
        let bob_session = outbound_session(&sender, &mut bob);
        let carol_session = outbound_session(&sender, &mut carol);
        let bob_id = DeviceId::from_bytes([10; 32]);
        let carol_id = DeviceId::from_bytes([11; 32]);
        let mut endpoint = synthetic_endpoint([(bob_id, bob_session), (carol_id, carol_session)]);
        let (bob_route, bob_route_private) = route(10, 20, 1);
        let (carol_route, carol_route_private) = route(11, 21, 1);
        let event = text_event();
        let expected = canonical_dm(&event);

        let deliveries = prepare_dm(
            &mut endpoint,
            event,
            vec![bob_route.clone(), carol_route.clone()],
        )
        .unwrap();
        assert_eq!(endpoint.logical_encode_count, 1);
        assert_eq!(deliveries.len(), 2);

        let bob_inner = unwrap_route(&deliveries[0], &bob_route, &bob_route_private).unwrap();
        let carol_inner = unwrap_route(&deliveries[1], &carol_route, &carol_route_private).unwrap();
        assert_ne!(
            bob_inner, carol_inner,
            "recipient devices must not share ratchet ciphertext"
        );
        assert_eq!(decrypt_first_olm(&mut bob, &sender, &bob_inner), expected);
        assert_eq!(
            decrypt_first_olm(&mut carol, &sender, &carol_inner),
            expected
        );
    }

    #[test]
    fn exact_retry_reuses_bytes_while_failover_rewraps_same_inner() {
        let sender = Account::new();
        let mut recipient = Account::new();
        let session = outbound_session(&sender, &mut recipient);
        let recipient_id = DeviceId::from_bytes([10; 32]);
        let mut endpoint = synthetic_endpoint([(recipient_id, session)]);
        let (route_one, private_one) = route(10, 20, 1);
        let first = prepare_dm(&mut endpoint, text_event(), vec![route_one.clone()])
            .unwrap()
            .remove(0);

        let retry = retry_exact(&endpoint, first.durable_operation_id()).unwrap();
        assert_eq!(retry, first);

        let (route_two, private_two) = route(10, 22, 2);
        let failover = prepare_route_failover(
            &mut endpoint,
            first.durable_operation_id(),
            route_two.clone(),
        )
        .unwrap();
        assert_ne!(
            failover.durable_operation_id(),
            first.durable_operation_id()
        );
        assert_ne!(
            failover.exact_canonical_ciphertext_bytes(),
            first.exact_canonical_ciphertext_bytes()
        );
        let first_inner = unwrap_route(&first, &route_one, &private_one).unwrap();
        let failover_inner = unwrap_route(&failover, &route_two, &private_two).unwrap();
        assert_eq!(first_inner, failover_inner);

        let (wrong_recipient, _) = route(99, 24, 3);
        assert_eq!(
            prepare_route_failover(&mut endpoint, first.durable_operation_id(), wrong_recipient),
            Err(EndpointError::FailoverRecipientMismatch)
        );
    }

    #[test]
    fn route_metadata_is_bound_into_hpke_info_and_aad() {
        let sender = Account::new();
        let mut recipient = Account::new();
        let session = outbound_session(&sender, &mut recipient);
        let mut endpoint = synthetic_endpoint([(DeviceId::from_bytes([10; 32]), session)]);
        let (route, private_key) = route(10, 20, 1);
        let delivery = prepare_dm(&mut endpoint, text_event(), vec![route.clone()])
            .unwrap()
            .remove(0);
        assert!(unwrap_route(&delivery, &route, &private_key).is_ok());

        let mut wrong_epoch = route.clone();
        wrong_epoch.route_epoch += 1;
        assert!(unwrap_route(&delivery, &wrong_epoch, &private_key).is_err());

        let mut wrong_expiry = route;
        wrong_expiry.expiry = ExpiryBucket::new(901).unwrap();
        assert!(unwrap_route(&delivery, &wrong_expiry, &private_key).is_err());
    }

    #[test]
    fn bounds_duplicates_and_missing_sessions_fail_closed() {
        assert_eq!(
            DmTextEventV1::from_signed_parts(
                ConversationId::from_bytes([1; 32]),
                EventId::from_bytes([2; 32]),
                identity_root(),
                DeviceId::from_bytes([3; 32]),
                1,
                "x".repeat(MAX_TEXT_BODY_BYTES + 1),
                [4; 64],
            ),
            Err(EndpointError::TextBounds)
        );

        let sender = Account::new();
        let mut recipient = Account::new();
        let session = outbound_session(&sender, &mut recipient);
        let mut endpoint = synthetic_endpoint([(DeviceId::from_bytes([10; 32]), session)]);
        let (duplicate_route, _) = route(10, 20, 1);
        assert_eq!(
            prepare_dm(
                &mut endpoint,
                text_event(),
                vec![duplicate_route.clone(), duplicate_route],
            ),
            Err(EndpointError::RecipientBounds)
        );

        let (mut inbound_route, _) = route(10, 21, 2);
        inbound_route.direction = RouteDirection::Inbound;
        assert_eq!(
            prepare_dm(&mut endpoint, text_event(), vec![inbound_route]),
            Err(EndpointError::InvalidRoute)
        );

        let mut empty_endpoint = synthetic_endpoint([]);
        let (unknown_route, _) = route(10, 20, 1);
        assert_eq!(
            prepare_dm(&mut empty_endpoint, text_event(), vec![unknown_route]),
            Err(EndpointError::MissingPairwiseSession)
        );

        assert_eq!(
            RecipientRoute::from_parts(
                DeviceId::from_bytes([10; 32]),
                [0; 32],
                1,
                RouteDirection::Outbound,
                OpaqueRouteHandle::from_bytes([20; 32]),
                Lane::Standard,
                ExpiryBucket::new(900).unwrap(),
            ),
            Err(EndpointError::InvalidRoute)
        );
    }

    #[test]
    fn debug_output_never_contains_body_ciphertext_or_identifiers() {
        let event = text_event();
        let output = format!("{event:?}");
        assert!(output.contains("[redacted]"));
        assert!(!output.contains("canonical once"));

        let delivery = DurableSealedDelivery {
            durable_operation_id: DurableOperationId::from_bytes([0xAB; 32]),
            opaque_route_handle: OpaqueRouteHandle::from_bytes([0xCD; 32]),
            lane: Lane::Standard,
            expiry: ExpiryBucket::new(1).unwrap(),
            exact_canonical_ciphertext_bytes: vec![0xEF; 24],
        };
        let output = format!("{delivery:?}");
        assert!(!output.contains("171"));
        assert!(!output.contains("205"));
        assert!(!output.contains("239"));
    }

    #[test]
    fn endpoint_diagnostics_are_unique_bounded_codes() {
        let errors = [
            EndpointError::ProductionGateClosed,
            EndpointError::TextBounds,
            EndpointError::RecipientBounds,
            EndpointError::InvalidRoute,
            EndpointError::InvalidExpiry,
            EndpointError::MissingPairwiseSession,
            EndpointError::RatchetFailure,
            EndpointError::RouteWrapFailure,
            EndpointError::EnvelopeBounds,
            EndpointError::CanonicalEnvelopeFailure,
            EndpointError::UnknownOperation,
            EndpointError::FailoverRecipientMismatch,
            EndpointError::AuthorizationRejected,
            EndpointError::AuthorizationRollback,
            EndpointError::InvalidSessionState,
            EndpointError::InvalidStorageKey,
            EndpointError::StateSealFailure,
            EndpointError::EntropyUnavailable,
            EndpointError::RepositoryCommitFailure,
            EndpointError::EventReplay,
            EndpointError::PrekeyAlreadyConsumed,
            EndpointError::StateNonceReuse,
        ];
        let codes = errors
            .iter()
            .map(|error| error.code())
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(codes.len(), errors.len());
        for error in errors {
            let rendered = error.to_string();
            assert!(rendered.len() <= 40);
            assert!(rendered.contains(error.code()));
        }
    }
}
