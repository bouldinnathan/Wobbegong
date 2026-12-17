//! Versioned transport-neutral API for opaque, already sealed envelopes.
//!
//! This boundary deliberately contains no plaintext or endpoint-key type.
//! Carrier evidence ends at carrier acceptance/storage; only the endpoint can
//! verify a recipient-device acknowledgement.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

pub use wobbegong_secure_wire::Lane;
use wobbegong_secure_wire::{DecodeLimits, decode_canonical_v1};

/// Version of this carrier contract.
pub const CARRIER_API_VERSION: u16 = 1;
/// Whole-wire ceiling for one v1 canonical sealed envelope.
pub const MAX_WHOLE_WIRE_BYTES_V1: usize = 64 * 1024;
/// Bound on one receive call, independent of an adapter's smaller limit.
pub const MAX_RECEIVE_BATCH_V1: usize = 256;

macro_rules! opaque_identifier {
    ($name:ident, $size:expr, $error:ident) => {
        #[doc = "A random carrier-boundary identifier with redacted diagnostics."]
        #[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
        pub struct $name([u8; $size]);

        impl $name {
            /// Constructs an opaque identifier, rejecting the reserved all-zero value.
            ///
            /// # Errors
            ///
            /// Returns the corresponding invalid-identifier error for all zeroes.
            pub fn from_opaque_bytes(bytes: [u8; $size]) -> Result<Self, CarrierError> {
                if bytes == [0; $size] {
                    return Err(CarrierError::$error);
                }
                Ok(Self(bytes))
            }

            /// Returns the complete opaque value for exact protocol encoding.
            #[must_use]
            pub const fn as_bytes(self) -> [u8; $size] {
                self.0
            }
        }

        impl Debug for $name {
            fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    };
}

opaque_identifier!(DurableOperationId, 32, InvalidOperationId);
opaque_identifier!(OpaqueRouteHandle, 32, InvalidRouteHandle);
opaque_identifier!(OpaqueReceiptId, 32, InvalidReceiptId);
opaque_identifier!(OpaqueDeleteCapability, 32, InvalidDeleteCapability);

/// Coarse, nonzero expiry bucket visible to a carrier.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Expiry(u64);

impl Expiry {
    /// Constructs a nonzero Unix-millisecond expiry bucket.
    ///
    /// # Errors
    ///
    /// Zero is reserved and rejected.
    pub fn from_unix_ms_bucket(value: u64) -> Result<Self, CarrierError> {
        if value == 0 {
            return Err(CarrierError::InvalidExpiry);
        }
        Ok(Self(value))
    }

    /// Returns the encoded expiry bucket.
    #[must_use]
    pub const fn unix_ms_bucket(self) -> u64 {
        self.0
    }

    /// Returns whether this expiry is strictly before or equal to `now_ms`.
    #[must_use]
    pub const fn is_expired_at(self, now_ms: u64) -> bool {
        self.0 <= now_ms
    }
}

/// Exact canonical encrypted bytes accepted at the carrier boundary.
#[derive(Clone, Eq, PartialEq)]
pub struct ExactCiphertext {
    bytes: Vec<u8>,
    visible_route: [u8; 32],
    visible_lane: Lane,
    visible_expiry: u64,
}

impl ExactCiphertext {
    /// Validates and copies one exact canonical secure-wire v1 envelope.
    ///
    /// # Errors
    ///
    /// Every bounds, schema, profile, canonicality, or trailing-byte failure is
    /// exposed only as [`CarrierError::Malformed`]. Decoded visible fields are
    /// retained privately only to bind the complete submission; no decoded
    /// field is exposed by this carrier-facing type.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, CarrierError> {
        let canonical = decode_canonical_v1(bytes, DecodeLimits::default())
            .map_err(|_| CarrierError::Malformed)?;
        let envelope = canonical.envelope();
        Ok(Self {
            bytes: bytes.to_vec(),
            visible_route: *envelope.opaque_route_handle(),
            visible_lane: envelope.lane(),
            visible_expiry: envelope.expiry_bucket(),
        })
    }

    /// Borrows the exact bytes. Adapters must not translate or regenerate them.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the exact byte length.
    #[must_use]
    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    /// Ciphertext values are never empty after construction.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        false
    }
}

impl Debug for ExactCiphertext {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("ExactCiphertext")
            .field("bytes", &"[REDACTED]")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Complete v1 submit request. No semantic identifier or key is present.
#[derive(Clone, Eq, PartialEq)]
pub struct SealedSubmission {
    durable_operation_id: DurableOperationId,
    opaque_route_handle: OpaqueRouteHandle,
    lane: Lane,
    expiry: Expiry,
    exact_canonical_ciphertext_bytes: ExactCiphertext,
}

impl SealedSubmission {
    /// Builds a carrier submission directly from its operation id and canonical envelope.
    /// # Errors
    /// Rejects malformed envelopes and invalid visible route or expiry fields.
    pub fn from_canonical_ciphertext(
        durable_operation_id: DurableOperationId,
        ciphertext: &[u8],
    ) -> Result<Self, CarrierError> {
        let ciphertext = ExactCiphertext::from_canonical_bytes(ciphertext)?;
        Self::new(
            durable_operation_id,
            OpaqueRouteHandle::from_opaque_bytes(ciphertext.visible_route)?,
            ciphertext.visible_lane,
            Expiry::from_unix_ms_bucket(ciphertext.visible_expiry)?,
            ciphertext,
        )
    }

    /// Constructs the complete bounded carrier submit request and binds its
    /// duplicated visible fields to the canonical envelope.
    ///
    /// # Errors
    ///
    /// Any route, lane, or expiry mismatch fails with one bounded code.
    pub fn new(
        durable_operation_id: DurableOperationId,
        opaque_route_handle: OpaqueRouteHandle,
        lane: Lane,
        expiry: Expiry,
        exact_canonical_ciphertext_bytes: ExactCiphertext,
    ) -> Result<Self, CarrierError> {
        if opaque_route_handle.as_bytes() != exact_canonical_ciphertext_bytes.visible_route
            || lane != exact_canonical_ciphertext_bytes.visible_lane
            || expiry.unix_ms_bucket() != exact_canonical_ciphertext_bytes.visible_expiry
        {
            return Err(CarrierError::EnvelopeFieldMismatch);
        }
        Ok(Self {
            durable_operation_id,
            opaque_route_handle,
            lane,
            expiry,
            exact_canonical_ciphertext_bytes,
        })
    }

    /// Returns the random durable operation id.
    #[must_use]
    pub const fn durable_operation_id(&self) -> DurableOperationId {
        self.durable_operation_id
    }

    /// Returns the random route handle.
    #[must_use]
    pub const fn opaque_route_handle(&self) -> OpaqueRouteHandle {
        self.opaque_route_handle
    }

    /// Returns the coarse lane.
    #[must_use]
    pub const fn lane(&self) -> Lane {
        self.lane
    }

    /// Returns the coarse expiry bucket.
    #[must_use]
    pub const fn expiry(&self) -> Expiry {
        self.expiry
    }

    /// Borrows the exact canonical ciphertext bytes.
    #[must_use]
    pub const fn ciphertext(&self) -> &ExactCiphertext {
        &self.exact_canonical_ciphertext_bytes
    }
}

impl Debug for SealedSubmission {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("SealedSubmission")
            .field("durable_operation_id", &"[REDACTED]")
            .field("opaque_route_handle", &"[REDACTED]")
            .field("lane", &self.lane)
            .field("expiry", &self.expiry)
            .field(
                "exact_canonical_ciphertext_bytes",
                &self.exact_canonical_ciphertext_bytes,
            )
            .finish()
    }
}

/// Operations independently capability-gated by a carrier.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CarrierOperation {
    /// Check only local/static route suitability.
    Probe,
    /// Open adapter resources.
    Open,
    /// Submit sealed bytes.
    Submit,
    /// Receive sealed bytes.
    Receive,
    /// Reconcile a possibly ambiguous submission.
    QueryReconcile,
    /// Acknowledge or delete carrier-held opaque bytes.
    AckDelete,
    /// Attempt cancellation.
    Cancel,
    /// Return bounded carrier health.
    Health,
    /// Close adapter resources.
    Close,
}

/// Supported direction and duplex behavior.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Directionality {
    /// Submissions only.
    OutboundOnly,
    /// Receives only.
    InboundOnly,
    /// Bidirectional, but only one direction at a time.
    HalfDuplex,
    /// Concurrently bidirectional.
    FullDuplex,
}

/// Ordering semantics within one opaque route.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ordering {
    /// No ordering claim.
    Unordered,
    /// Submission order is retained per route while stored.
    PerRoute,
}

/// Carrier reliability semantics, not endpoint delivery semantics.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reliability {
    /// Best effort with no retained retry claim.
    BestEffort,
    /// Exact operation ids make duplicate carrier submission idempotent.
    IdempotentSubmit,
}

/// Durability claimed by the carrier itself.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum StoreForwardDurability {
    /// No store-and-forward promise.
    None,
    /// Volatile carrier storage.
    Volatile,
    /// Carrier claims durable opaque storage.
    Durable,
    /// A physical file can be moved outside endpoint control.
    Physical,
}

/// Fragment behavior. Fragment contents are still encrypted path envelopes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FragmentSupport {
    /// Whole envelopes only.
    None,
    /// Adapter accepts independently bounded encrypted fragments.
    EncryptedFragments { max_fragment_bytes: usize },
}

/// Coarse expected latency.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LatencyClass {
    /// Interactive online carrier.
    Interactive,
    /// Delayed store-and-forward carrier.
    Delayed,
    /// Human or physical handoff.
    Physical,
}

/// Strongest acknowledgement a carrier is allowed to issue.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierAcknowledgementLevel {
    /// No acknowledgement.
    None,
    /// The carrier accepted the opaque operation.
    Accepted,
    /// The carrier stored opaque bytes.
    Stored,
}

/// Cancellation semantics advertised before submission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelSemantics {
    /// Cancellation is unsupported.
    Unsupported,
    /// Cancellation may succeed until an irreversible handoff.
    BestEffortBeforeHandoff,
    /// Cancellation is idempotent until expiry.
    IdempotentUntilExpiry,
}

/// Validated, explicit carrier capabilities.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CarrierCapabilities {
    operations: BTreeSet<CarrierOperation>,
    lanes: BTreeSet<Lane>,
    directionality: Directionality,
    ordering: Ordering,
    reliability: Reliability,
    store_forward: StoreForwardDurability,
    max_whole_wire_bytes: usize,
    fragment_support: FragmentSupport,
    latency: LatencyClass,
    acknowledgement: CarrierAcknowledgementLevel,
    cancel_semantics: CancelSemantics,
    irreversible_handoff: bool,
}

impl CarrierCapabilities {
    /// Constructs and validates a v1 capability declaration.
    ///
    /// # Errors
    ///
    /// Empty lanes, invalid size limits, contradictory directions, fragments,
    /// cancellation, acknowledgement, or physical-handoff claims fail closed.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        operations: BTreeSet<CarrierOperation>,
        lanes: BTreeSet<Lane>,
        directionality: Directionality,
        ordering: Ordering,
        reliability: Reliability,
        store_forward: StoreForwardDurability,
        max_whole_wire_bytes: usize,
        fragment_support: FragmentSupport,
        latency: LatencyClass,
        acknowledgement: CarrierAcknowledgementLevel,
        cancel_semantics: CancelSemantics,
        irreversible_handoff: bool,
    ) -> Result<Self, CarrierError> {
        let fragments_valid = match fragment_support {
            FragmentSupport::None => true,
            FragmentSupport::EncryptedFragments { max_fragment_bytes } => {
                max_fragment_bytes > 0 && max_fragment_bytes <= max_whole_wire_bytes
            }
        };
        let submit = operations.contains(&CarrierOperation::Submit);
        let receive = operations.contains(&CarrierOperation::Receive);
        let cancel = operations.contains(&CarrierOperation::Cancel);
        let invalid = lanes.is_empty()
            || max_whole_wire_bytes == 0
            || max_whole_wire_bytes > MAX_WHOLE_WIRE_BYTES_V1
            || !fragments_valid
            || (directionality == Directionality::InboundOnly && submit)
            || (directionality == Directionality::OutboundOnly && receive)
            || (cancel_semantics == CancelSemantics::Unsupported && cancel)
            || (cancel_semantics != CancelSemantics::Unsupported && !cancel)
            || (acknowledgement != CarrierAcknowledgementLevel::None && !submit)
            || (store_forward == StoreForwardDurability::Physical
                && (!irreversible_handoff
                    || latency != LatencyClass::Physical
                    || directionality == Directionality::FullDuplex
                    || fragment_support != FragmentSupport::None));
        if invalid {
            return Err(CarrierError::InvalidCapabilities);
        }
        Ok(Self {
            operations,
            lanes,
            directionality,
            ordering,
            reliability,
            store_forward,
            max_whole_wire_bytes,
            fragment_support,
            latency,
            acknowledgement,
            cancel_semantics,
            irreversible_handoff,
        })
    }

    /// Returns whether an operation is declared.
    #[must_use]
    pub fn supports(&self, operation: CarrierOperation) -> bool {
        self.operations.contains(&operation)
    }

    /// Returns whether a lane is declared.
    #[must_use]
    pub fn supports_lane(&self, lane: Lane) -> bool {
        self.lanes.contains(&lane)
    }

    /// Returns the maximum complete v1 wire object size.
    #[must_use]
    pub const fn max_whole_wire_bytes(&self) -> usize {
        self.max_whole_wire_bytes
    }

    /// Returns the supported directionality.
    #[must_use]
    pub const fn directionality(&self) -> Directionality {
        self.directionality
    }

    /// Returns carrier-local ordering semantics.
    #[must_use]
    pub const fn ordering(&self) -> Ordering {
        self.ordering
    }

    /// Returns carrier-local reliability semantics.
    #[must_use]
    pub const fn reliability(&self) -> Reliability {
        self.reliability
    }

    /// Returns carrier-local store-and-forward durability.
    #[must_use]
    pub const fn store_forward(&self) -> StoreForwardDurability {
        self.store_forward
    }

    /// Returns fragment support.
    #[must_use]
    pub const fn fragment_support(&self) -> FragmentSupport {
        self.fragment_support
    }

    /// Returns the coarse latency class.
    #[must_use]
    pub const fn latency(&self) -> LatencyClass {
        self.latency
    }

    /// Returns the strongest carrier-only acknowledgement.
    #[must_use]
    pub const fn acknowledgement(&self) -> CarrierAcknowledgementLevel {
        self.acknowledgement
    }

    /// Returns declared cancellation semantics.
    #[must_use]
    pub const fn cancel_semantics(&self) -> CancelSemantics {
        self.cancel_semantics
    }

    /// Returns whether external handoff can become irreversible.
    #[must_use]
    pub const fn irreversible_handoff(&self) -> bool {
        self.irreversible_handoff
    }

    /// Validates one submission against these static capabilities and time.
    ///
    /// # Errors
    ///
    /// Unsupported submission, lane, size, or an expired request is rejected.
    pub fn validate_submission(
        &self,
        submission: &SealedSubmission,
        now_ms: u64,
    ) -> Result<(), CarrierError> {
        if !self.supports(CarrierOperation::Submit) {
            return Err(CarrierError::UnsupportedOperation);
        }
        if !self.supports_lane(submission.lane()) {
            return Err(CarrierError::UnsupportedLane);
        }
        if submission.ciphertext().len() > self.max_whole_wire_bytes {
            return Err(CarrierError::LimitExceeded);
        }
        if submission.expiry().is_expired_at(now_ms) {
            return Err(CarrierError::Expired);
        }
        Ok(())
    }
}

/// Carrier transport evidence. This is never endpoint acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierEvidence {
    /// Adapter accepted responsibility for the request.
    Accepted,
    /// Adapter reports the opaque bytes stored.
    Stored,
    /// Bytes crossed an irreversible handoff boundary.
    Irreversible,
}

/// Bounded opaque carrier receipt.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CarrierReceipt {
    operation_id: DurableOperationId,
    receipt_id: OpaqueReceiptId,
    evidence: CarrierEvidence,
}

impl CarrierReceipt {
    /// Constructs carrier-only evidence.
    #[must_use]
    pub const fn new(
        operation_id: DurableOperationId,
        receipt_id: OpaqueReceiptId,
        evidence: CarrierEvidence,
    ) -> Self {
        Self {
            operation_id,
            receipt_id,
            evidence,
        }
    }

    /// Returns the durable operation id.
    #[must_use]
    pub const fn operation_id(self) -> DurableOperationId {
        self.operation_id
    }

    /// Returns the opaque adapter receipt id.
    #[must_use]
    pub const fn receipt_id(self) -> OpaqueReceiptId {
        self.receipt_id
    }

    /// Returns carrier-only evidence.
    #[must_use]
    pub const fn evidence(self) -> CarrierEvidence {
        self.evidence
    }
}

impl Debug for CarrierReceipt {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CarrierReceipt")
            .field("operation_id", &"[REDACTED]")
            .field("receipt_id", &"[REDACTED]")
            .field("evidence", &self.evidence)
            .finish()
    }
}

/// Reconciliation result after an ambiguous or interrupted call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reconciliation {
    /// Carrier has no evidence; this is not permission to regenerate bytes.
    Unknown,
    /// Carrier is still processing the exact operation.
    Pending,
    /// Carrier accepted the exact operation.
    Accepted(CarrierReceipt),
    /// Carrier stored the exact operation.
    Stored(CarrierReceipt),
    /// External handoff is irreversible.
    Irreversible(CarrierReceipt),
    /// Carrier definitively rejected the operation.
    Rejected,
    /// Operation expired.
    Expired,
    /// Operation was cancelled before handoff.
    Cancelled,
    /// Cancellation was attempted after irreversible handoff.
    CancellationTooLate,
}

/// Outcome of a cancellation request.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CancelOutcome {
    /// Carrier deleted or retracted its retained opaque bytes.
    Cancelled,
    /// A previous cancellation already completed.
    AlreadyCancelled,
    /// Operation was unknown to this carrier.
    Unknown,
    /// External handoff made cancellation impossible.
    TooLateIrreversible,
}

/// Opaque deletion/acknowledgement request for carrier-held bytes.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct AckDeleteRequest {
    operation_id: DurableOperationId,
    delete_capability: OpaqueDeleteCapability,
}

impl AckDeleteRequest {
    /// Constructs a request containing no semantic deletion target.
    #[must_use]
    pub const fn new(
        operation_id: DurableOperationId,
        delete_capability: OpaqueDeleteCapability,
    ) -> Self {
        Self {
            operation_id,
            delete_capability,
        }
    }

    /// Returns the durable operation id.
    #[must_use]
    pub const fn operation_id(self) -> DurableOperationId {
        self.operation_id
    }

    /// Returns the random carrier deletion capability.
    #[must_use]
    pub const fn delete_capability(self) -> OpaqueDeleteCapability {
        self.delete_capability
    }
}

impl Debug for AckDeleteRequest {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("AckDeleteRequest([REDACTED])")
    }
}

/// Bounded health state without route, endpoint, or path details.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierHealth {
    /// Adapter is closed.
    Closed,
    /// Adapter is locally ready.
    Ready,
    /// Adapter is degraded and callers should reconcile outstanding work.
    Degraded,
}

/// Versioned carrier adapter contract.
pub trait CarrierAdapterV1 {
    /// Returns validated, static capabilities.
    fn capabilities(&self) -> &CarrierCapabilities;

    /// Performs a bounded local/static probe. Implementations must not log the handle.
    ///
    /// # Errors
    ///
    /// Returns a bounded code when closed, unsupported, expired, or unavailable.
    fn probe(&self, route: OpaqueRouteHandle, now_ms: u64) -> Result<bool, CarrierError>;

    /// Opens adapter resources.
    ///
    /// # Errors
    ///
    /// Returns a bounded code when resources cannot be opened safely.
    fn open(&mut self) -> Result<(), CarrierError>;

    /// Submits exact bytes. An ambiguous error requires query/reconciliation.
    ///
    /// # Errors
    ///
    /// Returns a bounded validation, availability, collision, or ambiguity code.
    fn submit(
        &mut self,
        submission: &SealedSubmission,
        now_ms: u64,
    ) -> Result<CarrierReceipt, CarrierError>;

    /// Receives bounded sealed requests with no plaintext projection.
    ///
    /// # Errors
    ///
    /// Returns a bounded code when closed, unsupported, or over limit.
    fn receive(
        &mut self,
        max_items: usize,
        now_ms: u64,
    ) -> Result<Vec<SealedSubmission>, CarrierError>;

    /// Reconciles one exact operation after restart or ambiguity.
    ///
    /// # Errors
    ///
    /// Returns a bounded code when reconciliation is unsupported or unavailable.
    fn query_reconcile(
        &mut self,
        operation_id: DurableOperationId,
        now_ms: u64,
    ) -> Result<Reconciliation, CarrierError>;

    /// Acknowledges/deletes only by a random carrier deletion capability.
    ///
    /// # Errors
    ///
    /// Returns a bounded code for unsupported, invalid, or unavailable deletion.
    fn ack_delete(&mut self, request: AckDeleteRequest) -> Result<bool, CarrierError>;

    /// Attempts cancellation and distinguishes irreversible handoff.
    ///
    /// # Errors
    ///
    /// Returns a bounded code when cancellation cannot be attempted safely.
    fn cancel(&mut self, operation_id: DurableOperationId) -> Result<CancelOutcome, CarrierError>;

    /// Returns bounded health with no diagnostic strings.
    fn health(&self) -> CarrierHealth;

    /// Closes adapter resources.
    ///
    /// # Errors
    ///
    /// Returns a bounded code when orderly close cannot be completed.
    fn close(&mut self) -> Result<(), CarrierError>;
}

/// Stable, non-sensitive carrier error codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierError {
    /// All-zero operation id.
    InvalidOperationId,
    /// All-zero route handle.
    InvalidRouteHandle,
    /// All-zero receipt id.
    InvalidReceiptId,
    /// All-zero deletion capability.
    InvalidDeleteCapability,
    /// Unknown lane number.
    InvalidLane,
    /// Zero expiry.
    InvalidExpiry,
    /// Contradictory capability declaration.
    InvalidCapabilities,
    /// Operation is not capability-declared.
    UnsupportedOperation,
    /// Lane is not supported.
    UnsupportedLane,
    /// A hard carrier limit was exceeded.
    LimitExceeded,
    /// Request expired before the operation.
    Expired,
    /// Adapter must be opened first.
    Closed,
    /// Exact operation id was reused with different bytes or fields.
    OperationCollision,
    /// External call outcome is ambiguous; query/reconcile is required.
    Ambiguous,
    /// Authentication failed without an oracle detail.
    AuthenticationFailed,
    /// Input is malformed or non-canonical.
    Malformed,
    /// Visible route, lane, or expiry differs from the canonical envelope.
    EnvelopeFieldMismatch,
    /// Bounded storage is full.
    CapacityExceeded,
    /// Required encrypted/durable platform backend is unavailable.
    SecureBackendUnavailable,
    /// Internal invariant failed closed.
    InvariantViolation,
}

impl CarrierError {
    /// Stable non-sensitive diagnostic code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidOperationId => "carrier.invalid_operation_id",
            Self::InvalidRouteHandle => "carrier.invalid_route_handle",
            Self::InvalidReceiptId => "carrier.invalid_receipt_id",
            Self::InvalidDeleteCapability => "carrier.invalid_delete_capability",
            Self::InvalidLane => "carrier.invalid_lane",
            Self::InvalidExpiry => "carrier.invalid_expiry",
            Self::InvalidCapabilities => "carrier.invalid_capabilities",
            Self::UnsupportedOperation => "carrier.unsupported_operation",
            Self::UnsupportedLane => "carrier.unsupported_lane",
            Self::LimitExceeded => "carrier.limit_exceeded",
            Self::Expired => "carrier.expired",
            Self::Closed => "carrier.closed",
            Self::OperationCollision => "carrier.operation_collision",
            Self::Ambiguous => "carrier.ambiguous",
            Self::AuthenticationFailed => "carrier.authentication_failed",
            Self::Malformed => "carrier.malformed",
            Self::EnvelopeFieldMismatch => "carrier.envelope_field_mismatch",
            Self::CapacityExceeded => "carrier.capacity_exceeded",
            Self::SecureBackendUnavailable => "carrier.secure_backend_unavailable",
            Self::InvariantViolation => "carrier.invariant_violation",
        }
    }
}

impl Display for CarrierError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for CarrierError {}

#[cfg(test)]
mod tests {
    use super::*;
    use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

    fn id(byte: u8) -> DurableOperationId {
        DurableOperationId::from_opaque_bytes([byte; 32]).expect("nonzero id")
    }

    fn route(byte: u8) -> OpaqueRouteHandle {
        OpaqueRouteHandle::from_opaque_bytes([byte; 32]).expect("nonzero route")
    }

    fn canonical(payload: &[u8], route_byte: u8, expiry: u64) -> Vec<u8> {
        encode_v1(
            &CarrierEnvelopeV1::new(
                WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                Lane::Standard,
                expiry,
                [route_byte; 32],
                payload.to_vec(),
            )
            .expect("wire envelope"),
        )
        .expect("canonical encoding")
        .into_bytes()
    }

    fn physical_capabilities() -> CarrierCapabilities {
        CarrierCapabilities::new(
            BTreeSet::from([
                CarrierOperation::Open,
                CarrierOperation::Submit,
                CarrierOperation::Receive,
                CarrierOperation::QueryReconcile,
                CarrierOperation::Close,
            ]),
            BTreeSet::from([Lane::Standard]),
            Directionality::HalfDuplex,
            Ordering::PerRoute,
            Reliability::IdempotentSubmit,
            StoreForwardDurability::Physical,
            MAX_WHOLE_WIRE_BYTES_V1,
            FragmentSupport::None,
            LatencyClass::Physical,
            CarrierAcknowledgementLevel::Stored,
            CancelSemantics::Unsupported,
            true,
        )
        .expect("valid physical capabilities")
    }

    #[test]
    fn opaque_inputs_are_nonzero_and_redacted() {
        assert_eq!(
            DurableOperationId::from_opaque_bytes([0; 32]),
            Err(CarrierError::InvalidOperationId)
        );
        assert_eq!(
            OpaqueRouteHandle::from_opaque_bytes([0; 32]),
            Err(CarrierError::InvalidRouteHandle)
        );
        let canonical = canonical(&[0x41; 32], 8, 9);
        let exact = ExactCiphertext::from_canonical_bytes(&canonical).expect("canonical");
        let submission = SealedSubmission::new(
            id(7),
            route(8),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(9).expect("expiry"),
            exact,
        )
        .expect("matching visible fields");
        let debug = format!("{submission:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("65, 65"));
        assert!(!debug.contains("7, 7"));
    }

    #[test]
    fn exact_ciphertext_requires_a_bounded_canonical_wire_envelope() {
        assert_eq!(
            ExactCiphertext::from_canonical_bytes(&[]),
            Err(CarrierError::Malformed)
        );
        assert_eq!(
            ExactCiphertext::from_canonical_bytes(&vec![0; MAX_WHOLE_WIRE_BYTES_V1 + 1]),
            Err(CarrierError::Malformed)
        );
        assert_eq!(
            ExactCiphertext::from_canonical_bytes(&[0x41; 32]),
            Err(CarrierError::Malformed)
        );
        let at_bound = canonical(&vec![7; 60_000], 1, 10_000);
        assert_eq!(at_bound.len(), MAX_WHOLE_WIRE_BYTES_V1);
        assert_eq!(
            ExactCiphertext::from_canonical_bytes(&at_bound)
                .expect("canonical at bound")
                .as_bytes(),
            at_bound
        );
    }

    #[test]
    fn contradictory_capabilities_fail_closed() {
        let result = CarrierCapabilities::new(
            BTreeSet::from([CarrierOperation::Submit]),
            BTreeSet::from([Lane::Standard]),
            Directionality::InboundOnly,
            Ordering::Unordered,
            Reliability::BestEffort,
            StoreForwardDurability::None,
            1,
            FragmentSupport::None,
            LatencyClass::Interactive,
            CarrierAcknowledgementLevel::Accepted,
            CancelSemantics::Unsupported,
            false,
        );
        assert_eq!(result, Err(CarrierError::InvalidCapabilities));
    }

    #[test]
    fn duplicated_visible_fields_must_match_the_canonical_envelope() {
        let exact = ExactCiphertext::from_canonical_bytes(&canonical(&[1], 2, 100))
            .expect("canonical ciphertext");
        assert_eq!(
            SealedSubmission::new(
                id(1),
                route(3),
                Lane::Standard,
                Expiry::from_unix_ms_bucket(100).expect("expiry"),
                exact.clone(),
            ),
            Err(CarrierError::EnvelopeFieldMismatch)
        );
        assert_eq!(
            SealedSubmission::new(
                id(1),
                route(2),
                Lane::Standard,
                Expiry::from_unix_ms_bucket(101).expect("expiry"),
                exact,
            ),
            Err(CarrierError::EnvelopeFieldMismatch)
        );
    }

    #[test]
    fn physical_capability_requires_irreversible_bounded_whole_envelopes() {
        let capabilities = physical_capabilities();
        assert!(capabilities.irreversible_handoff());
        assert_eq!(capabilities.fragment_support(), FragmentSupport::None);
        assert_ne!(
            capabilities.acknowledgement(),
            CarrierAcknowledgementLevel::None
        );
    }

    #[test]
    fn expiry_is_checked_before_carrier_submission() {
        let submission = SealedSubmission::new(
            id(1),
            route(2),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(100).expect("expiry"),
            ExactCiphertext::from_canonical_bytes(&canonical(&[3], 2, 100))
                .expect("canonical ciphertext"),
        )
        .expect("matching visible fields");
        assert_eq!(
            physical_capabilities().validate_submission(&submission, 100),
            Err(CarrierError::Expired)
        );
    }
}
