//! Fail-closed transport-neutral orchestration for sealed carrier envelopes.
//!
//! The public constructor deliberately has no production encryption permit.
//! Therefore no release caller can queue or dispatch an envelope until a later
//! reviewed endpoint-cryptography integration changes this crate. Carrier
//! ports receive only [`OpaqueEnvelope`] values and opaque route handles; this
//! crate has no semantic event, content-key, identity, room, or decrypt API.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use wobbegong_protocol::HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES;
pub use wobbegong_protocol::{Lane, OpaqueEnvelope};

/// Hard ceiling on retained delivery records in one process-local core.
pub const HARD_MAX_DELIVERIES: usize = 4_096;
/// Hard ceiling on aggregate retained ciphertext bytes.
pub const HARD_MAX_BUFFERED_CIPHERTEXT_BYTES: usize = 64 * 1_024 * 1_024;
/// No reviewed endpoint encryption profile is selected in this repository.
pub const ENDPOINT_ENCRYPTION_AVAILABLE: bool = false;
/// No reviewed path-wrapper encryption profile is selected in this repository.
pub const PATH_ENCRYPTION_AVAILABLE: bool = false;
/// No reviewed encrypted local-state profile is selected in this repository.
pub const ENCRYPTED_LOCAL_STATE_AVAILABLE: bool = false;
/// Remote submission remains disabled until all required crypto boundaries exist.
pub const PRODUCTION_REMOTE_SEND_ENABLED: bool = false;

/// Fixed adapter-local identifier; never a user, device, or room identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct AdapterId([u8; 16]);

impl AdapterId {
    /// Creates a nonzero adapter-local identifier.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidAdapterId`] for the reserved all-zero value.
    pub fn from_local_bytes(bytes: [u8; 16]) -> Result<Self, CoreError> {
        if bytes == [0; 16] {
            return Err(CoreError::InvalidAdapterId);
        }
        Ok(Self(bytes))
    }

    /// Returns the complete adapter-local identifier.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 16] {
        self.0
    }
}

/// Opaque, path-specific next-hop handle.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct RouteHandle([u8; 32]);

impl RouteHandle {
    /// Creates a nonzero opaque route handle.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidRouteCapability`] for the all-zero value.
    pub fn from_opaque_bytes(bytes: [u8; 32]) -> Result<Self, CoreError> {
        if bytes == [0; 32] {
            return Err(CoreError::InvalidRouteCapability);
        }
        Ok(Self(bytes))
    }

    /// Returns the opaque handle bytes for one selected adapter.
    #[must_use]
    pub const fn as_bytes(self) -> [u8; 32] {
        self.0
    }
}

impl Debug for RouteHandle {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("RouteHandle([REDACTED])")
    }
}

/// Operations that a carrier independently declares.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum CarrierOperation {
    /// Submit an outbound sealed envelope.
    Submit,
    /// Attempt to retract a previously accepted submission.
    Cancel,
    /// Receive sealed envelopes.
    Receive,
    /// Probe a remote path before submission.
    RemoteProbe,
    /// Report meaningful live path health.
    LiveHealth,
}

/// Direction supported by a carrier profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Directionality {
    /// The carrier can only send away from this endpoint.
    OutboundOnly,
    /// The carrier can only deliver into this endpoint.
    InboundOnly,
    /// The carrier alternates direction and is not concurrently duplex.
    HalfDuplex,
    /// The carrier supports concurrent bidirectional use.
    FullDuplex,
}

/// Coarse delivery behavior; this is not a recipient-delivery guarantee.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierMode {
    /// A transient online path.
    Online,
    /// A delayed carrier-managed store-and-forward path.
    StoreAndForward,
    /// An irreversible or manually moved physical bundle.
    PhysicalHandoff,
}

/// Validated, adapter-declared capabilities used before any submission.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CarrierProfile {
    adapter_id: AdapterId,
    lanes: BTreeSet<Lane>,
    operations: BTreeSet<CarrierOperation>,
    directionality: Directionality,
    mode: CarrierMode,
    max_ciphertext_bytes: usize,
    max_in_flight: usize,
}

impl CarrierProfile {
    /// Creates a bounded carrier profile.
    ///
    /// `max_ciphertext_bytes` is an in-process ciphertext bound, not a link MTU
    /// or encoded-wire-size claim. Fragmentation requires a future wire codec.
    ///
    /// # Errors
    ///
    /// Rejects empty lanes, zero/oversized limits, direction/operation
    /// contradictions, and live or retractable claims for physical handoff.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        adapter_id: AdapterId,
        lanes: BTreeSet<Lane>,
        operations: BTreeSet<CarrierOperation>,
        directionality: Directionality,
        mode: CarrierMode,
        max_ciphertext_bytes: usize,
        max_in_flight: usize,
    ) -> Result<Self, CoreError> {
        if lanes.is_empty()
            || max_ciphertext_bytes == 0
            || max_ciphertext_bytes > HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES
            || max_in_flight == 0
            || max_in_flight > HARD_MAX_DELIVERIES
            || (directionality == Directionality::InboundOnly
                && operations.contains(&CarrierOperation::Submit))
            || (directionality == Directionality::OutboundOnly
                && operations.contains(&CarrierOperation::Receive))
            || (mode == CarrierMode::PhysicalHandoff
                && (directionality == Directionality::FullDuplex
                    || operations.contains(&CarrierOperation::Cancel)
                    || operations.contains(&CarrierOperation::RemoteProbe)
                    || operations.contains(&CarrierOperation::LiveHealth)))
        {
            return Err(CoreError::InvalidCarrierProfile);
        }
        Ok(Self {
            adapter_id,
            lanes,
            operations,
            directionality,
            mode,
            max_ciphertext_bytes,
            max_in_flight,
        })
    }

    /// Returns the adapter-local identifier.
    #[must_use]
    pub const fn adapter_id(&self) -> AdapterId {
        self.adapter_id
    }

    /// Returns whether this profile declares one operation.
    #[must_use]
    pub fn supports_operation(&self, operation: CarrierOperation) -> bool {
        self.operations.contains(&operation)
    }

    /// Returns the carrier's directionality.
    #[must_use]
    pub const fn directionality(&self) -> Directionality {
        self.directionality
    }

    /// Returns the carrier's coarse delivery mode.
    #[must_use]
    pub const fn mode(&self) -> CarrierMode {
        self.mode
    }

    fn validate_submission(&self, lane: Lane, ciphertext_bytes: usize) -> Result<(), CoreError> {
        if !self.operations.contains(&CarrierOperation::Submit)
            || self.directionality == Directionality::InboundOnly
        {
            return Err(CoreError::CarrierOperationUnsupported);
        }
        if !self.lanes.contains(&lane) {
            return Err(CoreError::LaneUnsupported);
        }
        if ciphertext_bytes > self.max_ciphertext_bytes {
            return Err(CoreError::CarrierLimitExceeded);
        }
        Ok(())
    }
}

/// Expiring authority for one opaque carrier route and lane.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RouteCapability {
    adapter_id: AdapterId,
    handle: RouteHandle,
    lane: Lane,
    expires_at_ms: u64,
    max_ciphertext_bytes: usize,
}

impl Debug for RouteCapability {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RouteCapability")
            .field("adapter_id", &self.adapter_id)
            .field("handle", &"[REDACTED]")
            .field("lane", &self.lane)
            .field("expires_at_ms", &self.expires_at_ms)
            .field("max_ciphertext_bytes", &self.max_ciphertext_bytes)
            .finish()
    }
}

impl RouteCapability {
    /// Creates a narrow route capability.
    ///
    /// # Errors
    ///
    /// Rejects zero expiry and zero/oversized ciphertext authority.
    pub fn new(
        adapter_id: AdapterId,
        handle: RouteHandle,
        lane: Lane,
        expires_at_ms: u64,
        max_ciphertext_bytes: usize,
    ) -> Result<Self, CoreError> {
        if expires_at_ms == 0
            || max_ciphertext_bytes == 0
            || max_ciphertext_bytes > HARD_MAX_ENVELOPE_CIPHERTEXT_BYTES
        {
            return Err(CoreError::InvalidRouteCapability);
        }
        Ok(Self {
            adapter_id,
            handle,
            lane,
            expires_at_ms,
            max_ciphertext_bytes,
        })
    }

    /// Returns the adapter permitted to consume this capability.
    #[must_use]
    pub const fn adapter_id(self) -> AdapterId {
        self.adapter_id
    }

    /// Returns the opaque next-hop handle.
    #[must_use]
    pub const fn handle(self) -> RouteHandle {
        self.handle
    }

    /// Returns the only scheduling lane permitted by this capability.
    #[must_use]
    pub const fn lane(self) -> Lane {
        self.lane
    }
}

/// Process-local idempotency identity for one delivery attempt.
///
/// The same value is presented on an exact retry. It is monotonic and never
/// reused during one core lifetime, but is not a durable or globally unique
/// identifier; durable adapters need a future persisted operation identity.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct DeliveryId(u64);

impl DeliveryId {
    /// Returns the local monotonic value.
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// Distinct, honest stages of outbound delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DeliveryState {
    /// Retained locally and not accepted by a carrier.
    Queued,
    /// A carrier call may have created state, but no valid receipt is retained.
    ///
    /// The delivery is fenced from retry until a matching receipt is
    /// reconciled or the envelope expires.
    SubmissionAmbiguous,
    /// A cancellation may have succeeded, but the carrier did not prove its
    /// terminal outcome. Further cancellation is fenced until reconciliation.
    CancellationAmbiguous,
    /// The carrier definitively reports that retraction is no longer possible.
    CancellationTooLate,
    /// Accepted by a carrier, with no durable-storage claim.
    CarrierAccepted,
    /// Reported stored by the carrier, not acknowledged by the recipient.
    CarrierStored,
    /// Carrier reports partial progress only.
    PartiallyDelivered,
    /// Reserved for a future independently authenticated device acknowledgement.
    DeviceAcknowledged,
    /// Carrier policy rejected the submission.
    BlockedByPolicy,
    /// The selected carrier became unavailable.
    Unavailable,
    /// The envelope or route capability expired.
    Expired,
    /// Locally cancelled or affirmatively retracted by a capable carrier.
    Cancelled,
}

impl DeliveryState {
    fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::DeviceAcknowledged | Self::BlockedByPolicy | Self::Expired | Self::Cancelled
        )
    }
}

/// Fixed carrier-local receipt identifier.
#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub struct CarrierReceiptId([u8; 32]);

impl CarrierReceiptId {
    /// Creates a nonzero carrier receipt identifier.
    ///
    /// # Errors
    ///
    /// Rejects the all-zero sentinel.
    pub fn from_opaque_bytes(bytes: [u8; 32]) -> Result<Self, CoreError> {
        if bytes == [0; 32] {
            return Err(CoreError::InvalidCarrierReceipt);
        }
        Ok(Self(bytes))
    }
}

impl Debug for CarrierReceiptId {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CarrierReceiptId([REDACTED])")
    }
}

/// Carrier-local acceptance level, never a device acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierAcceptance {
    /// Carrier accepted responsibility for an online submission attempt.
    Accepted,
    /// Carrier claims it retained the sealed submission.
    Stored,
    /// Carrier reports bounded partial progress.
    Partial,
}

/// Receipt returned by one adapter for one local delivery.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CarrierReceipt {
    id: CarrierReceiptId,
    delivery_id: DeliveryId,
    acceptance: CarrierAcceptance,
}

impl Debug for CarrierReceipt {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("CarrierReceipt")
            .field("id", &"[REDACTED]")
            .field("delivery_id", &self.delivery_id)
            .field("acceptance", &self.acceptance)
            .finish()
    }
}

impl CarrierReceipt {
    /// Creates a carrier-local receipt bound to one delivery.
    #[must_use]
    pub const fn new(
        id: CarrierReceiptId,
        delivery_id: DeliveryId,
        acceptance: CarrierAcceptance,
    ) -> Self {
        Self {
            id,
            delivery_id,
            acceptance,
        }
    }

    /// Returns the receipt identifier.
    #[must_use]
    pub const fn id(self) -> CarrierReceiptId {
        self.id
    }

    /// Returns the delivery this adapter says it accepted.
    #[must_use]
    pub const fn delivery_id(self) -> DeliveryId {
        self.delivery_id
    }
}

/// Read-only sealed submission visible to an adapter.
pub struct CarrierSubmission<'a> {
    delivery_id: DeliveryId,
    route_handle: RouteHandle,
    envelope: &'a OpaqueEnvelope,
}

impl CarrierSubmission<'_> {
    /// Returns the local opaque delivery identifier.
    #[must_use]
    pub const fn delivery_id(&self) -> DeliveryId {
        self.delivery_id
    }

    /// Returns the route-local opaque handle.
    #[must_use]
    pub const fn route_handle(&self) -> RouteHandle {
        self.route_handle
    }

    /// Returns the already sealed envelope. No decrypt accessor exists.
    #[must_use]
    pub const fn envelope(&self) -> &OpaqueEnvelope {
        self.envelope
    }
}

/// Non-secret, bounded carrier submission result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierSubmitOutcome {
    /// The carrier produced a receipt.
    Accepted(CarrierReceipt),
    /// No carrier state was created; retry may be attempted later.
    Deferred,
    /// Carrier policy definitively blocks this route/submission without
    /// creating submission state.
    BlockedByPolicy,
}

/// Result of a supported cancellation attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierCancelOutcome {
    /// Carrier affirmatively retracted its retained attempt.
    Cancelled,
    /// Handoff already happened and cannot be retracted.
    TooLate,
}

/// Bounded carrier failures without attacker-controlled diagnostic strings.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierFailure {
    /// The carrier is unavailable and definitively created no operation state.
    Unavailable,
    /// The carrier cannot accept more work and created no operation state.
    Backpressure,
    /// The operation is unsupported and created no operation state.
    Unsupported,
    /// Adapter state failed without proving that no submission was accepted.
    FailedClosed,
}

/// Narrow carrier boundary. It has no semantic content or key methods.
pub trait CarrierPort {
    /// Returns the validated profile implemented by this port.
    fn profile(&self) -> &CarrierProfile;

    /// Submits an already sealed envelope.
    ///
    /// # Errors
    ///
    /// Returns a bounded [`CarrierFailure`] without dynamic carrier text.
    fn submit(
        &mut self,
        submission: CarrierSubmission<'_>,
    ) -> Result<CarrierSubmitOutcome, CarrierFailure>;

    /// Attempts cancellation when the profile explicitly supports it.
    /// Implementations must treat the retained receipt as an exact idempotency
    /// key. `Cancelled` and `TooLate` are definitive; `FailedClosed` means the
    /// result requires later reconciliation.
    ///
    /// # Errors
    ///
    /// Returns [`CarrierFailure::Unsupported`] by default or another bounded
    /// carrier failure from an implementing adapter.
    fn cancel(
        &mut self,
        _receipt: &CarrierReceipt,
    ) -> Result<CarrierCancelOutcome, CarrierFailure> {
        Err(CarrierFailure::Unsupported)
    }
}

/// Process-local retention limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoreLimits {
    max_deliveries: usize,
    max_buffered_ciphertext_bytes: usize,
}

impl CoreLimits {
    /// Creates safe nonzero limits beneath the hard ceilings.
    ///
    /// # Errors
    ///
    /// Rejects zero and protocol-hard-limit-exceeding values.
    pub fn new(
        max_deliveries: usize,
        max_buffered_ciphertext_bytes: usize,
    ) -> Result<Self, CoreError> {
        if max_deliveries == 0
            || max_deliveries > HARD_MAX_DELIVERIES
            || max_buffered_ciphertext_bytes == 0
            || max_buffered_ciphertext_bytes > HARD_MAX_BUFFERED_CIPHERTEXT_BYTES
        {
            return Err(CoreError::InvalidLimits);
        }
        Ok(Self {
            max_deliveries,
            max_buffered_ciphertext_bytes,
        })
    }
}

impl Default for CoreLimits {
    fn default() -> Self {
        Self {
            max_deliveries: 1_024,
            max_buffered_ciphertext_bytes: 16 * 1_024 * 1_024,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EncryptionGate {
    Unavailable,
    #[cfg(test)]
    SyntheticTestOnly,
}

#[derive(Clone, Debug)]
struct DeliveryRecord {
    route: RouteCapability,
    envelope: OpaqueEnvelope,
    ciphertext_bytes: usize,
    state: DeliveryState,
    receipt: Option<CarrierReceipt>,
}

/// Bounded in-process delivery orchestrator.
pub struct MessagingCore {
    limits: CoreLimits,
    records: BTreeMap<DeliveryId, DeliveryRecord>,
    buffered_ciphertext_bytes: usize,
    next_delivery_id: u64,
    encryption_gate: EncryptionGate,
}

impl MessagingCore {
    /// Creates a production-disabled messaging core.
    ///
    /// There is intentionally no public method to enable encryption or remote
    /// submission. [`Self::queue_encrypted`] returns
    /// [`CoreError::EncryptionUnavailable`] until a later reviewed integration
    /// changes this boundary.
    ///
    /// # Errors
    ///
    /// Returns [`CoreError::InvalidLimits`] when limits exceed hard ceilings.
    pub fn new(limits: CoreLimits) -> Result<Self, CoreError> {
        let limits = CoreLimits::new(limits.max_deliveries, limits.max_buffered_ciphertext_bytes)?;
        Ok(Self {
            limits,
            records: BTreeMap::new(),
            buffered_ciphertext_bytes: 0,
            next_delivery_id: 1,
            encryption_gate: EncryptionGate::Unavailable,
        })
    }

    #[cfg(test)]
    fn new_for_synthetic_tests(limits: CoreLimits) -> Result<Self, CoreError> {
        let mut core = Self::new(limits)?;
        core.encryption_gate = EncryptionGate::SyntheticTestOnly;
        Ok(core)
    }

    /// Retains an envelope only after the production encryption gate opens.
    ///
    /// In the current build this always fails before retaining or inspecting
    /// caller-controlled envelope details.
    ///
    /// # Errors
    ///
    /// Returns a fail-closed encryption, expiry, capability, or bound error.
    pub fn queue_encrypted(
        &mut self,
        envelope: OpaqueEnvelope,
        route: RouteCapability,
        now_ms: u64,
    ) -> Result<DeliveryId, CoreError> {
        if self.encryption_gate == EncryptionGate::Unavailable {
            return Err(CoreError::EncryptionUnavailable);
        }
        if envelope.lane != route.lane
            || route.expires_at_ms <= now_ms
            || envelope.expires_at_ms <= now_ms
        {
            return Err(CoreError::InvalidOrExpiredRoute);
        }
        let ciphertext_bytes = envelope.frames().iter().try_fold(0_usize, |total, frame| {
            total.checked_add(frame.ciphertext().len())
        });
        let ciphertext_bytes = ciphertext_bytes.ok_or(CoreError::SizeOverflow)?;
        if ciphertext_bytes == 0 || ciphertext_bytes > route.max_ciphertext_bytes {
            return Err(CoreError::RouteLimitExceeded);
        }
        if self.records.len() >= self.limits.max_deliveries {
            return Err(CoreError::DeliveryTableFull);
        }
        let next_buffered = self
            .buffered_ciphertext_bytes
            .checked_add(ciphertext_bytes)
            .ok_or(CoreError::SizeOverflow)?;
        if next_buffered > self.limits.max_buffered_ciphertext_bytes {
            return Err(CoreError::CiphertextBufferFull);
        }
        let delivery_id = DeliveryId(self.next_delivery_id);
        self.next_delivery_id = self
            .next_delivery_id
            .checked_add(1)
            .ok_or(CoreError::DeliveryIdExhausted)?;
        self.records.insert(
            delivery_id,
            DeliveryRecord {
                route,
                envelope,
                ciphertext_bytes,
                state: DeliveryState::Queued,
                receipt: None,
            },
        );
        self.buffered_ciphertext_bytes = next_buffered;
        Ok(delivery_id)
    }

    /// Submits one queued sealed envelope through a compatible carrier.
    ///
    /// # Errors
    ///
    /// Rejects unavailable encryption, unknown/nonretryable deliveries, expired
    /// routes, mismatched capabilities, duplicate receipts, and carrier errors.
    /// A carrier response that cannot prove whether it accepted the operation
    /// fences the record in [`DeliveryState::SubmissionAmbiguous`].
    pub fn dispatch<P: CarrierPort>(
        &mut self,
        delivery_id: DeliveryId,
        port: &mut P,
        now_ms: u64,
    ) -> Result<DeliveryState, CoreError> {
        if self.encryption_gate == EncryptionGate::Unavailable {
            return Err(CoreError::EncryptionUnavailable);
        }
        let record = self
            .records
            .get(&delivery_id)
            .ok_or(CoreError::UnknownDelivery)?;
        if !matches!(
            record.state,
            DeliveryState::Queued | DeliveryState::Unavailable
        ) {
            return Err(CoreError::InvalidDeliveryTransition);
        }
        if record.route.expires_at_ms <= now_ms || record.envelope.expires_at_ms <= now_ms {
            self.records
                .get_mut(&delivery_id)
                .ok_or(CoreError::UnknownDelivery)?
                .state = DeliveryState::Expired;
            return Ok(DeliveryState::Expired);
        }
        let profile = port.profile();
        if profile.adapter_id != record.route.adapter_id {
            return Err(CoreError::AdapterMismatch);
        }
        profile.validate_submission(record.envelope.lane, record.ciphertext_bytes)?;
        if record.ciphertext_bytes > record.route.max_ciphertext_bytes {
            return Err(CoreError::RouteLimitExceeded);
        }
        let in_flight = self
            .records
            .values()
            .filter(|candidate| {
                candidate.route.adapter_id == profile.adapter_id
                    && matches!(
                        candidate.state,
                        DeliveryState::SubmissionAmbiguous
                            | DeliveryState::CancellationAmbiguous
                            | DeliveryState::CancellationTooLate
                            | DeliveryState::CarrierAccepted
                            | DeliveryState::CarrierStored
                            | DeliveryState::PartiallyDelivered
                    )
            })
            .count();
        if in_flight >= profile.max_in_flight {
            return Err(CoreError::CarrierInFlightFull);
        }
        let profile_adapter_id = profile.adapter_id;
        let outcome = port.submit(CarrierSubmission {
            delivery_id,
            route_handle: record.route.handle,
            envelope: &record.envelope,
        });
        self.apply_submit_outcome(delivery_id, profile_adapter_id, outcome)
    }

    fn apply_submit_outcome(
        &mut self,
        delivery_id: DeliveryId,
        adapter_id: AdapterId,
        outcome: Result<CarrierSubmitOutcome, CarrierFailure>,
    ) -> Result<DeliveryState, CoreError> {
        match outcome {
            Ok(CarrierSubmitOutcome::Accepted(receipt)) => {
                if receipt.delivery_id != delivery_id {
                    self.records
                        .get_mut(&delivery_id)
                        .ok_or(CoreError::UnknownDelivery)?
                        .state = DeliveryState::SubmissionAmbiguous;
                    return Err(CoreError::InvalidCarrierReceipt);
                }
                if self.records.values().any(|candidate| {
                    candidate.route.adapter_id == adapter_id
                        && candidate
                            .receipt
                            .is_some_and(|existing| existing.id == receipt.id)
                }) {
                    self.records
                        .get_mut(&delivery_id)
                        .ok_or(CoreError::UnknownDelivery)?
                        .state = DeliveryState::SubmissionAmbiguous;
                    return Err(CoreError::DuplicateCarrierReceipt);
                }
                let state = delivery_state_for_acceptance(receipt.acceptance);
                let record = self
                    .records
                    .get_mut(&delivery_id)
                    .ok_or(CoreError::UnknownDelivery)?;
                record.receipt = Some(receipt);
                record.state = state;
                Ok(state)
            }
            Ok(CarrierSubmitOutcome::Deferred) => {
                self.records
                    .get_mut(&delivery_id)
                    .ok_or(CoreError::UnknownDelivery)?
                    .state = DeliveryState::Queued;
                Ok(DeliveryState::Queued)
            }
            Ok(CarrierSubmitOutcome::BlockedByPolicy) => {
                self.records
                    .get_mut(&delivery_id)
                    .ok_or(CoreError::UnknownDelivery)?
                    .state = DeliveryState::BlockedByPolicy;
                Ok(DeliveryState::BlockedByPolicy)
            }
            Err(CarrierFailure::Unavailable) => {
                self.records
                    .get_mut(&delivery_id)
                    .ok_or(CoreError::UnknownDelivery)?
                    .state = DeliveryState::Unavailable;
                Err(CoreError::CarrierUnavailable)
            }
            Err(CarrierFailure::Backpressure) => Err(CoreError::CarrierBackpressure),
            Err(CarrierFailure::Unsupported) => Err(CoreError::CarrierOperationUnsupported),
            Err(CarrierFailure::FailedClosed) => {
                self.records
                    .get_mut(&delivery_id)
                    .ok_or(CoreError::UnknownDelivery)?
                    .state = DeliveryState::SubmissionAmbiguous;
                Err(CoreError::CarrierSubmissionAmbiguous)
            }
        }
    }

    /// Reconciles a fenced submission with a matching carrier receipt.
    ///
    /// Receipt identifiers are unique within one adapter, not globally across
    /// unrelated adapters. Reconciliation can establish only carrier-local
    /// progress and can never create a recipient-device acknowledgement.
    /// This method does not query or authenticate a carrier: a trusted future
    /// integration must supply an externally established receipt.
    ///
    /// # Errors
    ///
    /// Rejects nonambiguous deliveries, mismatched or reused receipts, and an
    /// unavailable production encryption integration.
    pub fn reconcile_ambiguous_submission(
        &mut self,
        delivery_id: DeliveryId,
        receipt: CarrierReceipt,
    ) -> Result<DeliveryState, CoreError> {
        if self.encryption_gate == EncryptionGate::Unavailable {
            return Err(CoreError::EncryptionUnavailable);
        }
        let record = self
            .records
            .get(&delivery_id)
            .ok_or(CoreError::UnknownDelivery)?;
        if record.state != DeliveryState::SubmissionAmbiguous {
            return Err(CoreError::InvalidDeliveryTransition);
        }
        if receipt.delivery_id != delivery_id {
            return Err(CoreError::InvalidCarrierReceipt);
        }
        let adapter_id = record.route.adapter_id;
        if self.records.iter().any(|(candidate_id, candidate)| {
            *candidate_id != delivery_id
                && candidate.route.adapter_id == adapter_id
                && candidate
                    .receipt
                    .is_some_and(|existing| existing.id == receipt.id)
        }) {
            return Err(CoreError::DuplicateCarrierReceipt);
        }
        let state = delivery_state_for_acceptance(receipt.acceptance);
        let record = self
            .records
            .get_mut(&delivery_id)
            .ok_or(CoreError::UnknownDelivery)?;
        record.receipt = Some(receipt);
        record.state = state;
        Ok(state)
    }

    /// Applies duplicate, reordered, or advancing carrier-local progress.
    ///
    /// Progress must repeat the exact retained receipt identifier and delivery.
    /// Stale or duplicate acceptance levels are idempotent. A carrier can only
    /// advance among partial, accepted, and carrier-stored states; it can never
    /// create [`DeliveryState::DeviceAcknowledged`].
    ///
    /// # Errors
    ///
    /// Rejects unknown deliveries, mismatched receipts, and non-carrier states.
    pub fn record_carrier_progress(
        &mut self,
        delivery_id: DeliveryId,
        receipt: CarrierReceipt,
    ) -> Result<DeliveryState, CoreError> {
        let record = self
            .records
            .get_mut(&delivery_id)
            .ok_or(CoreError::UnknownDelivery)?;
        let retained = record.receipt.ok_or(CoreError::InvalidDeliveryTransition)?;
        if receipt.delivery_id != delivery_id || receipt.id != retained.id {
            return Err(CoreError::InvalidCarrierReceipt);
        }
        if !matches!(
            record.state,
            DeliveryState::CarrierAccepted
                | DeliveryState::CarrierStored
                | DeliveryState::PartiallyDelivered
        ) {
            return Err(CoreError::InvalidDeliveryTransition);
        }
        if carrier_acceptance_rank(receipt.acceptance)
            > carrier_acceptance_rank(retained.acceptance)
        {
            record.receipt = Some(receipt);
            record.state = delivery_state_for_acceptance(receipt.acceptance);
        }
        Ok(record.state)
    }

    /// Cancels locally queued work or asks a capable carrier to retract it.
    ///
    /// Physical/manual handoff profiles normally omit `Cancel`, so their
    /// accepted submissions honestly return an unsupported error.
    ///
    /// # Errors
    ///
    /// Rejects unknown/terminal deliveries, adapter mismatches, unsupported
    /// cancellation, and inconclusive carrier failures.
    pub fn cancel<P: CarrierPort>(
        &mut self,
        delivery_id: DeliveryId,
        port: &mut P,
    ) -> Result<CarrierCancelOutcome, CoreError> {
        let record = self
            .records
            .get(&delivery_id)
            .ok_or(CoreError::UnknownDelivery)?;
        if record.state == DeliveryState::Queued || record.state == DeliveryState::Unavailable {
            self.records
                .get_mut(&delivery_id)
                .ok_or(CoreError::UnknownDelivery)?
                .state = DeliveryState::Cancelled;
            return Ok(CarrierCancelOutcome::Cancelled);
        }
        if matches!(
            record.state,
            DeliveryState::SubmissionAmbiguous
                | DeliveryState::CancellationAmbiguous
                | DeliveryState::CancellationTooLate
        ) {
            return Err(CoreError::InvalidDeliveryTransition);
        }
        if record.state.is_terminal() {
            return Err(CoreError::InvalidDeliveryTransition);
        }
        let profile = port.profile();
        if profile.adapter_id != record.route.adapter_id {
            return Err(CoreError::AdapterMismatch);
        }
        if !profile.operations.contains(&CarrierOperation::Cancel) {
            return Err(CoreError::CarrierOperationUnsupported);
        }
        let receipt = record.receipt.ok_or(CoreError::InvalidDeliveryTransition)?;
        match port.cancel(&receipt) {
            Ok(CarrierCancelOutcome::Cancelled) => {
                self.records
                    .get_mut(&delivery_id)
                    .ok_or(CoreError::UnknownDelivery)?
                    .state = DeliveryState::Cancelled;
                Ok(CarrierCancelOutcome::Cancelled)
            }
            Ok(CarrierCancelOutcome::TooLate) => {
                self.records
                    .get_mut(&delivery_id)
                    .ok_or(CoreError::UnknownDelivery)?
                    .state = DeliveryState::CancellationTooLate;
                Ok(CarrierCancelOutcome::TooLate)
            }
            Err(CarrierFailure::Unavailable) => Err(CoreError::CarrierUnavailable),
            Err(CarrierFailure::Backpressure) => Err(CoreError::CarrierBackpressure),
            Err(CarrierFailure::Unsupported) => Err(CoreError::CarrierOperationUnsupported),
            Err(CarrierFailure::FailedClosed) => {
                let record = self
                    .records
                    .get_mut(&delivery_id)
                    .ok_or(CoreError::UnknownDelivery)?;
                record.state = DeliveryState::CancellationAmbiguous;
                Err(CoreError::CarrierCancellationAmbiguous)
            }
        }
    }

    /// Reconciles a fenced cancellation with one definitive carrier outcome.
    ///
    /// This method does not query or authenticate a carrier. A trusted future
    /// integration must establish the outcome before calling it.
    ///
    /// # Errors
    ///
    /// Rejects nonambiguous deliveries or an unavailable production encryption
    /// integration.
    pub fn reconcile_ambiguous_cancellation(
        &mut self,
        delivery_id: DeliveryId,
        outcome: CarrierCancelOutcome,
    ) -> Result<DeliveryState, CoreError> {
        if self.encryption_gate == EncryptionGate::Unavailable {
            return Err(CoreError::EncryptionUnavailable);
        }
        let record = self
            .records
            .get_mut(&delivery_id)
            .ok_or(CoreError::UnknownDelivery)?;
        if record.state != DeliveryState::CancellationAmbiguous {
            return Err(CoreError::InvalidDeliveryTransition);
        }
        record.state = match outcome {
            CarrierCancelOutcome::Cancelled => DeliveryState::Cancelled,
            CarrierCancelOutcome::TooLate => DeliveryState::CancellationTooLate,
        };
        Ok(record.state)
    }

    /// Expires every nonterminal record whose envelope or route has elapsed.
    pub fn expire(&mut self, now_ms: u64) {
        for record in self.records.values_mut() {
            if !record.state.is_terminal()
                && (record.route.expires_at_ms <= now_ms || record.envelope.expires_at_ms <= now_ms)
            {
                record.state = DeliveryState::Expired;
            }
        }
    }

    /// Removes one terminal delivery and releases its retained ciphertext.
    ///
    /// Delivery identifiers are never reused, so removal cannot create an ABA
    /// alias within one core lifetime. A future durable implementation still
    /// needs bounded authenticated tombstones for restart-safe exact replay.
    ///
    /// # Errors
    ///
    /// Rejects unknown or nonterminal deliveries and any internal accounting
    /// inconsistency before mutating state.
    pub fn retire_terminal(&mut self, delivery_id: DeliveryId) -> Result<DeliveryState, CoreError> {
        let record = self
            .records
            .get(&delivery_id)
            .ok_or(CoreError::UnknownDelivery)?;
        if !record.state.is_terminal() {
            return Err(CoreError::InvalidDeliveryTransition);
        }
        let state = record.state;
        let next_buffered = self
            .buffered_ciphertext_bytes
            .checked_sub(record.ciphertext_bytes)
            .ok_or(CoreError::AccountingInvariantViolated)?;
        self.records
            .remove(&delivery_id)
            .ok_or(CoreError::UnknownDelivery)?;
        self.buffered_ciphertext_bytes = next_buffered;
        Ok(state)
    }

    /// Returns one delivery's current state.
    #[must_use]
    pub fn state(&self, delivery_id: DeliveryId) -> Option<DeliveryState> {
        self.records.get(&delivery_id).map(|record| record.state)
    }

    /// Returns the number of retained records.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Returns whether no records are retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }

    /// Returns aggregate retained ciphertext bytes.
    #[must_use]
    pub const fn buffered_ciphertext_bytes(&self) -> usize {
        self.buffered_ciphertext_bytes
    }
}

/// Fail-closed messaging-core errors with no dynamic carrier text.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoreError {
    /// No reviewed endpoint/path encryption integration exists.
    EncryptionUnavailable,
    /// Adapter identifier is the reserved zero value.
    InvalidAdapterId,
    /// Carrier profile is internally unsafe or unbounded.
    InvalidCarrierProfile,
    /// Route capability is malformed.
    InvalidRouteCapability,
    /// Route capability or envelope has expired or uses another lane.
    InvalidOrExpiredRoute,
    /// Process-local limits are invalid.
    InvalidLimits,
    /// Delivery table is full.
    DeliveryTableFull,
    /// Aggregate retained ciphertext is full.
    CiphertextBufferFull,
    /// Route-specific ciphertext authority was exceeded.
    RouteLimitExceeded,
    /// Carrier-specific ciphertext authority was exceeded.
    CarrierLimitExceeded,
    /// Carrier has no remaining declared in-flight capacity.
    CarrierInFlightFull,
    /// Selected carrier does not support the lane.
    LaneUnsupported,
    /// Selected carrier does not support the requested operation.
    CarrierOperationUnsupported,
    /// Port and route capability name different adapters.
    AdapterMismatch,
    /// Delivery identifier is unknown.
    UnknownDelivery,
    /// Delivery state cannot perform the requested transition.
    InvalidDeliveryTransition,
    /// Carrier receipt is malformed or bound to another delivery.
    InvalidCarrierReceipt,
    /// One carrier receipt was reused across deliveries.
    DuplicateCarrierReceipt,
    /// Carrier is unavailable.
    CarrierUnavailable,
    /// Carrier applied backpressure without accepting state.
    CarrierBackpressure,
    /// Carrier may have accepted a submission but returned no valid receipt.
    CarrierSubmissionAmbiguous,
    /// Carrier may have applied cancellation but returned no definitive result.
    CarrierCancellationAmbiguous,
    /// Checked size arithmetic overflowed.
    SizeOverflow,
    /// Local delivery identifiers were exhausted.
    DeliveryIdExhausted,
    /// Internal retained-ciphertext accounting was inconsistent.
    AccountingInvariantViolated,
}

impl Display for CoreError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::EncryptionUnavailable => "reviewed endpoint encryption is unavailable",
            Self::InvalidAdapterId => "invalid adapter identifier",
            Self::InvalidCarrierProfile => "invalid carrier profile",
            Self::InvalidRouteCapability => "invalid route capability",
            Self::InvalidOrExpiredRoute => "route is invalid or expired",
            Self::InvalidLimits => "invalid messaging-core limits",
            Self::DeliveryTableFull => "delivery table is full",
            Self::CiphertextBufferFull => "ciphertext buffer is full",
            Self::RouteLimitExceeded => "route ciphertext limit exceeded",
            Self::CarrierLimitExceeded => "carrier ciphertext limit exceeded",
            Self::CarrierInFlightFull => "carrier in-flight limit reached",
            Self::LaneUnsupported => "carrier lane unsupported",
            Self::CarrierOperationUnsupported => "carrier operation unsupported",
            Self::AdapterMismatch => "carrier adapter mismatch",
            Self::UnknownDelivery => "unknown delivery",
            Self::InvalidDeliveryTransition => "invalid delivery transition",
            Self::InvalidCarrierReceipt => "invalid carrier receipt",
            Self::DuplicateCarrierReceipt => "duplicate carrier receipt",
            Self::CarrierUnavailable => "carrier unavailable",
            Self::CarrierBackpressure => "carrier backpressure",
            Self::CarrierSubmissionAmbiguous => "carrier submission outcome is ambiguous",
            Self::CarrierCancellationAmbiguous => "carrier cancellation outcome is ambiguous",
            Self::SizeOverflow => "size overflow",
            Self::DeliveryIdExhausted => "delivery identifier exhausted",
            Self::AccountingInvariantViolated => "ciphertext accounting invariant violated",
        })
    }
}

impl Error for CoreError {}

const fn carrier_acceptance_rank(acceptance: CarrierAcceptance) -> u8 {
    match acceptance {
        CarrierAcceptance::Partial => 1,
        CarrierAcceptance::Accepted => 2,
        CarrierAcceptance::Stored => 3,
    }
}

const fn delivery_state_for_acceptance(acceptance: CarrierAcceptance) -> DeliveryState {
    match acceptance {
        CarrierAcceptance::Partial => DeliveryState::PartiallyDelivered,
        CarrierAcceptance::Accepted => DeliveryState::CarrierAccepted,
        CarrierAcceptance::Stored => DeliveryState::CarrierStored,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wobbegong_protocol::{CiphertextFrame, OpaqueId, PaddingClass};

    fn adapter(byte: u8) -> AdapterId {
        AdapterId::from_local_bytes([byte; 16]).expect("nonzero adapter")
    }

    fn handle(byte: u8) -> RouteHandle {
        RouteHandle::from_opaque_bytes([byte; 32]).expect("nonzero route")
    }

    fn envelope(sequence: u64, lane: Lane, bytes: usize, expires_at_ms: u64) -> OpaqueEnvelope {
        let frame_byte = sequence.to_be_bytes()[7].max(1);
        let frame = CiphertextFrame::from_crypto_output(
            OpaqueId::from_random_bytes([frame_byte; 32]).expect("nonzero frame id"),
            "synthetic-test-only/v1",
            vec![0xA5; bytes],
        )
        .expect("bounded synthetic ciphertext");
        OpaqueEnvelope::new(
            OpaqueId::from_random_bytes([0x55; 32]).expect("path id"),
            1,
            sequence,
            1,
            expires_at_ms,
            lane,
            PaddingClass::Kibi4,
            vec![frame],
        )
        .expect("synthetic envelope")
    }

    fn route(adapter_id: AdapterId, lane: Lane, expires_at_ms: u64) -> RouteCapability {
        RouteCapability::new(adapter_id, handle(0x33), lane, expires_at_ms, 4_096)
            .expect("valid route")
    }

    fn profile(
        adapter_id: AdapterId,
        lane: Lane,
        mode: CarrierMode,
        cancellable: bool,
    ) -> CarrierProfile {
        let mut operations = BTreeSet::from([CarrierOperation::Submit]);
        if cancellable {
            operations.insert(CarrierOperation::Cancel);
        }
        CarrierProfile::new(
            adapter_id,
            BTreeSet::from([lane]),
            operations,
            Directionality::OutboundOnly,
            mode,
            4_096,
            2,
        )
        .expect("valid profile")
    }

    struct FakeCarrier {
        profile: CarrierProfile,
        outcome: Result<CarrierSubmitOutcome, CarrierFailure>,
        cancel_outcome: Result<CarrierCancelOutcome, CarrierFailure>,
        submissions: usize,
        cancellations: usize,
    }

    impl CarrierPort for FakeCarrier {
        fn profile(&self) -> &CarrierProfile {
            &self.profile
        }

        fn submit(
            &mut self,
            submission: CarrierSubmission<'_>,
        ) -> Result<CarrierSubmitOutcome, CarrierFailure> {
            self.submissions += 1;
            if let Ok(CarrierSubmitOutcome::Accepted(receipt)) = self.outcome {
                return Ok(CarrierSubmitOutcome::Accepted(CarrierReceipt::new(
                    receipt.id,
                    submission.delivery_id(),
                    receipt.acceptance,
                )));
            }
            self.outcome
        }

        fn cancel(
            &mut self,
            _receipt: &CarrierReceipt,
        ) -> Result<CarrierCancelOutcome, CarrierFailure> {
            self.cancellations += 1;
            self.cancel_outcome
        }
    }

    fn fake_carrier(profile: CarrierProfile, acceptance: CarrierAcceptance) -> FakeCarrier {
        FakeCarrier {
            profile,
            outcome: Ok(CarrierSubmitOutcome::Accepted(CarrierReceipt::new(
                CarrierReceiptId::from_opaque_bytes([0x77; 32]).expect("receipt"),
                DeliveryId(999),
                acceptance,
            ))),
            cancel_outcome: Ok(CarrierCancelOutcome::Cancelled),
            submissions: 0,
            cancellations: 0,
        }
    }

    #[test]
    fn production_core_has_no_encryption_or_send_enable_path() {
        assert_eq!(
            [
                ENDPOINT_ENCRYPTION_AVAILABLE,
                PATH_ENCRYPTION_AVAILABLE,
                ENCRYPTED_LOCAL_STATE_AVAILABLE,
                PRODUCTION_REMOTE_SEND_ENABLED,
            ],
            [false; 4]
        );
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new(CoreLimits::default()).unwrap();
        assert_eq!(
            core.queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10
            ),
            Err(CoreError::EncryptionUnavailable)
        );
        assert!(core.is_empty());
        assert_eq!(core.buffered_ciphertext_bytes(), 0);
    }

    #[test]
    fn malformed_identifiers_profiles_routes_and_limits_fail_closed() {
        assert_eq!(
            AdapterId::from_local_bytes([0; 16]),
            Err(CoreError::InvalidAdapterId)
        );
        assert_eq!(
            RouteHandle::from_opaque_bytes([0; 32]),
            Err(CoreError::InvalidRouteCapability)
        );
        assert_eq!(
            CarrierReceiptId::from_opaque_bytes([0; 32]),
            Err(CoreError::InvalidCarrierReceipt)
        );
        assert_eq!(CoreLimits::new(0, 1), Err(CoreError::InvalidLimits));
        assert_eq!(CoreLimits::new(1, 0), Err(CoreError::InvalidLimits));
        assert!(
            CarrierProfile::new(
                adapter(1),
                BTreeSet::new(),
                BTreeSet::new(),
                Directionality::InboundOnly,
                CarrierMode::PhysicalHandoff,
                1,
                1,
            )
            .is_err()
        );
        assert!(
            CarrierProfile::new(
                adapter(1),
                BTreeSet::from([Lane::Event]),
                BTreeSet::from([CarrierOperation::Receive]),
                Directionality::OutboundOnly,
                CarrierMode::Online,
                1,
                1,
            )
            .is_err()
        );
        assert!(
            CarrierProfile::new(
                adapter(1),
                BTreeSet::from([Lane::Event]),
                BTreeSet::from([CarrierOperation::Submit, CarrierOperation::LiveHealth]),
                Directionality::OutboundOnly,
                CarrierMode::PhysicalHandoff,
                1,
                1,
            )
            .is_err()
        );
    }

    #[test]
    fn carrier_receipts_never_become_device_acknowledgements() {
        for (index, acceptance, expected) in [
            (
                1,
                CarrierAcceptance::Accepted,
                DeliveryState::CarrierAccepted,
            ),
            (2, CarrierAcceptance::Stored, DeliveryState::CarrierStored),
            (
                3,
                CarrierAcceptance::Partial,
                DeliveryState::PartiallyDelivered,
            ),
        ] {
            let adapter_id = adapter(index);
            let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
            let id = core
                .queue_encrypted(
                    envelope(index.into(), Lane::Event, 32, 1_000),
                    route(adapter_id, Lane::Event, 1_000),
                    10,
                )
                .unwrap();
            let mut carrier = fake_carrier(
                profile(adapter_id, Lane::Event, CarrierMode::Online, true),
                acceptance,
            );
            assert_eq!(core.dispatch(id, &mut carrier, 20), Ok(expected));
            assert_eq!(core.state(id), Some(expected));
            assert_ne!(expected, DeliveryState::DeviceAcknowledged);
        }
    }

    #[test]
    fn carrier_progress_is_monotonic_idempotent_and_never_a_device_ack() {
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
        let id = core
            .queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        let mut carrier = fake_carrier(
            profile(adapter_id, Lane::Event, CarrierMode::Online, true),
            CarrierAcceptance::Partial,
        );
        assert_eq!(
            core.dispatch(id, &mut carrier, 20),
            Ok(DeliveryState::PartiallyDelivered)
        );
        let receipt_id = CarrierReceiptId::from_opaque_bytes([0x77; 32]).unwrap();
        let accepted = CarrierReceipt::new(receipt_id, id, CarrierAcceptance::Accepted);
        assert_eq!(
            core.record_carrier_progress(id, accepted),
            Ok(DeliveryState::CarrierAccepted)
        );
        let stale = CarrierReceipt::new(receipt_id, id, CarrierAcceptance::Partial);
        assert_eq!(
            core.record_carrier_progress(id, stale),
            Ok(DeliveryState::CarrierAccepted)
        );
        let stored = CarrierReceipt::new(receipt_id, id, CarrierAcceptance::Stored);
        assert_eq!(
            core.record_carrier_progress(id, stored),
            Ok(DeliveryState::CarrierStored)
        );
        assert_ne!(core.state(id), Some(DeliveryState::DeviceAcknowledged));
        let wrong_receipt = CarrierReceipt::new(
            CarrierReceiptId::from_opaque_bytes([0x44; 32]).unwrap(),
            id,
            CarrierAcceptance::Stored,
        );
        assert_eq!(
            core.record_carrier_progress(id, wrong_receipt),
            Err(CoreError::InvalidCarrierReceipt)
        );
    }

    #[test]
    fn route_adapter_lane_size_and_expiry_are_checked_before_carrier() {
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
        assert_eq!(
            core.queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Control, 1_000),
                10,
            ),
            Err(CoreError::InvalidOrExpiredRoute)
        );
        assert_eq!(
            core.queue_encrypted(
                envelope(2, Lane::Event, 32, 10),
                route(adapter_id, Lane::Event, 1_000),
                10,
            ),
            Err(CoreError::InvalidOrExpiredRoute)
        );
        let id = core
            .queue_encrypted(
                envelope(3, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        let mut wrong = fake_carrier(
            profile(adapter(2), Lane::Event, CarrierMode::Online, true),
            CarrierAcceptance::Accepted,
        );
        assert_eq!(
            core.dispatch(id, &mut wrong, 20),
            Err(CoreError::AdapterMismatch)
        );
        assert_eq!(wrong.submissions, 0);
    }

    #[test]
    fn delivery_and_ciphertext_bounds_precede_retention() {
        let limits = CoreLimits::new(1, 40).unwrap();
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new_for_synthetic_tests(limits).unwrap();
        let first = core
            .queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        assert_eq!(core.state(first), Some(DeliveryState::Queued));
        assert_eq!(core.buffered_ciphertext_bytes(), 32);
        assert_eq!(
            core.queue_encrypted(
                envelope(2, Lane::Event, 1, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            ),
            Err(CoreError::DeliveryTableFull)
        );
    }

    #[test]
    fn deferred_and_backpressured_submissions_create_no_carrier_state() {
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
        let id = core
            .queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        let mut carrier = FakeCarrier {
            profile: profile(adapter_id, Lane::Event, CarrierMode::StoreAndForward, false),
            outcome: Ok(CarrierSubmitOutcome::Deferred),
            cancel_outcome: Err(CarrierFailure::Unsupported),
            submissions: 0,
            cancellations: 0,
        };
        assert_eq!(
            core.dispatch(id, &mut carrier, 20),
            Ok(DeliveryState::Queued)
        );
        carrier.outcome = Err(CarrierFailure::Backpressure);
        assert_eq!(
            core.dispatch(id, &mut carrier, 20),
            Err(CoreError::CarrierBackpressure)
        );
        assert_eq!(core.state(id), Some(DeliveryState::Queued));
    }

    #[test]
    fn physical_handoff_cannot_claim_retraction() {
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
        let id = core
            .queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        let mut carrier = fake_carrier(
            profile(adapter_id, Lane::Event, CarrierMode::PhysicalHandoff, false),
            CarrierAcceptance::Stored,
        );
        assert_eq!(
            core.dispatch(id, &mut carrier, 20),
            Ok(DeliveryState::CarrierStored)
        );
        assert_eq!(
            core.cancel(id, &mut carrier),
            Err(CoreError::CarrierOperationUnsupported)
        );
        assert_eq!(carrier.cancellations, 0);
        assert_eq!(core.state(id), Some(DeliveryState::CarrierStored));
    }

    #[test]
    fn cancellable_carrier_and_local_queue_have_distinct_paths() {
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
        let queued = core
            .queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        let accepted = core
            .queue_encrypted(
                envelope(2, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        let mut carrier = fake_carrier(
            profile(adapter_id, Lane::Event, CarrierMode::Online, true),
            CarrierAcceptance::Accepted,
        );
        assert_eq!(
            core.cancel(queued, &mut carrier),
            Ok(CarrierCancelOutcome::Cancelled)
        );
        assert_eq!(carrier.cancellations, 0);
        assert_eq!(
            core.dispatch(accepted, &mut carrier, 20),
            Ok(DeliveryState::CarrierAccepted)
        );
        assert_eq!(
            core.cancel(accepted, &mut carrier),
            Ok(CarrierCancelOutcome::Cancelled)
        );
        assert_eq!(carrier.cancellations, 1);
        assert_eq!(core.state(accepted), Some(DeliveryState::Cancelled));
    }

    #[test]
    fn expiry_is_explicit_and_terminal() {
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
        let id = core
            .queue_encrypted(
                envelope(1, Lane::Event, 32, 100),
                route(adapter_id, Lane::Event, 200),
                10,
            )
            .unwrap();
        core.expire(100);
        assert_eq!(core.state(id), Some(DeliveryState::Expired));
        let mut carrier = fake_carrier(
            profile(adapter_id, Lane::Event, CarrierMode::Online, true),
            CarrierAcceptance::Accepted,
        );
        assert_eq!(
            core.dispatch(id, &mut carrier, 100),
            Err(CoreError::InvalidDeliveryTransition)
        );
        assert_eq!(carrier.submissions, 0);
    }

    #[test]
    fn unavailable_submission_retries_the_same_delivery_operation() {
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
        let id = core
            .queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        let mut carrier = FakeCarrier {
            profile: profile(adapter_id, Lane::Event, CarrierMode::Online, true),
            outcome: Err(CarrierFailure::Unavailable),
            cancel_outcome: Ok(CarrierCancelOutcome::Cancelled),
            submissions: 0,
            cancellations: 0,
        };
        assert_eq!(
            core.dispatch(id, &mut carrier, 20),
            Err(CoreError::CarrierUnavailable)
        );
        assert_eq!(core.state(id), Some(DeliveryState::Unavailable));
        carrier.outcome = Ok(CarrierSubmitOutcome::Accepted(CarrierReceipt::new(
            CarrierReceiptId::from_opaque_bytes([0x77; 32]).unwrap(),
            id,
            CarrierAcceptance::Accepted,
        )));
        assert_eq!(
            core.dispatch(id, &mut carrier, 21),
            Ok(DeliveryState::CarrierAccepted)
        );
        assert_eq!(carrier.submissions, 2);
    }

    #[test]
    fn ambiguous_submission_is_fenced_until_exact_reconciliation() {
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
        let id = core
            .queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        let mut carrier = FakeCarrier {
            profile: profile(adapter_id, Lane::Event, CarrierMode::Online, true),
            outcome: Err(CarrierFailure::FailedClosed),
            cancel_outcome: Ok(CarrierCancelOutcome::Cancelled),
            submissions: 0,
            cancellations: 0,
        };
        assert_eq!(
            core.dispatch(id, &mut carrier, 20),
            Err(CoreError::CarrierSubmissionAmbiguous)
        );
        assert_eq!(core.state(id), Some(DeliveryState::SubmissionAmbiguous));
        assert_eq!(
            core.dispatch(id, &mut carrier, 21),
            Err(CoreError::InvalidDeliveryTransition)
        );
        assert_eq!(carrier.submissions, 1);
        let receipt = CarrierReceipt::new(
            CarrierReceiptId::from_opaque_bytes([0x44; 32]).unwrap(),
            id,
            CarrierAcceptance::Stored,
        );
        assert_eq!(
            core.reconcile_ambiguous_submission(id, receipt),
            Ok(DeliveryState::CarrierStored)
        );
    }

    #[test]
    fn receipt_identifiers_are_scoped_to_the_adapter() {
        let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
        for index in [1_u8, 2] {
            let adapter_id = adapter(index);
            let id = core
                .queue_encrypted(
                    envelope(index.into(), Lane::Event, 32, 1_000),
                    route(adapter_id, Lane::Event, 1_000),
                    10,
                )
                .unwrap();
            let mut carrier = fake_carrier(
                profile(adapter_id, Lane::Event, CarrierMode::Online, true),
                CarrierAcceptance::Accepted,
            );
            assert_eq!(
                core.dispatch(id, &mut carrier, 20),
                Ok(DeliveryState::CarrierAccepted)
            );
        }
    }

    #[test]
    fn ambiguous_cancellation_is_fenced_and_reconciled() {
        let adapter_id = adapter(1);
        let mut core = MessagingCore::new_for_synthetic_tests(CoreLimits::default()).unwrap();
        let id = core
            .queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        let mut carrier = fake_carrier(
            profile(adapter_id, Lane::Event, CarrierMode::Online, true),
            CarrierAcceptance::Accepted,
        );
        assert_eq!(
            core.dispatch(id, &mut carrier, 20),
            Ok(DeliveryState::CarrierAccepted)
        );
        carrier.cancel_outcome = Err(CarrierFailure::FailedClosed);
        assert_eq!(
            core.cancel(id, &mut carrier),
            Err(CoreError::CarrierCancellationAmbiguous)
        );
        assert_eq!(core.state(id), Some(DeliveryState::CancellationAmbiguous));
        assert_eq!(
            core.cancel(id, &mut carrier),
            Err(CoreError::InvalidDeliveryTransition)
        );
        assert_eq!(carrier.cancellations, 1);
        assert_eq!(
            core.reconcile_ambiguous_cancellation(id, CarrierCancelOutcome::TooLate),
            Ok(DeliveryState::CancellationTooLate)
        );
        carrier.cancel_outcome = Ok(CarrierCancelOutcome::Cancelled);
        assert_eq!(
            core.cancel(id, &mut carrier),
            Err(CoreError::InvalidDeliveryTransition)
        );
        assert_eq!(carrier.cancellations, 1);
    }

    #[test]
    fn terminal_retirement_releases_exact_ciphertext_capacity() {
        let adapter_id = adapter(1);
        let mut core =
            MessagingCore::new_for_synthetic_tests(CoreLimits::new(1, 32).unwrap()).unwrap();
        let id = core
            .queue_encrypted(
                envelope(1, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .unwrap();
        assert_eq!(
            core.retire_terminal(id),
            Err(CoreError::InvalidDeliveryTransition)
        );
        let mut carrier = fake_carrier(
            profile(adapter_id, Lane::Event, CarrierMode::Online, true),
            CarrierAcceptance::Accepted,
        );
        assert_eq!(
            core.cancel(id, &mut carrier),
            Ok(CarrierCancelOutcome::Cancelled)
        );
        assert_eq!(core.retire_terminal(id), Ok(DeliveryState::Cancelled));
        assert!(core.is_empty());
        assert_eq!(core.buffered_ciphertext_bytes(), 0);
        assert!(
            core.queue_encrypted(
                envelope(2, Lane::Event, 32, 1_000),
                route(adapter_id, Lane::Event, 1_000),
                10,
            )
            .is_ok()
        );
    }

    #[test]
    fn bearer_like_debug_output_is_redacted() {
        let adapter_id = adapter(1);
        let route_handle = handle(0xAA);
        let route = RouteCapability::new(adapter_id, route_handle, Lane::Event, 100, 32).unwrap();
        let receipt_id = CarrierReceiptId::from_opaque_bytes([0xBB; 32]).unwrap();
        let receipt = CarrierReceipt::new(receipt_id, DeliveryId(9), CarrierAcceptance::Accepted);
        for rendered in [
            format!("{route_handle:?}"),
            format!("{route:?}"),
            format!("{receipt_id:?}"),
            format!("{receipt:?}"),
        ] {
            assert!(rendered.contains("REDACTED"));
            assert!(!rendered.contains("170, 170"));
            assert!(!rendered.contains("187, 187"));
        }
    }
}
