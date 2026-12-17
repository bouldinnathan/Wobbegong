//! Capability-gated carrier-host request dispatcher.
//!
//! The host invokes a submit adapter only after a journal confirms the exact
//! intent and pre-call fence are durable. It never blindly retries an ambiguous
//! external call. This crate supplies no durable journal implementation.

#[cfg(all(target_os = "linux", feature = "worker-supervisor-evidence"))]
mod worker_artifact;
#[cfg(all(target_os = "linux", feature = "worker-supervisor-evidence"))]
mod worker_supervisor;
#[cfg(all(target_os = "linux", feature = "worker-supervisor-evidence"))]
pub use worker_artifact::{MAX_WORKER_EXECUTABLE_BYTES_V1, WorkerRuntimeV1};
#[cfg(all(target_os = "linux", feature = "worker-supervisor-test-fixture"))]
pub use worker_supervisor::WorkerReplyWaitObservationV1;
#[cfg(all(target_os = "linux", feature = "worker-supervisor-evidence"))]
pub use worker_supervisor::{
    WorkerDeadlinesV1, WorkerStopObservationV1, WorkerSupervisorError, WorkerSupervisorV1,
};

#[cfg(feature = "worker-evidence")]
mod worker_file;
#[cfg(feature = "worker-evidence")]
mod worker_server;
#[cfg(feature = "worker-evidence")]
mod worker_session;
#[cfg(feature = "worker-evidence")]
mod worker_wire;
#[cfg(feature = "worker-evidence")]
pub use worker_server::{
    read_worker_frame_v1, serve_file_worker_v1, serve_worker_v1, write_worker_frame_v1,
};
#[cfg(feature = "worker-evidence")]
pub use worker_session::{
    WORKER_BOOTSTRAP_BYTES_V1, WorkerBootstrapV1, WorkerClientV1, WorkerFrameV1, WorkerServerV1,
};
#[cfg(feature = "worker-evidence")]
pub use worker_wire::{
    MAX_WORKER_FRAME_BYTES_V1, MAX_WORKER_RECEIVE_ITEMS_V1, MAX_WORKER_REQUESTS_V1, WorkerIpcError,
    WorkerReplyV1, WorkerRequestV1,
};

use std::error::Error;
use std::fmt::{Debug, Display, Formatter};

use wobbegong_carrier_api::{
    AckDeleteRequest, CancelOutcome, CarrierAdapterV1, CarrierError, CarrierHealth,
    CarrierOperation, CarrierReceipt, DurableOperationId, MAX_RECEIVE_BATCH_V1, OpaqueRouteHandle,
    Reconciliation, SealedSubmission,
};

/// No remote transport is implemented by this host crate.
pub const QUIC_ADAPTER_IMPLEMENTED: bool = false;
/// Production remote sending remains closed pending reviewed endpoint/path encryption.
pub const PRODUCTION_REMOTE_SEND_ENABLED: bool = false;

/// State returned after atomically persisting an exact submit intent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistedIntentState {
    /// A new exact intent was made durable and may be attempted.
    NewReady,
    /// The same exact intent exists and has not yet reached an adapter.
    ExistingReady,
    /// A previous call may have reached the adapter; query is mandatory.
    ReconcileRequired,
    /// Cancellation may have reached the carrier; submission evidence alone
    /// cannot resolve it or authorize another cancellation.
    CancellationReconcileRequired,
    /// A definitive result was already persisted.
    Definitive(Reconciliation),
}

/// Kind of external call claimed by the trusted journal, never carrier metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalCallKind {
    /// Submit the retained exact request.
    Submit,
    /// Cancel an existing operation.
    Cancel,
    /// Query without authorizing another submit or cancellation.
    Reconcile,
}

/// A journal observation plus an opaque, backend-bound compare-and-swap value.
///
/// This is trusted dispatcher/proxy state, not a carrier request or capability.
/// The snapshot must bind the store, operation, revision and writer epoch.
pub struct JournalIntentSnapshot<S> {
    state: PersistedIntentState,
    snapshot: S,
}

impl<S> JournalIntentSnapshot<S> {
    /// Pairs a backend observation with its exact opaque CAS snapshot.
    #[must_use]
    pub const fn new(state: PersistedIntentState, snapshot: S) -> Self {
        Self { state, snapshot }
    }

    /// Returns only the bounded intent state.
    #[must_use]
    pub const fn state(&self) -> PersistedIntentState {
        self.state
    }

    /// Consumes the observation for an atomic claim by its originating backend.
    #[must_use]
    pub fn into_parts(self) -> (PersistedIntentState, S) {
        (self.state, self.snapshot)
    }
}

impl<S> Debug for JournalIntentSnapshot<S> {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JournalIntentSnapshot")
            .field("state", &self.state)
            .field("snapshot", &"[REDACTED]")
            .finish()
    }
}

/// State persisted through the matching claim after an adapter call.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PersistedAttemptState {
    /// The outcome remains uncertain. Preserve cancellation uncertainty when
    /// the claim is a cancellation or reconciles an uncertain cancellation.
    Ambiguous,
    /// The adapter returned a definitive reconciliation state.
    Definitive(Reconciliation),
}

/// Durable journal required in front of carrier calls.
///
/// Implementations must atomically reject an operation-id collision with any
/// changed route, lane, expiry, or exact ciphertext. The host does not offer an
/// unjournaled submit path. The required claim/completion methods have no unsafe
/// compatibility default. Implementations must serialize writers, durably fence
/// before external I/O, and reject stale snapshots/completion tokens, including
/// after restart, rollback or an uncertain write. An in-memory implementation
/// supplies model evidence only, not the required durable backend.
pub trait SubmitIntentJournalV1 {
    /// Opaque store/operation/revision/writer-bound snapshot; never sent to an adapter.
    type Snapshot;
    /// Opaque claim-generation token, accepted only by its originating backend.
    type CallToken;

    /// Persists or loads the exact intent before an external call.
    ///
    /// # Errors
    ///
    /// Returns a bounded collision, stale-writer, capacity, or backend error.
    fn persist_submit_intent(
        &mut self,
        submission: &SealedSubmission,
    ) -> Result<JournalIntentSnapshot<Self::Snapshot>, JournalError>;

    /// Atomically checks the exact snapshot and records possible external I/O
    /// before returning a one-call completion token. Submit admits only ready
    /// state; cancel admits ready/accepted/stored state; reconcile admits any
    /// nondefinitive state. Cancel installs `CancellationReconcileRequired`;
    /// reconcile preserves that state; other claims install `ReconcileRequired`.
    ///
    /// The backend advances a non-reusable revision, rejects stale/foreign
    /// snapshots and stale writers, and preserves the fence if completion fails.
    /// No external call is permitted on error, including an uncertain commit.
    /// This CAS is not a lease allowing two live writers to perform external I/O:
    /// the backend must serialize the full dispatch/recovery lifecycle.
    /// Dropping a token never clears its durable fence. An abandoned claim
    /// requires exclusive, quiescent recovery, not timeout-based redispatch.
    ///
    /// # Errors
    ///
    /// Returns a bounded stale-writer, missing-intent, invalid-state or storage error.
    fn begin_external_call(
        &mut self,
        operation_id: DurableOperationId,
        snapshot: Self::Snapshot,
        kind: ExternalCallKind,
    ) -> Result<Self::CallToken, JournalError>;

    /// Persists a result only for the exact current claim/store/writer. A token
    /// cannot complete twice or overwrite a newer claim/result. A failed or
    /// uncertain completion never restores ready state or stale pre-cancel data.
    /// `Definitive` must not contain Unknown/Pending or mismatched receipt fields.
    /// A cancellation fence resolves only with `Cancelled`, `CancellationTooLate`
    /// or a matching `Irreversible` receipt, never weaker submission evidence.
    ///
    /// # Errors
    ///
    /// Returns a bounded stale-writer, capacity, invariant, or backend error.
    fn persist_attempt_state(
        &mut self,
        token: Self::CallToken,
        state: PersistedAttemptState,
    ) -> Result<(), JournalError>;

    /// Loads state without authorizing a retry.
    ///
    /// # Errors
    ///
    /// Returns a bounded invariant or secure-backend error.
    fn load_intent_state(
        &self,
        operation_id: DurableOperationId,
    ) -> Result<Option<JournalIntentSnapshot<Self::Snapshot>>, JournalError>;
}

/// Dispatch result that never conflates carrier evidence with endpoint acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SubmitDispatch {
    /// This call reached the adapter and returned carrier-only evidence.
    Submitted(CarrierReceipt),
    /// A previous definitive result was loaded without another adapter call.
    AlreadyKnown(Reconciliation),
    /// An ambiguous previous/current call must be queried before any retry.
    ReconcileRequired,
}

/// Versioned carrier-host request. Submit contains exactly [`SealedSubmission`].
#[derive(Clone, Eq, PartialEq)]
pub enum HostRequestV1 {
    /// Check route suitability without semantic discovery data.
    Probe {
        /// Random route handle.
        route: OpaqueRouteHandle,
        /// Caller-supplied clock.
        now_ms: u64,
    },
    /// Open adapter resources.
    Open,
    /// Submit the complete five-field carrier request.
    Submit {
        /// Exact sealed submission.
        submission: SealedSubmission,
        /// Caller-supplied clock.
        now_ms: u64,
    },
    /// Receive a bounded sealed batch.
    Receive {
        /// Maximum requested items.
        max_items: usize,
        /// Caller-supplied clock.
        now_ms: u64,
    },
    /// Reconcile an operation without retrying it.
    QueryReconcile {
        /// Random durable operation id.
        operation_id: DurableOperationId,
        /// Caller-supplied clock.
        now_ms: u64,
    },
    /// Delete/acknowledge carrier bytes by random capability only.
    AckDelete(AckDeleteRequest),
    /// Attempt to cancel an opaque operation.
    Cancel(DurableOperationId),
    /// Return bounded health.
    Health,
    /// Close adapter resources.
    Close,
}

impl Debug for HostRequestV1 {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Probe { now_ms, .. } => formatter
                .debug_struct("Probe")
                .field("route", &"[REDACTED]")
                .field("now_ms", now_ms)
                .finish(),
            Self::Open => formatter.write_str("Open"),
            Self::Submit { submission, now_ms } => formatter
                .debug_struct("Submit")
                .field("submission", submission)
                .field("now_ms", now_ms)
                .finish(),
            Self::Receive { max_items, now_ms } => formatter
                .debug_struct("Receive")
                .field("max_items", max_items)
                .field("now_ms", now_ms)
                .finish(),
            Self::QueryReconcile { now_ms, .. } => formatter
                .debug_struct("QueryReconcile")
                .field("operation_id", &"[REDACTED]")
                .field("now_ms", now_ms)
                .finish(),
            Self::AckDelete(_) => formatter.write_str("AckDelete([REDACTED])"),
            Self::Cancel(_) => formatter.write_str("Cancel([REDACTED])"),
            Self::Health => formatter.write_str("Health"),
            Self::Close => formatter.write_str("Close"),
        }
    }
}

/// Versioned carrier-host response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum HostResponseV1 {
    /// Probe response.
    Probe(bool),
    /// Open/close response.
    Unit,
    /// Submit response.
    Submit(SubmitDispatch),
    /// Bounded exact sealed receive batch.
    Receive(Vec<SealedSubmission>),
    /// Reconciliation response.
    Reconciliation(Reconciliation),
    /// Carrier opaque ack/delete response.
    AckDeleted(bool),
    /// Cancellation response.
    Cancelled(CancelOutcome),
    /// Bounded health response.
    Health(CarrierHealth),
}

/// Host dispatcher parameterized by a carrier and durable journal.
pub struct CarrierHostV1<A, J> {
    adapter: A,
    journal: J,
}

impl<A, J> CarrierHostV1<A, J>
where
    A: CarrierAdapterV1,
    J: SubmitIntentJournalV1,
{
    /// Constructs a host. It does not open or probe the adapter.
    #[must_use]
    pub const fn new(adapter: A, journal: J) -> Self {
        Self { adapter, journal }
    }

    /// Borrows the adapter for capability inspection only.
    #[must_use]
    pub const fn adapter(&self) -> &A {
        &self.adapter
    }

    /// Borrows the journal for state inspection only.
    #[must_use]
    pub const fn journal(&self) -> &J {
        &self.journal
    }

    /// Returns owned components after orderly shutdown or in tests.
    #[must_use]
    pub fn into_parts(self) -> (A, J) {
        (self.adapter, self.journal)
    }

    /// Handles one versioned request with capability checks.
    ///
    /// # Errors
    ///
    /// Unsupported operations, journal failures, adapter failures, and unsafe
    /// ambiguous states fail closed with bounded codes.
    pub fn handle(&mut self, request: HostRequestV1) -> Result<HostResponseV1, HostError> {
        match request {
            HostRequestV1::Probe { route, now_ms } => {
                self.require(CarrierOperation::Probe)?;
                self.adapter
                    .probe(route, now_ms)
                    .map(HostResponseV1::Probe)
                    .map_err(HostError::Carrier)
            }
            HostRequestV1::Open => {
                self.require(CarrierOperation::Open)?;
                self.adapter.open().map_err(HostError::Carrier)?;
                Ok(HostResponseV1::Unit)
            }
            HostRequestV1::Submit { submission, now_ms } => {
                self.submit(&submission, now_ms).map(HostResponseV1::Submit)
            }
            HostRequestV1::Receive { max_items, now_ms } => {
                self.require(CarrierOperation::Receive)?;
                if max_items == 0 || max_items > MAX_RECEIVE_BATCH_V1 {
                    return Err(HostError::Carrier(CarrierError::LimitExceeded));
                }
                self.adapter
                    .receive(max_items, now_ms)
                    .map(HostResponseV1::Receive)
                    .map_err(HostError::Carrier)
            }
            HostRequestV1::QueryReconcile {
                operation_id,
                now_ms,
            } => self
                .reconcile(operation_id, now_ms)
                .map(HostResponseV1::Reconciliation),
            HostRequestV1::AckDelete(request) => {
                self.require(CarrierOperation::AckDelete)?;
                self.adapter
                    .ack_delete(request)
                    .map(HostResponseV1::AckDeleted)
                    .map_err(HostError::Carrier)
            }
            HostRequestV1::Cancel(operation_id) => self
                .cancel_operation(operation_id)
                .map(HostResponseV1::Cancelled),
            HostRequestV1::Health => {
                self.require(CarrierOperation::Health)?;
                Ok(HostResponseV1::Health(self.adapter.health()))
            }
            HostRequestV1::Close => {
                self.require(CarrierOperation::Close)?;
                self.adapter.close().map_err(HostError::Carrier)?;
                Ok(HostResponseV1::Unit)
            }
        }
    }

    fn require(&self, operation: CarrierOperation) -> Result<(), HostError> {
        if self.adapter.capabilities().supports(operation) {
            Ok(())
        } else {
            Err(HostError::Carrier(CarrierError::UnsupportedOperation))
        }
    }

    fn submit(
        &mut self,
        submission: &SealedSubmission,
        now_ms: u64,
    ) -> Result<SubmitDispatch, HostError> {
        self.require(CarrierOperation::Submit)?;
        self.adapter
            .capabilities()
            .validate_submission(submission, now_ms)
            .map_err(HostError::Carrier)?;
        let operation_id = submission.durable_operation_id();
        let (state, snapshot) = self
            .journal
            .persist_submit_intent(submission)
            .map_err(HostError::Journal)?
            .into_parts();
        validate_intent_state(operation_id, state)?;
        match state {
            PersistedIntentState::ReconcileRequired
            | PersistedIntentState::CancellationReconcileRequired => {
                return Ok(SubmitDispatch::ReconcileRequired);
            }
            PersistedIntentState::Definitive(result) => {
                return Ok(SubmitDispatch::AlreadyKnown(result));
            }
            PersistedIntentState::NewReady | PersistedIntentState::ExistingReady => {}
        }
        let token = self
            .journal
            .begin_external_call(operation_id, snapshot, ExternalCallKind::Submit)
            .map_err(HostError::Journal)?;

        match self.adapter.submit(submission, now_ms) {
            Ok(receipt) => {
                let reconciliation = match receipt.evidence() {
                    wobbegong_carrier_api::CarrierEvidence::Accepted => {
                        Reconciliation::Accepted(receipt)
                    }
                    wobbegong_carrier_api::CarrierEvidence::Stored => {
                        Reconciliation::Stored(receipt)
                    }
                    wobbegong_carrier_api::CarrierEvidence::Irreversible => {
                        Reconciliation::Irreversible(receipt)
                    }
                };
                if let Err(error) = validate_carrier_result(operation_id, reconciliation) {
                    self.finish_ambiguous(token)?;
                    return Err(error);
                }
                if self
                    .journal
                    .persist_attempt_state(token, PersistedAttemptState::Definitive(reconciliation))
                    .is_err()
                {
                    // The external success occurred but could not be durably
                    // recorded. Never tell the caller it is safe to retry.
                    return Err(HostError::AmbiguousAfterExternalCall);
                }
                Ok(SubmitDispatch::Submitted(receipt))
            }
            Err(CarrierError::Ambiguous) => {
                self.finish_ambiguous(token)?;
                Ok(SubmitDispatch::ReconcileRequired)
            }
            Err(error) => {
                // A synchronous typed failure is definitive for this attempt.
                self.journal
                    .persist_attempt_state(
                        token,
                        PersistedAttemptState::Definitive(Reconciliation::Rejected),
                    )
                    .map_err(|_| HostError::AmbiguousAfterExternalCall)?;
                Err(HostError::Carrier(error))
            }
        }
    }

    fn reconcile(
        &mut self,
        operation_id: DurableOperationId,
        now_ms: u64,
    ) -> Result<Reconciliation, HostError> {
        self.require(CarrierOperation::QueryReconcile)?;
        let local = self
            .journal
            .load_intent_state(operation_id)
            .map_err(HostError::Journal)?;
        let (state, snapshot) = local.ok_or(HostError::IntentNotPersisted)?.into_parts();
        validate_intent_state(operation_id, state)?;
        if let PersistedIntentState::Definitive(result) = state {
            return Ok(result);
        }
        let cancellation_pending = state == PersistedIntentState::CancellationReconcileRequired;
        let token = self
            .journal
            .begin_external_call(operation_id, snapshot, ExternalCallKind::Reconcile)
            .map_err(HostError::Journal)?;
        let result = match self.adapter.query_reconcile(operation_id, now_ms) {
            Ok(result) => result,
            Err(error) => {
                self.finish_ambiguous(token)?;
                return Err(HostError::Carrier(error));
            }
        };
        if let Err(error) = validate_carrier_result(operation_id, result) {
            self.finish_ambiguous(token)?;
            return Err(error);
        }
        // Submission acceptance/expiry is not a completion of an uncertain
        // cancellation. Do not republish the stale pre-cancel state or redrive.
        let result = if cancellation_pending
            && !matches!(
                result,
                Reconciliation::Cancelled
                    | Reconciliation::CancellationTooLate
                    | Reconciliation::Irreversible(_)
            ) {
            Reconciliation::Unknown
        } else {
            result
        };
        let persisted = if matches!(result, Reconciliation::Unknown | Reconciliation::Pending) {
            PersistedAttemptState::Ambiguous
        } else {
            PersistedAttemptState::Definitive(result)
        };
        self.journal
            .persist_attempt_state(token, persisted)
            .map_err(|_| HostError::AmbiguousAfterExternalCall)?;
        Ok(result)
    }

    fn cancel_operation(
        &mut self,
        operation_id: DurableOperationId,
    ) -> Result<CancelOutcome, HostError> {
        self.require(CarrierOperation::Cancel)?;
        let (state, snapshot) = self
            .journal
            .load_intent_state(operation_id)
            .map_err(HostError::Journal)?
            .ok_or(HostError::IntentNotPersisted)?
            .into_parts();
        validate_intent_state(operation_id, state)?;
        match state {
            PersistedIntentState::ReconcileRequired
            | PersistedIntentState::CancellationReconcileRequired => {
                return Err(HostError::Carrier(CarrierError::Ambiguous));
            }
            PersistedIntentState::Definitive(Reconciliation::Cancelled) => {
                return Ok(CancelOutcome::AlreadyCancelled);
            }
            PersistedIntentState::Definitive(
                Reconciliation::Irreversible(_) | Reconciliation::CancellationTooLate,
            ) => {
                return Ok(CancelOutcome::TooLateIrreversible);
            }
            PersistedIntentState::Definitive(
                Reconciliation::Rejected | Reconciliation::Expired,
            ) => {
                return Ok(CancelOutcome::Unknown);
            }
            PersistedIntentState::NewReady
            | PersistedIntentState::ExistingReady
            | PersistedIntentState::Definitive(
                Reconciliation::Accepted(_) | Reconciliation::Stored(_),
            ) => {}
            PersistedIntentState::Definitive(Reconciliation::Unknown | Reconciliation::Pending) => {
                return Err(HostError::Journal(JournalError::InvariantViolation));
            }
        }
        let token = self
            .journal
            .begin_external_call(operation_id, snapshot, ExternalCallKind::Cancel)
            .map_err(HostError::Journal)?;
        let outcome = match self.adapter.cancel(operation_id) {
            Ok(outcome) => outcome,
            Err(error) => {
                self.finish_ambiguous(token)?;
                return Err(HostError::Carrier(error));
            }
        };
        let persisted = match outcome {
            CancelOutcome::Cancelled | CancelOutcome::AlreadyCancelled => {
                PersistedAttemptState::Definitive(Reconciliation::Cancelled)
            }
            CancelOutcome::TooLateIrreversible => {
                PersistedAttemptState::Definitive(Reconciliation::CancellationTooLate)
            }
            CancelOutcome::Unknown => PersistedAttemptState::Ambiguous,
        };
        if self
            .journal
            .persist_attempt_state(token, persisted)
            .is_err()
        {
            return Err(HostError::AmbiguousAfterExternalCall);
        }
        Ok(outcome)
    }

    fn finish_ambiguous(&mut self, token: J::CallToken) -> Result<(), HostError> {
        self.journal
            .persist_attempt_state(token, PersistedAttemptState::Ambiguous)
            .map_err(|_| HostError::AmbiguousAfterExternalCall)
    }
}

fn reconciliation_matches(operation_id: DurableOperationId, result: Reconciliation) -> bool {
    use wobbegong_carrier_api::CarrierEvidence;
    let receipt = match result {
        Reconciliation::Accepted(receipt) => Some((receipt, CarrierEvidence::Accepted)),
        Reconciliation::Stored(receipt) => Some((receipt, CarrierEvidence::Stored)),
        Reconciliation::Irreversible(receipt) => Some((receipt, CarrierEvidence::Irreversible)),
        _ => None,
    };
    receipt.is_none_or(|(receipt, evidence)| {
        receipt.operation_id() == operation_id && receipt.evidence() == evidence
    })
}

fn validate_carrier_result(
    operation_id: DurableOperationId,
    result: Reconciliation,
) -> Result<(), HostError> {
    if reconciliation_matches(operation_id, result) {
        Ok(())
    } else {
        Err(HostError::Carrier(CarrierError::InvariantViolation))
    }
}

fn validate_intent_state(
    operation_id: DurableOperationId,
    state: PersistedIntentState,
) -> Result<(), HostError> {
    if let PersistedIntentState::Definitive(result) = state
        && (matches!(result, Reconciliation::Unknown | Reconciliation::Pending)
            || !reconciliation_matches(operation_id, result))
    {
        return Err(HostError::Journal(JournalError::InvariantViolation));
    }
    Ok(())
}

/// Stable journal failure codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum JournalError {
    /// Operation id was reused with changed exact fields.
    OperationCollision,
    /// Expected generation or writer epoch did not match.
    StaleWriter,
    /// Encrypted store or authenticated anchor is unavailable.
    SecureBackendUnavailable,
    /// Bounded storage capacity was reached.
    CapacityExceeded,
    /// Journal invariant failed closed.
    InvariantViolation,
}

impl JournalError {
    /// Stable non-sensitive diagnostic code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::OperationCollision => "carrier_host.journal.operation_collision",
            Self::StaleWriter => "carrier_host.journal.stale_writer",
            Self::SecureBackendUnavailable => "carrier_host.journal.secure_backend_unavailable",
            Self::CapacityExceeded => "carrier_host.journal.capacity_exceeded",
            Self::InvariantViolation => "carrier_host.journal.invariant_violation",
        }
    }
}

impl Display for JournalError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for JournalError {}

/// Stable host failure codes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum HostError {
    /// Bounded carrier failure.
    Carrier(CarrierError),
    /// Bounded journal/admission failure; no new external call is authorized.
    Journal(JournalError),
    /// An external call occurred, but its matching journal completion failed.
    AmbiguousAfterExternalCall,
    /// Reconciliation was requested without a durable local intent.
    IntentNotPersisted,
}

impl HostError {
    /// Stable non-sensitive diagnostic code.
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Carrier(error) => error.code(),
            Self::Journal(error) => error.code(),
            Self::AmbiguousAfterExternalCall => "carrier_host.ambiguous_after_external_call",
            Self::IntentNotPersisted => "carrier_host.intent_not_persisted",
        }
    }
}

impl Display for HostError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.code())
    }
}

impl Error for HostError {}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use super::*;
    use wobbegong_carrier_api::{
        CancelSemantics, CarrierAcknowledgementLevel, CarrierEvidence, Directionality,
        ExactCiphertext, Expiry, FragmentSupport, Lane, LatencyClass, OpaqueDeleteCapability,
        OpaqueReceiptId, Ordering, Reliability, StoreForwardDurability,
    };
    use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

    #[derive(Clone, Copy)]
    enum AdapterSubmitBehavior {
        Accept,
        Ambiguous,
    }

    struct MockAdapter {
        capabilities: wobbegong_carrier_api::CarrierCapabilities,
        behavior: AdapterSubmitBehavior,
        calls: usize,
        cancel_calls: usize,
        reconcile_calls: usize,
    }

    impl MockAdapter {
        fn new(behavior: AdapterSubmitBehavior) -> Self {
            Self {
                capabilities: wobbegong_carrier_api::CarrierCapabilities::new(
                    BTreeSet::from([
                        CarrierOperation::Open,
                        CarrierOperation::Submit,
                        CarrierOperation::QueryReconcile,
                        CarrierOperation::Cancel,
                    ]),
                    BTreeSet::from([Lane::Standard]),
                    Directionality::OutboundOnly,
                    Ordering::Unordered,
                    Reliability::IdempotentSubmit,
                    StoreForwardDurability::Volatile,
                    1024,
                    FragmentSupport::None,
                    LatencyClass::Interactive,
                    CarrierAcknowledgementLevel::Accepted,
                    CancelSemantics::IdempotentUntilExpiry,
                    false,
                )
                .expect("capabilities"),
                behavior,
                calls: 0,
                cancel_calls: 0,
                reconcile_calls: 0,
            }
        }
    }

    impl CarrierAdapterV1 for MockAdapter {
        fn capabilities(&self) -> &wobbegong_carrier_api::CarrierCapabilities {
            &self.capabilities
        }

        fn probe(&self, _route: OpaqueRouteHandle, _now_ms: u64) -> Result<bool, CarrierError> {
            Err(CarrierError::UnsupportedOperation)
        }

        fn open(&mut self) -> Result<(), CarrierError> {
            Ok(())
        }

        fn submit(
            &mut self,
            submission: &SealedSubmission,
            _now_ms: u64,
        ) -> Result<CarrierReceipt, CarrierError> {
            self.calls += 1;
            match self.behavior {
                AdapterSubmitBehavior::Accept => Ok(CarrierReceipt::new(
                    submission.durable_operation_id(),
                    OpaqueReceiptId::from_opaque_bytes([9; 32]).expect("receipt"),
                    CarrierEvidence::Accepted,
                )),
                AdapterSubmitBehavior::Ambiguous => Err(CarrierError::Ambiguous),
            }
        }

        fn receive(
            &mut self,
            _max_items: usize,
            _now_ms: u64,
        ) -> Result<Vec<SealedSubmission>, CarrierError> {
            Err(CarrierError::UnsupportedOperation)
        }

        fn query_reconcile(
            &mut self,
            _operation_id: DurableOperationId,
            _now_ms: u64,
        ) -> Result<Reconciliation, CarrierError> {
            self.reconcile_calls += 1;
            Ok(Reconciliation::Unknown)
        }

        fn ack_delete(&mut self, _request: AckDeleteRequest) -> Result<bool, CarrierError> {
            Err(CarrierError::UnsupportedOperation)
        }

        fn cancel(
            &mut self,
            _operation_id: DurableOperationId,
        ) -> Result<CancelOutcome, CarrierError> {
            self.cancel_calls += 1;
            Ok(CancelOutcome::Cancelled)
        }

        fn health(&self) -> CarrierHealth {
            CarrierHealth::Ready
        }

        fn close(&mut self) -> Result<(), CarrierError> {
            Ok(())
        }
    }

    #[derive(Default)]
    struct MockJournal {
        records: BTreeMap<DurableOperationId, (SealedSubmission, PersistedIntentState)>,
        revisions: BTreeMap<DurableOperationId, u64>,
        fail_after_call: bool,
        persist_calls: usize,
    }

    struct MockSnapshot {
        operation_id: DurableOperationId,
        revision: u64,
        state: PersistedIntentState,
    }

    struct MockCallToken {
        operation_id: DurableOperationId,
        revision: u64,
        cancellation: bool,
    }

    impl SubmitIntentJournalV1 for MockJournal {
        type Snapshot = MockSnapshot;
        type CallToken = MockCallToken;

        fn persist_submit_intent(
            &mut self,
            submission: &SealedSubmission,
        ) -> Result<JournalIntentSnapshot<MockSnapshot>, JournalError> {
            self.persist_calls += 1;
            let operation_id = submission.durable_operation_id();
            if let Some((existing, state)) = self.records.get(&submission.durable_operation_id()) {
                if existing != submission {
                    return Err(JournalError::OperationCollision);
                }
                let visible = match state {
                    PersistedIntentState::NewReady | PersistedIntentState::ExistingReady => {
                        PersistedIntentState::ExistingReady
                    }
                    other => *other,
                };
                return Ok(JournalIntentSnapshot::new(
                    visible,
                    MockSnapshot {
                        operation_id,
                        revision: self.revisions[&operation_id],
                        state: *state,
                    },
                ));
            }
            self.records.insert(
                submission.durable_operation_id(),
                (submission.clone(), PersistedIntentState::NewReady),
            );
            self.revisions.insert(operation_id, 1);
            Ok(JournalIntentSnapshot::new(
                PersistedIntentState::NewReady,
                MockSnapshot {
                    operation_id,
                    revision: 1,
                    state: PersistedIntentState::NewReady,
                },
            ))
        }

        fn begin_external_call(
            &mut self,
            operation_id: DurableOperationId,
            snapshot: MockSnapshot,
            kind: ExternalCallKind,
        ) -> Result<MockCallToken, JournalError> {
            let (_, current) = self
                .records
                .get_mut(&operation_id)
                .ok_or(JournalError::InvariantViolation)?;
            let revision = self
                .revisions
                .get_mut(&operation_id)
                .ok_or(JournalError::InvariantViolation)?;
            if snapshot.operation_id != operation_id
                || snapshot.revision != *revision
                || snapshot.state != *current
            {
                return Err(JournalError::StaleWriter);
            }
            let allowed = match kind {
                ExternalCallKind::Submit => matches!(
                    current,
                    PersistedIntentState::NewReady | PersistedIntentState::ExistingReady
                ),
                ExternalCallKind::Cancel => matches!(
                    current,
                    PersistedIntentState::NewReady
                        | PersistedIntentState::ExistingReady
                        | PersistedIntentState::Definitive(
                            Reconciliation::Accepted(_) | Reconciliation::Stored(_)
                        )
                ),
                ExternalCallKind::Reconcile => {
                    !matches!(current, PersistedIntentState::Definitive(_))
                }
            };
            if !allowed {
                return Err(JournalError::InvariantViolation);
            }
            let cancellation = kind == ExternalCallKind::Cancel
                || *current == PersistedIntentState::CancellationReconcileRequired;
            *revision = revision
                .checked_add(1)
                .ok_or(JournalError::CapacityExceeded)?;
            *current = if cancellation {
                PersistedIntentState::CancellationReconcileRequired
            } else {
                PersistedIntentState::ReconcileRequired
            };
            Ok(MockCallToken {
                operation_id,
                revision: *revision,
                cancellation,
            })
        }

        fn persist_attempt_state(
            &mut self,
            token: MockCallToken,
            state: PersistedAttemptState,
        ) -> Result<(), JournalError> {
            if self.fail_after_call {
                return Err(JournalError::SecureBackendUnavailable);
            }
            let (_, existing) = self
                .records
                .get_mut(&token.operation_id)
                .ok_or(JournalError::InvariantViolation)?;
            let revision = self
                .revisions
                .get_mut(&token.operation_id)
                .ok_or(JournalError::InvariantViolation)?;
            if *revision != token.revision {
                return Err(JournalError::StaleWriter);
            }
            if let PersistedAttemptState::Definitive(result) = state
                && (matches!(result, Reconciliation::Unknown | Reconciliation::Pending)
                    || !reconciliation_matches(token.operation_id, result))
            {
                return Err(JournalError::InvariantViolation);
            }
            *revision = revision
                .checked_add(1)
                .ok_or(JournalError::CapacityExceeded)?;
            *existing = match state {
                PersistedAttemptState::Ambiguous => {
                    if token.cancellation {
                        PersistedIntentState::CancellationReconcileRequired
                    } else {
                        PersistedIntentState::ReconcileRequired
                    }
                }
                PersistedAttemptState::Definitive(result) => {
                    PersistedIntentState::Definitive(result)
                }
            };
            Ok(())
        }

        fn load_intent_state(
            &self,
            operation_id: DurableOperationId,
        ) -> Result<Option<JournalIntentSnapshot<MockSnapshot>>, JournalError> {
            Ok(self.records.get(&operation_id).map(|(_, state)| {
                JournalIntentSnapshot::new(
                    *state,
                    MockSnapshot {
                        operation_id,
                        revision: self.revisions[&operation_id],
                        state: *state,
                    },
                )
            }))
        }
    }

    fn submission(ciphertext: &[u8]) -> SealedSubmission {
        let canonical = encode_v1(
            &CarrierEnvelopeV1::new(
                WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                Lane::Standard,
                10_000,
                [2; 32],
                ciphertext.to_vec(),
            )
            .expect("wire envelope"),
        )
        .expect("canonical encoding")
        .into_bytes();
        SealedSubmission::new(
            DurableOperationId::from_opaque_bytes([1; 32]).expect("id"),
            OpaqueRouteHandle::from_opaque_bytes([2; 32]).expect("route"),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(10_000).expect("expiry"),
            ExactCiphertext::from_canonical_bytes(&canonical).expect("canonical ciphertext"),
        )
        .expect("matching visible fields")
    }

    #[test]
    fn intent_is_persisted_before_adapter_call_and_exact_retry_is_deduplicated() {
        let adapter = MockAdapter::new(AdapterSubmitBehavior::Accept);
        let mut host = CarrierHostV1::new(adapter, MockJournal::default());
        let request = HostRequestV1::Submit {
            submission: submission(&[1, 2, 3]),
            now_ms: 1,
        };
        assert!(matches!(
            host.handle(request.clone()).expect("first"),
            HostResponseV1::Submit(SubmitDispatch::Submitted(_))
        ));
        assert!(matches!(
            host.handle(request).expect("dedupe"),
            HostResponseV1::Submit(SubmitDispatch::AlreadyKnown(Reconciliation::Accepted(_)))
        ));
        let (adapter, journal) = host.into_parts();
        assert_eq!(adapter.calls, 1);
        assert_eq!(journal.persist_calls, 2);
    }

    #[test]
    fn ambiguous_call_cannot_be_blindly_retried() {
        let adapter = MockAdapter::new(AdapterSubmitBehavior::Ambiguous);
        let mut host = CarrierHostV1::new(adapter, MockJournal::default());
        let request = HostRequestV1::Submit {
            submission: submission(&[1]),
            now_ms: 1,
        };
        assert_eq!(
            host.handle(request.clone()).expect("ambiguous"),
            HostResponseV1::Submit(SubmitDispatch::ReconcileRequired)
        );
        assert_eq!(
            host.handle(request).expect("blocked retry"),
            HostResponseV1::Submit(SubmitDispatch::ReconcileRequired)
        );
        assert_eq!(host.into_parts().0.calls, 1);
    }

    #[test]
    fn changed_bytes_under_same_operation_id_fail_before_adapter() {
        let adapter = MockAdapter::new(AdapterSubmitBehavior::Ambiguous);
        let mut host = CarrierHostV1::new(adapter, MockJournal::default());
        host.handle(HostRequestV1::Submit {
            submission: submission(&[1]),
            now_ms: 1,
        })
        .expect("first ambiguous");
        assert_eq!(
            host.handle(HostRequestV1::Submit {
                submission: submission(&[2]),
                now_ms: 1,
            }),
            Err(HostError::Journal(JournalError::OperationCollision))
        );
        assert_eq!(host.into_parts().0.calls, 1);
    }

    #[test]
    fn post_call_journal_failure_is_reported_as_ambiguous() {
        let adapter = MockAdapter::new(AdapterSubmitBehavior::Accept);
        let journal = MockJournal {
            fail_after_call: true,
            ..MockJournal::default()
        };
        let mut host = CarrierHostV1::new(adapter, journal);
        assert_eq!(
            host.handle(HostRequestV1::Submit {
                submission: submission(&[1]),
                now_ms: 1,
            }),
            Err(HostError::AmbiguousAfterExternalCall)
        );
        assert_eq!(host.into_parts().0.calls, 1);
    }

    #[test]
    fn cancellation_result_is_journaled_before_return() {
        let adapter = MockAdapter::new(AdapterSubmitBehavior::Accept);
        let mut host = CarrierHostV1::new(adapter, MockJournal::default());
        host.handle(HostRequestV1::Submit {
            submission: submission(&[1]),
            now_ms: 1,
        })
        .expect("submit");
        assert_eq!(
            host.handle(HostRequestV1::Cancel(
                DurableOperationId::from_opaque_bytes([1; 32]).expect("id")
            )),
            Ok(HostResponseV1::Cancelled(CancelOutcome::Cancelled))
        );
        assert_eq!(
            host.journal()
                .load_intent_state(DurableOperationId::from_opaque_bytes([1; 32]).expect("id"))
                .expect("journal")
                .map(|intent| intent.state()),
            Some(PersistedIntentState::Definitive(Reconciliation::Cancelled))
        );
    }

    #[test]
    fn failed_submit_result_write_does_not_redrive_the_adapter() {
        for behavior in [
            AdapterSubmitBehavior::Accept,
            AdapterSubmitBehavior::Ambiguous,
        ] {
            let mut host = CarrierHostV1::new(
                MockAdapter::new(behavior),
                MockJournal {
                    fail_after_call: true,
                    ..MockJournal::default()
                },
            );
            let request = HostRequestV1::Submit {
                submission: submission(&[1]),
                now_ms: 1,
            };
            assert_eq!(
                host.handle(request.clone()),
                Err(HostError::AmbiguousAfterExternalCall)
            );
            assert_eq!(
                host.handle(request),
                Ok(HostResponseV1::Submit(SubmitDispatch::ReconcileRequired))
            );
            assert_eq!(host.adapter().calls, 1);
        }
    }

    #[test]
    fn failed_cancel_result_write_does_not_redrive_or_return_stale_acceptance() {
        let mut host = CarrierHostV1::new(
            MockAdapter::new(AdapterSubmitBehavior::Accept),
            MockJournal::default(),
        );
        let envelope = submission(&[1]);
        let operation_id = envelope.durable_operation_id();
        host.handle(HostRequestV1::Submit {
            submission: envelope,
            now_ms: 1,
        })
        .unwrap();
        host.journal.fail_after_call = true;
        assert_eq!(
            host.handle(HostRequestV1::Cancel(operation_id)),
            Err(HostError::AmbiguousAfterExternalCall)
        );
        host.journal.fail_after_call = false;
        assert_eq!(
            host.handle(HostRequestV1::QueryReconcile {
                operation_id,
                now_ms: 1
            }),
            Ok(HostResponseV1::Reconciliation(Reconciliation::Unknown))
        );
        assert_eq!(host.adapter().reconcile_calls, 1);
        assert_eq!(
            host.handle(HostRequestV1::Cancel(operation_id)),
            Err(HostError::Carrier(CarrierError::Ambiguous))
        );
        assert_eq!(host.adapter().cancel_calls, 1);
    }

    #[test]
    fn request_debug_redacts_boundary_capabilities_and_ciphertext() {
        let request = HostRequestV1::Submit {
            submission: submission(&[0x42; 32]),
            now_ms: 1,
        };
        let debug = format!("{request:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("66, 66"));
        let delete = HostRequestV1::AckDelete(AckDeleteRequest::new(
            DurableOperationId::from_opaque_bytes([1; 32]).expect("id"),
            OpaqueDeleteCapability::from_opaque_bytes([2; 32]).expect("capability"),
        ));
        assert_eq!(format!("{delete:?}"), "AckDelete([REDACTED])");
    }
}
