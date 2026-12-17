//! Async trusted-core bridge. Absent from default and non-native builds.
//! This is not a carrier worker, IPC authentication or a production constructor.

#[cfg(all(test, feature = "native-linux-supervised-carrier-evidence"))]
#[path = "owned_file_export_tests.rs"]
mod file_export_tests;

use super::{
    EndpointError, EvidenceStorageKeys, OwnedDmRequestV1, OwnedIncomingAckRequestV1,
    RepositoryContractModel, RepositoryMutation, RepositoryTransaction, StoreAnchor, owned_dm,
    owned_incoming_ack,
};
use std::fmt::{Debug, Formatter};
use std::future::Future;
use wobbegong_carrier_api::{
    CancelOutcome, CarrierError, CarrierEvidence, CarrierReceipt, DurableOperationId,
    Reconciliation, SealedSubmission,
};
use wobbegong_secure_repository::{
    AttemptState, CarrierCallBegin, CarrierCallClaim, CarrierCallCompletion, CarrierCallKind,
    CarrierCallOutcome, CarrierCallPhase, RepositoryError,
};
use wobbegong_secure_repository_linux::{LinuxEncryptedRepository, LinuxStorageError};

/// Authenticated retained source, not caller-supplied carrier bytes. Only the
/// original attempt is supported; no arbitrary sequence, journal claim or key
/// is accepted. The request remains inside the trusted endpoint.
pub enum OwnedCarrierIntentV1<'a> {
    /// Select one original operation belonging to an already committed DM.
    Dm {
        /// Exact previously committed owned DM request.
        request: &'a OwnedDmRequestV1<'a>,
        /// One opaque operation in that authenticated event's recipient set.
        operation: DurableOperationId,
    },
    /// Resume an original DM after the caller's request/body has been dropped.
    /// The operation is only a locator: sealed source, current owner/recipient,
    /// live content and the durable call journal are authenticated afresh.
    /// This carries no full route authority for encrypted file export.
    RestoredDm {
        /// Existing original operation; no new attempt or caller bytes accepted.
        operation: DurableOperationId,
    },
    /// Select the already queued ACK of an authenticated incoming receipt.
    IncomingAck(&'a OwnedIncomingAckRequestV1<'a>),
}

impl Debug for OwnedCarrierIntentV1<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("OwnedCarrierIntentV1([REDACTED])")
    }
}

/// Carrier evidence only, never recipient acknowledgement or local durability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OwnedCarrierStateV1 {
    /// No automatic reservation or carrier call was made. Some is the earliest
    /// persisted due time; None means the finite automatic budget is exhausted.
    /// Neither result disables independently authorized manual reconciliation.
    AutomaticDeferred {
        /// Trusted-clock scheduling hint, never a dispatch capability or ACK.
        next_due_ms: Option<u64>,
    },
    /// Validated definitive carrier result, possibly loaded without a new call.
    Definitive(Reconciliation),
    /// Submit/cancel must not be redriven; only explicit reconciliation is eligible.
    ReconcileRequired {
        /// Weaker acceptance/storage evidence cannot resolve a pending cancellation.
        cancellation_pending: bool,
    },
    /// A previous invocation may still be alive. All external actions are refused.
    /// No takeover API exists: reopen and timeout are not quiescence evidence.
    InFlight,
}

/// Trusted local invocation outcome; never a worker-supplied journal capability.
/// A carrier error from a stopped invocation differs from unproven cessation.
#[must_use]
pub enum TrustedCarrierCallV1<T> {
    /// The trusted proxy observed local invocation completion. Carrier errors
    /// remain possible-effect results, eligible only for fenced reconciliation.
    Completed(Result<T, CarrierError>),
    /// Invocation completion is unproven. Keep its durable `InFlight` claim
    /// exactly intact, even if direct-child exit or a cleanup timeout was observed.
    /// The process cleanup owner must remain retained separately.
    Unresolved,
}

impl<T> Debug for TrustedCarrierCallV1<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("TrustedCarrierCallV1([REDACTED])")
    }
}

impl<T> TrustedCarrierCallV1<T> {
    fn map<U>(self, map: impl FnOnce(T) -> U) -> TrustedCarrierCallV1<U> {
        match self {
            Self::Completed(result) => TrustedCarrierCallV1::Completed(result.map(map)),
            Self::Unresolved => TrustedCarrierCallV1::Unresolved,
        }
    }
}

/// Trusted asynchronous core-side proxy, **not** an untrusted plugin interface.
/// Methods receive only canonical opaque carrier fields, never native storage,
/// keys, source requests, owner history, claims or completion tokens.
///
/// Implementations may return `Completed` only after their local invocation has
/// stopped. Unknown completion must return `Unresolved`; any uncertain worker
/// remains separately owned for cleanup. Dropping a polled invocation is not
/// quiescence. The endpoint leaves its durable `InFlight` fence intact for
/// unresolved results and on drop/panic and supplies no recovery path.
/// Do not implement this by calling a blocking adapter on the async executor.
///
/// This trait alone provides neither process isolation nor authenticated IPC.
/// The separate supervised-carrier evidence feature supplies a fixed worker
/// implementation; lifecycle queue ownership/publication remains separate work.
pub trait TrustedCarrierProxyV1 {
    /// Submit the exact five-field sealed original. Errors are uncertain.
    fn submit(
        &mut self,
        submission: &SealedSubmission,
        now_ms: u64,
    ) -> impl Future<Output = TrustedCarrierCallV1<CarrierReceipt>>;
    /// Request cancellation of the opaque operation. Unknown is uncertain.
    fn cancel(
        &mut self,
        operation: DurableOperationId,
    ) -> impl Future<Output = TrustedCarrierCallV1<CancelOutcome>>;
    /// Query the same operation without regenerating or resubmitting ciphertext.
    fn reconcile(
        &mut self,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> impl Future<Output = TrustedCarrierCallV1<Reconciliation>>;
}

// Keep the bounded transaction/receipt inline: native admission charges the full
// enum size plus owned buffers. Boxing would add allocation and retirement work
// solely to accommodate the small cached variant.
#[allow(clippy::large_enum_variant)]
pub(super) enum Plan {
    Cached(OwnedCarrierStateV1),
    Scheduled {
        transaction: RepositoryTransaction,
        submission: SealedSubmission,
        kind: CarrierCallKind,
        observed_ms: u64,
    },
    Call {
        transaction: RepositoryTransaction,
        submission: SealedSubmission,
        kind: CarrierCallKind,
        sequence: u32,
    },
}

pub(super) enum DispatchError {
    Storage(LinuxStorageError),
    Refused,
}

fn rejected() -> EndpointError {
    EndpointError::AuthorizationRejected
}

pub(super) fn prepare(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    intent: &OwnedCarrierIntentV1<'_>,
    kind: CarrierCallKind,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
) -> Result<Plan, EndpointError> {
    let submission = retained_submission(model, expected, intent, keys, owner)?;
    plan(model, expected, submission, kind).map_err(|_| rejected())
}

// Automatic scheduling is separate from manual dispatch. Authenticate the same
// source first, then consume only a durable scheduling reservation, never a claim.
pub(super) fn prepare_automatic(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    intent: &OwnedCarrierIntentV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
    now_ms: u64,
) -> Result<Plan, EndpointError> {
    let submission = retained_submission(model, expected, intent, keys, owner)?;
    schedule(model, expected, submission, now_ms).map_err(|_| rejected())
}

fn schedule(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    submission: SealedSubmission,
    now_ms: u64,
) -> Result<Plan, RepositoryError> {
    use wobbegong_secure_repository::{CarrierRetryRecordV1, CarrierRetryReservationV1};
    model.verify_anchor(expected)?;
    let operation = submission.durable_operation_id();
    if now_ms == 0
        || model.exact_attempt(operation, 1) != Some(&submission)
        || model.exact_attempt(operation, 2).is_some()
    {
        return Err(RepositoryError::InvalidCarrierJournal);
    }
    let call = model.carrier_call(operation, 1);
    let state = model
        .attempt_state(operation, 1)
        .ok_or(RepositoryError::InvalidCarrierJournal)?;
    // Expected terminal/in-flight observations preserve the original cached
    // result. Expiry of an uninvoked intent uses the ordinary local completion
    // path, whose at-call check makes no external submit and consumes no retry.
    if call.is_some_and(|r| matches!(r.phase(), CarrierCallPhase::InFlight { .. }))
        || definitive(state).is_some()
        || (call.is_none()
            && state == AttemptState::IntentPersisted
            && submission.expiry().is_expired_at(now_ms))
    {
        return plan(model, expected, submission, CarrierCallKind::Submit);
    }
    if let Some(record) = model.carrier_retry_v1(operation, 1) {
        if record.reservations()
            == wobbegong_secure_repository::MAX_AUTOMATIC_CARRIER_RESERVATIONS_V1
        {
            return Ok(Plan::Cached(OwnedCarrierStateV1::AutomaticDeferred {
                next_due_ms: None,
            }));
        }
        if now_ms < record.next_due_ms() {
            return Ok(Plan::Cached(OwnedCarrierStateV1::AutomaticDeferred {
                next_due_ms: Some(record.next_due_ms()),
            }));
        }
    }
    let reservations = model
        .carrier_retry_v1(operation, 1)
        .copied()
        .map_or(0, CarrierRetryRecordV1::reservations);
    let revision = model
        .carrier_call(operation, 1)
        .map_or(0, wobbegong_secure_repository::CarrierCallRecord::revision);
    let request = CarrierRetryReservationV1::new(operation, 1, reservations, revision, now_ms)?;
    let kind = model.check_carrier_retry_v1(request)?;
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        expected,
        vec![RepositoryMutation::ReserveCarrierRetryV1(request)],
    )?;
    Ok(Plan::Scheduled {
        transaction,
        submission,
        kind,
        observed_ms: now_ms,
    })
}

pub(super) fn prepare_failover(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    request: &super::OwnedRouteFailoverRequestV1,
    kind: CarrierCallKind,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
    route_owner: &super::owned_routes::RouteOwner<'_>,
) -> Result<Plan, EndpointError> {
    let selected = super::owned_failover::retained_for_dispatch(
        model,
        expected,
        request,
        keys,
        owner,
        route_owner,
        kind,
    )?;
    let (submission, sequence) = selected.into_parts();
    plan_at(model, expected, submission, kind, sequence).map_err(|_| rejected())
}

fn retained_submission(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    intent: &OwnedCarrierIntentV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
) -> Result<SealedSubmission, EndpointError> {
    match intent {
        OwnedCarrierIntentV1::Dm { request, operation } => {
            owned_dm::retained_for_dispatch(model, expected, request, keys, owner, *operation)
        }
        OwnedCarrierIntentV1::RestoredDm { operation } => {
            super::owned_outbox::retained_for_dispatch(model, expected, *operation, keys, owner)
        }
        OwnedCarrierIntentV1::IncomingAck(request) => {
            owned_incoming_ack::retained_for_dispatch(model, expected, request, keys, owner)
        }
    }
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
pub(super) fn prepare_file_export(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    intent: &OwnedCarrierIntentV1<'_>,
    keys: &EvidenceStorageKeys<'_>,
    owner: &owned_dm::OwnedSender<'_>,
    now_ms: u64,
) -> Result<SealedSubmission, EndpointError> {
    let submission = retained_submission(model, expected, intent, keys, owner)?;
    validate_file_export(model, expected, &submission, now_ms)?;
    Ok(submission)
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
fn validate_file_export(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    submission: &SealedSubmission,
    now_ms: u64,
) -> Result<(), EndpointError> {
    model.verify_anchor(expected).map_err(|_| rejected())?;
    let operation = submission.durable_operation_id();
    if submission.expiry().is_expired_at(now_ms)
        || model.exact_attempt(operation, 1) != Some(submission)
        || model.exact_attempt(operation, 2).is_some()
        || model
            .carrier_call(operation, 1)
            .map(wobbegong_secure_repository::CarrierCallRecord::phase)
            != Some(CarrierCallPhase::Resolved)
    {
        return Err(rejected());
    }
    match model.attempt_state(operation, 1) {
        Some(AttemptState::CarrierAccepted(receipt))
            if receipt.operation_id() == operation
                && receipt.evidence() == CarrierEvidence::Accepted =>
        {
            Ok(())
        }
        Some(AttemptState::CarrierStored(receipt))
            if receipt.operation_id() == operation
                && receipt.evidence() == CarrierEvidence::Stored =>
        {
            Ok(())
        }
        _ => Err(rejected()),
    }
}

fn definitive(state: AttemptState) -> Option<Reconciliation> {
    Some(match state {
        AttemptState::IntentPersisted | AttemptState::Ambiguous => return None,
        AttemptState::CarrierAccepted(v) => Reconciliation::Accepted(v),
        AttemptState::CarrierStored(v) => Reconciliation::Stored(v),
        AttemptState::Irreversible(v) => Reconciliation::Irreversible(v),
        AttemptState::Rejected => Reconciliation::Rejected,
        AttemptState::Expired => Reconciliation::Expired,
        AttemptState::Cancelled => Reconciliation::Cancelled,
        AttemptState::CancellationTooLate => Reconciliation::CancellationTooLate,
    })
}

fn plan(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    submission: SealedSubmission,
    kind: CarrierCallKind,
) -> Result<Plan, RepositoryError> {
    plan_at(model, expected, submission, kind, 1)
}
fn plan_at(
    model: &RepositoryContractModel,
    expected: StoreAnchor,
    submission: SealedSubmission,
    kind: CarrierCallKind,
    sequence: u32,
) -> Result<Plan, RepositoryError> {
    model.verify_anchor(expected)?;
    if !(1..=32).contains(&sequence) {
        return Err(RepositoryError::InvalidCarrierJournal);
    }
    if sequence > 1 {
        check_prior_attempts(model, submission.durable_operation_id(), sequence)?;
    }

    let operation = submission.durable_operation_id();
    if model.exact_attempt(operation, sequence) != Some(&submission)
        || model.exact_attempt(operation, sequence + 1).is_some()
    {
        return Err(RepositoryError::InvalidCarrierJournal);
    }
    let record = model.carrier_call(operation, sequence);
    if let Some(record) = record {
        match record.phase() {
            CarrierCallPhase::InFlight { .. } => {
                return Ok(Plan::Cached(OwnedCarrierStateV1::InFlight));
            }
            CarrierCallPhase::Uncertain {
                cancellation_pending,
            } if kind != CarrierCallKind::Reconcile => {
                return Ok(Plan::Cached(OwnedCarrierStateV1::ReconcileRequired {
                    cancellation_pending,
                }));
            }
            _ => {}
        }
    }
    let state = model
        .attempt_state(operation, sequence)
        .ok_or(RepositoryError::InvalidCarrierJournal)?;
    if let Some(result) = definitive(state) {
        let receipt = match result {
            Reconciliation::Accepted(v) => Some((v, CarrierEvidence::Accepted)),
            Reconciliation::Stored(v) => Some((v, CarrierEvidence::Stored)),
            Reconciliation::Irreversible(v) => Some((v, CarrierEvidence::Irreversible)),
            _ => None,
        };
        if receipt
            .is_some_and(|(v, evidence)| v.operation_id() != operation || v.evidence() != evidence)
        {
            return Err(RepositoryError::InvalidCarrierJournal);
        }
        let cancellable = matches!(
            state,
            AttemptState::CarrierAccepted(_) | AttemptState::CarrierStored(_)
        );
        if kind != CarrierCallKind::Cancel || !cancellable {
            return Ok(Plan::Cached(OwnedCarrierStateV1::Definitive(result)));
        }
    } else if state == AttemptState::Ambiguous && kind != CarrierCallKind::Reconcile {
        return Ok(Plan::Cached(OwnedCarrierStateV1::ReconcileRequired {
            cancellation_pending: false,
        }));
    }
    let begin = CarrierCallBegin::new(
        operation,
        sequence,
        record.map_or(0, wobbegong_secure_repository::CarrierCallRecord::revision),
        kind,
    )?;
    let transaction = RepositoryTransaction::new_canonical(
        model.profile(),
        expected,
        vec![RepositoryMutation::BeginCarrierCall(begin)],
    )?;
    model.check_carrier_transaction_v1(&transaction)?;
    Ok(Plan::Call {
        transaction,
        submission,
        kind,
        sequence,
    })
}

// A previously admitted failover must not outlive later cancellation or an
// unresolved invocation on an earlier attempt of the same logical operation.
fn check_prior_attempts(
    model: &RepositoryContractModel,
    operation: DurableOperationId,
    sequence: u32,
) -> Result<(), RepositoryError> {
    if model.route_failover_v1(operation, sequence).is_none() {
        return Err(RepositoryError::InvalidCarrierJournal);
    }
    for index in 1..sequence {
        let journal = model.carrier_call(operation, index);
        let allowed = match model.attempt_state(operation, index) {
            Some(AttemptState::IntentPersisted) => journal.is_none(),
            Some(
                AttemptState::CarrierAccepted(_)
                | AttemptState::CarrierStored(_)
                | AttemptState::Rejected,
            ) => journal.is_some_and(|r| r.phase() == CarrierCallPhase::Resolved),
            _ => false,
        };
        if !allowed {
            return Err(RepositoryError::InvalidCarrierJournal);
        }
    }
    Ok(())
}

// Deliberately neither Clone nor publicly constructible. Obtained only from
// this invocation's newly committed begin, never from an abandoned store row.
struct LiveCall {
    claim: CarrierCallClaim,
    cancellation_pending: bool,
}

fn receipt_result(receipt: CarrierReceipt) -> Reconciliation {
    match receipt.evidence() {
        CarrierEvidence::Accepted => Reconciliation::Accepted(receipt),
        CarrierEvidence::Stored => Reconciliation::Stored(receipt),
        CarrierEvidence::Irreversible => Reconciliation::Irreversible(receipt),
    }
}

// Consume the invocation's non-cloneable live authority even though its persisted
// claim bytes are copyable. Callers cannot finish through this value a second time.
#[allow(clippy::needless_pass_by_value)]
fn completion(
    model: &RepositoryContractModel,
    live: LiveCall,
    result: Result<Reconciliation, CarrierError>,
) -> Result<(RepositoryTransaction, OwnedCarrierStateV1), RepositoryError> {
    let build = |outcome| {
        let completion = CarrierCallCompletion::new(live.claim, outcome)?;
        let transaction = RepositoryTransaction::new_canonical(
            model.profile(),
            model.anchor(),
            vec![RepositoryMutation::CompleteCarrierCall(completion)],
        )?;
        model.check_carrier_transaction_v1(&transaction)?;
        Ok::<_, RepositoryError>(transaction)
    };
    if let Ok(result) = result
        && let Ok(transaction) = build(CarrierCallOutcome::Definitive(result))
    {
        return Ok((transaction, OwnedCarrierStateV1::Definitive(result)));
    }
    // Malformed receipts, weak cancellation evidence and all proxy failures
    // consume only this live claim as uncertain. Never leave a ready attempt.
    Ok((
        build(CarrierCallOutcome::Ambiguous)?,
        OwnedCarrierStateV1::ReconcileRequired {
            cancellation_pending: live.cancellation_pending,
        },
    ))
}

// Consume the result alongside its one-use live authority, even when this
// particular result payload is Copy. No duplicate-completion API is introduced.
#[allow(clippy::needless_pass_by_value)]
fn completion_plan(
    model: &RepositoryContractModel,
    live: LiveCall,
    result: TrustedCarrierCallV1<Reconciliation>,
) -> Result<Option<(RepositoryTransaction, OwnedCarrierStateV1)>, RepositoryError> {
    match result {
        TrustedCarrierCallV1::Completed(result) => completion(model, live, result).map(Some),
        TrustedCarrierCallV1::Unresolved => {
            let record = model
                .carrier_call(live.claim.operation_id(), live.claim.sequence())
                .ok_or(RepositoryError::InvalidCarrierJournal)?;
            if record.claim() != Some(live.claim)
                || !matches!(record.phase(), CarrierCallPhase::InFlight {
                    cancellation_pending, ..
                } if cancellation_pending == live.cancellation_pending)
            {
                return Err(RepositoryError::InvalidCarrierJournal);
            }
            // Drop this invocation's private live authority without constructing
            // ANY completion transaction. Reaping/timeout must not weaken the
            // persisted fence into Uncertain, which would allow a new query.
            Ok(None)
        }
    }
}

async fn activate_scheduled(
    repository: &mut LinuxEncryptedRepository,
    prepared: Plan,
    now_ms: u64,
) -> Result<Plan, DispatchError> {
    let Plan::Scheduled {
        transaction,
        submission,
        kind,
        observed_ms,
    } = prepared
    else {
        return Ok(prepared);
    };
    if now_ms != observed_ms {
        return Err(DispatchError::Refused);
    }
    repository
        .commit_transaction(repository.anchor(), transaction)
        .await
        .map_err(DispatchError::Storage)?;
    #[cfg(test)]
    super::recovery_faults::checkpoint(super::recovery_faults::Point::CarrierRetryReserved).await;
    // This reservation survives cancellation, but is never restored as authority.
    // Only a fresh Begin under the same exclusive custody can authorize I/O.
    repository
        .verify_secure_state(repository.anchor())
        .await
        .map_err(DispatchError::Storage)?;
    let model = repository
        .contract_model()
        .map_err(DispatchError::Storage)?;
    let fresh =
        plan(model, model.anchor(), submission, kind).map_err(|_| DispatchError::Refused)?;
    if !matches!(fresh, Plan::Call { .. }) {
        return Err(DispatchError::Refused);
    }
    Ok(fresh)
}

pub(super) async fn execute(
    repository: &mut LinuxEncryptedRepository,
    plan: Plan,
    proxy: &mut impl TrustedCarrierProxyV1,
    now_ms: u64,
) -> Result<OwnedCarrierStateV1, DispatchError> {
    let plan = activate_scheduled(repository, plan, now_ms).await?;
    let (transaction, submission, kind, sequence) = match plan {
        Plan::Scheduled { .. } => return Err(DispatchError::Refused),
        Plan::Cached(state) => return Ok(state),
        Plan::Call {
            transaction,
            submission,
            kind,
            sequence,
        } => (transaction, submission, kind, sequence),
    };
    let commit = repository
        .commit_transaction(repository.anchor(), transaction)
        .await
        .map_err(DispatchError::Storage)?;
    #[cfg(test)]
    super::recovery_faults::checkpoint(super::recovery_faults::Point::CarrierClaimed).await;
    // A fresh custody check follows the begin commit and precedes external I/O.
    repository
        .verify_secure_state(repository.anchor())
        .await
        .map_err(DispatchError::Storage)?;
    let model = repository
        .contract_model()
        .map_err(DispatchError::Storage)?;
    let record = model
        .carrier_call(submission.durable_operation_id(), sequence)
        .ok_or(DispatchError::Refused)?;
    let claim = record.claim().ok_or(DispatchError::Refused)?;
    let CarrierCallPhase::InFlight {
        kind: recorded_kind,
        cancellation_pending,
    } = record.phase()
    else {
        return Err(DispatchError::Refused);
    };
    if claim.anchor() != commit.contract_commit().anchor()
        || recorded_kind != kind
        || claim.sequence() != sequence
        || model.exact_attempt(submission.durable_operation_id(), sequence) != Some(&submission)
    {
        return Err(DispatchError::Refused);
    }
    let live = LiveCall {
        claim,
        cancellation_pending,
    };
    let operation = submission.durable_operation_id();
    let result = match kind {
        CarrierCallKind::Submit if submission.expiry().is_expired_at(now_ms) => {
            TrustedCarrierCallV1::Completed(Ok(Reconciliation::Expired))
        }
        CarrierCallKind::Submit => proxy.submit(&submission, now_ms).await.map(receipt_result),
        CarrierCallKind::Cancel => proxy.cancel(operation).await.map(|v| match v {
            CancelOutcome::Cancelled | CancelOutcome::AlreadyCancelled => Reconciliation::Cancelled,
            CancelOutcome::Unknown => Reconciliation::Unknown,
            CancelOutcome::TooLateIrreversible => Reconciliation::CancellationTooLate,
        }),
        CarrierCallKind::Reconcile => proxy.reconcile(operation, now_ms).await,
    };
    #[cfg(test)]
    super::recovery_faults::checkpoint(super::recovery_faults::Point::CarrierCalled).await;
    let model = repository
        .contract_model()
        .map_err(DispatchError::Storage)?;
    let Some((transaction, state)) =
        completion_plan(model, live, result).map_err(|_| DispatchError::Refused)?
    else {
        return Ok(OwnedCarrierStateV1::InFlight);
    };
    repository
        .commit_transaction(repository.anchor(), transaction)
        .await
        .map_err(DispatchError::Storage)?;
    #[cfg(test)]
    super::recovery_faults::checkpoint(super::recovery_faults::Point::CarrierCommitted).await;
    // Caller restores fresh custody/roles and verifies continuity before publishing.
    Ok(state)
}

#[cfg(test)]
mod tests {
    use super::*;
    use wobbegong_carrier_api::{
        ExactCiphertext, Expiry, Lane, OpaqueReceiptId, OpaqueRouteHandle,
    };
    use wobbegong_secure_repository::{
        AttemptNonce, DeliveryAttempt, OutboxIntent, decode_snapshot_v1, encode_snapshot_v1,
    };
    use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

    fn operation(byte: u8) -> DurableOperationId {
        DurableOperationId::from_opaque_bytes([byte; 32]).unwrap()
    }
    fn receipt(byte: u8, kind: CarrierEvidence) -> CarrierReceipt {
        CarrierReceipt::new(
            operation(byte),
            OpaqueReceiptId::from_opaque_bytes([7; 32]).unwrap(),
            kind,
        )
    }
    fn submission() -> SealedSubmission {
        let wire = encode_v1(
            &CarrierEnvelopeV1::new(
                WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
                Lane::Standard,
                10_000,
                [8; 32],
                vec![9; 64],
            )
            .unwrap(),
        )
        .unwrap();
        SealedSubmission::new(
            operation(1),
            OpaqueRouteHandle::from_opaque_bytes([8; 32]).unwrap(),
            Lane::Standard,
            Expiry::from_unix_ms_bucket(10_000).unwrap(),
            ExactCiphertext::from_canonical_bytes(wire.as_bytes()).unwrap(),
        )
        .unwrap()
    }
    fn attempt(sequence: u32) -> DeliveryAttempt {
        DeliveryAttempt::new(
            operation(1),
            sequence,
            AttemptNonce::from_opaque_bytes([u8::try_from(sequence).unwrap(); 12]).unwrap(),
            submission(),
        )
        .unwrap()
    }
    fn apply(model: &mut RepositoryContractModel, mutations: Vec<RepositoryMutation>) {
        let tx = RepositoryTransaction::new_canonical(model.profile(), model.anchor(), mutations)
            .unwrap();
        model.transact(tx).unwrap();
    }
    fn ready() -> RepositoryContractModel {
        let mut model = super::super::tests::repository();
        apply(
            &mut model,
            vec![
                RepositoryMutation::PutOutboxIntent(OutboxIntent::new(submission(), 1)),
                RepositoryMutation::PutDeliveryAttempt(attempt(1)),
            ],
        );
        model
    }
    fn restart(model: &RepositoryContractModel) -> RepositoryContractModel {
        decode_snapshot_v1(
            encode_snapshot_v1(model).unwrap().as_bytes(),
            model.profile(),
        )
        .unwrap()
    }
    fn begin(model: &mut RepositoryContractModel, kind: CarrierCallKind) -> LiveCall {
        let Plan::Call {
            transaction,
            submission: exact,
            kind: selected,
            sequence,
        } = plan(model, model.anchor(), submission(), kind).unwrap()
        else {
            panic!("expected new claim")
        };
        assert_eq!(sequence, 1);
        assert_eq!(exact, submission());
        assert_eq!(selected, kind);
        let commit = model.transact(transaction).unwrap();
        let record = model.carrier_call(operation(1), 1).unwrap();
        let CarrierCallPhase::InFlight {
            cancellation_pending,
            ..
        } = record.phase()
        else {
            panic!("expected fence")
        };
        let claim = record.claim().unwrap();
        assert_eq!(claim.anchor(), commit.anchor());
        LiveCall {
            claim,
            cancellation_pending,
        }
    }
    fn finish(
        model: &mut RepositoryContractModel,
        live: LiveCall,
        result: Result<Reconciliation, CarrierError>,
    ) -> OwnedCarrierStateV1 {
        let (tx, result) = completion(model, live, result).unwrap();
        model.transact(tx).unwrap();
        assert_eq!(model.verified_device_ack_count(operation(1)), 0);
        assert_eq!(model.exact_attempt(operation(1), 1), Some(&submission()));
        result
    }
    #[test]
    fn automatic_retry_reserves_before_claim_and_reconciles_without_resubmit() {
        let mut model = ready();
        let before = encode_snapshot_v1(&model).unwrap();
        let Plan::Scheduled {
            transaction,
            submission: exact,
            kind,
            ..
        } = schedule(&model, model.anchor(), submission(), 800).unwrap()
        else {
            panic!("expected reservation")
        };
        assert_eq!(kind, CarrierCallKind::Submit);
        assert_eq!(exact, submission());
        assert_eq!(encode_snapshot_v1(&model).unwrap(), before);
        model.transact(transaction).unwrap();
        model = restart(&model);
        assert!(model.carrier_call(operation(1), 1).is_none());
        assert_eq!(
            model
                .carrier_retry_v1(operation(1), 1)
                .unwrap()
                .reservations(),
            1
        );
        assert!(matches!(
            schedule(&model, model.anchor(), submission(), 1799).unwrap(),
            Plan::Cached(OwnedCarrierStateV1::AutomaticDeferred {
                next_due_ms: Some(1800)
            })
        ));
        let live = begin(&mut model, CarrierCallKind::Submit);
        let state = finish(&mut model, live, Err(CarrierError::CapacityExceeded));
        assert!(matches!(
            state,
            OwnedCarrierStateV1::ReconcileRequired { .. }
        ));
        model = restart(&model);
        let Plan::Scheduled {
            transaction,
            submission: exact,
            kind,
            ..
        } = schedule(&model, model.anchor(), submission(), 1800).unwrap()
        else {
            panic!("expected reservation")
        };
        assert_eq!(kind, CarrierCallKind::Reconcile);
        assert_eq!(exact, submission());
        model.transact(transaction).unwrap();
        let live = begin(&mut model, kind);
        let accepted = Reconciliation::Accepted(receipt(1, CarrierEvidence::Accepted));
        assert_eq!(
            finish(&mut model, live, Ok(accepted)),
            OwnedCarrierStateV1::Definitive(accepted)
        );
        assert!(
            matches!(schedule(&model, model.anchor(), submission(), 3800).unwrap(),
            Plan::Cached(OwnedCarrierStateV1::Definitive(value)) if value == accepted)
        );
        assert_eq!(model.exact_attempt(operation(1), 1), Some(&submission()));
        assert_eq!(model.verified_device_ack_count(operation(1)), 0);
    }

    #[test]
    fn automatic_retry_never_takes_over_inflight_after_restart_or_clock_advance() {
        let mut model = ready();
        let anchor = model.anchor();
        let Plan::Scheduled { transaction, .. } =
            schedule(&model, anchor, submission(), 800).unwrap()
        else {
            panic!("expected reservation")
        };
        model.transact(transaction).unwrap();
        let _live = begin(&mut model, CarrierCallKind::Submit);
        let restored = restart(&model);
        let before = encode_snapshot_v1(&restored).unwrap();
        for now in [1800, 10_000, u64::MAX] {
            assert!(matches!(
                schedule(&restored, restored.anchor(), submission(), now).unwrap(),
                Plan::Cached(OwnedCarrierStateV1::InFlight)
            ));
        }
        assert!(schedule(&restored, anchor, submission(), 1800).is_err());
        assert_eq!(encode_snapshot_v1(&restored).unwrap(), before);
        assert_eq!(
            restored
                .carrier_retry_v1(operation(1), 1)
                .unwrap()
                .reservations(),
            1
        );
    }

    #[test]
    fn automatic_retry_exhaustion_is_deferred_without_another_write_or_claim() {
        let mut model = ready();
        apply(
            &mut model,
            vec![RepositoryMutation::SetAttemptState {
                operation_id: operation(1),
                sequence: 1,
                state: AttemptState::Ambiguous,
            }],
        );
        let mut now = 800;
        for _ in 0..wobbegong_secure_repository::MAX_AUTOMATIC_CARRIER_RESERVATIONS_V1 {
            let Plan::Scheduled {
                transaction, kind, ..
            } = schedule(&model, model.anchor(), submission(), now).unwrap()
            else {
                panic!("expected reservation")
            };
            assert_eq!(kind, CarrierCallKind::Reconcile);
            model.transact(transaction).unwrap();
            model = restart(&model);
            now = model
                .carrier_retry_v1(operation(1), 1)
                .unwrap()
                .next_due_ms();
        }
        let before = encode_snapshot_v1(&model).unwrap();
        assert!(matches!(
            schedule(&model, model.anchor(), submission(), now).unwrap(),
            Plan::Cached(OwnedCarrierStateV1::AutomaticDeferred { next_due_ms: None })
        ));
        assert_eq!(encode_snapshot_v1(&model).unwrap(), before);
        assert!(model.carrier_call(operation(1), 1).is_none());
        let live = begin(&mut model, CarrierCallKind::Reconcile);
        finish(&mut model, live, Ok(Reconciliation::Rejected));
    }

    fn cached(model: &RepositoryContractModel, kind: CarrierCallKind, state: OwnedCarrierStateV1) {
        let before = encode_snapshot_v1(model).unwrap();
        let Plan::Cached(actual) = plan(model, model.anchor(), submission(), kind).unwrap() else {
            panic!("unexpected call")
        };
        assert_eq!(actual, state);
        assert_eq!(
            encode_snapshot_v1(model).unwrap().as_bytes(),
            before.as_bytes()
        );
    }

    #[test]
    fn inflight_restart_never_grants_any_replacement_call() {
        let mut model = ready();
        let _lost_live_call = begin(&mut model, CarrierCallKind::Submit);
        let model = restart(&model);
        for kind in [
            CarrierCallKind::Submit,
            CarrierCallKind::Cancel,
            CarrierCallKind::Reconcile,
        ] {
            cached(&model, kind, OwnedCarrierStateV1::InFlight);
        }
    }

    #[test]
    fn accepted_original_is_cached_without_more_journal_mutations() {
        let mut model = ready();
        let live = begin(&mut model, CarrierCallKind::Submit);
        let result = Reconciliation::Accepted(receipt(1, CarrierEvidence::Accepted));
        assert_eq!(
            finish(&mut model, live, Ok(result)),
            OwnedCarrierStateV1::Definitive(result)
        );
        let model = restart(&model);
        for kind in [CarrierCallKind::Submit, CarrierCallKind::Reconcile] {
            cached(&model, kind, OwnedCarrierStateV1::Definitive(result));
        }
    }

    #[test]
    fn unresolved_calls_preserve_exact_inflight_state_across_restart() {
        for kind in [
            CarrierCallKind::Submit,
            CarrierCallKind::Cancel,
            CarrierCallKind::Reconcile,
        ] {
            let mut model = ready();
            let live = begin(&mut model, kind);
            let before = encode_snapshot_v1(&model).unwrap();
            assert!(
                completion_plan(&model, live, TrustedCarrierCallV1::Unresolved)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                encode_snapshot_v1(&model).unwrap().as_bytes(),
                before.as_bytes()
            );
            let restored = restart(&model);
            for next in [
                CarrierCallKind::Submit,
                CarrierCallKind::Cancel,
                CarrierCallKind::Reconcile,
            ] {
                cached(&restored, next, OwnedCarrierStateV1::InFlight);
            }
        }
    }

    #[test]
    fn unresolved_is_not_a_way_to_publish_a_stale_completed_claim() {
        let mut model = ready();
        let live = begin(&mut model, CarrierCallKind::Submit);
        let stale = LiveCall {
            claim: live.claim,
            cancellation_pending: live.cancellation_pending,
        };
        finish(&mut model, live, Err(CarrierError::Ambiguous));
        let before = encode_snapshot_v1(&model).unwrap();
        assert!(completion_plan(&model, stale, TrustedCarrierCallV1::Unresolved).is_err());
        assert_eq!(
            encode_snapshot_v1(&model).unwrap().as_bytes(),
            before.as_bytes()
        );
    }

    #[test]
    fn mapping_unresolved_never_fabricates_a_completed_error() {
        let result =
            TrustedCarrierCallV1::<CarrierReceipt>::Unresolved.map(|_| panic!("no result"));
        assert!(matches!(result, TrustedCarrierCallV1::Unresolved));
        let result =
            TrustedCarrierCallV1::<CarrierReceipt>::Completed(Err(CarrierError::Ambiguous))
                .map(|_| panic!("no receipt"));
        assert!(matches!(
            result,
            TrustedCarrierCallV1::Completed(Err(CarrierError::Ambiguous))
        ));
        assert_eq!(format!("{result:?}"), "TrustedCarrierCallV1([REDACTED])");
    }

    #[test]
    fn completed_result_plan_requires_the_matching_commit_before_state_changes() {
        for result in [
            Ok(Reconciliation::Accepted(receipt(
                1,
                CarrierEvidence::Accepted,
            ))),
            Err(CarrierError::Ambiguous),
        ] {
            let mut model = ready();
            let live = begin(&mut model, CarrierCallKind::Submit);
            let before = encode_snapshot_v1(&model).unwrap();
            let (transaction, state) =
                completion_plan(&model, live, TrustedCarrierCallV1::Completed(result))
                    .unwrap()
                    .unwrap();
            assert_eq!(
                encode_snapshot_v1(&model).unwrap().as_bytes(),
                before.as_bytes()
            );
            cached(
                &model,
                CarrierCallKind::Reconcile,
                OwnedCarrierStateV1::InFlight,
            );
            model.transact(transaction).unwrap();
            let restored = restart(&model);
            if let Ok(result) = result {
                assert_eq!(state, OwnedCarrierStateV1::Definitive(result));
                cached(&restored, CarrierCallKind::Submit, state);
            } else {
                assert_eq!(
                    state,
                    OwnedCarrierStateV1::ReconcileRequired {
                        cancellation_pending: false
                    }
                );
                cached(&restored, CarrierCallKind::Submit, state);
            }
        }
    }

    #[test]
    fn ambiguity_cannot_redrive_submit_or_cancel() {
        let mut model = ready();
        let live = begin(&mut model, CarrierCallKind::Submit);
        let expected = OwnedCarrierStateV1::ReconcileRequired {
            cancellation_pending: false,
        };
        assert_eq!(
            finish(&mut model, live, Err(CarrierError::Ambiguous)),
            expected
        );
        let mut model = restart(&model);
        cached(&model, CarrierCallKind::Submit, expected);
        cached(&model, CarrierCallKind::Cancel, expected);
        let live = begin(&mut model, CarrierCallKind::Reconcile);
        assert_eq!(
            finish(&mut model, live, Ok(Reconciliation::Pending)),
            expected
        );
    }

    #[test]
    fn weak_cancellation_results_never_reveal_stale_acceptance() {
        for weak in [
            Reconciliation::Unknown,
            Reconciliation::Pending,
            Reconciliation::Rejected,
            Reconciliation::Expired,
            Reconciliation::Accepted(receipt(1, CarrierEvidence::Accepted)),
            Reconciliation::Stored(receipt(1, CarrierEvidence::Stored)),
        ] {
            let mut model = ready();
            let live = begin(&mut model, CarrierCallKind::Submit);
            finish(
                &mut model,
                live,
                Ok(Reconciliation::Accepted(receipt(
                    1,
                    CarrierEvidence::Accepted,
                ))),
            );
            let live = begin(&mut model, CarrierCallKind::Cancel);
            let expected = OwnedCarrierStateV1::ReconcileRequired {
                cancellation_pending: true,
            };
            assert_eq!(
                finish(&mut model, live, Err(CarrierError::Ambiguous)),
                expected
            );
            let mut model = restart(&model);
            cached(&model, CarrierCallKind::Submit, expected);
            cached(&model, CarrierCallKind::Cancel, expected);
            let live = begin(&mut model, CarrierCallKind::Reconcile);
            assert_eq!(finish(&mut model, live, Ok(weak)), expected);
            let live = begin(&mut model, CarrierCallKind::Reconcile);
            assert_eq!(
                finish(&mut model, live, Ok(Reconciliation::Cancelled)),
                OwnedCarrierStateV1::Definitive(Reconciliation::Cancelled)
            );
        }
    }

    #[test]
    fn malformed_receipts_and_all_proxy_errors_complete_as_uncertain() {
        for result in [
            Ok(Reconciliation::Accepted(receipt(
                2,
                CarrierEvidence::Accepted,
            ))),
            Ok(Reconciliation::Accepted(receipt(
                1,
                CarrierEvidence::Stored,
            ))),
            Ok(Reconciliation::Stored(receipt(
                1,
                CarrierEvidence::Irreversible,
            ))),
            Err(CarrierError::Malformed),
            Err(CarrierError::Ambiguous),
        ] {
            let mut model = ready();
            let live = begin(&mut model, CarrierCallKind::Submit);
            assert_eq!(
                finish(&mut model, live, result),
                OwnedCarrierStateV1::ReconcileRequired {
                    cancellation_pending: false
                }
            );
        }
    }

    #[test]
    fn later_attempt_and_stale_anchor_refuse_before_any_claim() {
        let mut model = ready();
        let old = model.anchor();
        apply(
            &mut model,
            vec![RepositoryMutation::PutDeliveryAttempt(attempt(2))],
        );
        let before = encode_snapshot_v1(&model).unwrap();
        for anchor in [old, model.anchor()] {
            for kind in [
                CarrierCallKind::Submit,
                CarrierCallKind::Cancel,
                CarrierCallKind::Reconcile,
            ] {
                assert!(plan(&model, anchor, submission(), kind).is_err());
            }
        }
        assert_eq!(
            encode_snapshot_v1(&model).unwrap().as_bytes(),
            before.as_bytes()
        );
    }

    #[test]
    fn completed_claim_cannot_be_reused_as_ambiguous_fallback() {
        let mut model = ready();
        let live = begin(&mut model, CarrierCallKind::Submit);
        let stale = LiveCall {
            claim: live.claim,
            cancellation_pending: live.cancellation_pending,
        };
        finish(&mut model, live, Ok(Reconciliation::Rejected));
        let before = encode_snapshot_v1(&model).unwrap();
        assert!(completion(&model, stale, Err(CarrierError::Ambiguous)).is_err());
        assert_eq!(
            encode_snapshot_v1(&model).unwrap().as_bytes(),
            before.as_bytes()
        );
    }

    #[test]
    fn restored_legacy_wrong_evidence_is_not_a_cached_success() {
        let mut model = ready();
        apply(
            &mut model,
            vec![RepositoryMutation::SetAttemptState {
                operation_id: operation(1),
                sequence: 1,
                state: AttemptState::CarrierAccepted(receipt(1, CarrierEvidence::Accepted)),
            }],
        );
        let mut bytes = encode_snapshot_v1(&model).unwrap().as_bytes().to_vec();
        let mut pattern = vec![2]; // legacy Accepted attempt tag
        pattern.extend_from_slice(&operation(1).as_bytes());
        pattern.extend_from_slice(&[7; 32]);
        pattern.push(0); // independently encoded Accepted receipt evidence
        let positions: Vec<_> = bytes
            .windows(pattern.len())
            .enumerate()
            .filter_map(|(offset, value)| (value == pattern).then_some(offset))
            .collect();
        assert_eq!(positions.len(), 1);
        bytes[positions[0] + pattern.len() - 1] = 1; // Stored evidence, same op
        // Old snapshot validation preserves this independent-tag representation.
        // Admission by the decoder must not become dispatch success authority.
        let model = decode_snapshot_v1(&bytes, model.profile()).unwrap();
        for kind in [
            CarrierCallKind::Submit,
            CarrierCallKind::Reconcile,
            CarrierCallKind::Cancel,
        ] {
            assert!(plan(&model, model.anchor(), submission(), kind).is_err());
        }
    }
}
