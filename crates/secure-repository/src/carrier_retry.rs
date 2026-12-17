//! Durable automatic retry reservations, never carrier authority or live custody.
use super::{
    AttemptState, CarrierCallKind, CarrierCallPhase, DurableOperationId,
    MAX_ATTEMPTS_PER_OPERATION, MAX_CARRIER_CALL_RECORDS, RepositoryContractModel, RepositoryError,
    RepositoryMutation,
};

/// Maximum automatic reservations per retained attempt; restart never resets it.
pub const MAX_AUTOMATIC_CARRIER_RESERVATIONS_V1: u32 = 32;

/// Compare-and-reserve request using trusted caller time, not a clock attestation.
/// A reservation is consumed before I/O, including if its caller subsequently dies.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CarrierRetryReservationV1 {
    pub(super) operation: DurableOperationId,
    pub(super) sequence: u32,
    pub(super) expected_reservations: u32,
    pub(super) expected_call_revision: u64,
    pub(super) observed_ms: u64,
}
impl CarrierRetryReservationV1 {
    /// Construct a finite automatic scheduling request. This grants no dispatch.
    /// # Errors
    /// Refuses invalid attempts, exhausted budgets and in-flight journal revisions.
    pub fn new(
        operation: DurableOperationId,
        sequence: u32,
        expected_reservations: u32,
        expected_call_revision: u64,
        observed_ms: u64,
    ) -> Result<Self, RepositoryError> {
        if !(1..=MAX_ATTEMPTS_PER_OPERATION).contains(&sequence)
            || expected_reservations >= MAX_AUTOMATIC_CARRIER_RESERVATIONS_V1
            || !expected_call_revision.is_multiple_of(2)
            || observed_ms == 0
        {
            return Err(invalid());
        }
        Ok(Self {
            operation,
            sequence,
            expected_reservations,
            expected_call_revision,
            observed_ms,
        })
    }
}

/// Persisted backoff and consumed budget for one exact retained attempt.
/// The record cannot be replayed as an invocation permit. Manual reconciliation
/// and cancellation retain their existing independent journal admission rules.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CarrierRetryRecordV1 {
    pub(super) operation: DurableOperationId,
    pub(super) sequence: u32,
    pub(super) reservations: u32,
    pub(super) call_revision: u64,
    pub(super) observed_ms: u64,
    pub(super) next_due_ms: u64,
}
impl CarrierRetryRecordV1 {
    /// Automatic reservations consumed, including abandoned preparations.
    #[must_use]
    pub const fn reservations(self) -> u32 {
        self.reservations
    }
    /// Earliest trusted observation permitting another automatic reservation.
    #[must_use]
    pub const fn next_due_ms(self) -> u64 {
        self.next_due_ms
    }
}
fn invalid() -> RepositoryError {
    RepositoryError::InvalidCarrierJournal
}
fn due(observed: u64, reservations: u32) -> Result<u64, RepositoryError> {
    // One second exponential delay capped at one minute. Checked addition
    // refuses a wrapping clock instead of making the operation immediately due.
    let delay = (1_000_u64 << (reservations - 1).min(6)).min(60_000);
    observed.checked_add(delay).ok_or_else(invalid)
}
impl RepositoryContractModel {
    /// Observes durable scheduling metadata, never source or dispatch authority.
    #[must_use]
    pub fn carrier_retry_v1(
        &self,
        operation: DurableOperationId,
        sequence: u32,
    ) -> Option<&CarrierRetryRecordV1> {
        self.carrier_retries.get(&(operation, sequence))
    }

    /// Select the only currently admissible automatic action after source/custody
    /// authentication by the caller. Time here must come from its trusted clock.
    /// # Errors
    /// Refuses stale budget/revision, backoff, clock rollback/overflow, exhaustion,
    /// superseded or terminal attempts and every abandoned in-flight claim.
    pub fn check_carrier_retry_v1(
        &self,
        request: CarrierRetryReservationV1,
    ) -> Result<CarrierCallKind, RepositoryError> {
        CarrierRetryReservationV1::new(
            request.operation,
            request.sequence,
            request.expected_reservations,
            request.expected_call_revision,
            request.observed_ms,
        )?;
        let key = (request.operation, request.sequence);
        let previous = self.carrier_retries.get(&key);
        if previous.map_or(0, |r| r.reservations) != request.expected_reservations
            || previous.is_some_and(|r| request.observed_ms < r.next_due_ms)
            || (previous.is_none() && self.carrier_retries.len() >= MAX_CARRIER_CALL_RECORDS)
            || self
                .exact_attempt(request.operation, request.sequence + 1)
                .is_some()
        {
            return Err(invalid());
        }
        due(request.observed_ms, request.expected_reservations + 1)?;
        let attempt = self
            .exact_attempt(request.operation, request.sequence)
            .ok_or_else(invalid)?;
        let call = self.carrier_call(request.operation, request.sequence);
        if call.map_or(0, super::CarrierCallRecord::revision) != request.expected_call_revision {
            return Err(invalid());
        }
        match (
            call.map(super::CarrierCallRecord::phase),
            self.attempt_state(request.operation, request.sequence),
        ) {
            (None, Some(AttemptState::IntentPersisted))
                if !attempt.expiry().is_expired_at(request.observed_ms) =>
            {
                Ok(CarrierCallKind::Submit)
            }
            (Some(CarrierCallPhase::Uncertain { .. }) | None, Some(AttemptState::Ambiguous)) => {
                Ok(CarrierCallKind::Reconcile)
            }
            _ => Err(invalid()),
        }
    }
    pub(super) fn reserve_carrier_retry(
        &mut self,
        request: CarrierRetryReservationV1,
    ) -> Result<(), RepositoryError> {
        self.check_carrier_retry_v1(request)?;
        let reservations = request.expected_reservations + 1;
        let record = CarrierRetryRecordV1 {
            operation: request.operation,
            sequence: request.sequence,
            reservations,
            call_revision: request.expected_call_revision,
            observed_ms: request.observed_ms,
            next_due_ms: due(request.observed_ms, reservations)?,
        };
        self.carrier_retries
            .insert((request.operation, request.sequence), record);
        Ok(())
    }
}
pub(super) fn validate_coupling(mutations: &[RepositoryMutation]) -> Result<(), RepositoryError> {
    if mutations.len() != 1
        && mutations
            .iter()
            .any(|m| matches!(m, RepositoryMutation::ReserveCarrierRetryV1(_)))
    {
        return Err(invalid());
    }
    Ok(())
}
pub(super) fn validate_model(model: &RepositoryContractModel) -> Result<(), RepositoryError> {
    if model.carrier_retries.len() > MAX_CARRIER_CALL_RECORDS {
        return Err(invalid());
    }
    for (key, r) in &model.carrier_retries {
        if *key != (r.operation, r.sequence)
            || !(1..=MAX_AUTOMATIC_CARRIER_RESERVATIONS_V1).contains(&r.reservations)
            || r.observed_ms == 0
            || !r.call_revision.is_multiple_of(2)
            || r.next_due_ms != due(r.observed_ms, r.reservations)?
            || model.exact_attempt(r.operation, r.sequence).is_none()
            || r.call_revision
                > model
                    .carrier_call(r.operation, r.sequence)
                    .map_or(0, super::CarrierCallRecord::revision)
        {
            return Err(invalid());
        }
    }
    Ok(())
}
