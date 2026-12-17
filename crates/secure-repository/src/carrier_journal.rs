//! Persistent carrier-call state, not carrier authorization or a live-writer lease.
//!
//! These records are encoded inside the encrypted repository. A trusted native
//! dispatcher must separately retain exclusive custody over dispatch/recovery;
//! neither reading a stored claim nor a timeout proves a previous caller stopped.

use super::{
    AttemptState, CarrierEvidence, ContractCommit, Debug, DurableOperationId, Formatter,
    MAX_ATTEMPTS_PER_OPERATION, MAX_OUTBOX_OPERATIONS, Reconciliation, RepositoryContractModel,
    RepositoryError, RepositoryMutation, StoreAnchor, attempt_state_from_reconciliation,
};

/// At most one retained call record per already bounded delivery attempt.
pub const MAX_CARRIER_CALL_RECORDS: usize =
    MAX_OUTBOX_OPERATIONS * MAX_ATTEMPTS_PER_OPERATION as usize;

/// External operation, internal to the trusted dispatcher/journal boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierCallKind {
    /// Submit the exact retained attempt bytes.
    Submit,
    /// Cancel a ready, accepted or stored attempt.
    Cancel,
    /// Query an unresolved attempt, never authorize another submit.
    Reconcile,
}

/// Durable journal phase; an in-flight record is not evidence of a live process.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierCallPhase {
    /// External I/O may have begun. No new call can claim this attempt yet.
    InFlight {
        /// Exact external operation admitted by this claim.
        kind: CarrierCallKind,
        /// Whether weaker submission evidence must not clear cancellation.
        cancellation_pending: bool,
    },
    /// A completed or exclusively recovered claim still needs reconciliation.
    Uncertain {
        /// Submission acceptance alone cannot resolve this cancellation.
        cancellation_pending: bool,
    },
    /// The underlying attempt contains definitive carrier-only evidence.
    Resolved,
}

impl CarrierCallPhase {
    pub(super) const fn cancellation_pending(self) -> bool {
        match self {
            Self::InFlight {
                cancellation_pending,
                ..
            }
            | Self::Uncertain {
                cancellation_pending,
            } => cancellation_pending,
            Self::Resolved => false,
        }
    }
}

/// One exact expected-revision claim request, not a carrier request.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CarrierCallBegin {
    pub(super) operation_id: DurableOperationId,
    pub(super) sequence: u32,
    pub(super) expected_revision: u64,
    pub(super) kind: CarrierCallKind,
}

impl CarrierCallBegin {
    /// Groups a bounded attempt and expected journal revision (zero if absent).
    ///
    /// # Errors
    /// Rejects invalid sequences, odd revisions or an exhausted revision pair.
    pub fn new(
        operation_id: DurableOperationId,
        sequence: u32,
        expected_revision: u64,
        kind: CarrierCallKind,
    ) -> Result<Self, RepositoryError> {
        if sequence == 0
            || sequence > MAX_ATTEMPTS_PER_OPERATION
            || !expected_revision.is_multiple_of(2)
            || expected_revision.checked_add(2).is_none()
        {
            return Err(invalid());
        }
        Ok(Self {
            operation_id,
            sequence,
            expected_revision,
            kind,
        })
    }
}

/// Exact durable claim identity, bound to its operation, attempt and commit.
///
/// This is neither a bearer capability nor proof of current custody. A future
/// native owner must enforce full-lifecycle exclusivity before dispatch or
/// recovering an abandoned claim. No value here is sent to the carrier.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CarrierCallClaim {
    pub(super) operation_id: DurableOperationId,
    pub(super) sequence: u32,
    pub(super) revision: u64,
    pub(super) anchor: StoreAnchor,
}

impl CarrierCallClaim {
    /// Exact opaque operation bound by this claim.
    #[must_use]
    pub const fn operation_id(self) -> DurableOperationId {
        self.operation_id
    }
    /// Exact retained attempt sequence.
    #[must_use]
    pub const fn sequence(self) -> u32 {
        self.sequence
    }
    /// Non-reusable odd begin revision.
    #[must_use]
    pub const fn revision(self) -> u64 {
        self.revision
    }
    /// Original begin commit, not a caller's current repository observation.
    #[must_use]
    pub const fn anchor(self) -> StoreAnchor {
        self.anchor
    }

    pub(super) fn validate(self) -> Result<(), RepositoryError> {
        if self.sequence == 0
            || self.sequence > MAX_ATTEMPTS_PER_OPERATION
            || self.revision == 0
            || self.revision % 2 != 1
            || self.revision.checked_add(1).is_none()
            || self.revision > self.anchor.generation().get()
        {
            return Err(invalid());
        }
        Ok(())
    }
}

/// Bounded carrier result. It is never an authenticated recipient receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CarrierCallOutcome {
    /// Preserve the current kind of uncertainty, including pending cancellation.
    Ambiguous,
    /// Definitive carrier evidence with matching operation and receipt kind.
    Definitive(Reconciliation),
}

/// Matching claim completion; no ordinary attempt setter may replace this.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CarrierCallCompletion {
    pub(super) claim: CarrierCallClaim,
    pub(super) outcome: CarrierCallOutcome,
}

impl CarrierCallCompletion {
    /// Groups a matching claim and strictly shaped result.
    ///
    /// # Errors
    /// Rejects invalid claims and definitive Unknown/Pending or wrong receipts.
    /// Current-state and cancellation checks also run inside the transaction.
    pub fn new(
        claim: CarrierCallClaim,
        outcome: CarrierCallOutcome,
    ) -> Result<Self, RepositoryError> {
        claim.validate()?;
        if let CarrierCallOutcome::Definitive(result) = outcome {
            validate_definitive(claim.operation_id, result)?;
        }
        Ok(Self { claim, outcome })
    }
}

/// Latest persisted journal update for one attempt, retained across restart.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct CarrierCallRecord {
    pub(super) operation_id: DurableOperationId,
    pub(super) sequence: u32,
    pub(super) revision: u64,
    pub(super) anchor: StoreAnchor,
    pub(super) phase: CarrierCallPhase,
}

impl CarrierCallRecord {
    /// Current exact phase, not a live-worker observation.
    #[must_use]
    pub const fn phase(&self) -> CarrierCallPhase {
        self.phase
    }
    /// Last journal revision, advanced on every begin and completion.
    #[must_use]
    pub const fn revision(&self) -> u64 {
        self.revision
    }
    /// Last journal update commit, which may be older than the repository tip.
    #[must_use]
    pub const fn anchor(&self) -> StoreAnchor {
        self.anchor
    }
    /// Returns the retained in-flight identity for matching completion only.
    /// Recovering it requires separately proven exclusive, quiescent ownership.
    #[must_use]
    pub const fn claim(&self) -> Option<CarrierCallClaim> {
        if matches!(self.phase, CarrierCallPhase::InFlight { .. }) {
            Some(CarrierCallClaim {
                operation_id: self.operation_id,
                sequence: self.sequence,
                revision: self.revision,
                anchor: self.anchor,
            })
        } else {
            None
        }
    }
}

macro_rules! redacted {
    ($($name:ident),+ $(,)?) => {$(
        impl Debug for $name {
            fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
                f.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    )+};
}
redacted!(
    CarrierCallBegin,
    CarrierCallClaim,
    CarrierCallCompletion,
    CarrierCallRecord
);

const fn invalid() -> RepositoryError {
    RepositoryError::InvalidCarrierJournal
}

pub(super) fn validate_definitive(
    operation: DurableOperationId,
    result: Reconciliation,
) -> Result<(), RepositoryError> {
    let receipt = match result {
        Reconciliation::Unknown | Reconciliation::Pending => return Err(invalid()),
        Reconciliation::Accepted(value) => Some((value, CarrierEvidence::Accepted)),
        Reconciliation::Stored(value) => Some((value, CarrierEvidence::Stored)),
        Reconciliation::Irreversible(value) => Some((value, CarrierEvidence::Irreversible)),
        _ => None,
    };
    if receipt
        .is_some_and(|(value, kind)| value.operation_id() != operation || value.evidence() != kind)
    {
        return Err(invalid());
    }
    Ok(())
}

pub(super) fn definitive_from_state(
    state: AttemptState,
) -> Result<Reconciliation, RepositoryError> {
    Ok(match state {
        AttemptState::IntentPersisted | AttemptState::Ambiguous => return Err(invalid()),
        AttemptState::CarrierAccepted(value) => Reconciliation::Accepted(value),
        AttemptState::CarrierStored(value) => Reconciliation::Stored(value),
        AttemptState::Irreversible(value) => Reconciliation::Irreversible(value),
        AttemptState::Rejected => Reconciliation::Rejected,
        AttemptState::Expired => Reconciliation::Expired,
        AttemptState::Cancelled => Reconciliation::Cancelled,
        AttemptState::CancellationTooLate => Reconciliation::CancellationTooLate,
    })
}

pub(super) fn validate_coupling(mutations: &[RepositoryMutation]) -> Result<(), RepositoryError> {
    if mutations.len() != 1
        && mutations.iter().any(|m| {
            matches!(
                m,
                RepositoryMutation::BeginCarrierCall(_)
                    | RepositoryMutation::CompleteCarrierCall(_)
            )
        })
    {
        return Err(invalid());
    }
    Ok(())
}

// Fixed private effects shared by read-only preflight and actual application.
// They never escape the repository crate or authorize a carrier call.
pub(super) struct CarrierEffect {
    record: CarrierCallRecord,
    attempt_state: Option<AttemptState>,
}

impl RepositoryContractModel {
    /// Borrows the durable-encoding carrier record, absent for legacy attempts.
    /// The contract model itself is not durable and grants no dispatch authority.
    #[must_use]
    pub fn carrier_call(
        &self,
        operation: DurableOperationId,
        sequence: u32,
    ) -> Option<&CarrierCallRecord> {
        self.carrier_calls.get(&(operation, sequence))
    }

    pub(super) fn begin_carrier_call(
        &mut self,
        begin: CarrierCallBegin,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        let effect = self.checked_carrier_begin(begin, commit)?;
        self.apply_carrier_effect(&effect)
    }

    pub(super) fn checked_carrier_begin(
        &self,
        begin: CarrierCallBegin,
        commit: ContractCommit,
    ) -> Result<CarrierEffect, RepositoryError> {
        CarrierCallBegin::new(
            begin.operation_id,
            begin.sequence,
            begin.expected_revision,
            begin.kind,
        )?;
        let key = (begin.operation_id, begin.sequence);
        let current = self.carrier_calls.get(&key);
        if current.map_or(0, |r| r.revision) != begin.expected_revision
            || current.is_some_and(|r| matches!(r.phase, CarrierCallPhase::InFlight { .. }))
            || self
                .carrier_calls
                .range((begin.operation_id, 0)..=(begin.operation_id, u32::MAX))
                .any(|(other, r)| *other != key && r.phase != CarrierCallPhase::Resolved)
        {
            return Err(invalid());
        }
        let attempt = self.attempts.get(&key).ok_or_else(invalid)?;
        let cancellation_pending = current.is_some_and(|r| r.phase.cancellation_pending());
        let unresolved =
            current.is_some_and(|r| matches!(r.phase, CarrierCallPhase::Uncertain { .. }));
        let admissible = match begin.kind {
            CarrierCallKind::Submit => {
                current.is_none() && attempt.state == AttemptState::IntentPersisted
            }
            CarrierCallKind::Cancel => {
                !unresolved
                    && matches!(
                        attempt.state,
                        AttemptState::IntentPersisted
                            | AttemptState::CarrierAccepted(_)
                            | AttemptState::CarrierStored(_)
                    )
            }
            CarrierCallKind::Reconcile => {
                unresolved
                    || (current.is_none()
                        && matches!(
                            attempt.state,
                            AttemptState::IntentPersisted | AttemptState::Ambiguous
                        ))
            }
        };
        if !admissible
            || (!self.carrier_calls.contains_key(&key)
                && self.carrier_calls.len() >= MAX_CARRIER_CALL_RECORDS)
        {
            return Err(invalid());
        }
        if !matches!(
            attempt.state,
            AttemptState::IntentPersisted | AttemptState::Ambiguous
        ) {
            validate_definitive(begin.operation_id, definitive_from_state(attempt.state)?)?;
        }
        let record = CarrierCallRecord {
            operation_id: begin.operation_id,
            sequence: begin.sequence,
            revision: begin.expected_revision.checked_add(1).ok_or_else(invalid)?,
            anchor: commit.anchor(),
            phase: CarrierCallPhase::InFlight {
                kind: begin.kind,
                cancellation_pending: cancellation_pending || begin.kind == CarrierCallKind::Cancel,
            },
        };
        Ok(CarrierEffect {
            record,
            attempt_state: Some(if attempt.state == AttemptState::IntentPersisted {
                AttemptState::Ambiguous
            } else {
                attempt.state
            }),
        })
    }

    pub(super) fn complete_carrier_call(
        &mut self,
        completion: CarrierCallCompletion,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        let effect = self.checked_carrier_completion(completion, commit)?;
        self.apply_carrier_effect(&effect)
    }

    pub(super) fn checked_carrier_completion(
        &self,
        completion: CarrierCallCompletion,
        commit: ContractCommit,
    ) -> Result<CarrierEffect, RepositoryError> {
        CarrierCallCompletion::new(completion.claim, completion.outcome)?;
        let claim = completion.claim;
        let key = (claim.operation_id, claim.sequence);
        let current = self.carrier_calls.get(&key).ok_or_else(invalid)?;
        if current.claim() != Some(claim) {
            return Err(invalid());
        }
        let cancellation_pending = current.phase.cancellation_pending();
        let mut attempt_state = None;
        let phase = match completion.outcome {
            CarrierCallOutcome::Ambiguous => CarrierCallPhase::Uncertain {
                cancellation_pending,
            },
            CarrierCallOutcome::Definitive(result) => {
                if cancellation_pending
                    && !matches!(
                        result,
                        Reconciliation::Cancelled
                            | Reconciliation::CancellationTooLate
                            | Reconciliation::Irreversible(_)
                    )
                {
                    return Err(invalid());
                }
                let attempt = self.attempts.get(&key).ok_or_else(invalid)?;
                let next = attempt_state_from_reconciliation(result);
                if !attempt.state.valid_transition_to(next) {
                    return Err(invalid());
                }
                attempt_state = Some(next);
                CarrierCallPhase::Resolved
            }
        };
        Ok(CarrierEffect {
            record: CarrierCallRecord {
                operation_id: claim.operation_id,
                sequence: claim.sequence,
                revision: claim.revision.checked_add(1).ok_or_else(invalid)?,
                anchor: commit.anchor(),
                phase,
            },
            attempt_state,
        })
    }

    fn apply_carrier_effect(&mut self, effect: &CarrierEffect) -> Result<(), RepositoryError> {
        let key = (effect.record.operation_id, effect.record.sequence);
        if let Some(state) = effect.attempt_state {
            self.attempts.get_mut(&key).ok_or_else(invalid)?.state = state;
        }
        self.carrier_calls.insert(key, effect.record);
        Ok(())
    }
}

pub(super) fn validate_model(model: &RepositoryContractModel) -> Result<(), RepositoryError> {
    if model.carrier_calls.len() > MAX_CARRIER_CALL_RECORDS {
        return Err(invalid());
    }
    let mut unresolved_operations = std::collections::BTreeSet::new();
    let mut update_generations = std::collections::BTreeSet::new();
    for (key, record) in &model.carrier_calls {
        if *key != (record.operation_id, record.sequence)
            || record.sequence == 0
            || record.sequence > MAX_ATTEMPTS_PER_OPERATION
            || record.revision == 0
            || record.revision > record.anchor.generation().get()
            || record.anchor.generation() > model.generation
            || record.anchor.writer_epoch() != model.writer_epoch
            || (record.anchor.generation() == model.generation && record.anchor != model.anchor())
            || !update_generations.insert(record.anchor.generation())
        {
            return Err(invalid());
        }
        let attempt = model.attempts.get(key).ok_or_else(invalid)?;
        let parity = u64::from(matches!(record.phase, CarrierCallPhase::InFlight { .. }));
        if record.revision % 2 != parity {
            return Err(invalid());
        }
        if record.phase == CarrierCallPhase::Resolved {
            validate_definitive(record.operation_id, definitive_from_state(attempt.state)?)?;
            continue;
        }
        if !unresolved_operations.insert(record.operation_id) {
            return Err(invalid());
        }
        let cancellation = record.phase.cancellation_pending();
        if attempt.state != AttemptState::Ambiguous {
            if !cancellation
                || !matches!(
                    attempt.state,
                    AttemptState::CarrierAccepted(_) | AttemptState::CarrierStored(_)
                )
            {
                return Err(invalid());
            }
            validate_definitive(record.operation_id, definitive_from_state(attempt.state)?)?;
        }
        if let CarrierCallPhase::InFlight { kind, .. } = record.phase {
            record.claim().ok_or_else(invalid)?.validate()?;
            if (kind == CarrierCallKind::Cancel && !cancellation)
                || (kind == CarrierCallKind::Submit && cancellation)
                || (kind == CarrierCallKind::Submit && record.revision != 1)
            {
                return Err(invalid());
            }
        }
    }
    Ok(())
}
