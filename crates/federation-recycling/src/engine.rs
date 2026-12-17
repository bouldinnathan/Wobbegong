use std::collections::{BTreeMap, HashMap, HashSet};
use std::mem::size_of;

use crate::model::{
    BASIS_POINTS_DENOMINATOR, ClassGenesis, ClassSnapshot, CompensationSourceId,
    ContributionBinding, ContributionReward, ContributionSourceId, HARD_MAX_EVIDENCE_BYTES,
    HARD_MAX_POSITIONS, HARD_MAX_RANDOM_WORDS, HARD_MAX_RECLAIMED_UNITS_PER_REWARD,
    HARD_MAX_RESOURCE_CLASSES, HARD_MAX_RETAINED_RECORDS, HARD_MAX_RETAINED_VARIABLE_BYTES,
    LedgerConfig, Limits, LockId, LockPosition, LockReceipt, ObligationId, OwnerCommitment,
    PositionId, PositionView, PublicRandomness, RandomnessBinding, RandomnessId, ReclaimedPortion,
    RecyclingError, ReleaseId, ReleasePosition, ReleaseReceipt, ResourceClassId,
    RetainedStateUsage, RewardReceipt, StatePoint, StateRoot, SuccessorTransition, TaxedTransfer,
    TransferId, TransferPurpose, TransferReceipt, Units, VerificationHooks,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Position {
    owner: OwnerCommitment,
    units: Units,
    locked_units: Units,
}

#[derive(Clone, Debug)]
struct ClassState {
    policy: ClassGenesis,
    pool_units: Units,
    positions: BTreeMap<PositionId, Position>,
    reclamation_epoch: Option<u64>,
    reclaimed_this_epoch: Units,
}

#[derive(Clone, Debug)]
struct RewardRecord {
    request: ContributionReward,
    receipt: RewardReceipt,
}

#[derive(Clone, Debug)]
struct TransferRecord {
    request: TaxedTransfer,
    receipt: TransferReceipt,
}

#[derive(Clone, Debug)]
struct LockRecord {
    request: LockPosition,
    receipt: LockReceipt,
    end: Option<LockEnd>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum LockEnd {
    Released(ReleaseId),
    Expired(u64),
}

#[derive(Clone, Debug)]
struct ReleaseRecord {
    request: ReleasePosition,
    receipt: ReleaseReceipt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompensationUse {
    Reward(ContributionSourceId),
    DirectTransfer(TransferId),
}

#[derive(Clone, Copy, Debug)]
struct RewardPreflight {
    committed_state: StatePoint,
    pool_units: Units,
    shortage_units: Units,
    randomness_id: Option<RandomnessId>,
    prospective_epoch_units: Option<Units>,
}

#[derive(Debug)]
struct RewardStage {
    class: ClassState,
    receipt: RewardReceipt,
    expired_record_updates: Vec<(LockId, LockRecord)>,
    expired_locks: Vec<LockId>,
    randomness_binding: Option<RandomnessBinding>,
    randomness_id: Option<RandomnessId>,
    position_count: u64,
    usage: RetainedStateUsage,
}

#[derive(Debug)]
struct ReclamationStage {
    reclaimed: Vec<ReclaimedPortion>,
    expired_locks: Vec<LockId>,
    randomness_binding: Option<RandomnessBinding>,
}

#[derive(Clone, Copy, Debug)]
struct TransferPreflight {
    committed_state: StatePoint,
    input: Position,
    compensation: Option<CompensationSourceId>,
    tax_units: Units,
    delivered_units: Units,
    remove_input: bool,
    position_count: u64,
    usage: RetainedStateUsage,
}

/// Deterministic fixed-supply accounting for the trusted-friends pilot.
///
/// The structure is in-memory. A durable integration must replay or snapshot
/// it atomically and verify/anchor each caller-supplied successor state root.
#[derive(Clone)]
pub struct RecyclingLedger {
    limits: Limits,
    state: StatePoint,
    classes: BTreeMap<ResourceClassId, ClassState>,
    /// Permanent one-use tombstones; a consumed output ID is never reopened.
    used_position_ids: HashSet<PositionId>,
    reward_records: HashMap<ContributionSourceId, RewardRecord>,
    transfer_records: HashMap<TransferId, TransferRecord>,
    compensation_uses: HashMap<CompensationSourceId, CompensationUse>,
    randomness_uses: HashMap<RandomnessId, ContributionSourceId>,
    lock_records: HashMap<LockId, LockRecord>,
    obligation_locks: HashMap<ObligationId, LockId>,
    release_records: HashMap<ReleaseId, ReleaseRecord>,
    usage: RetainedStateUsage,
    position_count: u64,
}

/// Maps one uniform 64-bit word to `[0, upper)` without modulo bias.
///
/// `None` means either `upper == 0` or the word is in the rejection prefix.
/// Callers must consume another independently uniform authenticated word; they
/// must never replace this with a caller-selected rank.
#[must_use]
pub fn uniform_index(word: u64, upper: u64) -> Option<u64> {
    if upper == 0 {
        return None;
    }
    let rejection_prefix = upper.wrapping_neg() % upper;
    (word >= rejection_prefix).then_some(word % upper)
}

impl RecyclingLedger {
    /// Creates a ledger whose entire independently capped supply for every
    /// resource class begins in that class's recycling pool.
    ///
    /// # Errors
    ///
    /// Rejects empty/duplicate classes, invalid tax or reclamation policy,
    /// zero identifiers/supply/root, and limits above compiled hard ceilings.
    pub fn new(config: LedgerConfig, genesis_root: StateRoot) -> Result<Self, RecyclingError> {
        validate_limits(config.limits)?;
        if genesis_root.is_zero() {
            return Err(RecyclingError::InvalidStateRoot);
        }
        if config.classes.is_empty() || config.classes.len() > config.limits.max_resource_classes {
            return Err(RecyclingError::EmptyOrDuplicateClass);
        }

        let mut classes = BTreeMap::new();
        for policy in config.classes {
            if policy.resource_class.is_zero() {
                return Err(RecyclingError::ZeroIdentifier);
            }
            if policy.fixed_supply == 0
                || policy.transfer_tax_bps == 0
                || policy.transfer_tax_bps >= BASIS_POINTS_DENOMINATOR
                || policy.max_reclaimed_units_per_epoch == 0
                || policy.max_reclaimed_units_per_epoch > policy.fixed_supply
            {
                return Err(RecyclingError::InvalidClassPolicy);
            }
            let pool_units = policy.fixed_supply;
            if classes
                .insert(
                    policy.resource_class,
                    ClassState {
                        policy,
                        pool_units,
                        positions: BTreeMap::new(),
                        reclamation_epoch: None,
                        reclaimed_this_epoch: 0,
                    },
                )
                .is_some()
            {
                return Err(RecyclingError::EmptyOrDuplicateClass);
            }
        }

        Ok(Self {
            limits: config.limits,
            state: StatePoint {
                revision: 0,
                root: genesis_root,
            },
            classes,
            used_position_ids: HashSet::new(),
            reward_records: HashMap::new(),
            transfer_records: HashMap::new(),
            compensation_uses: HashMap::new(),
            randomness_uses: HashMap::new(),
            lock_records: HashMap::new(),
            obligation_locks: HashMap::new(),
            release_records: HashMap::new(),
            usage: RetainedStateUsage {
                records: 0,
                variable_bytes: 0,
            },
            position_count: 0,
        })
    }

    #[must_use]
    pub const fn state_point(&self) -> StatePoint {
        self.state
    }

    #[must_use]
    pub const fn retained_state_usage(&self) -> RetainedStateUsage {
        self.usage
    }

    /// Returns the public position if it belongs to `resource_class`.
    #[must_use]
    pub fn position(
        &self,
        resource_class: ResourceClassId,
        position_id: PositionId,
    ) -> Option<PositionView> {
        self.classes
            .get(&resource_class)?
            .positions
            .get(&position_id)
            .map(|position| PositionView {
                position_id,
                owner: position.owner,
                units: position.units,
                locked_units: position.locked_units,
            })
    }

    /// Returns conservation and lock totals for one resource class.
    ///
    /// # Errors
    ///
    /// Returns an error for an unknown class or corrupt/overflowing state.
    pub fn class_snapshot(
        &self,
        resource_class: ResourceClassId,
    ) -> Result<ClassSnapshot, RecyclingError> {
        let class = self.class(resource_class)?;
        let (positioned_units, locked_units) = class_totals(class)?;
        Ok(ClassSnapshot {
            fixed_supply: class.policy.fixed_supply,
            pool_units: class.pool_units,
            positioned_units,
            locked_units,
            reclamation_epoch: class.reclamation_epoch,
            reclaimed_this_epoch: class.reclaimed_this_epoch,
        })
    }

    fn class(&self, id: ResourceClassId) -> Result<&ClassState, RecyclingError> {
        self.classes
            .get(&id)
            .ok_or(RecyclingError::UnknownResourceClass)
    }

    fn position_class(&self, position_id: PositionId) -> Option<ResourceClassId> {
        self.classes.iter().find_map(|(class_id, class)| {
            class
                .positions
                .contains_key(&position_id)
                .then_some(*class_id)
        })
    }

    fn require_position(
        &self,
        resource_class: ResourceClassId,
        position_id: PositionId,
    ) -> Result<Position, RecyclingError> {
        match self.position_class(position_id) {
            Some(actual) if actual != resource_class => Err(RecyclingError::CrossResourceOperation),
            Some(_) => self
                .class(resource_class)?
                .positions
                .get(&position_id)
                .copied()
                .ok_or(RecyclingError::UnknownPosition),
            None => Err(RecyclingError::UnknownPosition),
        }
    }

    fn successor(
        &self,
        expected: StatePoint,
        next_root: StateRoot,
    ) -> Result<StatePoint, RecyclingError> {
        if expected != self.state {
            return Err(RecyclingError::StaleState {
                expected,
                actual: self.state,
            });
        }
        if next_root.is_zero() || next_root == self.state.root {
            return Err(RecyclingError::InvalidStateRoot);
        }
        let revision = self
            .state
            .revision
            .checked_add(1)
            .ok_or(RecyclingError::StateRevisionExhausted)?;
        Ok(StatePoint {
            revision,
            root: next_root,
        })
    }

    fn ensure_fresh_output(&self, id: PositionId) -> Result<(), RecyclingError> {
        if id.is_zero() {
            return Err(RecyclingError::ZeroIdentifier);
        }
        if self.used_position_ids.contains(&id) {
            return Err(RecyclingError::OutputPositionAlreadyExists);
        }
        Ok(())
    }

    fn next_usage(
        &self,
        added_records: u64,
        removed_records: u64,
        added_variable_bytes: u64,
    ) -> Result<RetainedStateUsage, RecyclingError> {
        let records = self
            .usage
            .records
            .checked_sub(removed_records)
            .and_then(|value| value.checked_add(added_records))
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        let variable_bytes = self
            .usage
            .variable_bytes
            .checked_add(added_variable_bytes)
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        if records > self.limits.max_retained_records
            || variable_bytes > self.limits.max_retained_variable_bytes
        {
            return Err(RecyclingError::RetainedStateLimit);
        }
        Ok(RetainedStateUsage {
            records,
            variable_bytes,
        })
    }

    fn next_position_count(&self, added: u64, removed: u64) -> Result<u64, RecyclingError> {
        let count = self
            .position_count
            .checked_sub(removed)
            .and_then(|value| value.checked_add(added))
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        if count > self.limits.max_positions {
            return Err(RecyclingError::PositionLimit);
        }
        Ok(count)
    }
}

fn validate_limits(limits: Limits) -> Result<(), RecyclingError> {
    if limits.max_resource_classes > HARD_MAX_RESOURCE_CLASSES
        || limits.max_positions > HARD_MAX_POSITIONS
        || limits.max_retained_records > HARD_MAX_RETAINED_RECORDS
        || limits.max_retained_variable_bytes > HARD_MAX_RETAINED_VARIABLE_BYTES
        || limits.max_evidence_bytes > HARD_MAX_EVIDENCE_BYTES
        || limits.max_random_words > HARD_MAX_RANDOM_WORDS
        || limits.max_reclaimed_units_per_reward > HARD_MAX_RECLAIMED_UNITS_PER_REWARD
    {
        return Err(RecyclingError::LimitsAboveHardMaximum);
    }
    Ok(())
}

fn class_totals(class: &ClassState) -> Result<(Units, Units), RecyclingError> {
    class
        .positions
        .values()
        .try_fold((0_u64, 0_u64), |(positioned, locked), position| {
            if position.locked_units > position.units {
                return Err(RecyclingError::SupplyInvariantViolation);
            }
            Ok((
                positioned
                    .checked_add(position.units)
                    .ok_or(RecyclingError::ArithmeticOverflow)?,
                locked
                    .checked_add(position.locked_units)
                    .ok_or(RecyclingError::ArithmeticOverflow)?,
            ))
        })
}

fn ensure_class_invariant(class: &ClassState) -> Result<(), RecyclingError> {
    let (positioned, _) = class_totals(class)?;
    if class.pool_units.checked_add(positioned) != Some(class.policy.fixed_supply) {
        return Err(RecyclingError::SupplyInvariantViolation);
    }
    Ok(())
}

fn transfer_tax(gross_units: Units, basis_points: u16) -> Result<Units, RecyclingError> {
    let numerator = u128::from(gross_units) * u128::from(basis_points);
    let denominator = u128::from(BASIS_POINTS_DENOMINATOR);
    let rounded_up = numerator
        .checked_add(denominator - 1)
        .ok_or(RecyclingError::ArithmeticOverflow)?
        / denominator;
    u64::try_from(rounded_up).map_err(|_| RecyclingError::ArithmeticOverflow)
}

fn logical_bytes(parts: &[usize]) -> Result<u64, RecyclingError> {
    parts.iter().try_fold(0_u64, |total, part| {
        total
            .checked_add(u64::try_from(*part).map_err(|_| RecyclingError::ArithmeticOverflow)?)
            .ok_or(RecyclingError::ArithmeticOverflow)
    })
}

#[derive(Debug)]
struct Fenwick {
    tree: Vec<u64>,
}

impl Fenwick {
    fn new(weights: &[u64]) -> Result<Self, RecyclingError> {
        let mut result = Self {
            tree: vec![0; weights.len().saturating_add(1)],
        };
        for (index, weight) in weights.iter().copied().enumerate() {
            result.add(index, weight)?;
        }
        Ok(result)
    }

    fn add(&mut self, index: usize, amount: u64) -> Result<(), RecyclingError> {
        let mut cursor = index
            .checked_add(1)
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        while cursor < self.tree.len() {
            self.tree[cursor] = self.tree[cursor]
                .checked_add(amount)
                .ok_or(RecyclingError::ArithmeticOverflow)?;
            cursor = cursor
                .checked_add(cursor & cursor.wrapping_neg())
                .ok_or(RecyclingError::ArithmeticOverflow)?;
        }
        Ok(())
    }

    fn subtract_one(&mut self, index: usize) {
        let mut cursor = index + 1;
        while cursor < self.tree.len() {
            self.tree[cursor] -= 1;
            cursor += cursor & cursor.wrapping_neg();
        }
    }

    fn find_by_order(&self, mut order: u64) -> usize {
        let length = self.tree.len() - 1;
        let mut index = 0_usize;
        let mut bit = 1_usize << length.ilog2();
        while bit != 0 {
            let next = index + bit;
            if next <= length && self.tree[next] <= order {
                index = next;
                order -= self.tree[next];
            }
            bit >>= 1;
        }
        index
    }
}

fn select_units(
    candidates: &[crate::model::ReclamationCandidate],
    words: &[u64],
    units: Units,
) -> Result<Vec<ReclaimedPortion>, RecyclingError> {
    let weights: Vec<_> = candidates
        .iter()
        .map(|candidate| candidate.eligible_units)
        .collect();
    let mut remaining = weights.iter().try_fold(0_u64, |total, weight| {
        total
            .checked_add(*weight)
            .ok_or(RecyclingError::ArithmeticOverflow)
    })?;
    if remaining < units {
        return Err(RecyclingError::InsufficientReclaimableUnits);
    }
    let mut fenwick = Fenwick::new(&weights)?;
    let mut selected: BTreeMap<usize, Units> = BTreeMap::new();
    let mut word_cursor = 0_usize;
    for _ in 0..units {
        let rank = loop {
            let word = *words
                .get(word_cursor)
                .ok_or(RecyclingError::InsufficientRandomness)?;
            word_cursor += 1;
            if let Some(rank) = uniform_index(word, remaining) {
                break rank;
            }
        };
        let candidate_index = fenwick.find_by_order(rank);
        let count = selected.entry(candidate_index).or_default();
        *count = count
            .checked_add(1)
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        fenwick.subtract_one(candidate_index);
        remaining -= 1;
    }

    Ok(selected
        .into_iter()
        .map(|(index, selected_units)| {
            let candidate = candidates[index];
            ReclaimedPortion {
                position_id: candidate.position_id,
                former_owner: candidate.owner,
                units: selected_units,
            }
        })
        .collect())
}

const fn position_view(id: PositionId, position: Position) -> PositionView {
    PositionView {
        position_id: id,
        owner: position.owner,
        units: position.units,
        locked_units: position.locked_units,
    }
}

fn reclaimed_receipt_bytes(reclaimed: &[ReclaimedPortion]) -> Result<u64, RecyclingError> {
    let bytes = reclaimed
        .len()
        .checked_mul(size_of::<ReclaimedPortion>())
        .ok_or(RecyclingError::ArithmeticOverflow)?;
    u64::try_from(bytes).map_err(|_| RecyclingError::ArithmeticOverflow)
}

impl RecyclingLedger {
    /// Pays a verifier-approved contribution from the recycling pool first,
    /// then uniformly reclaims unlocked units if the pool is short.
    ///
    /// Exact retries by `source_id` return the original receipt before any
    /// freshness, replay, verification, or current-cap check. A different
    /// request under that source fails closed.
    ///
    /// # Errors
    ///
    /// Returns an error on invalid or replayed evidence, stale state, exhausted
    /// pool plus inadequate eligible units/randomness, epoch or retained-state
    /// caps, or any conservation failure. Errors do not mutate the ledger.
    pub fn reward_contribution<V: VerificationHooks>(
        &mut self,
        request: ContributionReward,
        verifier: &V,
    ) -> Result<RewardReceipt, RecyclingError> {
        if let Some(record) = self.reward_records.get(&request.source_id) {
            return if record.request == request {
                Ok(record.receipt.clone())
            } else {
                Err(RecyclingError::RewardSourceConflict)
            };
        }

        let preflight = self.preflight_reward(&request)?;
        // Fully stage bounded selection, exact caps, and the receipt before any
        // verification hook can be used as retryable expensive work.
        let stage = self.stage_reward(&request, preflight)?;
        if !verifier.verify_contribution(&contribution_binding(&request)) {
            return Err(RecyclingError::VerificationFailed("contribution"));
        }
        let transition = SuccessorTransition::Reward {
            prior_state: self.state,
            request: request.clone(),
            receipt: stage.receipt.clone(),
            expired_locks: stage.expired_locks.clone(),
        };
        if !verifier.verify_successor(&transition) {
            return Err(RecyclingError::VerificationFailed("successor"));
        }
        if let Some(binding) = &stage.randomness_binding {
            let randomness = request
                .randomness
                .as_ref()
                .ok_or(RecyclingError::RandomnessRequired)?;
            if !verifier.verify_randomness(randomness, binding) {
                return Err(RecyclingError::VerificationFailed("randomness"));
            }
        }
        // Randomness verification is the final fallible operation. The staged
        // commit below performs only infallible owned-map replacements.
        Ok(self.commit_reward(request, stage))
    }

    fn preflight_reward(
        &self,
        request: &ContributionReward,
    ) -> Result<RewardPreflight, RecyclingError> {
        validate_reward_identifiers(request)?;
        if request.units == 0 {
            return Err(RecyclingError::ZeroUnits);
        }
        if request.verification_evidence.len() > self.limits.max_evidence_bytes {
            return Err(RecyclingError::EvidenceTooLarge);
        }
        self.ensure_fresh_output(request.output_position_id)?;
        let committed_state = self.successor(request.expected_state, request.next_state_root)?;
        if self
            .compensation_uses
            .contains_key(&request.compensation_source_id)
        {
            return Err(RecyclingError::CompensationAlreadyUsed);
        }
        let class = self.class(request.resource_class)?;
        ensure_class_invariant(class)?;
        let pool_units = class.pool_units.min(request.units);
        let shortage_units = request.units - pool_units;
        if shortage_units > self.limits.max_reclaimed_units_per_reward {
            return Err(RecyclingError::ReclamationPerRewardLimit);
        }
        let (randomness_id, prospective_epoch_units) =
            self.preflight_reward_randomness(request, class, shortage_units)?;

        // Best-case lower-bound admission is cheap. Exact removal and receipt
        // sizes are checked by staging before any verification hook runs.
        let records = if randomness_id.is_some() { 5 } else { 4 };
        let possible_removals = shortage_units.min(self.position_count);
        self.next_position_count(1, possible_removals)?;
        self.next_usage(
            records,
            possible_removals,
            reward_request_variable_bytes(request)?,
        )?;
        Ok(RewardPreflight {
            committed_state,
            pool_units,
            shortage_units,
            randomness_id,
            prospective_epoch_units,
        })
    }

    fn preflight_reward_randomness(
        &self,
        request: &ContributionReward,
        class: &ClassState,
        shortage_units: Units,
    ) -> Result<(Option<RandomnessId>, Option<Units>), RecyclingError> {
        if shortage_units == 0 {
            return if request.randomness.is_none() {
                Ok((None, None))
            } else {
                Err(RecyclingError::UnexpectedRandomness)
            };
        }
        let randomness = request
            .randomness
            .as_ref()
            .ok_or(RecyclingError::RandomnessRequired)?;
        validate_randomness(randomness, self.limits)?;
        if randomness.randomness_id.is_zero() {
            return Err(RecyclingError::ZeroIdentifier);
        }
        if self.randomness_uses.contains_key(&randomness.randomness_id) {
            return Err(RecyclingError::RandomnessAlreadyUsed);
        }
        let already_reclaimed = match class.reclamation_epoch {
            Some(epoch) if randomness.reclamation_epoch < epoch => {
                return Err(RecyclingError::ReclamationEpochRegressed);
            }
            Some(epoch) if randomness.reclamation_epoch == epoch => class.reclaimed_this_epoch,
            _ => 0,
        };
        let epoch_units = already_reclaimed
            .checked_add(shortage_units)
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        if epoch_units > class.policy.max_reclaimed_units_per_epoch {
            return Err(RecyclingError::ReclamationEpochLimit);
        }
        Ok((Some(randomness.randomness_id), Some(epoch_units)))
    }

    fn stage_reward(
        &self,
        request: &ContributionReward,
        preflight: RewardPreflight,
    ) -> Result<RewardStage, RecyclingError> {
        let mut class = self.class(request.resource_class)?.clone();
        let reclamation = self.stage_reclamation(request, preflight, &mut class)?;
        class.pool_units = class
            .pool_units
            .checked_sub(preflight.pool_units)
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        class.positions.insert(
            request.output_position_id,
            Position {
                owner: request.beneficiary,
                units: request.units,
                locked_units: 0,
            },
        );
        ensure_class_invariant(&class)?;
        let removed_positions = u64::try_from(
            reclamation
                .reclaimed
                .iter()
                .filter(|portion| !class.positions.contains_key(&portion.position_id))
                .count(),
        )
        .map_err(|_| RecyclingError::ArithmeticOverflow)?;
        let position_count = self.next_position_count(1, removed_positions)?;
        let records = if preflight.randomness_id.is_some() {
            5
        } else {
            4
        };
        let usage = self.next_usage(
            records,
            removed_positions,
            reward_variable_bytes(request, &reclamation.reclaimed)?,
        )?;
        let receipt = RewardReceipt {
            source_id: request.source_id,
            resource_class: request.resource_class,
            issued_units: request.units,
            pool_units: preflight.pool_units,
            reclaimed_units: preflight.shortage_units,
            reclaimed: reclamation.reclaimed,
            output_position_id: request.output_position_id,
            committed_state: preflight.committed_state,
        };
        let expired_record_updates = self.stage_expired_records(
            &reclamation.expired_locks,
            request
                .randomness
                .as_ref()
                .map(|value| value.reclamation_epoch),
        )?;
        Ok(RewardStage {
            class,
            receipt,
            expired_record_updates,
            expired_locks: reclamation.expired_locks,
            randomness_binding: reclamation.randomness_binding,
            randomness_id: preflight.randomness_id,
            position_count,
            usage,
        })
    }

    fn stage_reclamation(
        &self,
        request: &ContributionReward,
        preflight: RewardPreflight,
        class: &mut ClassState,
    ) -> Result<ReclamationStage, RecyclingError> {
        if preflight.shortage_units == 0 {
            return Ok(ReclamationStage {
                reclaimed: Vec::new(),
                expired_locks: Vec::new(),
                randomness_binding: None,
            });
        }
        let randomness = request
            .randomness
            .as_ref()
            .ok_or(RecyclingError::RandomnessRequired)?;
        let expired_locks =
            self.expiring_locks(request.resource_class, randomness.reclamation_epoch);
        apply_lock_expirations(class, &expired_locks, &self.lock_records)?;
        let candidates = reclamation_candidates(class)?;
        ensure_eligible_units(&candidates, preflight.shortage_units)?;
        let binding = randomness_binding(request, preflight, candidates.clone(), self.state);
        // Deterministic selection and every fallible accounting check happen
        // before the public-randomness hook accepts this transcript.
        let reclaimed = select_units(&candidates, &randomness.words, preflight.shortage_units)?;
        apply_reclamation(class, &reclaimed)?;
        class.reclamation_epoch = Some(randomness.reclamation_epoch);
        class.reclaimed_this_epoch = preflight
            .prospective_epoch_units
            .ok_or(RecyclingError::SupplyInvariantViolation)?;
        Ok(ReclamationStage {
            reclaimed,
            expired_locks,
            randomness_binding: Some(binding),
        })
    }

    fn stage_expired_records(
        &self,
        expired_locks: &[LockId],
        expiration_epoch: Option<u64>,
    ) -> Result<Vec<(LockId, LockRecord)>, RecyclingError> {
        expired_locks
            .iter()
            .map(|lock_id| {
                let mut record = self
                    .lock_records
                    .get(lock_id)
                    .cloned()
                    .ok_or(RecyclingError::SupplyInvariantViolation)?;
                record.end = Some(LockEnd::Expired(
                    expiration_epoch.ok_or(RecyclingError::SupplyInvariantViolation)?,
                ));
                Ok((*lock_id, record))
            })
            .collect()
    }

    fn commit_reward(&mut self, request: ContributionReward, stage: RewardStage) -> RewardReceipt {
        let receipt = stage.receipt;
        self.classes.insert(request.resource_class, stage.class);
        self.used_position_ids.insert(request.output_position_id);
        for (lock_id, record) in stage.expired_record_updates {
            self.lock_records.insert(lock_id, record);
        }
        self.compensation_uses.insert(
            request.compensation_source_id,
            CompensationUse::Reward(request.source_id),
        );
        if let Some(id) = stage.randomness_id {
            self.randomness_uses.insert(id, request.source_id);
        }
        self.reward_records.insert(
            request.source_id,
            RewardRecord {
                request,
                receipt: receipt.clone(),
            },
        );
        self.position_count = stage.position_count;
        self.usage = stage.usage;
        self.state = receipt.committed_state;
        receipt
    }

    /// Transfers credits within one resource class and returns ceiling-rounded
    /// tax to that same class's recycling pool. Transfers never create supply
    /// and cannot exchange one resource class for another.
    ///
    /// # Errors
    ///
    /// Returns an error for stale/replayed/unauthorized input, insufficient
    /// unlocked units, zero-net output, cross-class input, or state limits.
    pub fn taxed_transfer<V: VerificationHooks>(
        &mut self,
        request: TaxedTransfer,
        verifier: &V,
    ) -> Result<TransferReceipt, RecyclingError> {
        if let Some(record) = self.transfer_records.get(&request.transfer_id) {
            return if record.request == request {
                Ok(record.receipt)
            } else {
                Err(RecyclingError::TransferIdConflict)
            };
        }
        let preflight = self.preflight_transfer(&request)?;
        if !verifier.verify_transfer(
            &request,
            position_view(request.input_position_id, preflight.input),
        ) {
            return Err(RecyclingError::VerificationFailed("transfer"));
        }

        let mut next_class = self.class(request.resource_class)?.clone();
        let staged_remove_input = {
            let source = next_class
                .positions
                .get_mut(&request.input_position_id)
                .ok_or(RecyclingError::UnknownPosition)?;
            source.units = source
                .units
                .checked_sub(request.gross_units)
                .ok_or(RecyclingError::ArithmeticOverflow)?;
            source.units == 0
        };
        if staged_remove_input {
            next_class.positions.remove(&request.input_position_id);
        }
        if staged_remove_input != preflight.remove_input {
            return Err(RecyclingError::SupplyInvariantViolation);
        }
        next_class.pool_units = next_class
            .pool_units
            .checked_add(preflight.tax_units)
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        next_class.positions.insert(
            request.output_position_id,
            Position {
                owner: request.beneficiary,
                units: preflight.delivered_units,
                locked_units: 0,
            },
        );
        ensure_class_invariant(&next_class)?;

        let receipt = TransferReceipt {
            transfer_id: request.transfer_id,
            resource_class: request.resource_class,
            gross_units: request.gross_units,
            tax_units: preflight.tax_units,
            delivered_units: preflight.delivered_units,
            output_position_id: request.output_position_id,
            committed_state: preflight.committed_state,
        };

        let transition = SuccessorTransition::Transfer {
            prior_state: self.state,
            request: request.clone(),
            receipt,
        };
        if !verifier.verify_successor(&transition) {
            return Err(RecyclingError::VerificationFailed("successor"));
        }

        self.classes.insert(request.resource_class, next_class);
        self.used_position_ids.insert(request.output_position_id);
        if let Some(source) = preflight.compensation {
            self.compensation_uses
                .insert(source, CompensationUse::DirectTransfer(request.transfer_id));
        }
        self.transfer_records
            .insert(request.transfer_id, TransferRecord { request, receipt });
        self.position_count = preflight.position_count;
        self.usage = preflight.usage;
        self.state = preflight.committed_state;
        Ok(receipt)
    }

    fn preflight_transfer(
        &self,
        request: &TaxedTransfer,
    ) -> Result<TransferPreflight, RecyclingError> {
        if request.transfer_id.is_zero()
            || request.resource_class.is_zero()
            || request.beneficiary.is_zero()
        {
            return Err(RecyclingError::ZeroIdentifier);
        }
        if request.gross_units == 0 {
            return Err(RecyclingError::ZeroUnits);
        }
        if request.authorization_evidence.len() > self.limits.max_evidence_bytes {
            return Err(RecyclingError::EvidenceTooLarge);
        }
        self.ensure_fresh_output(request.output_position_id)?;
        let committed_state = self.successor(request.expected_state, request.next_state_root)?;
        let input = self.require_position(request.resource_class, request.input_position_id)?;
        let spendable = input
            .units
            .checked_sub(input.locked_units)
            .ok_or(RecyclingError::SupplyInvariantViolation)?;
        if request.gross_units > spendable {
            return Err(RecyclingError::InsufficientSpendableUnits);
        }
        let compensation = self.preflight_transfer_compensation(request.purpose)?;
        let class = self.class(request.resource_class)?;
        ensure_class_invariant(class)?;
        let tax_units = transfer_tax(request.gross_units, class.policy.transfer_tax_bps)?;
        let delivered_units = request
            .gross_units
            .checked_sub(tax_units)
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        if delivered_units == 0 {
            return Err(RecyclingError::ZeroNetTransfer);
        }
        let remove_input = request.gross_units == input.units;
        let removed = u64::from(remove_input);
        let records = if compensation.is_some() { 4 } else { 3 };
        let position_count = self.next_position_count(1, removed)?;
        let usage = self.next_usage(
            records,
            removed,
            logical_bytes(&[request.authorization_evidence.len()])?,
        )?;
        Ok(TransferPreflight {
            committed_state,
            input,
            compensation,
            tax_units,
            delivered_units,
            remove_input,
            position_count,
            usage,
        })
    }

    fn preflight_transfer_compensation(
        &self,
        purpose: TransferPurpose,
    ) -> Result<Option<CompensationSourceId>, RecyclingError> {
        match purpose {
            TransferPurpose::Ordinary => Ok(None),
            TransferPurpose::DirectService(source) => {
                if source.is_zero() {
                    return Err(RecyclingError::ZeroIdentifier);
                }
                if self.compensation_uses.contains_key(&source) {
                    return Err(RecyclingError::CompensationAlreadyUsed);
                }
                Ok(Some(source))
            }
        }
    }

    /// Excludes units from transfer and reclamation for one authenticated,
    /// one-use service obligation until its bounded terminal epoch.
    ///
    /// The hook must authenticate the purpose and terminal epoch against the
    /// federation's currently open epoch; callers cannot self-lock credits.
    ///
    /// # Errors
    ///
    /// Returns an error for a replay conflict, stale/invalid horizon,
    /// unauthorized obligation, or insufficient spendable units.
    pub fn lock_position<V: VerificationHooks>(
        &mut self,
        request: LockPosition,
        verifier: &V,
    ) -> Result<LockReceipt, RecyclingError> {
        if let Some(record) = self.lock_records.get(&request.lock_id) {
            return if record.request == request {
                Ok(record.receipt)
            } else {
                Err(RecyclingError::LockIdConflict)
            };
        }
        if request.lock_id.is_zero()
            || request.obligation_id.is_zero()
            || request.purpose_commitment.is_zero()
            || request.resource_class.is_zero()
            || request.position_id.is_zero()
        {
            return Err(RecyclingError::ZeroIdentifier);
        }
        if request.units == 0 {
            return Err(RecyclingError::ZeroUnits);
        }
        if request.authorization_evidence.len() > self.limits.max_evidence_bytes {
            return Err(RecyclingError::EvidenceTooLarge);
        }
        if self.obligation_locks.contains_key(&request.obligation_id) {
            return Err(RecyclingError::ObligationAlreadyLocked);
        }
        let committed_state = self.successor(request.expected_state, request.next_state_root)?;
        let position = self.require_position(request.resource_class, request.position_id)?;
        let class = self.class(request.resource_class)?;
        ensure_class_invariant(class)?;
        if request.terminal_epoch == 0
            || class
                .reclamation_epoch
                .is_some_and(|epoch| request.terminal_epoch <= epoch)
        {
            return Err(RecyclingError::InvalidLockHorizon);
        }
        let spendable = position
            .units
            .checked_sub(position.locked_units)
            .ok_or(RecyclingError::SupplyInvariantViolation)?;
        if request.units > spendable {
            return Err(RecyclingError::InsufficientSpendableUnits);
        }
        let variable_bytes = logical_bytes(&[request.authorization_evidence.len()])?;
        let next_usage = self.next_usage(2, 0, variable_bytes)?;
        if !verifier.verify_lock(&request, position_view(request.position_id, position)) {
            return Err(RecyclingError::VerificationFailed("lock"));
        }

        let mut next_class = class.clone();
        let next_position = next_class
            .positions
            .get_mut(&request.position_id)
            .ok_or(RecyclingError::UnknownPosition)?;
        next_position.locked_units = next_position
            .locked_units
            .checked_add(request.units)
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        ensure_class_invariant(&next_class)?;
        let receipt = LockReceipt {
            lock_id: request.lock_id,
            obligation_id: request.obligation_id,
            terminal_epoch: request.terminal_epoch,
            units: request.units,
            committed_state,
        };
        let transition = SuccessorTransition::Lock {
            prior_state: self.state,
            request: request.clone(),
            receipt,
        };
        if !verifier.verify_successor(&transition) {
            return Err(RecyclingError::VerificationFailed("successor"));
        }

        self.classes.insert(request.resource_class, next_class);
        self.obligation_locks
            .insert(request.obligation_id, request.lock_id);
        self.lock_records.insert(
            request.lock_id,
            LockRecord {
                request,
                receipt,
                end: None,
            },
        );
        self.usage = next_usage;
        self.state = committed_state;
        Ok(receipt)
    }

    /// Releases an active service-obligation lock through an authenticated,
    /// one-use release command.
    ///
    /// # Errors
    ///
    /// Returns an error for a replay conflict, unknown/already ended lock,
    /// stale state, oversized evidence, or failed release authorization.
    pub fn release_position<V: VerificationHooks>(
        &mut self,
        request: ReleasePosition,
        verifier: &V,
    ) -> Result<ReleaseReceipt, RecyclingError> {
        if let Some(record) = self.release_records.get(&request.release_id) {
            return if record.request == request {
                Ok(record.receipt)
            } else {
                Err(RecyclingError::ReleaseIdConflict)
            };
        }
        if request.release_id.is_zero() || request.lock_id.is_zero() {
            return Err(RecyclingError::ZeroIdentifier);
        }
        if request.authorization_evidence.len() > self.limits.max_evidence_bytes {
            return Err(RecyclingError::EvidenceTooLarge);
        }
        let committed_state = self.successor(request.expected_state, request.next_state_root)?;
        let lock = self
            .lock_records
            .get(&request.lock_id)
            .ok_or(RecyclingError::UnknownLock)?;
        if lock.end.is_some() {
            return Err(RecyclingError::LockAlreadyReleased);
        }
        let variable_bytes = logical_bytes(&[request.authorization_evidence.len()])?;
        let next_usage = self.next_usage(1, 0, variable_bytes)?;
        if !verifier.verify_release(&request, &lock.request, lock.receipt) {
            return Err(RecyclingError::VerificationFailed("release"));
        }

        let mut next_class = self.class(lock.request.resource_class)?.clone();
        let position = next_class
            .positions
            .get_mut(&lock.request.position_id)
            .ok_or(RecyclingError::SupplyInvariantViolation)?;
        position.locked_units = position
            .locked_units
            .checked_sub(lock.request.units)
            .ok_or(RecyclingError::SupplyInvariantViolation)?;
        ensure_class_invariant(&next_class)?;
        let receipt = ReleaseReceipt {
            release_id: request.release_id,
            lock_id: request.lock_id,
            units: lock.request.units,
            committed_state,
        };
        let class_id = lock.request.resource_class;
        let mut next_lock_record = lock.clone();
        next_lock_record.end = Some(LockEnd::Released(request.release_id));
        let transition = SuccessorTransition::Release {
            prior_state: self.state,
            request: request.clone(),
            receipt,
        };
        if !verifier.verify_successor(&transition) {
            return Err(RecyclingError::VerificationFailed("successor"));
        }

        self.classes.insert(class_id, next_class);
        self.lock_records.insert(request.lock_id, next_lock_record);
        self.release_records
            .insert(request.release_id, ReleaseRecord { request, receipt });
        self.usage = next_usage;
        self.state = committed_state;
        Ok(receipt)
    }

    fn expiring_locks(&self, resource_class: ResourceClassId, epoch: u64) -> Vec<LockId> {
        let mut result: Vec<_> = self
            .lock_records
            .iter()
            .filter_map(|(id, record)| {
                (record.end.is_none()
                    && record.request.resource_class == resource_class
                    && record.request.terminal_epoch <= epoch)
                    .then_some(*id)
            })
            .collect();
        result.sort_unstable();
        result
    }
}

fn validate_reward_identifiers(request: &ContributionReward) -> Result<(), RecyclingError> {
    if request.source_id.is_zero()
        || request.compensation_source_id.is_zero()
        || request.resource_class.is_zero()
        || request.beneficiary.is_zero()
        || request.authorization_commitment.is_zero()
    {
        return Err(RecyclingError::ZeroIdentifier);
    }
    Ok(())
}

fn contribution_binding(request: &ContributionReward) -> ContributionBinding {
    ContributionBinding {
        source_id: request.source_id,
        compensation_source_id: request.compensation_source_id,
        resource_class: request.resource_class,
        units: request.units,
        output_position_id: request.output_position_id,
        beneficiary: request.beneficiary,
        authorization_commitment: request.authorization_commitment,
        verification_evidence: request.verification_evidence.clone(),
        expected_state: request.expected_state,
    }
}

fn randomness_binding(
    request: &ContributionReward,
    preflight: RewardPreflight,
    candidates: Vec<crate::model::ReclamationCandidate>,
    state: StatePoint,
) -> RandomnessBinding {
    RandomnessBinding {
        resource_class: request.resource_class,
        reward_source_id: request.source_id,
        compensation_source_id: request.compensation_source_id,
        reward_units: request.units,
        pool_units: preflight.pool_units,
        shortage_units: preflight.shortage_units,
        output_position_id: request.output_position_id,
        beneficiary: request.beneficiary,
        authorization_commitment: request.authorization_commitment,
        state,
        candidates,
    }
}

fn ensure_eligible_units(
    candidates: &[crate::model::ReclamationCandidate],
    needed: Units,
) -> Result<(), RecyclingError> {
    let eligible = candidates.iter().try_fold(0_u64, |total, candidate| {
        total
            .checked_add(candidate.eligible_units)
            .ok_or(RecyclingError::ArithmeticOverflow)
    })?;
    if eligible < needed {
        return Err(RecyclingError::InsufficientReclaimableUnits);
    }
    Ok(())
}

fn validate_randomness(
    randomness: &PublicRandomness,
    limits: Limits,
) -> Result<(), RecyclingError> {
    if randomness.evidence.len() > limits.max_evidence_bytes {
        return Err(RecyclingError::EvidenceTooLarge);
    }
    if randomness.words.len() > limits.max_random_words {
        return Err(RecyclingError::TooManyRandomWords);
    }
    Ok(())
}

fn reclamation_candidates(
    class: &ClassState,
) -> Result<Vec<crate::model::ReclamationCandidate>, RecyclingError> {
    class
        .positions
        .iter()
        .filter_map(|(id, position)| {
            let eligible = match position.units.checked_sub(position.locked_units) {
                Some(0) => return None,
                Some(value) => value,
                None => return Some(Err(RecyclingError::SupplyInvariantViolation)),
            };
            Some(Ok(crate::model::ReclamationCandidate {
                position_id: *id,
                owner: position.owner,
                eligible_units: eligible,
            }))
        })
        .collect()
}

fn apply_reclamation(
    class: &mut ClassState,
    portions: &[ReclaimedPortion],
) -> Result<(), RecyclingError> {
    let mut empty = Vec::new();
    for portion in portions {
        let position = class
            .positions
            .get_mut(&portion.position_id)
            .ok_or(RecyclingError::SupplyInvariantViolation)?;
        let spendable = position
            .units
            .checked_sub(position.locked_units)
            .ok_or(RecyclingError::SupplyInvariantViolation)?;
        if portion.units > spendable || portion.former_owner != position.owner {
            return Err(RecyclingError::SupplyInvariantViolation);
        }
        position.units = position
            .units
            .checked_sub(portion.units)
            .ok_or(RecyclingError::ArithmeticOverflow)?;
        if position.units == 0 {
            empty.push(portion.position_id);
        }
    }
    for id in empty {
        class.positions.remove(&id);
    }
    Ok(())
}

fn apply_lock_expirations(
    class: &mut ClassState,
    expired: &[LockId],
    records: &HashMap<LockId, LockRecord>,
) -> Result<(), RecyclingError> {
    for id in expired {
        let lock = records
            .get(id)
            .ok_or(RecyclingError::SupplyInvariantViolation)?;
        let position = class
            .positions
            .get_mut(&lock.request.position_id)
            .ok_or(RecyclingError::SupplyInvariantViolation)?;
        position.locked_units = position
            .locked_units
            .checked_sub(lock.request.units)
            .ok_or(RecyclingError::SupplyInvariantViolation)?;
    }
    Ok(())
}

fn reward_variable_bytes(
    request: &ContributionReward,
    reclaimed: &[ReclaimedPortion],
) -> Result<u64, RecyclingError> {
    reward_request_variable_bytes(request)?
        .checked_add(reclaimed_receipt_bytes(reclaimed)?)
        .ok_or(RecyclingError::ArithmeticOverflow)
}

fn reward_request_variable_bytes(request: &ContributionReward) -> Result<u64, RecyclingError> {
    let randomness = request.randomness.as_ref();
    let randomness_evidence = randomness.map_or(0, |value| value.evidence.len());
    let random_word_bytes = randomness
        .map_or(0, |value| value.words.len())
        .checked_mul(size_of::<u64>())
        .ok_or(RecyclingError::ArithmeticOverflow)?;
    logical_bytes(&[
        request.verification_evidence.len(),
        randomness_evidence,
        random_word_bytes,
    ])
}

#[cfg(test)]
mod selection_tests {
    use super::{select_units, uniform_index};
    use crate::{OwnerCommitment, PositionId, ReclamationCandidate};

    const fn position(tag: u8) -> PositionId {
        PositionId::new([tag; 32])
    }

    const fn owner(tag: u8) -> OwnerCommitment {
        OwnerCommitment::new([tag; 32])
    }

    #[test]
    fn rejection_mapping_has_correct_boundaries() {
        assert_eq!(uniform_index(0, 0), None);
        assert_eq!(uniform_index(0, 1), Some(0));
        // 2^64 mod 3 == 1, so only the zero prefix is rejected.
        assert_eq!(uniform_index(0, 3), None);
        assert_eq!(uniform_index(1, 3), Some(1));
        assert_eq!(uniform_index(2, 3), Some(2));
        assert_eq!(uniform_index(3, 3), Some(0));
        assert_eq!(uniform_index(u64::MAX, 3), Some(0));
    }

    #[test]
    fn selection_is_weighted_by_units_not_position_count() {
        let candidates = vec![
            ReclamationCandidate {
                position_id: position(1),
                owner: owner(1),
                eligible_units: 1,
            },
            ReclamationCandidate {
                position_id: position(2),
                owner: owner(2),
                eligible_units: 3,
            },
        ];
        let selected_owners: Vec<_> = (0..4)
            .map(|rank| select_units(&candidates, &[rank], 1).unwrap()[0].former_owner)
            .collect();
        assert_eq!(
            selected_owners
                .iter()
                .filter(|selected| **selected == owner(1))
                .count(),
            1
        );
        assert_eq!(
            selected_owners
                .iter()
                .filter(|selected| **selected == owner(2))
                .count(),
            3
        );
    }

    #[test]
    fn splitting_positions_does_not_change_owner_probability() {
        let unsplit = vec![
            ReclamationCandidate {
                position_id: position(1),
                owner: owner(1),
                eligible_units: 4,
            },
            ReclamationCandidate {
                position_id: position(3),
                owner: owner(2),
                eligible_units: 2,
            },
        ];
        let split = vec![
            ReclamationCandidate {
                position_id: position(1),
                owner: owner(1),
                eligible_units: 1,
            },
            ReclamationCandidate {
                position_id: position(2),
                owner: owner(1),
                eligible_units: 3,
            },
            ReclamationCandidate {
                position_id: position(3),
                owner: owner(2),
                eligible_units: 2,
            },
        ];
        let owner_one_count = |candidates: &[ReclamationCandidate]| {
            (0..6)
                .filter(|rank| {
                    // 6..=11 are accepted and cover each rank modulo six.
                    select_units(candidates, &[*rank + 6], 1).unwrap()[0].former_owner == owner(1)
                })
                .count()
        };
        assert_eq!(owner_one_count(&unsplit), 4);
        assert_eq!(owner_one_count(&split), 4);
    }
}
