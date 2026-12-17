use std::error::Error;
use std::fmt;

pub type Units = u64;

pub const BASIS_POINTS_DENOMINATOR: u16 = 10_000;
pub const HARD_MAX_RESOURCE_CLASSES: usize = 1_024;
pub const HARD_MAX_POSITIONS: u64 = 1_000_000;
pub const HARD_MAX_RETAINED_RECORDS: u64 = 4_000_000;
pub const HARD_MAX_RETAINED_VARIABLE_BYTES: u64 = 256 * 1024 * 1024;
pub const HARD_MAX_EVIDENCE_BYTES: usize = 65_536;
/// Eight authenticated words per maximum reclaimed unit leaves generous room
/// for rejection sampling while still failing closed on a pathological stream.
pub const HARD_MAX_RANDOM_WORDS: usize = 524_288;
pub const HARD_MAX_RECLAIMED_UNITS_PER_REWARD: u64 = 65_536;

macro_rules! fixed_id {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name([u8; 32]);

        impl $name {
            #[must_use]
            pub const fn new(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            #[must_use]
            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }

            #[must_use]
            pub fn is_zero(self) -> bool {
                self.0 == [0; 32]
            }
        }
    };
}

fixed_id!(ResourceClassId);
fixed_id!(PositionId);
fixed_id!(OwnerCommitment);
fixed_id!(ContributionSourceId);
fixed_id!(ContributionAuthorizationCommitment);
fixed_id!(TransferId);
fixed_id!(CompensationSourceId);
fixed_id!(RandomnessId);
fixed_id!(ObligationId);
fixed_id!(ObligationPurposeCommitment);
fixed_id!(LockId);
fixed_id!(ReleaseId);
fixed_id!(StateRoot);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatePoint {
    pub revision: u64,
    pub root: StateRoot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClassGenesis {
    pub resource_class: ResourceClassId,
    pub fixed_supply: Units,
    pub transfer_tax_bps: u16,
    pub max_reclaimed_units_per_epoch: Units,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Limits {
    pub max_resource_classes: usize,
    pub max_positions: u64,
    pub max_retained_records: u64,
    pub max_retained_variable_bytes: u64,
    pub max_evidence_bytes: usize,
    pub max_random_words: usize,
    pub max_reclaimed_units_per_reward: Units,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_resource_classes: 64,
            max_positions: 250_000,
            max_retained_records: 1_000_000,
            max_retained_variable_bytes: 64 * 1024 * 1024,
            max_evidence_bytes: 16_384,
            max_random_words: 16_384,
            max_reclaimed_units_per_reward: 4_096,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LedgerConfig {
    pub classes: Vec<ClassGenesis>,
    pub limits: Limits,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicRandomness {
    pub randomness_id: RandomnessId,
    pub reclamation_epoch: u64,
    /// Independently uniform 64-bit words authenticated by the beacon hook.
    pub words: Vec<u64>,
    pub evidence: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContributionReward {
    pub source_id: ContributionSourceId,
    /// The integration layer must map a service to exactly one compensation
    /// source and choose either this reward path or a direct taxed transfer.
    pub compensation_source_id: CompensationSourceId,
    pub resource_class: ResourceClassId,
    pub units: Units,
    pub output_position_id: PositionId,
    pub beneficiary: OwnerCommitment,
    /// Fixed commitment to the upstream verified contribution/beneficiary
    /// authorization, also included in the randomness transcript binding.
    pub authorization_commitment: ContributionAuthorizationCommitment,
    pub verification_evidence: Vec<u8>,
    pub randomness: Option<PublicRandomness>,
    pub expected_state: StatePoint,
    pub next_state_root: StateRoot,
}

/// Contribution fields finalized before the public beacon is revealed.
/// Randomness, successor root, and selected outcome are intentionally absent,
/// so contribution approval cannot be conditioned on who loses the lottery.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContributionBinding {
    pub source_id: ContributionSourceId,
    pub compensation_source_id: CompensationSourceId,
    pub resource_class: ResourceClassId,
    pub units: Units,
    pub output_position_id: PositionId,
    pub beneficiary: OwnerCommitment,
    pub authorization_commitment: ContributionAuthorizationCommitment,
    pub verification_evidence: Vec<u8>,
    pub expected_state: StatePoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TransferPurpose {
    Ordinary,
    /// A direct service payment. Its source is globally one-use with the
    /// contribution-reward path, preventing dual compensation in this ledger.
    DirectService(CompensationSourceId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaxedTransfer {
    pub transfer_id: TransferId,
    pub purpose: TransferPurpose,
    pub resource_class: ResourceClassId,
    pub input_position_id: PositionId,
    pub output_position_id: PositionId,
    pub beneficiary: OwnerCommitment,
    pub gross_units: Units,
    pub authorization_evidence: Vec<u8>,
    pub expected_state: StatePoint,
    pub next_state_root: StateRoot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LockPosition {
    pub lock_id: LockId,
    /// One authenticated service obligation can create at most one lock.
    pub obligation_id: ObligationId,
    pub purpose_commitment: ObligationPurposeCommitment,
    /// First authenticated reclamation epoch in which this lock no longer
    /// excludes units. The lock hook must reject an unauthenticated or
    /// unreasonably distant horizon.
    pub terminal_epoch: u64,
    pub resource_class: ResourceClassId,
    pub position_id: PositionId,
    pub units: Units,
    pub authorization_evidence: Vec<u8>,
    pub expected_state: StatePoint,
    pub next_state_root: StateRoot,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasePosition {
    pub release_id: ReleaseId,
    pub lock_id: LockId,
    pub authorization_evidence: Vec<u8>,
    pub expected_state: StatePoint,
    pub next_state_root: StateRoot,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PositionView {
    pub position_id: PositionId,
    pub owner: OwnerCommitment,
    pub units: Units,
    pub locked_units: Units,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclamationCandidate {
    pub position_id: PositionId,
    pub owner: OwnerCommitment,
    pub eligible_units: Units,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RandomnessBinding {
    pub resource_class: ResourceClassId,
    pub reward_source_id: ContributionSourceId,
    pub compensation_source_id: CompensationSourceId,
    pub reward_units: Units,
    pub pool_units: Units,
    pub shortage_units: Units,
    pub output_position_id: PositionId,
    pub beneficiary: OwnerCommitment,
    pub authorization_commitment: ContributionAuthorizationCommitment,
    pub state: StatePoint,
    /// Canonical order is ascending [`PositionId`]. The verifier must bind the
    /// beacon proof to this entire finalized candidate set (or its reviewed
    /// cryptographic root), not merely to the caller-provided words.
    pub candidates: Vec<ReclamationCandidate>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReclaimedPortion {
    pub position_id: PositionId,
    pub former_owner: OwnerCommitment,
    pub units: Units,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RewardReceipt {
    pub source_id: ContributionSourceId,
    pub resource_class: ResourceClassId,
    pub issued_units: Units,
    pub pool_units: Units,
    pub reclaimed_units: Units,
    pub reclaimed: Vec<ReclaimedPortion>,
    pub output_position_id: PositionId,
    pub committed_state: StatePoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TransferReceipt {
    pub transfer_id: TransferId,
    pub resource_class: ResourceClassId,
    pub gross_units: Units,
    pub tax_units: Units,
    pub delivered_units: Units,
    pub output_position_id: PositionId,
    pub committed_state: StatePoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockReceipt {
    pub lock_id: LockId,
    pub obligation_id: ObligationId,
    pub terminal_epoch: u64,
    pub units: Units,
    pub committed_state: StatePoint,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReleaseReceipt {
    pub release_id: ReleaseId,
    pub lock_id: LockId,
    pub units: Units,
    pub committed_state: StatePoint,
}

/// Complete staged transition supplied to the mandatory successor-state hook.
/// The hook must reproduce the canonical post-state from the anchored prior
/// state and validate `committed_state.root`. Durable intent/commit
/// coordination remains the outer journal's responsibility.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SuccessorTransition {
    Reward {
        prior_state: StatePoint,
        request: ContributionReward,
        receipt: RewardReceipt,
        expired_locks: Vec<LockId>,
    },
    Transfer {
        prior_state: StatePoint,
        request: TaxedTransfer,
        receipt: TransferReceipt,
    },
    Lock {
        prior_state: StatePoint,
        request: LockPosition,
        receipt: LockReceipt,
    },
    Release {
        prior_state: StatePoint,
        request: ReleasePosition,
        receipt: ReleaseReceipt,
    },
}

/// Pure, reviewed verification gates. Returning `false` fails closed before
/// any ledger mutation. Implementations must not have observable side effects.
pub trait VerificationHooks {
    fn verify_contribution(&self, contribution: &ContributionBinding) -> bool;
    fn verify_transfer(&self, transfer: &TaxedTransfer, input: PositionView) -> bool;
    fn verify_lock(&self, request: &LockPosition, position: PositionView) -> bool;
    fn verify_release(
        &self,
        request: &ReleasePosition,
        lock_request: &LockPosition,
        lock: LockReceipt,
    ) -> bool;
    /// Must verify an unbiasable public beacon, authenticate/open the stated
    /// reclamation epoch, and bind every field in `binding` and `randomness`.
    fn verify_randomness(&self, randomness: &PublicRandomness, binding: &RandomnessBinding)
    -> bool;
    /// Mandatory external full-state commitment gate. This crate cannot derive
    /// or authenticate cryptographic state roots itself.
    fn verify_successor(&self, transition: &SuccessorTransition) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassSnapshot {
    pub fixed_supply: Units,
    pub pool_units: Units,
    pub positioned_units: Units,
    pub locked_units: Units,
    pub reclamation_epoch: Option<u64>,
    pub reclaimed_this_epoch: Units,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetainedStateUsage {
    pub records: u64,
    pub variable_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum RecyclingError {
    EmptyOrDuplicateClass,
    InvalidClassPolicy,
    LimitsAboveHardMaximum,
    InvalidStateRoot,
    UnknownResourceClass,
    UnknownPosition,
    UnknownLock,
    CrossResourceOperation,
    ZeroIdentifier,
    ZeroUnits,
    EvidenceTooLarge,
    TooManyRandomWords,
    UnexpectedRandomness,
    RandomnessRequired,
    VerificationFailed(&'static str),
    StaleState {
        expected: StatePoint,
        actual: StatePoint,
    },
    StateRevisionExhausted,
    OutputPositionAlreadyExists,
    InsufficientSpendableUnits,
    InsufficientReclaimableUnits,
    ReclamationPerRewardLimit,
    ReclamationEpochLimit,
    ReclamationEpochRegressed,
    InsufficientRandomness,
    ZeroNetTransfer,
    ArithmeticOverflow,
    RewardSourceConflict,
    TransferIdConflict,
    LockIdConflict,
    ReleaseIdConflict,
    CompensationAlreadyUsed,
    RandomnessAlreadyUsed,
    ObligationAlreadyLocked,
    InvalidLockHorizon,
    LockAlreadyReleased,
    RetainedStateLimit,
    PositionLimit,
    SupplyInvariantViolation,
}

impl fmt::Display for RecyclingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::StaleState { expected, actual } => write!(
                formatter,
                "stale state point: expected {expected:?}, actual {actual:?}"
            ),
            Self::VerificationFailed(gate) => write!(formatter, "{gate} verification failed"),
            other => write!(formatter, "{other:?}"),
        }
    }
}

impl Error for RecyclingError {}
