//! Legacy, valueless M0 accounting transitions for Wobbegong's optional
//! capacity-federation fixture.
//!
//! ADR 0003 supersedes this typed asset/liability/backing model as the
//! production-market design with one mandatory-shielded fixed-supply token. The
//! crypto-economic moratorium forbids live value use.
//!
//! This crate intentionally does not verify signatures or implement consensus.
//! [`Economy::redeem`] is a post-clearing accounting transition: callers must
//! populate it only from one complete-note clearing authorization whose
//! signature, holder binding, canonical denominations and terms, derived
//! 32-byte nullifiers, quorum decision, and full-state checkpoint are already
//! anchor-final. Never populate a redemption from wallet- or API-supplied
//! amounts, terms, or nullifiers. Other transitions likewise require their
//! specified authenticated upstream evidence. Do not expose a successful
//! value-bearing result before its full-state checkpoint is externally
//! anchor-final.

#![forbid(unsafe_code)]

use std::cmp::min;
use std::collections::{HashMap, HashSet};
use std::error::Error;
use std::fmt;
use std::mem::size_of;

pub type Units = u64;
pub type Timestamp = u64;
pub type Duration = u64;

/// Hard byte ceiling for each public credit-term identifier/component.
pub const MAX_CREDIT_TERM_COMPONENT_BYTES: usize = 128;
/// Hard ceiling matching the clearing layer's maximum complete-note input set.
pub const MAX_REDEMPTION_NULLIFIERS: usize = 65_536;
/// Hard control-plane ceiling for provider bonds in one reservation.
pub const MAX_RESERVATION_BONDS: usize = 256;
/// Hard control-plane ceiling for physical locks in one reservation.
pub const MAX_RESERVATION_CAPACITY_LOCKS: usize = 256;
/// Hard bound applied before invoking a backing or transition proof verifier.
pub const MAX_ECONOMIC_AUTHORIZATION_EVIDENCE_BYTES: usize = 65_536;
/// Absolute safety ceiling for entries retained across all economics maps and
/// sets, including secondary one-use indexes.
pub const HARD_MAX_RETAINED_STATE_RECORDS: u64 = 1_000_000;
/// Absolute safety ceiling for logical bytes retained in strings and vectors.
pub const HARD_MAX_RETAINED_STATE_VARIABLE_BYTES: u64 = 256 * 1024 * 1024;
/// Conservative default below the hard retained-record ceiling.
pub const DEFAULT_MAX_RETAINED_STATE_RECORDS: u64 = 250_000;
/// Conservative default below the hard retained-variable-byte ceiling.
pub const DEFAULT_MAX_RETAINED_STATE_VARIABLE_BYTES: u64 = 64 * 1024 * 1024;

/// Configurable retained-state ceilings for one [`Economy`].
///
/// Limits can be tightened for a deployment but can never exceed the compiled
/// hard ceilings. A zero limit is valid and makes the corresponding resource
/// closed to all fresh state while still allowing exact retries of state that
/// was already retained before a stricter policy was restored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetainedStateLimits {
    max_records: u64,
    max_variable_bytes: u64,
}

impl RetainedStateLimits {
    /// Constructs a retained-state policy bounded by the compiled hard caps.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::RetainedStateLimitAboveHardMaximum`] when
    /// either configured value exceeds its hard ceiling.
    pub fn new(max_records: u64, max_variable_bytes: u64) -> Result<Self, AccountingError> {
        if max_records > HARD_MAX_RETAINED_STATE_RECORDS {
            return Err(AccountingError::RetainedStateLimitAboveHardMaximum {
                dimension: "records",
                configured: max_records,
                hard_maximum: HARD_MAX_RETAINED_STATE_RECORDS,
            });
        }
        if max_variable_bytes > HARD_MAX_RETAINED_STATE_VARIABLE_BYTES {
            return Err(AccountingError::RetainedStateLimitAboveHardMaximum {
                dimension: "variable bytes",
                configured: max_variable_bytes,
                hard_maximum: HARD_MAX_RETAINED_STATE_VARIABLE_BYTES,
            });
        }
        Ok(Self {
            max_records,
            max_variable_bytes,
        })
    }

    #[must_use]
    pub const fn max_records(self) -> u64 {
        self.max_records
    }

    #[must_use]
    pub const fn max_variable_bytes(self) -> u64 {
        self.max_variable_bytes
    }
}

impl Default for RetainedStateLimits {
    fn default() -> Self {
        Self {
            max_records: DEFAULT_MAX_RETAINED_STATE_RECORDS,
            max_variable_bytes: DEFAULT_MAX_RETAINED_STATE_VARIABLE_BYTES,
        }
    }
}

/// Logical retained-state use charged against [`RetainedStateLimits`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RetainedStateUsage {
    records: u64,
    variable_bytes: u64,
}

impl RetainedStateUsage {
    #[must_use]
    pub const fn records(self) -> u64 {
        self.records
    }

    #[must_use]
    pub const fn variable_bytes(self) -> u64 {
        self.variable_bytes
    }
}

macro_rules! id_type {
    ($name:ident) => {
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub struct $name(pub u128);
    };
}

id_type!(PurposeId);
id_type!(PermitId);
id_type!(GenesisId);
id_type!(ReserveSlotId);
id_type!(ReservationId);
id_type!(CapacityLockId);
id_type!(BeneficiaryId);

/// A clearing-derived, destination-independent digest of one complete note.
///
/// This type preserves all 256 bits produced by the canonical clearing
/// construction. Its constructor does not derive or authenticate a nullifier;
/// integrations must copy the already verified clearing output byte-for-byte.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Nullifier([u8; 32]);

impl Nullifier {
    /// Wraps a canonical 32-byte nullifier derived by the clearing layer.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the complete canonical digest without truncation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// The canonical identifier of one anchor-final clearing authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ClearingAuthorizationId([u8; 32]);

impl ClearingAuthorizationId {
    /// Wraps the complete identifier produced by the clearing layer.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the complete canonical identifier without truncation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Full-width cohort context signed into every note in one public anonymity
/// cohort. This value must be copied exactly from anchor-final clearing data;
/// truncation or omission would merge otherwise distinct liability lineages.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SharedIssuanceContext([u8; 32]);

impl SharedIssuanceContext {
    /// Wraps the complete clearing-verified context digest.
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the complete context without truncation.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    #[must_use]
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 32]
    }
}

/// Public economic metadata signed into every federation note.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct CreditTerms {
    pub canonical_version: u16,
    pub federation_id: String,
    pub mint_key_id: String,
    pub token_epoch: u64,
    pub resource_class: String,
    pub vintage: u64,
    pub expiry: Timestamp,
    pub backing_policy_generation: u64,
    /// Latest terminal time allowed by the backing policy. The effective
    /// terminal horizon is the minimum of this value and `expiry`.
    pub backing_horizon: Timestamp,
    pub shared_issuance_context: SharedIssuanceContext,
}

impl CreditTerms {
    #[must_use]
    pub fn terminal_horizon(&self) -> Timestamp {
        min(self.expiry, self.backing_horizon)
    }

    fn validate(&self) -> Result<(), AccountingError> {
        if !valid_credit_term_component(&self.federation_id)
            || !valid_credit_term_component(&self.mint_key_id)
            || !valid_credit_term_component(&self.resource_class)
            || self.canonical_version == 0
            || self.shared_issuance_context.is_zero()
        {
            return Err(AccountingError::InvalidCreditTerms);
        }
        if self.expiry == 0 || self.backing_horizon == 0 {
            return Err(AccountingError::InvalidCreditTerms);
        }
        Ok(())
    }
}

/// A bounded lifecycle. All durations are added to the absolute work/window
/// end, using checked arithmetic.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Lifecycle {
    pub work_or_window_end: Timestamp,
    pub evidence: Duration,
    pub appeal: Duration,
    pub settlement: Duration,
    pub output_mint_delivery: Duration,
    pub safety: Duration,
}

impl Lifecycle {
    /// Computes the latest instant at which every lifecycle phase is complete.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::ArithmeticOverflow`] if the absolute end and
    /// phase durations cannot be represented by [`Timestamp`].
    pub fn terminal_at(self) -> Result<Timestamp, AccountingError> {
        [
            self.evidence,
            self.appeal,
            self.settlement,
            self.output_mint_delivery,
            self.safety,
        ]
        .into_iter()
        .try_fold(self.work_or_window_end, |value, duration| {
            value
                .checked_add(duration)
                .ok_or(AccountingError::ArithmeticOverflow)
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum RedemptionPurpose {
    JobBudget,
    ExchangeInput,
    ReservationFunding,
    ReservationBond,
}

/// Capacity-bank-verified current time retained with an economics transition.
///
/// The economics crate does not verify authority signatures. The integrating
/// adapter must authenticate freshness and bind the opaque evidence commitment
/// to the exact time, authority epoch, federation, and transition before
/// constructing this value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthenticatedTransitionTime {
    pub unix_seconds: Timestamp,
    pub authority_epoch: u64,
    pub evidence_commitment: [u8; 32],
}

/// Persisted component-wise monotonic clock/authority floor for fresh
/// economics imports.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AuthenticatedTimeWatermark {
    pub unix_seconds: Timestamp,
    pub authority_epoch: u64,
}

/// Opaque, full-width authorization and fresh time for one exact economics
/// transition.
///
/// These fields are untrusted until an [`EconomicTransitionVerifier`] accepts
/// the canonical transition assembled by [`Economy`]. There is no permissive
/// verifier implementation in this crate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EconomicTransitionAuthorization {
    pub authorization_id: [u8; 32],
    pub unix_seconds: Timestamp,
    pub authority_epoch: u64,
    pub evidence: Vec<u8>,
}

/// Mandatory reviewed proof boundary for service outcomes and reservation
/// state changes.
pub trait EconomicTransitionVerifier {
    /// Verifies `evidence` over the complete domain-separated canonical
    /// transition and returns the reviewed suite's nonzero,
    /// collision-resistant exact commitment.
    ///
    /// Implementations must authenticate a live authority/consensus decision,
    /// not merely hash caller data, and must consume or otherwise prevent
    /// equivocation by the full-width authorization ID in their durable source
    /// state. [`Economy`] independently retains the ID globally.
    fn verify_economic_transition(
        &self,
        canonical_transition: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]>;
}

/// One external sponsor/backing source authorization for genesis issuance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisBackingAuthorization {
    pub backing_source_id: [u8; 32],
    pub evidence: Vec<u8>,
}

/// Mandatory reviewed proof boundary for backing-backed genesis issuance.
pub trait GenesisBackingVerifier {
    /// Verifies an external, durable backing source against the complete
    /// canonical genesis request and returns a nonzero collision-resistant
    /// exact commitment. A caller-declared `backing_units` value alone is never
    /// authority to issue.
    fn verify_genesis_backing(
        &self,
        canonical_backing_claim: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]>;
}

/// Permanent retained claim proving which backing source authorized a genesis
/// output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisBackingClaim {
    pub backing_source_id: [u8; 32],
    pub genesis_id: GenesisId,
    pub exact_backing_commitment: [u8; 32],
}

/// A trusted post-clearing projection of one complete-note authorization.
///
/// All fields are public for deterministic persistence/adaptation, not as an
/// untrusted wire API. Pass this to [`Economy::redeem`] only after the clearing
/// authorization is anchor-final. `units` is the authorization's aggregate
/// verified amount; no per-note denominations are reconstructed here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClearedRedemptionRequest {
    pub authorization_id: ClearingAuthorizationId,
    pub purpose_id: PurposeId,
    pub purpose: RedemptionPurpose,
    /// Exact clearing-retained set, copied without truncation. It is retained
    /// for defense-in-depth against authorization aliasing, not recalculated.
    pub nullifiers: Vec<Nullifier>,
    pub terms: CreditTerms,
    pub units: Units,
    pub accepted_at: Timestamp,
    /// Fresh authenticated time at which economics imports this final record.
    pub transition_time: AuthenticatedTransitionTime,
    pub lifecycle: Lifecycle,
    pub beneficiary: BeneficiaryId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveBondRequest {
    pub purpose_id: PurposeId,
    pub reserve_slot: ReserveSlotId,
    pub terms: CreditTerms,
    pub units: Units,
    pub accepted_at: Timestamp,
    pub lifecycle: Lifecycle,
    pub beneficiary: BeneficiaryId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GenesisRequest {
    pub genesis_id: GenesisId,
    pub permit_id: PermitId,
    pub terms: CreditTerms,
    pub units: Units,
    pub backing_units: Units,
    pub beneficiary: BeneficiaryId,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutputReason {
    EarnedWork,
    TerminalRefund,
    ExchangeOutput,
    ReservationSettlement,
    ReservationRefund,
    ReservationBondReturn,
    ReservationCompensation,
    GenesisSponsor,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum OutputSource {
    Genesis(GenesisId),
    JobEarned(PurposeId),
    JobRefund(PurposeId),
    ReservationSettlement(ReservationId),
    ReservationRefund(ReservationId),
    ReservationBondReturn(ReservationId, PurposeId),
    ReservationCompensation(ReservationId, PurposeId),
}

/// A locally produced output-permit intent for an exact value ceiling.
///
/// Creating this value does not make it externally final. The complete
/// economics transition must enter a later full-state checkpoint and satisfy
/// the federation's independent anchor policy before any mint share is issued.
/// The integrating mint then binds these terms and the beneficiary-authorized
/// blinded batch to that finality evidence.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputPermit {
    pub permit_id: PermitId,
    pub source: OutputSource,
    pub reason: OutputReason,
    pub terms: CreditTerms,
    pub units: Units,
    pub terminal_horizon: Timestamp,
    pub beneficiary: BeneficiaryId,
}

/// Permanent one-use binding from one economic output to its exact mint
/// projection.
///
/// The commitment is produced by the capacity-bank's reviewed projection
/// verifier over the complete canonical mint object. This dependency-neutral
/// record is retained in the replicated economics state for as long as the
/// corresponding output liability or mint key can authorize a signature.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintProjectionClaim {
    pub economic_permit_id: PermitId,
    pub mint_permit_id: [u8; 32],
    pub exact_projection_commitment: [u8; 32],
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct AssetPartitions {
    pub available: Units,
    pub job_input_locked: Units,
    pub exchange_input_locked: Units,
    pub reservation_input_locked: Units,
    pub bond_input_locked: Units,
}

impl AssetPartitions {
    fn total(self) -> Result<Units, AccountingError> {
        checked_sum([
            self.available,
            self.job_input_locked,
            self.exchange_input_locked,
            self.reservation_input_locked,
            self.bond_input_locked,
        ])
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LiabilityPartitions {
    pub bearer_or_mint_pending: Units,
    pub redemption_transition_locked: Units,
    pub job_unsettled: Units,
    pub exchange_unsettled: Units,
    pub reservation_unsettled: Units,
    pub bond_unsettled: Units,
}

impl LiabilityPartitions {
    fn total(self) -> Result<Units, AccountingError> {
        checked_sum([
            self.bearer_or_mint_pending,
            self.redemption_transition_locked,
            self.job_unsettled,
            self.exchange_unsettled,
            self.reservation_unsettled,
            self.bond_unsettled,
        ])
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Position {
    pub assets: AssetPartitions,
    pub liabilities: LiabilityPartitions,
    pub eligible_liability_backing: Units,
}

impl Position {
    /// Checks asset/liability equality and backing coverage for one credit type.
    ///
    /// # Errors
    ///
    /// Returns an arithmetic error if a partition sum overflows, an
    /// asset/liability mismatch if the totals differ, or insufficient backing
    /// if eligible backing does not cover all liabilities.
    pub fn validate(self) -> Result<(), AccountingError> {
        let assets = self.assets.total()?;
        let liabilities = self.liabilities.total()?;
        if assets != liabilities {
            return Err(AccountingError::AssetLiabilityMismatch {
                assets,
                liabilities,
            });
        }
        if self.eligible_liability_backing < liabilities {
            return Err(AccountingError::InsufficientBacking {
                backing: self.eligible_liability_backing,
                liabilities,
            });
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IssuanceRatio {
    pub numerator: Units,
    pub denominator: Units,
}

impl IssuanceRatio {
    /// Builds a ratio in the inclusive range `(0, 1]`.
    ///
    /// # Errors
    ///
    /// Returns [`AccountingError::InvalidIssuanceRatio`] for a zero component
    /// or when the numerator exceeds the denominator.
    pub fn new(numerator: Units, denominator: Units) -> Result<Self, AccountingError> {
        if numerator == 0 || denominator == 0 || numerator > denominator {
            return Err(AccountingError::InvalidIssuanceRatio);
        }
        Ok(Self {
            numerator,
            denominator,
        })
    }

    fn maximum_issuance(self, charged: Units) -> Result<Units, AccountingError> {
        let product = u128::from(charged)
            .checked_mul(u128::from(self.numerator))
            .ok_or(AccountingError::ArithmeticOverflow)?;
        let value = product / u128::from(self.denominator);
        Units::try_from(value).map_err(|_| AccountingError::ArithmeticOverflow)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobSettlementRequest {
    pub purpose_id: PurposeId,
    pub useful_service: Units,
    pub overhead: Units,
    pub earned: Units,
    pub refund: Units,
    pub burn: Units,
    pub issuance_ratio: IssuanceRatio,
    pub earned_permit_id: Option<PermitId>,
    pub refund_permit_id: Option<PermitId>,
    pub earned_beneficiary: BeneficiaryId,
    pub refund_beneficiary: BeneficiaryId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JobSettlementReceipt {
    pub purpose_id: PurposeId,
    pub earned_permit: Option<OutputPermit>,
    pub refund_permit: Option<OutputPermit>,
    pub burned: Units,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationRequest {
    pub reservation_id: ReservationId,
    pub funding_id: PurposeId,
    pub bond_ids: Vec<PurposeId>,
    pub capacity_lock_ids: Vec<CapacityLockId>,
    pub lifecycle: Lifecycle,
    pub minimum_bond_units: Units,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReservationOutcome {
    Fulfilled,
    Cancelled,
    Defaulted,
    Expired,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FundingResolution {
    pub provider_settlement: Units,
    pub consumer_refund: Units,
    pub burn: Units,
    pub settlement_permit_id: Option<PermitId>,
    pub refund_permit_id: Option<PermitId>,
    pub provider_beneficiary: BeneficiaryId,
    pub consumer_beneficiary: BeneficiaryId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BondResolution {
    pub bond_id: PurposeId,
    pub provider_return: Units,
    pub compensation: Units,
    pub burn: Units,
    pub return_permit_id: Option<PermitId>,
    pub compensation_permit_id: Option<PermitId>,
    pub provider_beneficiary: BeneficiaryId,
    pub compensation_beneficiary: BeneficiaryId,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationSettlementRequest {
    pub reservation_id: ReservationId,
    pub outcome: ReservationOutcome,
    pub funding: FundingResolution,
    pub bonds: Vec<BondResolution>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReservationSettlementReceipt {
    pub reservation_id: ReservationId,
    pub outcome: ReservationOutcome,
    pub output_permits: Vec<OutputPermit>,
    pub funding_burned: Units,
    pub bond_burned: Units,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PurposeState {
    Open,
    ContractLocked(ReservationId),
    Terminal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PurposeRecord {
    purpose_id: PurposeId,
    purpose: RedemptionPurpose,
    terms: CreditTerms,
    units: Units,
    accepted_at: Timestamp,
    settlement_phase_start: Timestamp,
    settlement_phase_end: Timestamp,
    required_terminal_at: Timestamp,
    source_horizon: Timestamp,
    beneficiary: BeneficiaryId,
    state: PurposeState,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum EconomicTransitionSource {
    JobSettlement(PurposeId),
    ReservationCreation(ReservationId),
    ReservationSettlement(ReservationId),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct RetainedTransitionAuthorization {
    authorization_id: [u8; 32],
    unix_seconds: Timestamp,
    authority_epoch: u64,
    exact_transition_commitment: [u8; 32],
}

impl RetainedTransitionAuthorization {
    fn coordinates_match(&self, supplied: &EconomicTransitionAuthorization) -> bool {
        self.authorization_id == supplied.authorization_id
            && self.unix_seconds == supplied.unix_seconds
            && self.authority_epoch == supplied.authority_epoch
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EconomicTransitionClaim {
    source: EconomicTransitionSource,
    authorization: RetainedTransitionAuthorization,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ReservationRecord {
    request: ReservationRequest,
    authorization: RetainedTransitionAuthorization,
    required_terminal_at: Timestamp,
    funding_source_horizon: Timestamp,
    funding_terms: CreditTerms,
    funding_units: Units,
    funding_beneficiary: BeneficiaryId,
    terminal: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct RetainedStateDelta {
    records: u64,
    variable_bytes: u64,
}

/// Complete deterministic economic state. It is cloneable so integrations can
/// stage a transition and commit it together with their replicated-state-machine
/// transaction.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Economy {
    retained_state_limits: RetainedStateLimits,
    retained_state_usage: RetainedStateUsage,
    positions: HashMap<CreditTerms, Position>,
    spent_nullifiers: HashSet<Nullifier>,
    used_reserve_slots: HashSet<ReserveSlotId>,
    used_capacity_locks: HashMap<CapacityLockId, ReservationId>,
    purposes: HashMap<PurposeId, PurposeRecord>,
    redemption_requests: HashMap<ClearingAuthorizationId, ClearedRedemptionRequest>,
    authenticated_time_watermark: Option<AuthenticatedTimeWatermark>,
    reserve_bond_requests: HashMap<PurposeId, ReserveBondRequest>,
    genesis_requests: HashMap<GenesisId, (GenesisRequest, GenesisBackingClaim)>,
    genesis_backing_claims: HashMap<[u8; 32], GenesisBackingClaim>,
    reservations: HashMap<ReservationId, ReservationRecord>,
    output_permits: HashMap<PermitId, OutputPermit>,
    output_sources: HashMap<OutputSource, PermitId>,
    mint_projection_claims: HashMap<PermitId, MintProjectionClaim>,
    claimed_mint_permit_ids: HashMap<[u8; 32], PermitId>,
    economic_transition_claims: HashMap<[u8; 32], EconomicTransitionClaim>,
    job_settlements: HashMap<
        PurposeId,
        (
            JobSettlementRequest,
            RetainedTransitionAuthorization,
            JobSettlementReceipt,
        ),
    >,
    reservation_settlements: HashMap<
        ReservationId,
        (
            ReservationSettlementRequest,
            RetainedTransitionAuthorization,
            ReservationSettlementReceipt,
        ),
    >,
}

impl Economy {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an empty economy with deployment-specific retained-state
    /// ceilings. The policy is part of the cloneable deterministic state.
    #[must_use]
    pub fn with_retained_state_limits(limits: RetainedStateLimits) -> Self {
        Self {
            retained_state_limits: limits,
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn retained_state_limits(&self) -> RetainedStateLimits {
        self.retained_state_limits
    }

    #[must_use]
    pub const fn retained_state_usage(&self) -> RetainedStateUsage {
        self.retained_state_usage
    }

    fn check_retained_state_capacity(
        &self,
        delta: RetainedStateDelta,
    ) -> Result<RetainedStateUsage, AccountingError> {
        let records = self
            .retained_state_usage
            .records
            .checked_add(delta.records)
            .ok_or(AccountingError::ArithmeticOverflow)?;
        if records > self.retained_state_limits.max_records {
            return Err(AccountingError::RetainedStateRecordLimitExceeded {
                attempted: records,
                maximum: self.retained_state_limits.max_records,
            });
        }
        let variable_bytes = self
            .retained_state_usage
            .variable_bytes
            .checked_add(delta.variable_bytes)
            .ok_or(AccountingError::ArithmeticOverflow)?;
        if variable_bytes > self.retained_state_limits.max_variable_bytes {
            return Err(AccountingError::RetainedStateVariableByteLimitExceeded {
                attempted: variable_bytes,
                maximum: self.retained_state_limits.max_variable_bytes,
            });
        }
        Ok(RetainedStateUsage {
            records,
            variable_bytes,
        })
    }

    fn commit_retained_state_usage(&mut self, projected: RetainedStateUsage) {
        self.retained_state_usage = projected;
    }

    fn validate_retained_state_accounting(&self) -> Result<(), AccountingError> {
        if self.retained_state_limits.max_records > HARD_MAX_RETAINED_STATE_RECORDS
            || self.retained_state_limits.max_variable_bytes
                > HARD_MAX_RETAINED_STATE_VARIABLE_BYTES
            || self.retained_state_usage.records > self.retained_state_limits.max_records
            || self.retained_state_usage.variable_bytes
                > self.retained_state_limits.max_variable_bytes
            || calculate_retained_state_usage(self)? != self.retained_state_usage
        {
            return Err(AccountingError::CorruptState);
        }
        Ok(())
    }

    fn reservation_settlement_retained_delta(
        &self,
        request: &ReservationSettlementRequest,
    ) -> Result<RetainedStateDelta, AccountingError> {
        let reservation = self
            .reservations
            .get(&request.reservation_id)
            .ok_or(AccountingError::UnknownReservation(request.reservation_id))?;
        let funding_terms_bytes = credit_terms_variable_bytes(&reservation.funding_terms)?;
        let mut permit_count = 0_u64;
        let mut permit_terms_bytes = 0_u64;
        for units in [
            request.funding.provider_settlement,
            request.funding.consumer_refund,
        ] {
            if units > 0 {
                permit_count = add_u64(permit_count, 1)?;
                permit_terms_bytes = add_u64(permit_terms_bytes, funding_terms_bytes)?;
            }
        }
        for resolution in &request.bonds {
            let bond = self
                .purposes
                .get(&resolution.bond_id)
                .ok_or(AccountingError::UnknownPurpose(resolution.bond_id))?;
            let terms_bytes = credit_terms_variable_bytes(&bond.terms)?;
            for units in [resolution.provider_return, resolution.compensation] {
                if units > 0 {
                    permit_count = add_u64(permit_count, 1)?;
                    permit_terms_bytes = add_u64(permit_terms_bytes, terms_bytes)?;
                }
            }
        }
        let receipt_vector_bytes =
            multiply_u64(permit_count, usize_to_u64(size_of::<OutputPermit>())?)?;
        let request_vector_bytes = vector_payload_bytes::<BondResolution>(request.bonds.len())?;
        Ok(RetainedStateDelta {
            records: add_u64(multiply_u64(permit_count, 2)?, 2)?,
            variable_bytes: checked_sum_u64([
                request_vector_bytes,
                receipt_vector_bytes,
                multiply_u64(permit_terms_bytes, 2)?,
            ])?,
        })
    }

    #[must_use]
    pub fn position(&self, terms: &CreditTerms) -> Position {
        self.positions.get(terms).copied().unwrap_or_default()
    }

    #[must_use]
    pub fn is_nullifier_spent(&self, nullifier: Nullifier) -> bool {
        self.spent_nullifiers.contains(&nullifier)
    }

    /// Reports whether this exact anchor-final clearing authorization has
    /// already created its one economic purpose.
    #[must_use]
    pub fn is_authorization_consumed(&self, authorization_id: ClearingAuthorizationId) -> bool {
        self.redemption_requests.contains_key(&authorization_id)
    }

    /// Highest authenticated economics transition time retained in full state.
    #[must_use]
    pub const fn authenticated_time_watermark(&self) -> Option<AuthenticatedTimeWatermark> {
        self.authenticated_time_watermark
    }

    #[must_use]
    pub fn output_permit(&self, permit_id: PermitId) -> Option<&OutputPermit> {
        self.output_permits.get(&permit_id)
    }

    /// Returns the permanent mint claim for an economic output, if one has
    /// entered this replicated state.
    #[must_use]
    pub fn mint_projection_claim(&self, permit_id: PermitId) -> Option<&MintProjectionClaim> {
        self.mint_projection_claims.get(&permit_id)
    }

    /// Returns the permanent one-use backing claim for an external source.
    #[must_use]
    pub fn genesis_backing_claim(
        &self,
        backing_source_id: [u8; 32],
    ) -> Option<&GenesisBackingClaim> {
        self.genesis_backing_claims.get(&backing_source_id)
    }

    /// Reports whether a full-width outcome/transition authorization has
    /// already been consumed anywhere in this economy.
    #[must_use]
    pub fn is_economic_transition_authorization_used(&self, authorization_id: [u8; 32]) -> bool {
        self.economic_transition_claims
            .contains_key(&authorization_id)
    }

    /// Returns the start and end-exclusive settlement phase for a purpose.
    #[must_use]
    pub fn purpose_settlement_window(
        &self,
        purpose_id: PurposeId,
    ) -> Option<(Timestamp, Timestamp)> {
        self.purposes
            .get(&purpose_id)
            .map(|purpose| (purpose.settlement_phase_start, purpose.settlement_phase_end))
    }

    /// Returns the start and end-exclusive settlement phase for a reservation.
    #[must_use]
    pub fn reservation_settlement_window(
        &self,
        reservation_id: ReservationId,
    ) -> Option<(Timestamp, Timestamp)> {
        self.reservations
            .get(&reservation_id)
            .and_then(|reservation| settlement_window(reservation.request.lifecycle).ok())
    }

    /// Permanently binds one existing economic output to one exact full-width
    /// mint projection.
    ///
    /// This transition must be applied through the federation's durable
    /// composite state-machine boundary and included in full-state checkpoint
    /// reconstruction. An exact retry returns the retained claim. Any changed
    /// mint permit ID or exact-projection commitment conflicts, and a mint ID
    /// already bound to another output cannot be reused. There is deliberately
    /// no API that deletes or retires this mapping.
    ///
    /// # Errors
    ///
    /// Returns an error for a malformed claim, an unknown economic output, a
    /// conflicting retry, a globally reused mint permit ID, or corrupt retained
    /// state. Every rejection leaves the economy unchanged.
    pub fn claim_output_for_mint(
        &mut self,
        claim: MintProjectionClaim,
    ) -> Result<MintProjectionClaim, AccountingError> {
        if claim.economic_permit_id.0 == 0
            || claim.mint_permit_id == [0; 32]
            || claim.exact_projection_commitment == [0; 32]
        {
            return Err(AccountingError::InvalidMintProjectionClaim);
        }
        if !self.output_permits.contains_key(&claim.economic_permit_id) {
            return Err(AccountingError::UnknownOutputPermit(
                claim.economic_permit_id,
            ));
        }
        if let Some(existing) = self.mint_projection_claims.get(&claim.economic_permit_id) {
            if existing != &claim {
                return Err(AccountingError::ConflictingMintProjectionClaim(
                    claim.economic_permit_id,
                ));
            }
            if self.claimed_mint_permit_ids.get(&claim.mint_permit_id)
                != Some(&claim.economic_permit_id)
            {
                return Err(AccountingError::CorruptState);
            }
            return Ok(existing.clone());
        }
        if let Some(existing_permit) = self.claimed_mint_permit_ids.get(&claim.mint_permit_id) {
            return Err(AccountingError::MintPermitIdAlreadyClaimed {
                mint_permit_id: claim.mint_permit_id,
                economic_permit_id: *existing_permit,
            });
        }
        let projected_usage = self.check_retained_state_capacity(RetainedStateDelta {
            records: 2,
            variable_bytes: 0,
        })?;
        self.claimed_mint_permit_ids
            .insert(claim.mint_permit_id, claim.economic_permit_id);
        self.mint_projection_claims
            .insert(claim.economic_permit_id, claim.clone());
        self.commit_retained_state_usage(projected_usage);
        Ok(claim)
    }

    /// Checks every typed economic position in the state.
    ///
    /// # Errors
    ///
    /// Returns the first conservation, backing, or arithmetic error found.
    pub fn validate(&self) -> Result<(), AccountingError> {
        self.validate_retained_state_accounting()?;
        for position in self.positions.values() {
            position.validate()?;
        }
        if self.mint_projection_claims.len() != self.claimed_mint_permit_ids.len() {
            return Err(AccountingError::CorruptState);
        }
        for (permit_id, claim) in &self.mint_projection_claims {
            if claim.economic_permit_id != *permit_id
                || claim.mint_permit_id == [0; 32]
                || claim.exact_projection_commitment == [0; 32]
                || !self.output_permits.contains_key(permit_id)
                || self.claimed_mint_permit_ids.get(&claim.mint_permit_id) != Some(permit_id)
            {
                return Err(AccountingError::CorruptState);
            }
        }
        if let Some(watermark) = self.authenticated_time_watermark
            && (watermark.unix_seconds == 0 || watermark.authority_epoch == 0)
        {
            return Err(AccountingError::CorruptState);
        }
        for request in self.redemption_requests.values() {
            if request.transition_time.unix_seconds == 0
                || request.transition_time.authority_epoch == 0
                || request.transition_time.evidence_commitment == [0; 32]
                || self.authenticated_time_watermark.is_none_or(|watermark| {
                    watermark.unix_seconds < request.transition_time.unix_seconds
                        || watermark.authority_epoch < request.transition_time.authority_epoch
                })
            {
                return Err(AccountingError::CorruptState);
            }
        }
        if self.genesis_requests.len() != self.genesis_backing_claims.len() {
            return Err(AccountingError::CorruptState);
        }
        for (genesis_id, (request, claim)) in &self.genesis_requests {
            if request.genesis_id != *genesis_id
                || claim.genesis_id != *genesis_id
                || claim.backing_source_id == [0; 32]
                || claim.exact_backing_commitment == [0; 32]
                || self.genesis_backing_claims.get(&claim.backing_source_id) != Some(claim)
                || self
                    .output_permits
                    .get(&request.permit_id)
                    .is_none_or(|permit| {
                        permit.source != OutputSource::Genesis(*genesis_id)
                            || permit.units != request.units
                            || permit.beneficiary != request.beneficiary
                    })
            {
                return Err(AccountingError::CorruptState);
            }
        }
        if self.economic_transition_claims.len()
            != self.job_settlements.len()
                + self.reservations.len()
                + self.reservation_settlements.len()
        {
            return Err(AccountingError::CorruptState);
        }
        for (authorization_id, claim) in &self.economic_transition_claims {
            let retained = &claim.authorization;
            if retained.authorization_id != *authorization_id
                || retained.authorization_id == [0; 32]
                || retained.unix_seconds == 0
                || retained.authority_epoch == 0
                || retained.exact_transition_commitment == [0; 32]
                || self.authenticated_time_watermark.is_none_or(|watermark| {
                    watermark.unix_seconds < retained.unix_seconds
                        || watermark.authority_epoch < retained.authority_epoch
                })
            {
                return Err(AccountingError::CorruptState);
            }
            let linked = match claim.source {
                EconomicTransitionSource::JobSettlement(purpose_id) => self
                    .job_settlements
                    .get(&purpose_id)
                    .is_some_and(|(_, linked, _)| linked == retained),
                EconomicTransitionSource::ReservationCreation(reservation_id) => self
                    .reservations
                    .get(&reservation_id)
                    .is_some_and(|reservation| &reservation.authorization == retained),
                EconomicTransitionSource::ReservationSettlement(reservation_id) => self
                    .reservation_settlements
                    .get(&reservation_id)
                    .is_some_and(|(_, linked, _)| linked == retained),
            };
            if !linked {
                return Err(AccountingError::CorruptState);
            }
        }
        Ok(())
    }

    /// Imports an explicitly authorized, fully backed genesis/sponsor issuance.
    /// Repeating the identical request is idempotent; changing it is rejected.
    ///
    /// # Errors
    ///
    /// Returns an error if the request is malformed, underbacked, conflicts
    /// with an earlier identifier or permit, or would overflow accounting.
    pub fn issue_backed_genesis_authorized<V: GenesisBackingVerifier>(
        &mut self,
        mut request: GenesisRequest,
        authorization: &GenesisBackingAuthorization,
        verifier: &V,
    ) -> Result<OutputPermit, AccountingError> {
        if let Some((existing, claim)) = self.genesis_requests.get(&request.genesis_id) {
            if existing == &request && claim.backing_source_id == authorization.backing_source_id {
                if self
                    .genesis_backing_claims
                    .get(&authorization.backing_source_id)
                    != Some(claim)
                {
                    return Err(AccountingError::CorruptState);
                }
                return self
                    .output_permits
                    .get(&request.permit_id)
                    .cloned()
                    .ok_or(AccountingError::CorruptState);
            }
            return Err(AccountingError::ConflictingRetry);
        }
        request.terms.validate()?;
        require_positive(request.units)?;
        if request.genesis_id.0 == 0
            || request.permit_id.0 == 0
            || request.beneficiary.0 == 0
            || authorization.backing_source_id == [0; 32]
            || authorization.evidence.is_empty()
            || authorization.evidence.len() > MAX_ECONOMIC_AUTHORIZATION_EVIDENCE_BYTES
        {
            return Err(AccountingError::InvalidGenesisBackingAuthorization);
        }
        if request.backing_units < request.units {
            return Err(AccountingError::InsufficientBacking {
                backing: request.backing_units,
                liabilities: request.units,
            });
        }
        if self
            .genesis_backing_claims
            .contains_key(&authorization.backing_source_id)
        {
            return Err(AccountingError::GenesisBackingSourceAlreadyUsed(
                authorization.backing_source_id,
            ));
        }
        self.ensure_permit_available(request.permit_id, OutputSource::Genesis(request.genesis_id))?;
        let projected_usage = self.check_retained_state_capacity(genesis_retained_delta(
            &request,
            !self.positions.contains_key(&request.terms),
        )?)?;
        normalize_credit_terms_storage(&mut request.terms);

        let mut position = self.position(&request.terms);
        position.assets.available = add(position.assets.available, request.units)?;
        position.liabilities.bearer_or_mint_pending =
            add(position.liabilities.bearer_or_mint_pending, request.units)?;
        position.eligible_liability_backing =
            add(position.eligible_liability_backing, request.backing_units)?;
        position.validate()?;

        let canonical = canonical_genesis_backing_claim(&request, authorization);
        let Some(exact_backing_commitment) =
            verifier.verify_genesis_backing(&canonical, &authorization.evidence)
        else {
            return Err(AccountingError::InvalidGenesisBackingAuthorization);
        };
        if exact_backing_commitment == [0; 32] {
            return Err(AccountingError::InvalidGenesisBackingAuthorization);
        }

        let permit = OutputPermit {
            permit_id: request.permit_id,
            source: OutputSource::Genesis(request.genesis_id),
            reason: OutputReason::GenesisSponsor,
            terms: request.terms.clone(),
            units: request.units,
            terminal_horizon: request.terms.terminal_horizon(),
            beneficiary: request.beneficiary,
        };
        let claim = GenesisBackingClaim {
            backing_source_id: authorization.backing_source_id,
            genesis_id: request.genesis_id,
            exact_backing_commitment,
        };
        self.positions.insert(request.terms.clone(), position);
        self.insert_permit(permit.clone());
        self.genesis_backing_claims
            .insert(authorization.backing_source_id, claim.clone());
        self.genesis_requests
            .insert(request.genesis_id, (request, claim));
        self.commit_retained_state_usage(projected_usage);
        Ok(permit)
    }

    /// Atomically consumes a homogeneous, anchor-final clearing authorization
    /// into one purpose.
    ///
    /// This method performs economic checks, not note cryptography or clearing
    /// finality. The authorization ID, retained nullifier set, homogeneous
    /// terms, and aggregate units must be copied byte-for-byte from that
    /// clearing record; never accept caller-chosen values at this boundary.
    ///
    /// # Errors
    ///
    /// Returns an error for an invalid authorization projection, spent
    /// nullifiers, duplicate identifiers, insufficient available value, or a
    /// lifecycle that extends beyond the input terms' terminal horizon.
    pub fn redeem(
        &mut self,
        mut request: ClearedRedemptionRequest,
    ) -> Result<PurposeId, AccountingError> {
        if let Some(existing) = self.redemption_requests.get(&request.authorization_id) {
            return if existing == &request {
                Ok(request.purpose_id)
            } else {
                Err(AccountingError::ConflictingRetry)
            };
        }
        require_collection_limit(
            "redemption nullifiers",
            request.nullifiers.len(),
            MAX_REDEMPTION_NULLIFIERS,
        )?;
        if self.purposes.contains_key(&request.purpose_id) {
            return Err(AccountingError::IdentifierAlreadyUsed);
        }
        if request.nullifiers.is_empty() {
            return Err(AccountingError::EmptyNullifierSet);
        }
        request.terms.validate()?;
        require_positive(request.units)?;
        let terminal_at = self.validate_redemption_timing(&request)?;
        let (settlement_phase_start, settlement_phase_end) = settlement_window(request.lifecycle)?;
        let projected_usage = self.check_retained_state_capacity(redemption_retained_delta(
            &request,
            !self.positions.contains_key(&request.terms),
        )?)?;
        normalize_credit_terms_storage(&mut request.terms);
        normalize_vector_storage(&mut request.nullifiers);
        let mut request_nullifiers = HashSet::with_capacity(request.nullifiers.len());
        for nullifier in &request.nullifiers {
            if !request_nullifiers.insert(*nullifier) {
                return Err(AccountingError::DuplicateNullifierInRequest);
            }
            if self.spent_nullifiers.contains(nullifier) {
                return Err(AccountingError::NullifierAlreadySpent(*nullifier));
            }
        }

        let mut position = self.position(&request.terms);
        move_asset_to_purpose(&mut position.assets, request.purpose, request.units)?;
        move_liability_to_purpose(&mut position.liabilities, request.purpose, request.units)?;
        position.validate()?;

        let record = PurposeRecord {
            purpose_id: request.purpose_id,
            purpose: request.purpose,
            terms: request.terms.clone(),
            units: request.units,
            accepted_at: request.accepted_at,
            settlement_phase_start,
            settlement_phase_end,
            required_terminal_at: terminal_at,
            source_horizon: request.terms.terminal_horizon(),
            beneficiary: request.beneficiary,
            state: PurposeState::Open,
        };
        self.positions.insert(request.terms.clone(), position);
        self.spent_nullifiers.extend(request_nullifiers);
        let purpose_id = record.purpose_id;
        let transition_time = request.transition_time;
        self.purposes.insert(purpose_id, record);
        self.redemption_requests
            .insert(request.authorization_id, request);
        self.authenticated_time_watermark = Some(AuthenticatedTimeWatermark {
            unix_seconds: transition_time.unix_seconds,
            authority_epoch: transition_time.authority_epoch,
        });
        self.commit_retained_state_usage(projected_usage);
        Ok(purpose_id)
    }

    fn validate_redemption_timing(
        &self,
        request: &ClearedRedemptionRequest,
    ) -> Result<Timestamp, AccountingError> {
        if request.accepted_at >= request.terms.expiry {
            return Err(AccountingError::ExpiredInput);
        }
        let terminal_at = terminal_at_after_acceptance(request.accepted_at, request.lifecycle)?;
        if terminal_at > request.terms.terminal_horizon() {
            return Err(AccountingError::LifecycleExceedsHorizon {
                terminal_at,
                horizon: request.terms.terminal_horizon(),
            });
        }
        let transition = request.transition_time;
        if transition.unix_seconds == 0
            || transition.authority_epoch == 0
            || transition.evidence_commitment == [0; 32]
        {
            return Err(AccountingError::InvalidAuthenticatedTransitionTime);
        }
        if transition.unix_seconds < request.accepted_at {
            return Err(AccountingError::TransitionPredatesAcceptance {
                transition_at: transition.unix_seconds,
                accepted_at: request.accepted_at,
            });
        }
        let source_horizon = request.terms.terminal_horizon();
        if transition.unix_seconds >= source_horizon {
            return Err(AccountingError::TransitionOutsideSourceHorizon {
                transition_at: transition.unix_seconds,
                horizon: source_horizon,
            });
        }
        if transition.unix_seconds >= request.lifecycle.work_or_window_end {
            return Err(AccountingError::TransitionOutsideWorkWindow {
                transition_at: transition.unix_seconds,
                work_or_window_end: request.lifecycle.work_or_window_end,
            });
        }
        if let Some(current) = self.authenticated_time_watermark {
            if transition.unix_seconds < current.unix_seconds {
                return Err(AccountingError::AuthenticatedTimeRollback {
                    supplied: transition.unix_seconds,
                    current: current.unix_seconds,
                });
            }
            if transition.authority_epoch < current.authority_epoch {
                return Err(AccountingError::AuthenticatedAuthorityEpochRollback {
                    supplied: transition.authority_epoch,
                    current: current.authority_epoch,
                });
            }
        }
        Ok(terminal_at)
    }

    /// Funds a provider bond from a one-use provider-treasury reserve slot.
    ///
    /// # Errors
    ///
    /// Returns an error if the slot or purpose was already used, the terms or
    /// lifecycle are invalid, or the matching typed reserve lacks value.
    pub fn fund_bond_from_reserve(
        &mut self,
        mut request: ReserveBondRequest,
    ) -> Result<PurposeId, AccountingError> {
        if let Some(existing) = self.reserve_bond_requests.get(&request.purpose_id) {
            return if existing == &request {
                Ok(request.purpose_id)
            } else {
                Err(AccountingError::ConflictingRetry)
            };
        }
        if self.purposes.contains_key(&request.purpose_id) {
            return Err(AccountingError::IdentifierAlreadyUsed);
        }
        if self.used_reserve_slots.contains(&request.reserve_slot) {
            return Err(AccountingError::ReserveSlotAlreadyUsed(
                request.reserve_slot,
            ));
        }
        request.terms.validate()?;
        require_positive(request.units)?;
        if request.accepted_at >= request.terms.expiry {
            return Err(AccountingError::ExpiredInput);
        }
        let terminal_at = terminal_at_after_acceptance(request.accepted_at, request.lifecycle)?;
        let (settlement_phase_start, settlement_phase_end) = settlement_window(request.lifecycle)?;
        if terminal_at > request.terms.terminal_horizon() {
            return Err(AccountingError::LifecycleExceedsHorizon {
                terminal_at,
                horizon: request.terms.terminal_horizon(),
            });
        }
        let projected_usage = self.check_retained_state_capacity(reserve_bond_retained_delta(
            &request,
            !self.positions.contains_key(&request.terms),
        )?)?;
        normalize_credit_terms_storage(&mut request.terms);

        let mut position = self.position(&request.terms);
        move_asset_to_purpose(
            &mut position.assets,
            RedemptionPurpose::ReservationBond,
            request.units,
        )?;
        move_liability_to_purpose(
            &mut position.liabilities,
            RedemptionPurpose::ReservationBond,
            request.units,
        )?;
        position.validate()?;

        let record = PurposeRecord {
            purpose_id: request.purpose_id,
            purpose: RedemptionPurpose::ReservationBond,
            terms: request.terms.clone(),
            units: request.units,
            accepted_at: request.accepted_at,
            settlement_phase_start,
            settlement_phase_end,
            required_terminal_at: terminal_at,
            source_horizon: request.terms.terminal_horizon(),
            beneficiary: request.beneficiary,
            state: PurposeState::Open,
        };
        self.positions.insert(request.terms.clone(), position);
        self.used_reserve_slots.insert(request.reserve_slot);
        let purpose_id = record.purpose_id;
        self.purposes.insert(purpose_id, record);
        self.reserve_bond_requests.insert(purpose_id, request);
        self.commit_retained_state_usage(projected_usage);
        Ok(purpose_id)
    }

    /// Applies an exact, terminal job split and emits one-use output permits.
    ///
    /// # Errors
    ///
    /// Returns an error if the purpose is unavailable, the split violates
    /// conservation or issuance policy, a permit collides, or accounting fails.
    pub fn settle_job_authorized<V: EconomicTransitionVerifier>(
        &mut self,
        request: JobSettlementRequest,
        authorization: &EconomicTransitionAuthorization,
        verifier: &V,
    ) -> Result<JobSettlementReceipt, AccountingError> {
        let transition_source = EconomicTransitionSource::JobSettlement(request.purpose_id);
        if let Some((existing, retained, receipt)) = self.job_settlements.get(&request.purpose_id) {
            return if existing == &request && retained.coordinates_match(authorization) {
                self.require_retained_transition(transition_source, retained)?;
                Ok(receipt.clone())
            } else {
                Err(AccountingError::ConflictingRetry)
            };
        }
        let purpose = self
            .purposes
            .get(&request.purpose_id)
            .ok_or(AccountingError::UnknownPurpose(request.purpose_id))?;
        if purpose.purpose != RedemptionPurpose::JobBudget {
            return Err(AccountingError::WrongPurpose);
        }
        if purpose.state != PurposeState::Open {
            return Err(AccountingError::PurposeNotOpen);
        }
        self.validate_settlement_time(purpose, authorization)?;
        require_beneficiary(purpose.beneficiary, request.refund_beneficiary)?;

        validate_job_split(purpose.units, &request)?;
        let permit_count = usize_to_u64(
            [request.earned, request.refund]
                .into_iter()
                .filter(|units| *units > 0)
                .count(),
        )?;
        let projected_usage = self.check_retained_state_capacity(job_settlement_retained_delta(
            &purpose.terms,
            permit_count,
        )?)?;
        let purpose = purpose.clone();
        let proposed_permits = prepare_job_output_permits(&purpose, &request)?;
        self.ensure_new_permits(&proposed_permits)?;

        let mut position = self.position(&purpose.terms);
        close_job_position(
            &mut position,
            purpose.units,
            add(request.earned, request.refund)?,
        )?;
        position.validate()?;
        let canonical = canonical_job_settlement(&purpose, &request, authorization);
        let retained =
            self.authenticate_transition(transition_source, authorization, &canonical, verifier)?;

        let receipt = JobSettlementReceipt {
            purpose_id: request.purpose_id,
            earned_permit: proposed_permits
                .iter()
                .find(|permit| permit.reason == OutputReason::EarnedWork)
                .cloned(),
            refund_permit: proposed_permits
                .iter()
                .find(|permit| permit.reason == OutputReason::TerminalRefund)
                .cloned(),
            burned: request.burn,
        };
        self.positions.insert(purpose.terms, position);
        self.purposes
            .get_mut(&request.purpose_id)
            .ok_or(AccountingError::CorruptState)?
            .state = PurposeState::Terminal;
        for permit in proposed_permits {
            self.insert_permit(permit);
        }
        self.commit_authenticated_transition(transition_source, retained.clone());
        self.job_settlements
            .insert(request.purpose_id, (request, retained, receipt.clone()));
        self.commit_retained_state_usage(projected_usage);
        Ok(receipt)
    }

    /// Atomically binds funding, provider bonds, and capacity locks.
    ///
    /// # Errors
    ///
    /// Returns an error if any input is missing, already assigned, of the wrong
    /// class, insufficient for coverage, duplicated, or too near its horizon.
    pub fn create_reservation_authorized<V: EconomicTransitionVerifier>(
        &mut self,
        mut request: ReservationRequest,
        authorization: &EconomicTransitionAuthorization,
        verifier: &V,
    ) -> Result<ReservationId, AccountingError> {
        let transition_source =
            EconomicTransitionSource::ReservationCreation(request.reservation_id);
        if let Some(existing) = self.reservations.get(&request.reservation_id) {
            return if existing.request == request
                && existing.authorization.coordinates_match(authorization)
            {
                self.require_retained_transition(transition_source, &existing.authorization)?;
                Ok(request.reservation_id)
            } else {
                Err(AccountingError::ConflictingRetry)
            };
        }
        require_collection_limit(
            "reservation bonds",
            request.bond_ids.len(),
            MAX_RESERVATION_BONDS,
        )?;
        require_collection_limit(
            "reservation capacity locks",
            request.capacity_lock_ids.len(),
            MAX_RESERVATION_CAPACITY_LOCKS,
        )?;
        let terminal_at = request.lifecycle.terminal_at()?;
        let funding_terms = &self
            .purposes
            .get(&request.funding_id)
            .ok_or(AccountingError::UnknownPurpose(request.funding_id))?
            .terms;
        let projected_usage = self.check_retained_state_capacity(
            reservation_creation_retained_delta(&request, funding_terms)?,
        )?;
        normalize_vector_storage(&mut request.bond_ids);
        normalize_vector_storage(&mut request.capacity_lock_ids);
        let (funding, bond_records) =
            self.prepare_reservation_sources(&request, terminal_at, authorization)?;

        self.ensure_capacity_locks_available(&request.capacity_lock_ids)?;
        let canonical =
            canonical_reservation_creation(&funding, &bond_records, &request, authorization);
        let retained =
            self.authenticate_transition(transition_source, authorization, &canonical, verifier)?;

        self.purposes
            .get_mut(&request.funding_id)
            .ok_or(AccountingError::CorruptState)?
            .state = PurposeState::ContractLocked(request.reservation_id);
        for bond_id in &request.bond_ids {
            self.purposes
                .get_mut(bond_id)
                .ok_or(AccountingError::CorruptState)?
                .state = PurposeState::ContractLocked(request.reservation_id);
        }
        for lock_id in &request.capacity_lock_ids {
            self.used_capacity_locks
                .insert(*lock_id, request.reservation_id);
        }
        let reservation_id = request.reservation_id;
        self.reservations.insert(
            reservation_id,
            ReservationRecord {
                request,
                authorization: retained.clone(),
                required_terminal_at: terminal_at,
                funding_source_horizon: funding.source_horizon,
                funding_terms: funding.terms,
                funding_units: funding.units,
                funding_beneficiary: funding.beneficiary,
                terminal: false,
            },
        );
        self.commit_authenticated_transition(transition_source, retained);
        self.commit_retained_state_usage(projected_usage);
        Ok(reservation_id)
    }

    fn prepare_reservation_sources(
        &self,
        request: &ReservationRequest,
        terminal_at: Timestamp,
        authorization: &EconomicTransitionAuthorization,
    ) -> Result<(PurposeRecord, Vec<PurposeRecord>), AccountingError> {
        let funding = self
            .purposes
            .get(&request.funding_id)
            .cloned()
            .ok_or(AccountingError::UnknownPurpose(request.funding_id))?;
        if funding.purpose != RedemptionPurpose::ReservationFunding {
            return Err(AccountingError::WrongPurpose);
        }
        if funding.state != PurposeState::Open {
            return Err(AccountingError::PurposeNotOpen);
        }
        validate_source_lifecycle(&funding, terminal_at)?;
        if request.bond_ids.is_empty() || request.capacity_lock_ids.is_empty() {
            return Err(AccountingError::ReservationMissingLocks);
        }

        let mut seen_bonds = HashSet::with_capacity(request.bond_ids.len());
        let mut bond_records = Vec::with_capacity(request.bond_ids.len());
        let mut bond_total = 0;
        for bond_id in &request.bond_ids {
            if !seen_bonds.insert(*bond_id) {
                return Err(AccountingError::DuplicateBond(*bond_id));
            }
            let bond = self
                .purposes
                .get(bond_id)
                .ok_or(AccountingError::UnknownPurpose(*bond_id))?;
            if bond.purpose != RedemptionPurpose::ReservationBond {
                return Err(AccountingError::WrongPurpose);
            }
            if bond.state != PurposeState::Open {
                return Err(AccountingError::BondAlreadyAssigned(*bond_id));
            }
            if bond.terms.resource_class != funding.terms.resource_class {
                return Err(AccountingError::BondClassMismatch);
            }
            validate_source_lifecycle(bond, terminal_at)?;
            bond_total = add(bond_total, bond.units)?;
            bond_records.push(bond.clone());
        }
        if bond_total < request.minimum_bond_units {
            return Err(AccountingError::InsufficientBondCoverage {
                required: request.minimum_bond_units,
                provided: bond_total,
            });
        }
        self.validate_reservation_creation_time(request, &funding, authorization)?;
        for bond in &bond_records {
            self.validate_source_time(bond, authorization)?;
        }
        Ok((funding, bond_records))
    }

    fn validate_economic_transition_authorization(
        &self,
        authorization: &EconomicTransitionAuthorization,
    ) -> Result<(), AccountingError> {
        if authorization.authorization_id == [0; 32]
            || authorization.unix_seconds == 0
            || authorization.authority_epoch == 0
            || authorization.evidence.is_empty()
            || authorization.evidence.len() > MAX_ECONOMIC_AUTHORIZATION_EVIDENCE_BYTES
        {
            return Err(AccountingError::InvalidEconomicTransitionAuthorization);
        }
        if let Some(current) = self.authenticated_time_watermark {
            if authorization.unix_seconds < current.unix_seconds {
                return Err(AccountingError::AuthenticatedTimeRollback {
                    supplied: authorization.unix_seconds,
                    current: current.unix_seconds,
                });
            }
            if authorization.authority_epoch < current.authority_epoch {
                return Err(AccountingError::AuthenticatedAuthorityEpochRollback {
                    supplied: authorization.authority_epoch,
                    current: current.authority_epoch,
                });
            }
        }
        Ok(())
    }

    fn validate_source_time(
        &self,
        source: &PurposeRecord,
        authorization: &EconomicTransitionAuthorization,
    ) -> Result<(), AccountingError> {
        self.validate_economic_transition_authorization(authorization)?;
        if authorization.unix_seconds < source.accepted_at {
            return Err(AccountingError::TransitionPredatesAcceptance {
                transition_at: authorization.unix_seconds,
                accepted_at: source.accepted_at,
            });
        }
        if authorization.unix_seconds >= source.source_horizon {
            return Err(AccountingError::TransitionOutsideSourceHorizon {
                transition_at: authorization.unix_seconds,
                horizon: source.source_horizon,
            });
        }
        Ok(())
    }

    fn validate_settlement_time(
        &self,
        source: &PurposeRecord,
        authorization: &EconomicTransitionAuthorization,
    ) -> Result<(), AccountingError> {
        self.validate_source_time(source, authorization)?;
        if authorization.unix_seconds < source.settlement_phase_start {
            return Err(AccountingError::TransitionBeforeSettlementPhase {
                transition_at: authorization.unix_seconds,
                settlement_starts_at: source.settlement_phase_start,
            });
        }
        if authorization.unix_seconds >= source.settlement_phase_end {
            return Err(AccountingError::TransitionOutsideSettlementPhase {
                transition_at: authorization.unix_seconds,
                settlement_ends_at: source.settlement_phase_end,
            });
        }
        Ok(())
    }

    fn validate_reservation_creation_time(
        &self,
        request: &ReservationRequest,
        funding: &PurposeRecord,
        authorization: &EconomicTransitionAuthorization,
    ) -> Result<(), AccountingError> {
        self.validate_source_time(funding, authorization)?;
        if authorization.unix_seconds >= request.lifecycle.work_or_window_end {
            return Err(AccountingError::TransitionOutsideWorkWindow {
                transition_at: authorization.unix_seconds,
                work_or_window_end: request.lifecycle.work_or_window_end,
            });
        }
        Ok(())
    }

    fn validate_reservation_settlement_time(
        &self,
        reservation: &ReservationRecord,
        authorization: &EconomicTransitionAuthorization,
    ) -> Result<(), AccountingError> {
        self.validate_economic_transition_authorization(authorization)?;
        let (settlement_starts_at, settlement_ends_at) =
            settlement_window(reservation.request.lifecycle)?;
        if authorization.unix_seconds < settlement_starts_at {
            return Err(AccountingError::TransitionBeforeSettlementPhase {
                transition_at: authorization.unix_seconds,
                settlement_starts_at,
            });
        }
        if authorization.unix_seconds >= settlement_ends_at {
            return Err(AccountingError::TransitionOutsideSettlementPhase {
                transition_at: authorization.unix_seconds,
                settlement_ends_at,
            });
        }
        if authorization.unix_seconds >= reservation.funding_source_horizon {
            return Err(AccountingError::TransitionOutsideSourceHorizon {
                transition_at: authorization.unix_seconds,
                horizon: reservation.funding_source_horizon,
            });
        }
        Ok(())
    }

    fn authenticate_transition<V: EconomicTransitionVerifier>(
        &self,
        source: EconomicTransitionSource,
        authorization: &EconomicTransitionAuthorization,
        canonical_transition: &[u8],
        verifier: &V,
    ) -> Result<RetainedTransitionAuthorization, AccountingError> {
        self.validate_economic_transition_authorization(authorization)?;
        if self
            .economic_transition_claims
            .contains_key(&authorization.authorization_id)
        {
            return Err(AccountingError::EconomicTransitionAuthorizationAlreadyUsed(
                authorization.authorization_id,
            ));
        }
        let Some(exact_transition_commitment) =
            verifier.verify_economic_transition(canonical_transition, &authorization.evidence)
        else {
            return Err(AccountingError::InvalidEconomicTransitionAuthorization);
        };
        if exact_transition_commitment == [0; 32] {
            return Err(AccountingError::InvalidEconomicTransitionAuthorization);
        }
        let retained = RetainedTransitionAuthorization {
            authorization_id: authorization.authorization_id,
            unix_seconds: authorization.unix_seconds,
            authority_epoch: authorization.authority_epoch,
            exact_transition_commitment,
        };
        let claim = EconomicTransitionClaim {
            source,
            authorization: retained.clone(),
        };
        if self
            .economic_transition_claims
            .get(&authorization.authorization_id)
            .is_some_and(|existing| existing != &claim)
        {
            return Err(AccountingError::EconomicTransitionAuthorizationAlreadyUsed(
                authorization.authorization_id,
            ));
        }
        Ok(retained)
    }

    fn require_retained_transition(
        &self,
        source: EconomicTransitionSource,
        retained: &RetainedTransitionAuthorization,
    ) -> Result<(), AccountingError> {
        let expected = EconomicTransitionClaim {
            source,
            authorization: retained.clone(),
        };
        if self
            .economic_transition_claims
            .get(&retained.authorization_id)
            != Some(&expected)
        {
            return Err(AccountingError::CorruptState);
        }
        Ok(())
    }

    fn commit_authenticated_transition(
        &mut self,
        source: EconomicTransitionSource,
        retained: RetainedTransitionAuthorization,
    ) {
        self.authenticated_time_watermark = Some(AuthenticatedTimeWatermark {
            unix_seconds: retained.unix_seconds,
            authority_epoch: retained.authority_epoch,
        });
        self.economic_transition_claims.insert(
            retained.authorization_id,
            EconomicTransitionClaim {
                source,
                authorization: retained,
            },
        );
    }

    fn ensure_capacity_locks_available(
        &self,
        lock_ids: &[CapacityLockId],
    ) -> Result<(), AccountingError> {
        let mut seen = HashSet::with_capacity(lock_ids.len());
        for lock_id in lock_ids {
            if !seen.insert(*lock_id) {
                return Err(AccountingError::DuplicateCapacityLock(*lock_id));
            }
            if let Some(reservation_id) = self.used_capacity_locks.get(lock_id) {
                return Err(AccountingError::CapacityLockAlreadyUsed {
                    lock_id: *lock_id,
                    reservation_id: *reservation_id,
                });
            }
        }
        Ok(())
    }

    /// Applies one terminal reservation outcome and emits one-use permits.
    ///
    /// # Errors
    ///
    /// Returns an error if the reservation or a bond is invalid, a funding or
    /// bond split does not conserve value, a permit collides, or accounting
    /// cannot be updated atomically.
    pub fn settle_reservation_authorized<V: EconomicTransitionVerifier>(
        &mut self,
        mut request: ReservationSettlementRequest,
        authorization: &EconomicTransitionAuthorization,
        verifier: &V,
    ) -> Result<ReservationSettlementReceipt, AccountingError> {
        let transition_source =
            EconomicTransitionSource::ReservationSettlement(request.reservation_id);
        if let Some((existing, retained, receipt)) =
            self.reservation_settlements.get(&request.reservation_id)
        {
            return if existing == &request && retained.coordinates_match(authorization) {
                self.require_retained_transition(transition_source, retained)?;
                Ok(receipt.clone())
            } else {
                Err(AccountingError::ConflictingRetry)
            };
        }
        require_collection_limit(
            "reservation bond resolutions",
            request.bonds.len(),
            MAX_RESERVATION_BONDS,
        )?;
        let projected_usage = self
            .check_retained_state_capacity(self.reservation_settlement_retained_delta(&request)?)?;
        normalize_vector_storage(&mut request.bonds);
        let reservation = self
            .reservations
            .get(&request.reservation_id)
            .cloned()
            .ok_or(AccountingError::UnknownReservation(request.reservation_id))?;
        if reservation.terminal {
            return Err(AccountingError::ReservationAlreadyTerminal);
        }
        self.validate_reservation_settlement_time(&reservation, authorization)?;
        let (proposed_permits, bond_burned) =
            self.prepare_reservation_outputs(&request, &reservation)?;
        let staged_positions = self.stage_reservation_positions(&request, &reservation)?;
        let canonical = canonical_reservation_settlement(
            &reservation,
            &request,
            authorization,
            &self.purposes,
        )?;
        let retained =
            self.authenticate_transition(transition_source, authorization, &canonical, verifier)?;

        let receipt = ReservationSettlementReceipt {
            reservation_id: request.reservation_id,
            outcome: request.outcome,
            output_permits: proposed_permits.clone(),
            funding_burned: request.funding.burn,
            bond_burned,
        };
        self.positions = staged_positions;
        self.purposes
            .get_mut(&reservation.request.funding_id)
            .ok_or(AccountingError::CorruptState)?
            .state = PurposeState::Terminal;
        for bond_id in &reservation.request.bond_ids {
            self.purposes
                .get_mut(bond_id)
                .ok_or(AccountingError::CorruptState)?
                .state = PurposeState::Terminal;
        }
        self.reservations
            .get_mut(&request.reservation_id)
            .ok_or(AccountingError::CorruptState)?
            .terminal = true;
        for permit in proposed_permits {
            self.insert_permit(permit);
        }
        self.commit_authenticated_transition(transition_source, retained.clone());
        self.reservation_settlements
            .insert(request.reservation_id, (request, retained, receipt.clone()));
        self.commit_retained_state_usage(projected_usage);
        Ok(receipt)
    }

    fn prepare_reservation_outputs(
        &self,
        request: &ReservationSettlementRequest,
        reservation: &ReservationRecord,
    ) -> Result<(Vec<OutputPermit>, Units), AccountingError> {
        validate_funding_resolution(reservation.funding_units, &request.funding)?;
        require_beneficiary(
            reservation.funding_beneficiary,
            request.funding.consumer_beneficiary,
        )?;
        let expected_bonds: HashSet<_> = reservation.request.bond_ids.iter().copied().collect();
        let mut received_bonds = HashSet::with_capacity(request.bonds.len());
        let mut permits = Vec::new();
        add_funding_permits(
            &mut permits,
            request,
            &reservation.funding_terms,
            reservation.funding_source_horizon,
        )?;

        let mut bond_burned = 0;
        for resolution in &request.bonds {
            if !received_bonds.insert(resolution.bond_id) {
                return Err(AccountingError::DuplicateBond(resolution.bond_id));
            }
            if !expected_bonds.contains(&resolution.bond_id) {
                return Err(AccountingError::BondNotInReservation(resolution.bond_id));
            }
            let bond = self
                .purposes
                .get(&resolution.bond_id)
                .ok_or(AccountingError::UnknownPurpose(resolution.bond_id))?;
            if bond.state != PurposeState::ContractLocked(request.reservation_id) {
                return Err(AccountingError::BondNotInReservation(resolution.bond_id));
            }
            require_beneficiary(bond.beneficiary, resolution.provider_beneficiary)?;
            validate_bond_resolution(bond.units, resolution)?;
            bond_burned = add(bond_burned, resolution.burn)?;
            add_bond_permits(&mut permits, request, resolution, bond)?;
        }
        if received_bonds != expected_bonds {
            return Err(AccountingError::MissingBondResolution);
        }
        self.ensure_new_permits(&permits)?;
        Ok((permits, bond_burned))
    }

    fn stage_reservation_positions(
        &self,
        request: &ReservationSettlementRequest,
        reservation: &ReservationRecord,
    ) -> Result<HashMap<CreditTerms, Position>, AccountingError> {
        let mut positions = self.positions.clone();
        let funding_position = positions
            .get_mut(&reservation.funding_terms)
            .ok_or(AccountingError::CorruptState)?;
        close_reservation_position(
            funding_position,
            reservation.funding_units,
            add(
                request.funding.provider_settlement,
                request.funding.consumer_refund,
            )?,
        )?;

        for resolution in &request.bonds {
            let bond = self
                .purposes
                .get(&resolution.bond_id)
                .ok_or(AccountingError::CorruptState)?;
            let position = positions
                .get_mut(&bond.terms)
                .ok_or(AccountingError::CorruptState)?;
            close_bond_position(
                position,
                bond.units,
                add(resolution.provider_return, resolution.compensation)?,
            )?;
        }
        for position in positions.values() {
            position.validate()?;
        }
        Ok(positions)
    }

    fn ensure_permit_available(
        &self,
        permit_id: PermitId,
        source: OutputSource,
    ) -> Result<(), AccountingError> {
        if self.output_permits.contains_key(&permit_id) {
            return Err(AccountingError::PermitIdAlreadyUsed(permit_id));
        }
        if self.output_sources.contains_key(&source) {
            return Err(AccountingError::OutputSourceAlreadyUsed(source));
        }
        Ok(())
    }

    fn ensure_new_permits(&self, permits: &[OutputPermit]) -> Result<(), AccountingError> {
        let mut ids = HashSet::with_capacity(permits.len());
        let mut sources = HashSet::with_capacity(permits.len());
        for permit in permits {
            require_positive(permit.units)?;
            if !ids.insert(permit.permit_id) || !sources.insert(permit.source) {
                return Err(AccountingError::DuplicatePermitInTransition);
            }
            self.ensure_permit_available(permit.permit_id, permit.source)?;
            if permit.terminal_horizon > permit.terms.terminal_horizon() {
                return Err(AccountingError::OutputExtendsHorizon);
            }
        }
        Ok(())
    }

    fn insert_permit(&mut self, permit: OutputPermit) {
        self.output_sources.insert(permit.source, permit.permit_id);
        self.output_permits.insert(permit.permit_id, permit);
    }
}

#[derive(Default)]
struct CanonicalEconomics(Vec<u8>);

impl CanonicalEconomics {
    fn u8(&mut self, value: u8) {
        self.0.push(value);
    }

    fn u16(&mut self, value: u16) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn u64(&mut self, value: u64) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn u128(&mut self, value: u128) {
        self.0.extend_from_slice(&value.to_be_bytes());
    }

    fn fixed(&mut self, value: &[u8; 32]) {
        self.0.extend_from_slice(value);
    }

    fn bytes(&mut self, value: &[u8]) {
        let length = u32::try_from(value.len()).expect("bounded canonical economics component");
        self.0.extend_from_slice(&length.to_be_bytes());
        self.0.extend_from_slice(value);
    }

    fn string(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    fn finish(self) -> Vec<u8> {
        self.0
    }
}

fn encode_terms(encoder: &mut CanonicalEconomics, terms: &CreditTerms) {
    encoder.u16(terms.canonical_version);
    encoder.string(&terms.federation_id);
    encoder.string(&terms.mint_key_id);
    encoder.u64(terms.token_epoch);
    encoder.string(&terms.resource_class);
    encoder.u64(terms.vintage);
    encoder.u64(terms.expiry);
    encoder.u64(terms.backing_policy_generation);
    encoder.u64(terms.backing_horizon);
    encoder.fixed(terms.shared_issuance_context.as_bytes());
}

fn encode_lifecycle(encoder: &mut CanonicalEconomics, lifecycle: Lifecycle) {
    encoder.u64(lifecycle.work_or_window_end);
    encoder.u64(lifecycle.evidence);
    encoder.u64(lifecycle.appeal);
    encoder.u64(lifecycle.settlement);
    encoder.u64(lifecycle.output_mint_delivery);
    encoder.u64(lifecycle.safety);
}

fn encode_transition_authorization(
    encoder: &mut CanonicalEconomics,
    authorization: &EconomicTransitionAuthorization,
) {
    encoder.fixed(&authorization.authorization_id);
    encoder.u64(authorization.unix_seconds);
    encoder.u64(authorization.authority_epoch);
}

fn encode_retained_transition_authorization(
    encoder: &mut CanonicalEconomics,
    authorization: &RetainedTransitionAuthorization,
) {
    encoder.fixed(&authorization.authorization_id);
    encoder.u64(authorization.unix_seconds);
    encoder.u64(authorization.authority_epoch);
    encoder.fixed(&authorization.exact_transition_commitment);
}

fn encode_optional_permit(encoder: &mut CanonicalEconomics, permit: Option<PermitId>) {
    if let Some(permit) = permit {
        encoder.u8(1);
        encoder.u128(permit.0);
    } else {
        encoder.u8(0);
    }
}

fn encode_purpose_record(encoder: &mut CanonicalEconomics, purpose: &PurposeRecord) {
    encoder.u128(purpose.purpose_id.0);
    encoder.u8(match purpose.purpose {
        RedemptionPurpose::JobBudget => 1,
        RedemptionPurpose::ExchangeInput => 2,
        RedemptionPurpose::ReservationFunding => 3,
        RedemptionPurpose::ReservationBond => 4,
    });
    encode_terms(encoder, &purpose.terms);
    encoder.u64(purpose.units);
    encoder.u64(purpose.accepted_at);
    encoder.u64(purpose.settlement_phase_start);
    encoder.u64(purpose.settlement_phase_end);
    encoder.u64(purpose.required_terminal_at);
    encoder.u64(purpose.source_horizon);
    encoder.u128(purpose.beneficiary.0);
    match purpose.state {
        PurposeState::Open => encoder.u8(1),
        PurposeState::ContractLocked(reservation_id) => {
            encoder.u8(2);
            encoder.u128(reservation_id.0);
        }
        PurposeState::Terminal => encoder.u8(3),
    }
}

fn encode_reservation_request(encoder: &mut CanonicalEconomics, request: &ReservationRequest) {
    encoder.u128(request.reservation_id.0);
    encoder.u128(request.funding_id.0);
    encoder.u64(u64::try_from(request.bond_ids.len()).expect("bounded reservation bonds"));
    for bond_id in &request.bond_ids {
        encoder.u128(bond_id.0);
    }
    encoder.u64(u64::try_from(request.capacity_lock_ids.len()).expect("bounded reservation locks"));
    for lock_id in &request.capacity_lock_ids {
        encoder.u128(lock_id.0);
    }
    encode_lifecycle(encoder, request.lifecycle);
    encoder.u64(request.minimum_bond_units);
}

fn canonical_genesis_backing_claim(
    request: &GenesisRequest,
    authorization: &GenesisBackingAuthorization,
) -> Vec<u8> {
    let mut encoder = CanonicalEconomics::default();
    encoder.string("wobbegong/federation-economics/genesis-backing/v1");
    encoder.fixed(&authorization.backing_source_id);
    encoder.u128(request.genesis_id.0);
    encoder.u128(request.permit_id.0);
    encode_terms(&mut encoder, &request.terms);
    encoder.u64(request.units);
    encoder.u64(request.backing_units);
    encoder.u128(request.beneficiary.0);
    encoder.finish()
}

fn canonical_job_settlement(
    purpose: &PurposeRecord,
    request: &JobSettlementRequest,
    authorization: &EconomicTransitionAuthorization,
) -> Vec<u8> {
    let mut encoder = CanonicalEconomics::default();
    encoder.string("wobbegong/federation-economics/job-settlement/v1");
    encode_transition_authorization(&mut encoder, authorization);
    encode_purpose_record(&mut encoder, purpose);
    encoder.u128(request.purpose_id.0);
    encoder.u64(request.useful_service);
    encoder.u64(request.overhead);
    encoder.u64(request.earned);
    encoder.u64(request.refund);
    encoder.u64(request.burn);
    encoder.u64(request.issuance_ratio.numerator);
    encoder.u64(request.issuance_ratio.denominator);
    encode_optional_permit(&mut encoder, request.earned_permit_id);
    encode_optional_permit(&mut encoder, request.refund_permit_id);
    encoder.u128(request.earned_beneficiary.0);
    encoder.u128(request.refund_beneficiary.0);
    encoder.finish()
}

fn canonical_reservation_creation(
    funding: &PurposeRecord,
    bonds: &[PurposeRecord],
    request: &ReservationRequest,
    authorization: &EconomicTransitionAuthorization,
) -> Vec<u8> {
    let mut encoder = CanonicalEconomics::default();
    encoder.string("wobbegong/federation-economics/reservation-creation/v1");
    encode_transition_authorization(&mut encoder, authorization);
    encode_purpose_record(&mut encoder, funding);
    encoder.u64(u64::try_from(bonds.len()).expect("bounded reservation bonds"));
    for bond in bonds {
        encode_purpose_record(&mut encoder, bond);
    }
    encode_reservation_request(&mut encoder, request);
    encoder.finish()
}

fn encode_funding_resolution(encoder: &mut CanonicalEconomics, funding: &FundingResolution) {
    encoder.u64(funding.provider_settlement);
    encoder.u64(funding.consumer_refund);
    encoder.u64(funding.burn);
    encode_optional_permit(encoder, funding.settlement_permit_id);
    encode_optional_permit(encoder, funding.refund_permit_id);
    encoder.u128(funding.provider_beneficiary.0);
    encoder.u128(funding.consumer_beneficiary.0);
}

fn encode_bond_resolution(encoder: &mut CanonicalEconomics, bond: &BondResolution) {
    encoder.u128(bond.bond_id.0);
    encoder.u64(bond.provider_return);
    encoder.u64(bond.compensation);
    encoder.u64(bond.burn);
    encode_optional_permit(encoder, bond.return_permit_id);
    encode_optional_permit(encoder, bond.compensation_permit_id);
    encoder.u128(bond.provider_beneficiary.0);
    encoder.u128(bond.compensation_beneficiary.0);
}

fn canonical_reservation_settlement(
    reservation: &ReservationRecord,
    request: &ReservationSettlementRequest,
    authorization: &EconomicTransitionAuthorization,
    purposes: &HashMap<PurposeId, PurposeRecord>,
) -> Result<Vec<u8>, AccountingError> {
    let mut encoder = CanonicalEconomics::default();
    encoder.string("wobbegong/federation-economics/reservation-settlement/v1");
    encode_transition_authorization(&mut encoder, authorization);
    encode_reservation_request(&mut encoder, &reservation.request);
    encode_retained_transition_authorization(&mut encoder, &reservation.authorization);
    encoder.u64(reservation.required_terminal_at);
    encoder.u64(reservation.funding_source_horizon);
    encode_terms(&mut encoder, &reservation.funding_terms);
    encoder.u64(reservation.funding_units);
    encoder.u128(reservation.funding_beneficiary.0);
    encoder
        .u64(u64::try_from(reservation.request.bond_ids.len()).expect("bounded reservation bonds"));
    for bond_id in &reservation.request.bond_ids {
        let bond = purposes.get(bond_id).ok_or(AccountingError::CorruptState)?;
        encode_purpose_record(&mut encoder, bond);
    }
    encoder.u128(request.reservation_id.0);
    encoder.u8(match request.outcome {
        ReservationOutcome::Fulfilled => 1,
        ReservationOutcome::Cancelled => 2,
        ReservationOutcome::Defaulted => 3,
        ReservationOutcome::Expired => 4,
    });
    encode_funding_resolution(&mut encoder, &request.funding);
    encoder.u64(u64::try_from(request.bonds.len()).expect("bounded reservation bonds"));
    for bond in &request.bonds {
        encode_bond_resolution(&mut encoder, bond);
    }
    Ok(encoder.finish())
}

fn validate_job_split(total: Units, request: &JobSettlementRequest) -> Result<(), AccountingError> {
    let charged = add(request.useful_service, request.overhead)?;
    if charged > total {
        return Err(AccountingError::ChargedExceedsInput);
    }
    let terminal = checked_sum([request.earned, request.refund, request.burn])?;
    if terminal != total {
        return Err(AccountingError::NonConservingSplit {
            expected: total,
            actual: terminal,
        });
    }
    let unused = sub(total, charged)?;
    if request.refund > unused {
        return Err(AccountingError::RefundExceedsUnused);
    }
    let max_earned = request.issuance_ratio.maximum_issuance(charged)?;
    if request.earned > max_earned {
        return Err(AccountingError::IssuanceExceedsRatio {
            maximum: max_earned,
            requested: request.earned,
        });
    }
    let retained = sub(charged, max_earned)?;
    let available_after_retention = sub(total, retained)?;
    if add(request.earned, request.refund)? > available_after_retention {
        return Err(AccountingError::IssuanceAndRefundExceedInput);
    }
    Ok(())
}

fn prepare_job_output_permits(
    purpose: &PurposeRecord,
    request: &JobSettlementRequest,
) -> Result<Vec<OutputPermit>, AccountingError> {
    let mut permits = Vec::new();
    if request.earned > 0 {
        permits.push(OutputPermit {
            permit_id: request
                .earned_permit_id
                .ok_or(AccountingError::MissingPermitId)?,
            source: OutputSource::JobEarned(request.purpose_id),
            reason: OutputReason::EarnedWork,
            terms: purpose.terms.clone(),
            units: request.earned,
            terminal_horizon: purpose.source_horizon,
            beneficiary: request.earned_beneficiary,
        });
    } else if request.earned_permit_id.is_some() {
        return Err(AccountingError::UnexpectedPermitId);
    }
    if request.refund > 0 {
        permits.push(OutputPermit {
            permit_id: request
                .refund_permit_id
                .ok_or(AccountingError::MissingPermitId)?,
            source: OutputSource::JobRefund(request.purpose_id),
            reason: OutputReason::TerminalRefund,
            terms: purpose.terms.clone(),
            units: request.refund,
            terminal_horizon: purpose.source_horizon,
            beneficiary: request.refund_beneficiary,
        });
    } else if request.refund_permit_id.is_some() {
        return Err(AccountingError::UnexpectedPermitId);
    }
    Ok(permits)
}

fn validate_funding_resolution(
    total: Units,
    resolution: &FundingResolution,
) -> Result<(), AccountingError> {
    let actual = checked_sum([
        resolution.provider_settlement,
        resolution.consumer_refund,
        resolution.burn,
    ])?;
    if actual != total {
        return Err(AccountingError::NonConservingSplit {
            expected: total,
            actual,
        });
    }
    require_permit_pair(
        resolution.provider_settlement,
        resolution.settlement_permit_id,
    )?;
    require_permit_pair(resolution.consumer_refund, resolution.refund_permit_id)?;
    Ok(())
}

fn validate_bond_resolution(
    total: Units,
    resolution: &BondResolution,
) -> Result<(), AccountingError> {
    let actual = checked_sum([
        resolution.provider_return,
        resolution.compensation,
        resolution.burn,
    ])?;
    if actual != total {
        return Err(AccountingError::NonConservingSplit {
            expected: total,
            actual,
        });
    }
    require_permit_pair(resolution.provider_return, resolution.return_permit_id)?;
    require_permit_pair(resolution.compensation, resolution.compensation_permit_id)?;
    Ok(())
}

fn require_permit_pair(units: Units, permit_id: Option<PermitId>) -> Result<(), AccountingError> {
    match (units, permit_id) {
        (0, None) | (1.., Some(_)) => Ok(()),
        (0, Some(_)) => Err(AccountingError::UnexpectedPermitId),
        (1.., None) => Err(AccountingError::MissingPermitId),
    }
}

fn add_funding_permits(
    permits: &mut Vec<OutputPermit>,
    request: &ReservationSettlementRequest,
    terms: &CreditTerms,
    terminal_horizon: Timestamp,
) -> Result<(), AccountingError> {
    if request.funding.provider_settlement > 0 {
        permits.push(OutputPermit {
            permit_id: request
                .funding
                .settlement_permit_id
                .ok_or(AccountingError::MissingPermitId)?,
            source: OutputSource::ReservationSettlement(request.reservation_id),
            reason: OutputReason::ReservationSettlement,
            terms: terms.clone(),
            units: request.funding.provider_settlement,
            terminal_horizon,
            beneficiary: request.funding.provider_beneficiary,
        });
    }
    if request.funding.consumer_refund > 0 {
        permits.push(OutputPermit {
            permit_id: request
                .funding
                .refund_permit_id
                .ok_or(AccountingError::MissingPermitId)?,
            source: OutputSource::ReservationRefund(request.reservation_id),
            reason: OutputReason::ReservationRefund,
            terms: terms.clone(),
            units: request.funding.consumer_refund,
            terminal_horizon,
            beneficiary: request.funding.consumer_beneficiary,
        });
    }
    Ok(())
}

fn add_bond_permits(
    permits: &mut Vec<OutputPermit>,
    request: &ReservationSettlementRequest,
    resolution: &BondResolution,
    bond: &PurposeRecord,
) -> Result<(), AccountingError> {
    if resolution.provider_return > 0 {
        permits.push(OutputPermit {
            permit_id: resolution
                .return_permit_id
                .ok_or(AccountingError::MissingPermitId)?,
            source: OutputSource::ReservationBondReturn(request.reservation_id, resolution.bond_id),
            reason: OutputReason::ReservationBondReturn,
            terms: bond.terms.clone(),
            units: resolution.provider_return,
            terminal_horizon: bond.source_horizon,
            beneficiary: resolution.provider_beneficiary,
        });
    }
    if resolution.compensation > 0 {
        permits.push(OutputPermit {
            permit_id: resolution
                .compensation_permit_id
                .ok_or(AccountingError::MissingPermitId)?,
            source: OutputSource::ReservationCompensation(
                request.reservation_id,
                resolution.bond_id,
            ),
            reason: OutputReason::ReservationCompensation,
            terms: bond.terms.clone(),
            units: resolution.compensation,
            terminal_horizon: bond.source_horizon,
            beneficiary: resolution.compensation_beneficiary,
        });
    }
    Ok(())
}

fn move_asset_to_purpose(
    assets: &mut AssetPartitions,
    purpose: RedemptionPurpose,
    units: Units,
) -> Result<(), AccountingError> {
    assets.available = sub(assets.available, units)?;
    let target = match purpose {
        RedemptionPurpose::JobBudget => &mut assets.job_input_locked,
        RedemptionPurpose::ExchangeInput => &mut assets.exchange_input_locked,
        RedemptionPurpose::ReservationFunding => &mut assets.reservation_input_locked,
        RedemptionPurpose::ReservationBond => &mut assets.bond_input_locked,
    };
    *target = add(*target, units)?;
    Ok(())
}

fn move_liability_to_purpose(
    liabilities: &mut LiabilityPartitions,
    purpose: RedemptionPurpose,
    units: Units,
) -> Result<(), AccountingError> {
    liabilities.bearer_or_mint_pending = sub(liabilities.bearer_or_mint_pending, units)?;
    let target = match purpose {
        RedemptionPurpose::JobBudget => &mut liabilities.job_unsettled,
        RedemptionPurpose::ExchangeInput => &mut liabilities.exchange_unsettled,
        RedemptionPurpose::ReservationFunding => &mut liabilities.reservation_unsettled,
        RedemptionPurpose::ReservationBond => &mut liabilities.bond_unsettled,
    };
    *target = add(*target, units)?;
    Ok(())
}

fn close_job_position(
    position: &mut Position,
    input: Units,
    outputs: Units,
) -> Result<(), AccountingError> {
    position.assets.job_input_locked = sub(position.assets.job_input_locked, input)?;
    position.assets.available = add(position.assets.available, outputs)?;
    position.liabilities.job_unsettled = sub(position.liabilities.job_unsettled, input)?;
    position.liabilities.bearer_or_mint_pending =
        add(position.liabilities.bearer_or_mint_pending, outputs)?;
    Ok(())
}

fn close_reservation_position(
    position: &mut Position,
    input: Units,
    outputs: Units,
) -> Result<(), AccountingError> {
    position.assets.reservation_input_locked =
        sub(position.assets.reservation_input_locked, input)?;
    position.assets.available = add(position.assets.available, outputs)?;
    position.liabilities.reservation_unsettled =
        sub(position.liabilities.reservation_unsettled, input)?;
    position.liabilities.bearer_or_mint_pending =
        add(position.liabilities.bearer_or_mint_pending, outputs)?;
    Ok(())
}

fn close_bond_position(
    position: &mut Position,
    input: Units,
    outputs: Units,
) -> Result<(), AccountingError> {
    position.assets.bond_input_locked = sub(position.assets.bond_input_locked, input)?;
    position.assets.available = add(position.assets.available, outputs)?;
    position.liabilities.bond_unsettled = sub(position.liabilities.bond_unsettled, input)?;
    position.liabilities.bearer_or_mint_pending =
        add(position.liabilities.bearer_or_mint_pending, outputs)?;
    Ok(())
}

fn checked_sum<const N: usize>(values: [Units; N]) -> Result<Units, AccountingError> {
    values.into_iter().try_fold(0, add)
}

fn terminal_at_after_acceptance(
    accepted_at: Timestamp,
    lifecycle: Lifecycle,
) -> Result<Timestamp, AccountingError> {
    if lifecycle.work_or_window_end < accepted_at {
        return Err(AccountingError::LifecycleEndsBeforeAcceptance {
            accepted_at,
            work_or_window_end: lifecycle.work_or_window_end,
        });
    }
    lifecycle.terminal_at()
}

fn settlement_window(lifecycle: Lifecycle) -> Result<(Timestamp, Timestamp), AccountingError> {
    let settlement_starts_at = lifecycle
        .work_or_window_end
        .checked_add(lifecycle.evidence)
        .and_then(|value| value.checked_add(lifecycle.appeal))
        .ok_or(AccountingError::ArithmeticOverflow)?;
    let settlement_ends_at = settlement_starts_at
        .checked_add(lifecycle.settlement)
        .ok_or(AccountingError::ArithmeticOverflow)?;
    Ok((settlement_starts_at, settlement_ends_at))
}

fn validate_source_lifecycle(
    source: &PurposeRecord,
    terminal_at: Timestamp,
) -> Result<(), AccountingError> {
    if terminal_at > source.required_terminal_at || terminal_at > source.source_horizon {
        return Err(AccountingError::LifecycleExceedsHorizon {
            terminal_at,
            horizon: min(source.required_terminal_at, source.source_horizon),
        });
    }
    Ok(())
}

fn require_beneficiary(
    expected: BeneficiaryId,
    actual: BeneficiaryId,
) -> Result<(), AccountingError> {
    if expected != actual {
        return Err(AccountingError::BeneficiaryMismatch { expected, actual });
    }
    Ok(())
}

fn add(left: Units, right: Units) -> Result<Units, AccountingError> {
    left.checked_add(right)
        .ok_or(AccountingError::ArithmeticOverflow)
}

fn sub(left: Units, right: Units) -> Result<Units, AccountingError> {
    left.checked_sub(right)
        .ok_or(AccountingError::InsufficientAvailableValue {
            available: left,
            requested: right,
        })
}

fn require_positive(units: Units) -> Result<(), AccountingError> {
    if units == 0 {
        Err(AccountingError::ZeroUnits)
    } else {
        Ok(())
    }
}

fn valid_credit_term_component(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_CREDIT_TERM_COMPONENT_BYTES
}

fn usize_to_u64(value: usize) -> Result<u64, AccountingError> {
    u64::try_from(value).map_err(|_| AccountingError::ArithmeticOverflow)
}

fn add_u64(left: u64, right: u64) -> Result<u64, AccountingError> {
    left.checked_add(right)
        .ok_or(AccountingError::ArithmeticOverflow)
}

fn multiply_u64(left: u64, right: u64) -> Result<u64, AccountingError> {
    left.checked_mul(right)
        .ok_or(AccountingError::ArithmeticOverflow)
}

fn checked_sum_u64<const N: usize>(values: [u64; N]) -> Result<u64, AccountingError> {
    values.into_iter().try_fold(0, add_u64)
}

fn vector_payload_bytes<T>(length: usize) -> Result<u64, AccountingError> {
    multiply_u64(usize_to_u64(length)?, usize_to_u64(size_of::<T>())?)
}

fn credit_terms_variable_bytes(terms: &CreditTerms) -> Result<u64, AccountingError> {
    checked_sum_u64([
        usize_to_u64(terms.federation_id.len())?,
        usize_to_u64(terms.mint_key_id.len())?,
        usize_to_u64(terms.resource_class.len())?,
    ])
}

fn normalize_credit_terms_storage(terms: &mut CreditTerms) {
    terms.federation_id = std::mem::take(&mut terms.federation_id)
        .into_boxed_str()
        .into_string();
    terms.mint_key_id = std::mem::take(&mut terms.mint_key_id)
        .into_boxed_str()
        .into_string();
    terms.resource_class = std::mem::take(&mut terms.resource_class)
        .into_boxed_str()
        .into_string();
}

fn normalize_vector_storage<T>(values: &mut Vec<T>) {
    *values = std::mem::take(values).into_boxed_slice().into_vec();
}

fn position_record_increment(adds_position: bool) -> u64 {
    u64::from(adds_position)
}

fn genesis_retained_delta(
    request: &GenesisRequest,
    adds_position: bool,
) -> Result<RetainedStateDelta, AccountingError> {
    let position_increment = position_record_increment(adds_position);
    Ok(RetainedStateDelta {
        records: add_u64(4, position_increment)?,
        variable_bytes: multiply_u64(
            credit_terms_variable_bytes(&request.terms)?,
            add_u64(2, position_increment)?,
        )?,
    })
}

fn redemption_retained_delta(
    request: &ClearedRedemptionRequest,
    adds_position: bool,
) -> Result<RetainedStateDelta, AccountingError> {
    let nullifier_count = usize_to_u64(request.nullifiers.len())?;
    let position_increment = position_record_increment(adds_position);
    Ok(RetainedStateDelta {
        records: checked_sum_u64([nullifier_count, 2, position_increment])?,
        variable_bytes: add_u64(
            vector_payload_bytes::<Nullifier>(request.nullifiers.len())?,
            multiply_u64(
                credit_terms_variable_bytes(&request.terms)?,
                add_u64(2, position_increment)?,
            )?,
        )?,
    })
}

fn reserve_bond_retained_delta(
    request: &ReserveBondRequest,
    adds_position: bool,
) -> Result<RetainedStateDelta, AccountingError> {
    let position_increment = position_record_increment(adds_position);
    Ok(RetainedStateDelta {
        records: add_u64(3, position_increment)?,
        variable_bytes: multiply_u64(
            credit_terms_variable_bytes(&request.terms)?,
            add_u64(2, position_increment)?,
        )?,
    })
}

fn job_settlement_retained_delta(
    terms: &CreditTerms,
    permit_count: u64,
) -> Result<RetainedStateDelta, AccountingError> {
    Ok(RetainedStateDelta {
        records: add_u64(multiply_u64(permit_count, 2)?, 2)?,
        variable_bytes: multiply_u64(
            credit_terms_variable_bytes(terms)?,
            multiply_u64(permit_count, 2)?,
        )?,
    })
}

fn reservation_creation_retained_delta(
    request: &ReservationRequest,
    funding_terms: &CreditTerms,
) -> Result<RetainedStateDelta, AccountingError> {
    Ok(RetainedStateDelta {
        records: checked_sum_u64([usize_to_u64(request.capacity_lock_ids.len())?, 2])?,
        variable_bytes: checked_sum_u64([
            vector_payload_bytes::<PurposeId>(request.bond_ids.len())?,
            vector_payload_bytes::<CapacityLockId>(request.capacity_lock_ids.len())?,
            credit_terms_variable_bytes(funding_terms)?,
        ])?,
    })
}

fn calculate_retained_state_usage(
    economy: &Economy,
) -> Result<RetainedStateUsage, AccountingError> {
    let records = [
        economy.positions.len(),
        economy.spent_nullifiers.len(),
        economy.used_reserve_slots.len(),
        economy.used_capacity_locks.len(),
        economy.purposes.len(),
        economy.redemption_requests.len(),
        economy.reserve_bond_requests.len(),
        economy.genesis_requests.len(),
        economy.genesis_backing_claims.len(),
        economy.reservations.len(),
        economy.output_permits.len(),
        economy.output_sources.len(),
        economy.mint_projection_claims.len(),
        economy.claimed_mint_permit_ids.len(),
        economy.economic_transition_claims.len(),
        economy.job_settlements.len(),
        economy.reservation_settlements.len(),
    ]
    .into_iter()
    .try_fold(0_u64, |total, length| add_u64(total, usize_to_u64(length)?))?;
    Ok(RetainedStateUsage {
        records,
        variable_bytes: calculate_retained_variable_bytes(economy)?,
    })
}

fn calculate_retained_variable_bytes(economy: &Economy) -> Result<u64, AccountingError> {
    let mut total = 0_u64;
    for terms in economy.positions.keys() {
        total = add_u64(total, credit_terms_variable_bytes(terms)?)?;
    }
    for purpose in economy.purposes.values() {
        total = add_u64(total, credit_terms_variable_bytes(&purpose.terms)?)?;
    }
    for request in economy.redemption_requests.values() {
        total = checked_sum_u64([
            total,
            credit_terms_variable_bytes(&request.terms)?,
            vector_payload_bytes::<Nullifier>(request.nullifiers.len())?,
        ])?;
    }
    for request in economy.reserve_bond_requests.values() {
        total = add_u64(total, credit_terms_variable_bytes(&request.terms)?)?;
    }
    for (request, _) in economy.genesis_requests.values() {
        total = add_u64(total, credit_terms_variable_bytes(&request.terms)?)?;
    }
    for reservation in economy.reservations.values() {
        total = checked_sum_u64([
            total,
            vector_payload_bytes::<PurposeId>(reservation.request.bond_ids.len())?,
            vector_payload_bytes::<CapacityLockId>(reservation.request.capacity_lock_ids.len())?,
            credit_terms_variable_bytes(&reservation.funding_terms)?,
        ])?;
    }
    for permit in economy.output_permits.values() {
        total = add_u64(total, credit_terms_variable_bytes(&permit.terms)?)?;
    }
    for (_, _, receipt) in economy.job_settlements.values() {
        for permit in [
            receipt.earned_permit.as_ref(),
            receipt.refund_permit.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            total = add_u64(total, credit_terms_variable_bytes(&permit.terms)?)?;
        }
    }
    for (request, _, receipt) in economy.reservation_settlements.values() {
        total = checked_sum_u64([
            total,
            vector_payload_bytes::<BondResolution>(request.bonds.len())?,
            vector_payload_bytes::<OutputPermit>(receipt.output_permits.len())?,
        ])?;
        for permit in &receipt.output_permits {
            total = add_u64(total, credit_terms_variable_bytes(&permit.terms)?)?;
        }
    }
    Ok(total)
}

fn require_collection_limit(
    field: &'static str,
    got: usize,
    maximum: usize,
) -> Result<(), AccountingError> {
    if got > maximum {
        Err(AccountingError::ControlPlaneLimitExceeded {
            field,
            got,
            maximum,
        })
    } else {
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AccountingError {
    ArithmeticOverflow,
    InvalidCreditTerms,
    InvalidIssuanceRatio,
    ZeroUnits,
    ControlPlaneLimitExceeded {
        field: &'static str,
        got: usize,
        maximum: usize,
    },
    RetainedStateLimitAboveHardMaximum {
        dimension: &'static str,
        configured: u64,
        hard_maximum: u64,
    },
    RetainedStateRecordLimitExceeded {
        attempted: u64,
        maximum: u64,
    },
    RetainedStateVariableByteLimitExceeded {
        attempted: u64,
        maximum: u64,
    },
    EmptyNullifierSet,
    ExpiredInput,
    InvalidAuthenticatedTransitionTime,
    InvalidEconomicTransitionAuthorization,
    EconomicTransitionAuthorizationAlreadyUsed([u8; 32]),
    InvalidGenesisBackingAuthorization,
    GenesisBackingSourceAlreadyUsed([u8; 32]),
    TransitionPredatesAcceptance {
        transition_at: Timestamp,
        accepted_at: Timestamp,
    },
    TransitionOutsideWorkWindow {
        transition_at: Timestamp,
        work_or_window_end: Timestamp,
    },
    TransitionBeforeSettlementPhase {
        transition_at: Timestamp,
        settlement_starts_at: Timestamp,
    },
    TransitionOutsideSettlementPhase {
        transition_at: Timestamp,
        settlement_ends_at: Timestamp,
    },
    TransitionOutsideSourceHorizon {
        transition_at: Timestamp,
        horizon: Timestamp,
    },
    AuthenticatedTimeRollback {
        supplied: Timestamp,
        current: Timestamp,
    },
    AuthenticatedAuthorityEpochRollback {
        supplied: u64,
        current: u64,
    },
    DuplicateNullifierInRequest,
    NullifierAlreadySpent(Nullifier),
    IdentifierAlreadyUsed,
    ConflictingRetry,
    UnknownPurpose(PurposeId),
    WrongPurpose,
    PurposeNotOpen,
    ReserveSlotAlreadyUsed(ReserveSlotId),
    LifecycleEndsBeforeAcceptance {
        accepted_at: Timestamp,
        work_or_window_end: Timestamp,
    },
    LifecycleExceedsHorizon {
        terminal_at: Timestamp,
        horizon: Timestamp,
    },
    InsufficientAvailableValue {
        available: Units,
        requested: Units,
    },
    AssetLiabilityMismatch {
        assets: Units,
        liabilities: Units,
    },
    InsufficientBacking {
        backing: Units,
        liabilities: Units,
    },
    ChargedExceedsInput,
    RefundExceedsUnused,
    IssuanceExceedsRatio {
        maximum: Units,
        requested: Units,
    },
    IssuanceAndRefundExceedInput,
    NonConservingSplit {
        expected: Units,
        actual: Units,
    },
    MissingPermitId,
    UnexpectedPermitId,
    BeneficiaryMismatch {
        expected: BeneficiaryId,
        actual: BeneficiaryId,
    },
    PermitIdAlreadyUsed(PermitId),
    OutputSourceAlreadyUsed(OutputSource),
    InvalidMintProjectionClaim,
    UnknownOutputPermit(PermitId),
    ConflictingMintProjectionClaim(PermitId),
    MintPermitIdAlreadyClaimed {
        mint_permit_id: [u8; 32],
        economic_permit_id: PermitId,
    },
    DuplicatePermitInTransition,
    OutputExtendsHorizon,
    ReservationMissingLocks,
    DuplicateBond(PurposeId),
    BondAlreadyAssigned(PurposeId),
    BondClassMismatch,
    InsufficientBondCoverage {
        required: Units,
        provided: Units,
    },
    DuplicateCapacityLock(CapacityLockId),
    CapacityLockAlreadyUsed {
        lock_id: CapacityLockId,
        reservation_id: ReservationId,
    },
    UnknownReservation(ReservationId),
    ReservationAlreadyTerminal,
    BondNotInReservation(PurposeId),
    MissingBondResolution,
    CorruptState,
}

impl fmt::Display for AccountingError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{self:?}")
    }
}

impl Error for AccountingError {}
