//! BOINC-style useful-work admission and validation.
//!
//! Offers, heartbeats, benchmarks, claimed idle time, and self-created demand
//! never enter the earning path. An output becomes eligible for a federation
//! output permit only after an independently funded assignment and an
//! application-specific, conflict-filtered verifier quorum accept it.
//!
//! This crate is a deterministic state machine, not a sandbox or signature
//! implementation. Callers must authenticate every role-local command and run
//! only runners approved by a separately reviewed runtime policy.
//!
//! [`WorkCoordinator`] is an in-memory deterministic state object, not a
//! repository. Constructing an empty coordinator is suitable only for genesis
//! or tests. A production restart must rebuild the complete coordinator state,
//! including all one-use sets, retained transition attestations, and its global
//! time watermark, before admitting a fresh command.

mod recovery;

pub use recovery::{
    MAX_WORK_RECOVERY_EVENT_BYTES, MAX_WORK_RECOVERY_JOURNAL_BYTES, WorkCoordinatorStore,
    WorkStoreError,
};

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{Display, Formatter};

/// Hard control-plane bound on distinct verifier operator buckets per manifest.
pub const MAX_VERIFIER_ROSTER: usize = 256;
/// Hard bound on one authenticated work-transition time attestation.
pub const MAX_AUTHENTICATED_WORK_TIME_EVIDENCE_BYTES: usize = 65_536;
/// Hard retained runner-policy ceiling for one coordinator epoch.
pub const HARD_MAX_ALLOWLISTED_RUNNERS: usize = 4_096;
/// Hard retained assignment ceiling for one coordinator epoch.
pub const HARD_MAX_WORK_ASSIGNMENTS: usize = 65_536;
/// Hard ceiling across all retained funding, capacity, manifest, and permit
/// one-use records.
pub const HARD_MAX_WORK_TOMBSTONES: usize = 262_144;
/// Hard logical-byte ceiling across retained work control records and proofs.
pub const HARD_MAX_RETAINED_WORK_CONTROL_BYTES: u64 = 1_073_741_824;

const RETAINED_RECORD_OVERHEAD_BYTES: u64 = 64;
const RETAINED_TOMBSTONE_BYTES: u64 = 32;

/// Pinned resource limits for one [`WorkCoordinator`] epoch.
///
/// These limits meter deterministic logical control bytes, including every
/// retained authenticated-time proof. They are not an allocator-size claim.
/// One-use identifiers are never evicted merely to regain quota.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkCoordinatorLimits {
    pub max_allowlisted_runners: usize,
    pub max_assignments: usize,
    pub max_tombstones: usize,
    pub max_retained_control_bytes: u64,
}

impl Default for WorkCoordinatorLimits {
    fn default() -> Self {
        Self {
            max_allowlisted_runners: 256,
            max_assignments: 4_096,
            max_tombstones: 16_384,
            max_retained_control_bytes: 64 * 1_024 * 1_024,
        }
    }
}

impl WorkCoordinatorLimits {
    fn validate(self) -> Result<(), WorkError> {
        if self.max_allowlisted_runners == 0
            || self.max_allowlisted_runners > HARD_MAX_ALLOWLISTED_RUNNERS
            || self.max_assignments == 0
            || self.max_assignments > HARD_MAX_WORK_ASSIGNMENTS
            || self.max_tombstones < 3
            || self.max_tombstones > HARD_MAX_WORK_TOMBSTONES
            || self.max_retained_control_bytes == 0
            || self.max_retained_control_bytes > HARD_MAX_RETAINED_WORK_CONTROL_BYTES
        {
            return Err(WorkError::InvalidCoordinatorLimits);
        }
        Ok(())
    }
}

/// Typed resource paid by a work assignment.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum ResourceKind {
    /// Verified opaque storage service.
    SharedStore,
    /// Authenticated useful bandwidth delivery.
    Bandwidth,
    /// Fixed-runner CPU work.
    Cpu,
    /// Separately reviewed fixed-runner GPU work.
    Gpu,
}

/// Nonzero opaque state-machine identifier.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct WorkId(u128);

impl WorkId {
    /// Creates an opaque nonzero identifier.
    ///
    /// # Errors
    ///
    /// Returns [`WorkError::ZeroIdentifier`] for zero.
    pub const fn new(value: u128) -> Result<Self, WorkError> {
        if value == 0 {
            return Err(WorkError::ZeroIdentifier);
        }
        Ok(Self(value))
    }

    /// Returns the complete opaque identifier for canonical cross-crate
    /// bindings; it must not be truncated or reinterpreted.
    #[must_use]
    pub const fn get(self) -> u128 {
        self.0
    }
}

/// Effective operator/failure-domain bucket used for conflict checks.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct OperatorId([u8; 32]);

impl OperatorId {
    /// Creates an operator bucket from authenticated policy state.
    ///
    /// # Errors
    ///
    /// Returns [`WorkError::ZeroIdentifier`] for the all-zero sentinel.
    pub fn from_policy_digest(bytes: [u8; 32]) -> Result<Self, WorkError> {
        if bytes == [0; 32] {
            return Err(WorkError::ZeroIdentifier);
        }
        Ok(Self(bytes))
    }

    /// Returns the complete policy-derived operator bucket identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Fixed runner selected by an independently reviewed runtime policy.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RunnerId<S = &'static str>(S);

impl<S: AsRef<str>> RunnerId<S> {
    /// Creates a bounded printable runner identifier.
    ///
    /// # Errors
    ///
    /// Returns [`WorkError::InvalidRunnerId`] for malformed input.
    pub fn new(value: S) -> Result<Self, WorkError> {
        let text = value.as_ref();
        if text.is_empty()
            || text.len() > 96
            || !value
                .as_ref()
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/".contains(&byte))
        {
            return Err(WorkError::InvalidRunnerId);
        }
        Ok(Self(value))
    }

    fn text(&self) -> &str {
        self.0.as_ref()
    }
}

impl RunnerId<&'static str> {
    /// Returns the exact reviewed runner identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// Compatibility/SLO class fixed before scheduling.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CompatibilityClass<S = &'static str>(S);

impl<S: AsRef<str>> CompatibilityClass<S> {
    /// Creates a bounded nonsemantic compatibility class.
    ///
    /// # Errors
    ///
    /// Returns [`WorkError::InvalidCompatibilityClass`] for malformed input.
    pub fn new(value: S) -> Result<Self, WorkError> {
        let text = value.as_ref();
        if text.is_empty()
            || text.len() > 128
            || !value
                .as_ref()
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/+".contains(&byte))
        {
            return Err(WorkError::InvalidCompatibilityClass);
        }
        Ok(Self(value))
    }

    fn text(&self) -> &str {
        self.0.as_ref()
    }
}

impl CompatibilityClass<&'static str> {
    /// Returns the exact canonical compatibility/SLO class.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        self.0
    }
}

/// Quorum and fault bounds for one application-specific validator roster.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VerificationPolicy<S = &'static str> {
    /// Distinct effective operator buckets eligible to validate.
    pub roster: BTreeSet<OperatorId>,
    /// Identical votes required for a terminal result.
    pub quorum: usize,
    /// Declared Byzantine verifier bound.
    pub max_byzantine: usize,
    /// Declared simultaneously unavailable honest verifier bound.
    pub max_unavailable: usize,
    /// Versioned comparison/tolerance algorithm identifier.
    pub comparator: S,
}

impl<S: AsRef<str>> VerificationPolicy<S> {
    /// Checks Byzantine safety/liveness inequalities and comparator metadata.
    ///
    /// # Errors
    ///
    /// Rejects an empty or oversized roster, unsafe quorum, impossible liveness
    /// bound, or malformed comparator identifier.
    pub fn validate(&self) -> Result<(), WorkError> {
        let member_count = self.roster.len();
        if member_count == 0 || member_count > MAX_VERIFIER_ROSTER || self.quorum == 0 {
            return Err(WorkError::InvalidVerifierPolicy);
        }
        if self.comparator.as_ref().is_empty()
            || self.comparator.as_ref().len() > 96
            || !self
                .comparator
                .as_ref()
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/".contains(&byte))
        {
            return Err(WorkError::InvalidVerifierPolicy);
        }
        let twice_quorum = self
            .quorum
            .checked_mul(2)
            .ok_or(WorkError::ArithmeticOverflow)?;
        let safety_floor = member_count
            .checked_add(self.max_byzantine)
            .ok_or(WorkError::ArithmeticOverflow)?;
        let unavailable_total = self
            .max_byzantine
            .checked_add(self.max_unavailable)
            .ok_or(WorkError::ArithmeticOverflow)?;
        let live_members = member_count
            .checked_sub(unavailable_total)
            .ok_or(WorkError::InvalidVerifierPolicy)?;
        if self.quorum <= self.max_byzantine
            || twice_quorum <= safety_floor
            || self.quorum > live_members
        {
            return Err(WorkError::InvalidVerifierPolicy);
        }
        Ok(())
    }
}

/// Data exposure allowed for an initial work profile.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DataPolicy {
    /// Public/non-sensitive input only.
    PublicNonSensitive,
    /// Opaque ciphertext service; the runner receives no content key.
    CiphertextOnly,
}

/// Signed semantic contract for one bounded application work unit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkUnitManifest<S = &'static str> {
    /// One-use manifest identifier.
    pub manifest_id: WorkId,
    /// Operator funding and requesting the work.
    pub requester: OperatorId,
    /// Fixed reviewed runner.
    pub runner: RunnerId<S>,
    /// Resource type earned on acceptance.
    pub resource: ResourceKind,
    /// Exact compatibility class earned on acceptance.
    pub compatibility: CompatibilityClass<S>,
    /// Maximum output units across every assignment copy. M0 admits exactly one
    /// copy, so this is also the one assignment's ceiling.
    pub issuance_ceiling: u128,
    /// Absolute output deadline in Unix milliseconds.
    pub deadline_ms: u64,
    /// Maximum independently funded copies/replicas. The bounded M0 profile
    /// requires this to be exactly one until cumulative multi-copy accounting
    /// is implemented.
    pub max_copies: u16,
    /// Commitment to the exact staged input.
    pub input_commitment: [u8; 32],
    /// Commitment to the output schema and parser.
    pub output_schema_commitment: [u8; 32],
    /// Plaintext/ciphertext disclosure profile.
    pub data_policy: DataPolicy,
    /// Application-specific verifier policy.
    pub verification: VerificationPolicy<S>,
}

impl<S: AsRef<str>> WorkUnitManifest<S> {
    fn validate(&self) -> Result<(), WorkError> {
        self.verification.validate()?;
        if self.max_copies != 1 {
            return Err(WorkError::MultipleCopiesUnsupported);
        }
        if self.issuance_ceiling == 0
            || self.deadline_ms == 0
            || self.input_commitment == [0; 32]
            || self.output_schema_commitment == [0; 32]
        {
            return Err(WorkError::MalformedManifest);
        }
        Ok(())
    }
}

/// Anchor-final parent budget authorization supplied by the clearing layer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FundingAuthorization<S = &'static str> {
    /// Purpose-created budget identifier.
    pub budget_id: WorkId,
    /// Operator that owns the externally funded demand.
    pub requester: OperatorId,
    /// Exact resource type.
    pub resource: ResourceKind,
    /// Exact compatibility class.
    pub compatibility: CompatibilityClass<S>,
    /// Maximum units this allocation may consume.
    pub max_units: u128,
    /// Shortest source/backing terminal horizon.
    pub terminal_horizon_ms: u64,
    /// Whether the clearing authorization is externally final.
    pub anchor_final: bool,
}

/// Commit state of the installation-wide physical provider reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CapacityFinality {
    /// Scheduler proposal not yet written to the root ledger.
    Proposed,
    /// Root installation ledger durably committed the exact resource window.
    InstallationLedgerCommitted,
}

/// One-use physical provider capacity authorization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ProviderCapacityAuthorization<S = &'static str> {
    /// Installation-ledger reservation identifier.
    pub reservation_id: WorkId,
    /// Physical provider owning the reservation.
    pub provider: OperatorId,
    /// Exact physical resource kind.
    pub resource: ResourceKind,
    /// Exact compatibility class.
    pub compatibility: CompatibilityClass<S>,
    /// Start of the committed execution/checkpoint window.
    pub window_start_ms: u64,
    /// Exclusive end of the committed execution/checkpoint window.
    pub window_end_ms: u64,
    /// Root-ledger generation containing the reservation.
    pub ledger_generation: u64,
    /// Durable commit gate.
    pub finality: CapacityFinality,
}

/// Roles fixed before useful work begins.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AssignmentParties {
    /// Operator that assigned the provider.
    pub scheduler: OperatorId,
    /// Physical provider operator bucket.
    pub provider: OperatorId,
    /// Operator bucket controlling the committed earnings beneficiary.
    pub beneficiary: OperatorId,
}

/// Evidence submitted by the assigned provider.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkEvidence {
    /// Provider submitting the evidence.
    pub provider: OperatorId,
    /// Commitment to the exact output bytes/checkpoint.
    pub output_commitment: [u8; 32],
    /// Measured/calibrated useful-work units claimed.
    pub claimed_units: u128,
    /// Submission time in Unix milliseconds.
    pub submitted_at_ms: u64,
}

/// Fresh federation-authority or consensus time for one exact work transition.
///
/// The evidence is opaque to this crate. A mandatory injected verifier binds it
/// to the timestamp, authority epoch, and complete canonical transition. The
/// complete value is retained so an exact retry need not depend on a rotated
/// verification key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedWorkTime {
    /// Authenticated federation/consensus Unix time in milliseconds.
    pub unix_ms: u64,
    /// Authenticated monotonic authority or key epoch.
    pub authority_epoch: u64,
    /// Opaque bounded authentication evidence over the exact transition.
    pub evidence: Vec<u8>,
}

impl AuthenticatedWorkTime {
    /// Constructs a shaped, bounded attestation. Cryptographic authenticity is
    /// established only by the transition-specific mandatory verifier.
    ///
    /// # Errors
    ///
    /// Rejects zero coordinates and empty or oversized evidence.
    pub fn new(unix_ms: u64, authority_epoch: u64, evidence: Vec<u8>) -> Result<Self, WorkError> {
        let value = Self {
            unix_ms,
            authority_epoch,
            evidence,
        };
        value.validate_shape()?;
        Ok(value)
    }

    fn validate_shape(&self) -> Result<(), WorkError> {
        if self.unix_ms == 0
            || self.authority_epoch == 0
            || self.evidence.is_empty()
            || self.evidence.len() > MAX_AUTHENTICATED_WORK_TIME_EVIDENCE_BYTES
        {
            return Err(WorkError::InvalidAuthenticatedTime);
        }
        Ok(())
    }

    const fn watermark(&self) -> WorkTimeWatermark {
        WorkTimeWatermark {
            unix_ms: self.unix_ms,
            authority_epoch: self.authority_epoch,
        }
    }
}

/// Component-wise monotonic floor retained across every fresh coordinator
/// transition. Equal time/epoch values are allowed for commands in one
/// consensus instant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkTimeWatermark {
    /// Greatest successfully admitted fresh Unix time.
    pub unix_ms: u64,
    /// Greatest successfully admitted fresh authority epoch.
    pub authority_epoch: u64,
}

/// Mandatory authentication boundary for fresh evidence, vote, and permit
/// transitions. No permissive implementation is supplied.
pub trait WorkTransitionVerifier {
    /// Verifies `time.evidence` over the complete domain-separated canonical
    /// role command and both time coordinates. For evidence submission this
    /// authenticates the provider; for validation it authenticates the exact
    /// verifier operator and decision. One transition invokes this hook once.
    fn verify_authenticated_work_transition(
        &self,
        canonical_transition: &[u8],
        time: &AuthenticatedWorkTime,
    ) -> bool;
}

/// Fail-closed result from the stateful assignment authorization boundary.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkAssignmentRejection {
    InvalidProofOrPolicy,
    FundingOrCapacityAlreadyConsumed,
    Indeterminate,
}

/// Mandatory stateful boundary for a fresh assignment.
///
/// A conforming implementation authenticates the exact admission time and, in
/// one durable operation, consumes the exact anchor-final funding allocation
/// and physical-capacity authorization. An exact canonical retry returns
/// success; a changed assignment for either source returns
/// [`WorkAssignmentRejection::FundingOrCapacityAlreadyConsumed`]. An ambiguous
/// write returns [`WorkAssignmentRejection::Indeterminate`].
pub trait WorkAssignmentVerifier {
    /// Authenticates and durably consumes the funding and capacity named by
    /// `canonical_assignment` at the exact authenticated time.
    ///
    /// # Errors
    ///
    /// Returns a fail-closed rejection when authentication or policy fails,
    /// either source was already consumed by another assignment, or the
    /// durable outcome cannot be determined.
    fn verify_and_consume_assignment(
        &mut self,
        canonical_assignment: &[u8],
        time: &AuthenticatedWorkTime,
    ) -> Result<(), WorkAssignmentRejection>;
}

/// One verifier's application-specific decision.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ValidationDecision {
    /// Output is valid for at most this independently measured unit count.
    Accept { accepted_units: u128 },
    /// Output is conclusively invalid.
    Reject,
    /// Evidence is inconclusive and supplies no terminal quorum weight.
    Inconclusive,
}

/// Terminal job result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkOutcome {
    /// More independent validation is required.
    Pending,
    /// An identical accepting quorum committed.
    Accepted { units: u128 },
    /// A rejecting quorum committed.
    Rejected,
}

/// Single-use provisional economic handoff produced after accepted useful work.
///
/// This value is not externally final or directly mintable. A production
/// integration must consume it through the separate typed durable
/// receipt-to-economics adapter and obtain full-state anchor finality.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EarnedWorkPermit<S = &'static str> {
    /// Caller-supplied one-use permit identifier.
    pub permit_id: WorkId,
    /// Assignment/evidence lineage.
    pub assignment_id: WorkId,
    /// Precommitted beneficiary operator bucket.
    pub beneficiary: OperatorId,
    /// Exact earned type.
    pub resource: ResourceKind,
    /// Exact earned compatibility class.
    pub compatibility: CompatibilityClass<S>,
    /// Accepted units, never the provider's unchecked claim.
    pub units: u128,
    /// Nonextending source/backing horizon.
    pub terminal_horizon_ms: u64,
}

/// Authenticated coordinates retained for one provisional earned-work handoff.
///
/// This receipt is sufficient to replay and independently authenticate the
/// exact permit transition after a restart. It remains a provisional local
/// handoff: possession does not mint value or bypass the separate durable,
/// one-use receipt-to-economics boundary.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EarnedWorkReceipt<S = &'static str> {
    /// The exact provisional permit produced by this coordinator.
    pub permit: EarnedWorkPermit<S>,
    /// Commitment to the provider output accepted by the verifier quorum.
    pub output_commitment: [u8; 32],
    /// Authenticated issuance time, authority epoch, and opaque proof.
    pub authenticated_time: AuthenticatedWorkTime,
}

impl<S: AsRef<str> + Clone> EarnedWorkReceipt<S> {
    /// Reconstructs the domain-separated bytes authenticated at issuance.
    #[must_use]
    pub fn canonical_transition(&self) -> Vec<u8> {
        canonical_earned_permit_transition(
            self.permit.clone(),
            self.output_commitment,
            self.authenticated_time.unix_ms,
            self.authenticated_time.authority_epoch,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct AssignmentRecord<S = &'static str> {
    manifest: WorkUnitManifest<S>,
    funding: FundingAuthorization<S>,
    capacity: ProviderCapacityAuthorization<S>,
    parties: AssignmentParties,
    admitted_time: AuthenticatedWorkTime,
    last_transition: WorkTimeWatermark,
    evidence: Option<(WorkEvidence, AuthenticatedWorkTime)>,
    votes: BTreeMap<OperatorId, (ValidationDecision, AuthenticatedWorkTime)>,
    outcome: WorkOutcome,
    permit: Option<(EarnedWorkPermit<S>, AuthenticatedWorkTime)>,
}

/// Deterministic registry and useful-work state machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct WorkCoordinator<S = &'static str> {
    limits: WorkCoordinatorLimits,
    allowlisted_runners: BTreeSet<RunnerId<S>>,
    assignments: BTreeMap<WorkId, AssignmentRecord<S>>,
    consumed_budgets: BTreeSet<WorkId>,
    consumed_capacity: BTreeSet<WorkId>,
    consumed_manifests: BTreeSet<WorkId>,
    consumed_permits: BTreeSet<WorkId>,
    authenticated_time_watermark: Option<WorkTimeWatermark>,
    retained_control_bytes: u64,
}

impl<S> RunnerId<S> {
    fn map_string<T>(self, map: &mut impl FnMut(S) -> T) -> RunnerId<T> {
        RunnerId(map(self.0))
    }
}

impl<S> CompatibilityClass<S> {
    fn map_string<T>(self, map: &mut impl FnMut(S) -> T) -> CompatibilityClass<T> {
        CompatibilityClass(map(self.0))
    }
}

impl<S> VerificationPolicy<S> {
    fn map_strings<T>(self, map: &mut impl FnMut(S) -> T) -> VerificationPolicy<T> {
        VerificationPolicy {
            roster: self.roster,
            quorum: self.quorum,
            max_byzantine: self.max_byzantine,
            max_unavailable: self.max_unavailable,
            comparator: map(self.comparator),
        }
    }
}

impl<S> WorkUnitManifest<S> {
    fn map_strings<T>(self, map: &mut impl FnMut(S) -> T) -> WorkUnitManifest<T> {
        WorkUnitManifest {
            manifest_id: self.manifest_id,
            requester: self.requester,
            runner: self.runner.map_string(map),
            resource: self.resource,
            compatibility: self.compatibility.map_string(map),
            issuance_ceiling: self.issuance_ceiling,
            deadline_ms: self.deadline_ms,
            max_copies: self.max_copies,
            input_commitment: self.input_commitment,
            output_schema_commitment: self.output_schema_commitment,
            data_policy: self.data_policy,
            verification: self.verification.map_strings(map),
        }
    }
}

impl<S> FundingAuthorization<S> {
    fn map_strings<T>(self, map: &mut impl FnMut(S) -> T) -> FundingAuthorization<T> {
        FundingAuthorization {
            budget_id: self.budget_id,
            requester: self.requester,
            resource: self.resource,
            compatibility: self.compatibility.map_string(map),
            max_units: self.max_units,
            terminal_horizon_ms: self.terminal_horizon_ms,
            anchor_final: self.anchor_final,
        }
    }
}

impl<S> ProviderCapacityAuthorization<S> {
    fn map_strings<T>(self, map: &mut impl FnMut(S) -> T) -> ProviderCapacityAuthorization<T> {
        ProviderCapacityAuthorization {
            reservation_id: self.reservation_id,
            provider: self.provider,
            resource: self.resource,
            compatibility: self.compatibility.map_string(map),
            window_start_ms: self.window_start_ms,
            window_end_ms: self.window_end_ms,
            ledger_generation: self.ledger_generation,
            finality: self.finality,
        }
    }
}

impl<S> EarnedWorkPermit<S> {
    fn map_strings<T>(self, map: &mut impl FnMut(S) -> T) -> EarnedWorkPermit<T> {
        EarnedWorkPermit {
            permit_id: self.permit_id,
            assignment_id: self.assignment_id,
            beneficiary: self.beneficiary,
            resource: self.resource,
            compatibility: self.compatibility.map_string(map),
            units: self.units,
            terminal_horizon_ms: self.terminal_horizon_ms,
        }
    }
}

impl<S> AssignmentRecord<S> {
    fn map_strings<T>(self, map: &mut impl FnMut(S) -> T) -> AssignmentRecord<T> {
        AssignmentRecord {
            manifest: self.manifest.map_strings(map),
            funding: self.funding.map_strings(map),
            capacity: self.capacity.map_strings(map),
            parties: self.parties,
            admitted_time: self.admitted_time,
            last_transition: self.last_transition,
            evidence: self.evidence,
            votes: self.votes,
            outcome: self.outcome,
            permit: self
                .permit
                .map(|(permit, time)| (permit.map_strings(map), time)),
        }
    }
}

impl<S> WorkCoordinator<S> {
    pub(crate) fn map_strings<T>(self, mut map: impl FnMut(S) -> T) -> WorkCoordinator<T>
    where
        T: Ord,
    {
        WorkCoordinator {
            limits: self.limits,
            allowlisted_runners: self
                .allowlisted_runners
                .into_iter()
                .map(|runner| runner.map_string(&mut map))
                .collect(),
            assignments: self
                .assignments
                .into_iter()
                .map(|(id, assignment)| (id, assignment.map_strings(&mut map)))
                .collect(),
            consumed_budgets: self.consumed_budgets,
            consumed_capacity: self.consumed_capacity,
            consumed_manifests: self.consumed_manifests,
            consumed_permits: self.consumed_permits,
            authenticated_time_watermark: self.authenticated_time_watermark,
            retained_control_bytes: self.retained_control_bytes,
        }
    }
}

impl Default for WorkCoordinator<&'static str> {
    fn default() -> Self {
        Self::with_limits(WorkCoordinatorLimits::default())
            .expect("default work-coordinator limits are valid")
    }
}

impl WorkCoordinator<&'static str> {
    /// Creates an empty coordinator with pinned resource bounds.
    ///
    /// # Errors
    ///
    /// Rejects zero limits or limits above the crate's hard ceilings.
    pub fn with_limits(limits: WorkCoordinatorLimits) -> Result<Self, WorkError> {
        Self::with_limits_for_strings(limits)
    }
}

impl<S> WorkCoordinator<S>
where
    S: AsRef<str> + Clone + Eq + Ord,
{
    pub(crate) fn with_limits_for_strings(
        limits: WorkCoordinatorLimits,
    ) -> Result<Self, WorkError> {
        limits.validate()?;
        Ok(Self {
            limits,
            allowlisted_runners: BTreeSet::new(),
            assignments: BTreeMap::new(),
            consumed_budgets: BTreeSet::new(),
            consumed_capacity: BTreeSet::new(),
            consumed_manifests: BTreeSet::new(),
            consumed_permits: BTreeSet::new(),
            authenticated_time_watermark: None,
            retained_control_bytes: 0,
        })
    }

    /// Adds a runner approved by the external runtime-policy authority.
    ///
    /// This compatibility helper fails closed by leaving an over-limit runner
    /// unlisted. New integrations should use [`Self::try_allow_runner`] so they
    /// can surface the explicit quota error.
    pub fn allow_runner(&mut self, runner: RunnerId<S>) {
        let _ = self.try_allow_runner(runner);
    }

    /// Adds one reviewed runner without exceeding retained control limits.
    /// Exact retries remain successful at the limit.
    ///
    /// # Errors
    ///
    /// Returns a runner-count or retained-byte limit error before mutation.
    pub fn try_allow_runner(&mut self, runner: RunnerId<S>) -> Result<(), WorkError> {
        if self.allowlisted_runners.contains(&runner) {
            return Ok(());
        }
        if self.allowlisted_runners.len() >= self.limits.max_allowlisted_runners {
            return Err(WorkError::RunnerLimitReached);
        }
        let byte_delta = retained_runner_bytes(&runner)?;
        self.ensure_retained_bytes(byte_delta)?;
        self.allowlisted_runners.insert(runner);
        self.retained_control_bytes = self
            .retained_control_bytes
            .checked_add(byte_delta)
            .ok_or(WorkError::ArithmeticOverflow)?;
        Ok(())
    }

    /// Creates one externally funded, conflict-bounded assignment.
    ///
    /// # Errors
    ///
    /// An exact retry of every immutable input returns success without mutation.
    /// Rejects a changed retry, malformed manifests, unreviewed runners, reused
    /// funding, non-final/expired/mismatched budgets, self-created demand,
    /// verifier-role conflicts that make the quorum impossible, or issuance-cap
    /// overflow. The stateful verifier must authenticate and durably consume
    /// the exact funding/capacity sources before this method publishes the
    /// in-memory assignment.
    #[allow(
        clippy::needless_pass_by_value,
        clippy::too_many_arguments,
        clippy::too_many_lines
    )]
    pub fn assign<V: WorkAssignmentVerifier>(
        &mut self,
        assignment_id: WorkId,
        manifest: WorkUnitManifest<S>,
        funding: FundingAuthorization<S>,
        capacity: ProviderCapacityAuthorization<S>,
        parties: AssignmentParties,
        time: AuthenticatedWorkTime,
        verifier: &mut V,
    ) -> Result<(), WorkError> {
        if let Some(existing) = self.assignments.get(&assignment_id) {
            return if existing.manifest == manifest
                && existing.funding == funding
                && existing.capacity == capacity
                && existing.parties == parties
                && existing.admitted_time == time
            {
                Ok(())
            } else {
                Err(WorkError::DuplicateAssignment)
            };
        }
        manifest.validate()?;
        time.validate_shape()?;
        self.validate_fresh_time(&time)?;
        let now_ms = time.unix_ms;
        if now_ms >= manifest.deadline_ms || now_ms >= funding.terminal_horizon_ms {
            return Err(WorkError::AdmissionExpired);
        }
        if !self.allowlisted_runners.contains(&manifest.runner) {
            return Err(WorkError::RunnerNotAllowlisted);
        }
        if self.consumed_budgets.contains(&funding.budget_id) {
            return Err(WorkError::FundingAlreadyUsed);
        }
        if self.consumed_capacity.contains(&capacity.reservation_id) {
            return Err(WorkError::CapacityAlreadyUsed);
        }
        if self.consumed_manifests.contains(&manifest.manifest_id) {
            return Err(WorkError::ManifestAlreadyAssigned);
        }
        if !funding.anchor_final {
            return Err(WorkError::FundingNotFinal);
        }
        if funding.requester != manifest.requester
            || funding.resource != manifest.resource
            || funding.compatibility != manifest.compatibility
            || funding.max_units == 0
            || funding.max_units > manifest.issuance_ceiling
            || manifest.deadline_ms > funding.terminal_horizon_ms
        {
            return Err(WorkError::FundingMismatch);
        }
        if capacity.finality != CapacityFinality::InstallationLedgerCommitted {
            return Err(WorkError::CapacityNotCommitted);
        }
        if capacity.window_start_ms == 0
            || capacity.window_start_ms >= capacity.window_end_ms
            || now_ms < capacity.window_start_ms
            || now_ms >= capacity.window_end_ms
        {
            return Err(WorkError::CapacityWindowInactive);
        }
        if capacity.ledger_generation == 0
            || capacity.provider != parties.provider
            || capacity.resource != manifest.resource
            || capacity.compatibility != manifest.compatibility
            || manifest.deadline_ms > capacity.window_end_ms
        {
            return Err(WorkError::CapacityMismatch);
        }
        if parties.provider == manifest.requester
            || parties.scheduler == parties.provider
            || parties.beneficiary == manifest.requester
        {
            return Err(WorkError::SelfCreatedOrConflictedDemand);
        }
        let conflicts = BTreeSet::from([
            manifest.requester,
            parties.scheduler,
            parties.provider,
            parties.beneficiary,
        ]);
        let eligible = manifest.verification.roster.difference(&conflicts).count();
        if eligible < manifest.verification.quorum {
            return Err(WorkError::InsufficientIndependentVerifiers);
        }
        let canonical = canonical_assignment(
            assignment_id,
            &manifest,
            funding.clone(),
            capacity.clone(),
            parties,
            &time,
        );
        let retained_bytes = retained_transition_bytes(&canonical, &time, 3)?;
        self.ensure_state_growth(1, 3, retained_bytes)?;
        verifier
            .verify_and_consume_assignment(&canonical, &time)
            .map_err(|rejection| match rejection {
                WorkAssignmentRejection::InvalidProofOrPolicy => {
                    WorkError::InvalidAssignmentAuthorization
                }
                WorkAssignmentRejection::FundingOrCapacityAlreadyConsumed => {
                    WorkError::AssignmentSourceAlreadyConsumed
                }
                WorkAssignmentRejection::Indeterminate => {
                    WorkError::AssignmentAuthorizationIndeterminate
                }
            })?;

        self.consumed_budgets.insert(funding.budget_id);
        self.consumed_capacity.insert(capacity.reservation_id);
        self.consumed_manifests.insert(manifest.manifest_id);
        self.assignments.insert(
            assignment_id,
            AssignmentRecord {
                manifest,
                funding,
                capacity,
                parties,
                admitted_time: time.clone(),
                last_transition: time.watermark(),
                evidence: None,
                votes: BTreeMap::new(),
                outcome: WorkOutcome::Pending,
                permit: None,
            },
        );
        self.authenticated_time_watermark = Some(time.watermark());
        self.commit_retained_bytes(retained_bytes);
        Ok(())
    }

    /// Records exactly one bounded provider output.
    ///
    /// # Errors
    ///
    /// Rejects unknown assignments, wrong providers, duplicates, empty or
    /// over-budget output, or evidence whose timestamp differs from the
    /// authenticated command time. Evidence must be submitted no earlier than
    /// admission, no later than the job deadline, and before the exclusive
    /// physical-capacity end.
    #[allow(clippy::needless_pass_by_value)]
    pub fn submit_evidence<V: WorkTransitionVerifier>(
        &mut self,
        assignment_id: WorkId,
        evidence: WorkEvidence,
        time: AuthenticatedWorkTime,
        verifier: &V,
    ) -> Result<(), WorkError> {
        let assignment = self
            .assignments
            .get(&assignment_id)
            .ok_or(WorkError::UnknownAssignment)?;
        if let Some((existing_evidence, existing_time)) = &assignment.evidence {
            return if existing_evidence == &evidence && existing_time == &time {
                Ok(())
            } else {
                Err(WorkError::DuplicateEvidence)
            };
        }
        time.validate_shape()?;
        self.validate_fresh_time(&time)?;
        validate_assignment_time(assignment, &time)?;
        if evidence.provider != assignment.parties.provider {
            return Err(WorkError::WrongProvider);
        }
        let now_ms = time.unix_ms;
        if evidence.submitted_at_ms != now_ms
            || now_ms < assignment.admitted_time.unix_ms
            || now_ms >= assignment.manifest.deadline_ms
            || now_ms >= assignment.capacity.window_end_ms
            || now_ms >= assignment.funding.terminal_horizon_ms
        {
            return Err(WorkError::InvalidEvidenceTime);
        }
        if evidence.output_commitment == [0; 32]
            || evidence.claimed_units == 0
            || evidence.claimed_units > assignment.funding.max_units
        {
            return Err(WorkError::InvalidEvidence);
        }
        let canonical = canonical_evidence_submission(assignment_id, evidence, &time);
        let retained_bytes = retained_transition_bytes(&canonical, &time, 0)?;
        self.ensure_state_growth(0, 0, retained_bytes)?;
        if !verifier.verify_authenticated_work_transition(&canonical, &time) {
            return Err(WorkError::InvalidTransitionAuthorization);
        }
        let assignment = self
            .assignments
            .get_mut(&assignment_id)
            .ok_or(WorkError::UnknownAssignment)?;
        assignment.evidence = Some((evidence, time.clone()));
        assignment.last_transition = time.watermark();
        self.authenticated_time_watermark = Some(time.watermark());
        self.commit_retained_bytes(retained_bytes);
        Ok(())
    }

    /// Records one conflict-filtered verifier decision and recomputes outcome.
    ///
    /// An accepting unit count must not exceed both provider evidence and the
    /// parent allocation. Inconclusive decisions never earn credit.
    ///
    /// # Errors
    ///
    /// Rejects absent evidence, ineligible/conflicted/duplicate verifiers,
    /// invalid accepted units, a forged provider/verifier role, non-monotonic
    /// authenticated time, any changed vote after a terminal result, or a fresh
    /// vote at/after the funding or physical-capacity horizon.
    #[allow(clippy::needless_pass_by_value)]
    pub fn validate<V: WorkTransitionVerifier>(
        &mut self,
        assignment_id: WorkId,
        verifier_operator: OperatorId,
        decision: ValidationDecision,
        time: AuthenticatedWorkTime,
        transition_verifier: &V,
    ) -> Result<WorkOutcome, WorkError> {
        let assignment = self
            .assignments
            .get(&assignment_id)
            .ok_or(WorkError::UnknownAssignment)?;
        let (evidence, _) = assignment
            .evidence
            .as_ref()
            .ok_or(WorkError::EvidenceNotSubmitted)?;
        if let Some((existing_decision, existing_time)) = assignment.votes.get(&verifier_operator) {
            return if existing_decision == &decision && existing_time == &time {
                Ok(assignment.outcome)
            } else {
                Err(WorkError::DuplicateVerifierVote)
            };
        }
        if assignment.outcome != WorkOutcome::Pending {
            return Err(WorkError::OutcomeAlreadyFinal);
        }
        time.validate_shape()?;
        self.validate_fresh_time(&time)?;
        validate_assignment_time(assignment, &time)?;
        let now_ms = time.unix_ms;
        if now_ms < assignment.admitted_time.unix_ms || now_ms < evidence.submitted_at_ms {
            return Err(WorkError::InvalidTransitionTime);
        }
        if now_ms >= assignment.funding.terminal_horizon_ms {
            return Err(WorkError::FundingHorizonElapsed);
        }
        if now_ms >= assignment.capacity.window_end_ms {
            return Err(WorkError::PhysicalHorizonElapsed);
        }
        if !assignment
            .manifest
            .verification
            .roster
            .contains(&verifier_operator)
            || verifier_operator == assignment.manifest.requester
            || verifier_operator == assignment.parties.scheduler
            || verifier_operator == assignment.parties.provider
            || verifier_operator == assignment.parties.beneficiary
        {
            return Err(WorkError::VerifierConflict);
        }
        if let ValidationDecision::Accept { accepted_units } = decision
            && (accepted_units == 0
                || accepted_units > evidence.claimed_units
                || accepted_units > assignment.funding.max_units)
        {
            return Err(WorkError::InvalidAcceptedUnits);
        }
        let canonical = canonical_validation_vote(
            assignment_id,
            verifier_operator,
            decision,
            evidence.output_commitment,
            &time,
        );
        let retained_bytes = retained_transition_bytes(&canonical, &time, 0)?;
        self.ensure_state_growth(0, 0, retained_bytes)?;
        if !transition_verifier.verify_authenticated_work_transition(&canonical, &time) {
            return Err(WorkError::InvalidTransitionAuthorization);
        }
        let mut proposed_votes: BTreeMap<_, _> = assignment
            .votes
            .iter()
            .map(|(operator, (vote, _))| (*operator, *vote))
            .collect();
        proposed_votes.insert(verifier_operator, decision);
        let outcome = terminal_outcome(&proposed_votes, assignment.manifest.verification.quorum);
        let assignment = self
            .assignments
            .get_mut(&assignment_id)
            .ok_or(WorkError::UnknownAssignment)?;
        assignment
            .votes
            .insert(verifier_operator, (decision, time.clone()));
        assignment.outcome = outcome;
        assignment.last_transition = time.watermark();
        self.authenticated_time_watermark = Some(time.watermark());
        self.commit_retained_bytes(retained_bytes);
        Ok(outcome)
    }

    /// Creates or returns the exact one-use permit for accepted work.
    ///
    /// # Errors
    ///
    /// Rejects unknown/non-accepted assignments, non-monotonic authenticated
    /// time, fresh handoffs at/after the funding or physical horizon, reused
    /// permit IDs, or a competing transition after the first handoff. An exact
    /// retained retry returns the previously issued permit even after horizons
    /// or verifier-key rotation.
    #[allow(clippy::needless_pass_by_value)]
    pub fn issue_earned_permit<V: WorkTransitionVerifier>(
        &mut self,
        assignment_id: WorkId,
        permit_id: WorkId,
        time: AuthenticatedWorkTime,
        verifier: &V,
    ) -> Result<EarnedWorkPermit<S>, WorkError> {
        let assignment = self
            .assignments
            .get(&assignment_id)
            .ok_or(WorkError::UnknownAssignment)?;
        if let Some((existing, existing_time)) = &assignment.permit {
            return if existing.permit_id == permit_id && existing_time == &time {
                Ok(existing.clone())
            } else {
                Err(WorkError::CompetingPermit)
            };
        }
        let (evidence, _) = assignment
            .evidence
            .as_ref()
            .ok_or(WorkError::EvidenceNotSubmitted)?;
        time.validate_shape()?;
        self.validate_fresh_time(&time)?;
        validate_assignment_time(assignment, &time)?;
        let now_ms = time.unix_ms;
        if now_ms < assignment.admitted_time.unix_ms || now_ms < evidence.submitted_at_ms {
            return Err(WorkError::InvalidTransitionTime);
        }
        if now_ms >= assignment.funding.terminal_horizon_ms {
            return Err(WorkError::FundingHorizonElapsed);
        }
        if now_ms >= assignment.capacity.window_end_ms {
            return Err(WorkError::PhysicalHorizonElapsed);
        }
        if self.consumed_permits.contains(&permit_id) {
            return Err(WorkError::PermitAlreadyUsed);
        }
        let WorkOutcome::Accepted { units } = assignment.outcome else {
            return Err(WorkError::WorkNotAccepted);
        };
        let permit = EarnedWorkPermit {
            permit_id,
            assignment_id,
            beneficiary: assignment.parties.beneficiary,
            resource: assignment.manifest.resource,
            compatibility: assignment.manifest.compatibility.clone(),
            units,
            terminal_horizon_ms: assignment.funding.terminal_horizon_ms,
        };
        let canonical = canonical_earned_permit(
            assignment_id,
            permit.clone(),
            evidence.output_commitment,
            &time,
        );
        let retained_bytes = retained_transition_bytes(&canonical, &time, 1)?;
        self.ensure_state_growth(0, 1, retained_bytes)?;
        if !verifier.verify_authenticated_work_transition(&canonical, &time) {
            return Err(WorkError::InvalidTransitionAuthorization);
        }
        let assignment = self
            .assignments
            .get_mut(&assignment_id)
            .ok_or(WorkError::UnknownAssignment)?;
        self.consumed_permits.insert(permit_id);
        assignment.permit = Some((permit.clone(), time.clone()));
        assignment.last_transition = time.watermark();
        self.authenticated_time_watermark = Some(time.watermark());
        self.commit_retained_bytes(retained_bytes);
        Ok(permit)
    }

    /// Returns the global authenticated-time/authority floor. Production
    /// full-state reconstruction must restore this value before fresh input.
    #[must_use]
    pub const fn authenticated_time_watermark(&self) -> Option<WorkTimeWatermark> {
        self.authenticated_time_watermark
    }

    /// Returns the immutable limits for this coordinator epoch.
    #[must_use]
    pub const fn limits(&self) -> WorkCoordinatorLimits {
        self.limits
    }

    /// Returns deterministic logical control bytes retained by this state.
    #[must_use]
    pub const fn retained_control_bytes(&self) -> u64 {
        self.retained_control_bytes
    }

    /// Returns the number of retained assignments.
    #[must_use]
    pub fn assignment_count(&self) -> usize {
        self.assignments.len()
    }

    /// Returns the total funding/capacity/manifest/permit one-use records.
    #[must_use]
    pub fn tombstone_count(&self) -> usize {
        self.consumed_budgets.len()
            + self.consumed_capacity.len()
            + self.consumed_manifests.len()
            + self.consumed_permits.len()
    }

    /// Returns the current outcome without revealing task plaintext.
    #[must_use]
    pub fn outcome(&self, assignment_id: WorkId) -> Option<WorkOutcome> {
        self.assignments
            .get(&assignment_id)
            .map(|assignment| assignment.outcome)
    }

    /// Returns the retained authenticated coordinates for an issued
    /// provisional permit.
    ///
    /// The result is an audit/replay input only. It does not make the permit
    /// externally final and does not authorize economic issuance.
    #[must_use]
    pub fn earned_work_receipt(&self, assignment_id: WorkId) -> Option<EarnedWorkReceipt<S>> {
        let assignment = self.assignments.get(&assignment_id)?;
        let (permit, authenticated_time) = assignment.permit.as_ref()?;
        let (evidence, _) = assignment.evidence.as_ref()?;
        Some(EarnedWorkReceipt {
            permit: permit.clone(),
            output_commitment: evidence.output_commitment,
            authenticated_time: authenticated_time.clone(),
        })
    }

    fn ensure_state_growth(
        &self,
        assignment_delta: usize,
        tombstone_delta: usize,
        byte_delta: u64,
    ) -> Result<(), WorkError> {
        let assignments = self
            .assignments
            .len()
            .checked_add(assignment_delta)
            .ok_or(WorkError::ArithmeticOverflow)?;
        if assignments > self.limits.max_assignments {
            return Err(WorkError::AssignmentLimitReached);
        }
        let tombstones = self
            .tombstone_count()
            .checked_add(tombstone_delta)
            .ok_or(WorkError::ArithmeticOverflow)?;
        if tombstones > self.limits.max_tombstones {
            return Err(WorkError::TombstoneLimitReached);
        }
        self.ensure_retained_bytes(byte_delta)
    }

    fn ensure_retained_bytes(&self, byte_delta: u64) -> Result<(), WorkError> {
        let retained = self
            .retained_control_bytes
            .checked_add(byte_delta)
            .ok_or(WorkError::ArithmeticOverflow)?;
        if retained > self.limits.max_retained_control_bytes {
            return Err(WorkError::RetainedControlBytesLimitReached);
        }
        Ok(())
    }

    fn commit_retained_bytes(&mut self, byte_delta: u64) {
        self.retained_control_bytes = self
            .retained_control_bytes
            .checked_add(byte_delta)
            .expect("retained work bytes were preflighted");
    }

    fn validate_fresh_time(&self, time: &AuthenticatedWorkTime) -> Result<(), WorkError> {
        if let Some(current) = self.authenticated_time_watermark {
            if time.unix_ms < current.unix_ms {
                return Err(WorkError::AuthenticatedTimeRollback);
            }
            if time.authority_epoch < current.authority_epoch {
                return Err(WorkError::AuthenticatedAuthorityEpochRollback);
            }
        }
        Ok(())
    }
}

fn retained_runner_bytes<S: AsRef<str>>(runner: &RunnerId<S>) -> Result<u64, WorkError> {
    u64::try_from(runner.text().len())
        .map_err(|_| WorkError::ArithmeticOverflow)?
        .checked_add(RETAINED_RECORD_OVERHEAD_BYTES)
        .ok_or(WorkError::ArithmeticOverflow)
}

fn retained_transition_bytes(
    canonical: &[u8],
    time: &AuthenticatedWorkTime,
    tombstones: usize,
) -> Result<u64, WorkError> {
    let canonical_bytes =
        u64::try_from(canonical.len()).map_err(|_| WorkError::ArithmeticOverflow)?;
    let proof_bytes =
        u64::try_from(time.evidence.len()).map_err(|_| WorkError::ArithmeticOverflow)?;
    let tombstone_bytes = u64::try_from(tombstones)
        .map_err(|_| WorkError::ArithmeticOverflow)?
        .checked_mul(RETAINED_TOMBSTONE_BYTES)
        .ok_or(WorkError::ArithmeticOverflow)?;
    canonical_bytes
        .checked_add(proof_bytes)
        .and_then(|value| value.checked_add(RETAINED_RECORD_OVERHEAD_BYTES))
        .and_then(|value| value.checked_add(tombstone_bytes))
        .ok_or(WorkError::ArithmeticOverflow)
}

fn validate_assignment_time<S>(
    assignment: &AssignmentRecord<S>,
    time: &AuthenticatedWorkTime,
) -> Result<(), WorkError> {
    if time.unix_ms < assignment.last_transition.unix_ms {
        return Err(WorkError::AuthenticatedTimeRollback);
    }
    if time.authority_epoch < assignment.last_transition.authority_epoch {
        return Err(WorkError::AuthenticatedAuthorityEpochRollback);
    }
    Ok(())
}

/// Canonical bytes authenticated for one fresh assignment transition.
#[must_use]
pub fn canonical_assignment_transition<S: AsRef<str>>(
    assignment_id: WorkId,
    manifest: &WorkUnitManifest<S>,
    funding: FundingAuthorization<S>,
    capacity: ProviderCapacityAuthorization<S>,
    parties: AssignmentParties,
    unix_ms: u64,
    authority_epoch: u64,
) -> Vec<u8> {
    let mut bytes = b"wobbegong/work-assignment-transition/v1".to_vec();
    put_work_id(&mut bytes, assignment_id);
    put_manifest(&mut bytes, manifest);
    put_funding(&mut bytes, funding);
    put_capacity(&mut bytes, capacity);
    put_operator(&mut bytes, parties.scheduler);
    put_operator(&mut bytes, parties.provider);
    put_operator(&mut bytes, parties.beneficiary);
    put_time_coordinates(&mut bytes, unix_ms, authority_epoch);
    bytes
}

/// Canonical bytes authenticated by the assigned provider for one evidence
/// submission.
#[must_use]
pub fn canonical_evidence_transition(
    assignment_id: WorkId,
    evidence: WorkEvidence,
    unix_ms: u64,
    authority_epoch: u64,
) -> Vec<u8> {
    let mut bytes = b"wobbegong/work-evidence-transition/v1".to_vec();
    put_work_id(&mut bytes, assignment_id);
    put_operator(&mut bytes, evidence.provider);
    bytes.extend_from_slice(&evidence.output_commitment);
    bytes.extend_from_slice(&evidence.claimed_units.to_be_bytes());
    bytes.extend_from_slice(&evidence.submitted_at_ms.to_be_bytes());
    put_time_coordinates(&mut bytes, unix_ms, authority_epoch);
    bytes
}

/// Canonical bytes authenticated by one exact verifier operator for one vote.
#[must_use]
pub fn canonical_validation_transition(
    assignment_id: WorkId,
    verifier: OperatorId,
    decision: ValidationDecision,
    evidence_commitment: [u8; 32],
    unix_ms: u64,
    authority_epoch: u64,
) -> Vec<u8> {
    let mut bytes = b"wobbegong/work-validation-transition/v1".to_vec();
    put_work_id(&mut bytes, assignment_id);
    put_operator(&mut bytes, verifier);
    bytes.extend_from_slice(&evidence_commitment);
    match decision {
        ValidationDecision::Accept { accepted_units } => {
            bytes.push(1);
            bytes.extend_from_slice(&accepted_units.to_be_bytes());
        }
        ValidationDecision::Reject => bytes.push(2),
        ValidationDecision::Inconclusive => bytes.push(3),
    }
    put_time_coordinates(&mut bytes, unix_ms, authority_epoch);
    bytes
}

/// Canonical bytes authenticated for one provisional earned-work handoff.
#[must_use]
#[allow(clippy::needless_pass_by_value)]
pub fn canonical_earned_permit_transition<S: AsRef<str>>(
    permit: EarnedWorkPermit<S>,
    evidence_commitment: [u8; 32],
    unix_ms: u64,
    authority_epoch: u64,
) -> Vec<u8> {
    let mut bytes = b"wobbegong/work-earned-permit-transition/v1".to_vec();
    put_work_id(&mut bytes, permit.permit_id);
    put_work_id(&mut bytes, permit.assignment_id);
    put_operator(&mut bytes, permit.beneficiary);
    put_resource(&mut bytes, permit.resource);
    put_string(&mut bytes, permit.compatibility.text());
    bytes.extend_from_slice(&permit.units.to_be_bytes());
    bytes.extend_from_slice(&permit.terminal_horizon_ms.to_be_bytes());
    bytes.extend_from_slice(&evidence_commitment);
    put_time_coordinates(&mut bytes, unix_ms, authority_epoch);
    bytes
}

fn canonical_assignment<S: AsRef<str>>(
    assignment_id: WorkId,
    manifest: &WorkUnitManifest<S>,
    funding: FundingAuthorization<S>,
    capacity: ProviderCapacityAuthorization<S>,
    parties: AssignmentParties,
    time: &AuthenticatedWorkTime,
) -> Vec<u8> {
    canonical_assignment_transition(
        assignment_id,
        manifest,
        funding,
        capacity,
        parties,
        time.unix_ms,
        time.authority_epoch,
    )
}

fn canonical_evidence_submission(
    assignment_id: WorkId,
    evidence: WorkEvidence,
    time: &AuthenticatedWorkTime,
) -> Vec<u8> {
    canonical_evidence_transition(assignment_id, evidence, time.unix_ms, time.authority_epoch)
}

fn canonical_validation_vote(
    assignment_id: WorkId,
    verifier: OperatorId,
    decision: ValidationDecision,
    evidence_commitment: [u8; 32],
    time: &AuthenticatedWorkTime,
) -> Vec<u8> {
    canonical_validation_transition(
        assignment_id,
        verifier,
        decision,
        evidence_commitment,
        time.unix_ms,
        time.authority_epoch,
    )
}

fn canonical_earned_permit<S: AsRef<str>>(
    _assignment_id: WorkId,
    permit: EarnedWorkPermit<S>,
    evidence_commitment: [u8; 32],
    time: &AuthenticatedWorkTime,
) -> Vec<u8> {
    canonical_earned_permit_transition(
        permit,
        evidence_commitment,
        time.unix_ms,
        time.authority_epoch,
    )
}

fn put_manifest<S: AsRef<str>>(bytes: &mut Vec<u8>, manifest: &WorkUnitManifest<S>) {
    put_work_id(bytes, manifest.manifest_id);
    put_operator(bytes, manifest.requester);
    put_string(bytes, manifest.runner.text());
    put_resource(bytes, manifest.resource);
    put_string(bytes, manifest.compatibility.text());
    bytes.extend_from_slice(&manifest.issuance_ceiling.to_be_bytes());
    bytes.extend_from_slice(&manifest.deadline_ms.to_be_bytes());
    bytes.extend_from_slice(&manifest.max_copies.to_be_bytes());
    bytes.extend_from_slice(&manifest.input_commitment);
    bytes.extend_from_slice(&manifest.output_schema_commitment);
    bytes.push(match manifest.data_policy {
        DataPolicy::PublicNonSensitive => 1,
        DataPolicy::CiphertextOnly => 2,
    });
    bytes.extend_from_slice(
        &u32::try_from(manifest.verification.roster.len())
            .expect("verifier roster is hard bounded")
            .to_be_bytes(),
    );
    for operator in &manifest.verification.roster {
        put_operator(bytes, *operator);
    }
    bytes.extend_from_slice(
        &u64::try_from(manifest.verification.quorum)
            .expect("verifier quorum is hard bounded")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(
        &u64::try_from(manifest.verification.max_byzantine)
            .expect("Byzantine bound is hard bounded")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(
        &u64::try_from(manifest.verification.max_unavailable)
            .expect("unavailability bound is hard bounded")
            .to_be_bytes(),
    );
    put_string(bytes, manifest.verification.comparator.as_ref());
}

#[allow(clippy::needless_pass_by_value)]
fn put_funding<S: AsRef<str>>(bytes: &mut Vec<u8>, funding: FundingAuthorization<S>) {
    put_work_id(bytes, funding.budget_id);
    put_operator(bytes, funding.requester);
    put_resource(bytes, funding.resource);
    put_string(bytes, funding.compatibility.text());
    bytes.extend_from_slice(&funding.max_units.to_be_bytes());
    bytes.extend_from_slice(&funding.terminal_horizon_ms.to_be_bytes());
    bytes.push(u8::from(funding.anchor_final));
}

#[allow(clippy::needless_pass_by_value)]
fn put_capacity<S: AsRef<str>>(bytes: &mut Vec<u8>, capacity: ProviderCapacityAuthorization<S>) {
    put_work_id(bytes, capacity.reservation_id);
    put_operator(bytes, capacity.provider);
    put_resource(bytes, capacity.resource);
    put_string(bytes, capacity.compatibility.text());
    bytes.extend_from_slice(&capacity.window_start_ms.to_be_bytes());
    bytes.extend_from_slice(&capacity.window_end_ms.to_be_bytes());
    bytes.extend_from_slice(&capacity.ledger_generation.to_be_bytes());
    bytes.push(match capacity.finality {
        CapacityFinality::Proposed => 0,
        CapacityFinality::InstallationLedgerCommitted => 1,
    });
}

fn put_work_id(bytes: &mut Vec<u8>, id: WorkId) {
    bytes.extend_from_slice(&id.get().to_be_bytes());
}

fn put_operator(bytes: &mut Vec<u8>, operator: OperatorId) {
    bytes.extend_from_slice(operator.as_bytes());
}

fn put_resource(bytes: &mut Vec<u8>, resource: ResourceKind) {
    bytes.push(match resource {
        ResourceKind::SharedStore => 1,
        ResourceKind::Bandwidth => 2,
        ResourceKind::Cpu => 3,
        ResourceKind::Gpu => 4,
    });
}

fn put_string(bytes: &mut Vec<u8>, value: &str) {
    bytes.extend_from_slice(
        &u32::try_from(value.len())
            .expect("work identifier is hard bounded")
            .to_be_bytes(),
    );
    bytes.extend_from_slice(value.as_bytes());
}

fn put_time_coordinates(bytes: &mut Vec<u8>, unix_ms: u64, authority_epoch: u64) {
    bytes.extend_from_slice(&unix_ms.to_be_bytes());
    bytes.extend_from_slice(&authority_epoch.to_be_bytes());
}

fn terminal_outcome(
    votes: &BTreeMap<OperatorId, ValidationDecision>,
    quorum: usize,
) -> WorkOutcome {
    let mut accepting_counts: BTreeMap<u128, usize> = BTreeMap::new();
    let mut rejects = 0_usize;
    for decision in votes.values() {
        match decision {
            ValidationDecision::Accept { accepted_units } => {
                *accepting_counts.entry(*accepted_units).or_default() += 1;
            }
            ValidationDecision::Reject => rejects += 1,
            ValidationDecision::Inconclusive => {}
        }
    }
    if let Some((units, _)) = accepting_counts
        .into_iter()
        .find(|(_, count)| *count >= quorum)
    {
        WorkOutcome::Accepted { units }
    } else if rejects >= quorum {
        WorkOutcome::Rejected
    } else {
        WorkOutcome::Pending
    }
}

/// Deterministic useful-work transition failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkError {
    /// A reserved zero identifier was supplied.
    ZeroIdentifier,
    /// Runner identifier is malformed.
    InvalidRunnerId,
    /// Compatibility identifier is malformed.
    InvalidCompatibilityClass,
    /// Verifier quorum or fault assumptions are invalid.
    InvalidVerifierPolicy,
    /// Checked arithmetic failed.
    ArithmeticOverflow,
    /// Configured coordinator limits are zero or above hard protocol ceilings.
    InvalidCoordinatorLimits,
    /// The retained reviewed-runner registry reached its pinned ceiling.
    RunnerLimitReached,
    /// The retained assignment registry reached its pinned ceiling.
    AssignmentLimitReached,
    /// The retained one-use source/permit registry reached its pinned ceiling.
    TombstoneLimitReached,
    /// Retained logical control records and proofs reached their byte ceiling.
    RetainedControlBytesLimitReached,
    /// Manifest fields are empty or inconsistent.
    MalformedManifest,
    /// M0 does not admit replicated copies without cumulative issuance state.
    MultipleCopiesUnsupported,
    /// Authenticated time coordinates or bounded evidence are malformed.
    InvalidAuthenticatedTime,
    /// Fresh transition time moved behind the retained global/assignment floor.
    AuthenticatedTimeRollback,
    /// Fresh authority epoch moved behind the retained global/assignment floor.
    AuthenticatedAuthorityEpochRollback,
    /// Assignment source/time proof or policy binding is invalid.
    InvalidAssignmentAuthorization,
    /// A different assignment already consumed the funding or capacity source.
    AssignmentSourceAlreadyConsumed,
    /// Assignment-source persistence completed ambiguously and cannot authorize.
    AssignmentAuthorizationIndeterminate,
    /// The work deadline or funding terminal horizon has already arrived.
    AdmissionExpired,
    /// Assignment identifier exists with different immutable inputs.
    DuplicateAssignment,
    /// Runner has not passed the external runtime review/allowlist.
    RunnerNotAllowlisted,
    /// Purpose-created funding was already allocated.
    FundingAlreadyUsed,
    /// Installation-wide physical capacity was already assigned.
    CapacityAlreadyUsed,
    /// Manifest was already assigned in this initial single-copy profile.
    ManifestAlreadyAssigned,
    /// Funding is not externally final.
    FundingNotFinal,
    /// Funding type, amount, requester, or horizon does not match.
    FundingMismatch,
    /// Physical provider capacity has not durably committed.
    CapacityNotCommitted,
    /// Physical provider capacity is malformed, not yet active, or expired.
    CapacityWindowInactive,
    /// Physical capacity does not match provider, class, or deadline.
    CapacityMismatch,
    /// Requester/provider/beneficiary roles make demand self-created.
    SelfCreatedOrConflictedDemand,
    /// Conflicts leave fewer eligible verifier buckets than the quorum.
    InsufficientIndependentVerifiers,
    /// Assignment does not exist.
    UnknownAssignment,
    /// Provider already submitted evidence.
    DuplicateEvidence,
    /// Evidence came from another provider bucket.
    WrongProvider,
    /// Evidence is late, empty, or above its allocation.
    InvalidEvidence,
    /// Evidence timestamp differs from authenticated command time or lies
    /// outside the admitted physical execution window.
    InvalidEvidenceTime,
    /// Provider evidence, verifier vote, or permit transition proof is invalid.
    InvalidTransitionAuthorization,
    /// No evidence is available to validate.
    EvidenceNotSubmitted,
    /// Verifier is absent from the roster or has a conflicting role.
    VerifierConflict,
    /// Verifier already voted on this assignment.
    DuplicateVerifierVote,
    /// Accepted units are zero or above evidence/funding.
    InvalidAcceptedUnits,
    /// Authenticated command time is zero or moves backward relative to the
    /// assignment's admission, evidence, or last successful transition.
    InvalidTransitionTime,
    /// The funding terminal horizon has arrived; no fresh value transition may
    /// be created.
    FundingHorizonElapsed,
    /// The physical-capacity horizon has arrived; no fresh transition may be
    /// created.
    PhysicalHorizonElapsed,
    /// A terminal accepting/rejecting quorum already committed.
    OutcomeAlreadyFinal,
    /// Permit identifier already belongs to another assignment.
    PermitAlreadyUsed,
    /// A different permit was already issued for this assignment.
    CompetingPermit,
    /// Work has not reached an accepting quorum.
    WorkNotAccepted,
}

impl Display for WorkError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::ZeroIdentifier => "identifier must be nonzero",
            Self::InvalidRunnerId => "runner identifier is invalid",
            Self::InvalidCompatibilityClass => "compatibility class is invalid",
            Self::InvalidVerifierPolicy => "verifier policy is unsafe or unavailable",
            Self::ArithmeticOverflow => "useful-work arithmetic overflow",
            Self::InvalidCoordinatorLimits => "work coordinator limits are invalid",
            Self::RunnerLimitReached => "work runner registry reached its retained limit",
            Self::AssignmentLimitReached => "work assignment registry reached its retained limit",
            Self::TombstoneLimitReached => "work one-use registry reached its retained limit",
            Self::RetainedControlBytesLimitReached => {
                "work retained control bytes reached their limit"
            }
            Self::MalformedManifest => "work manifest is malformed",
            Self::MultipleCopiesUnsupported => {
                "multi-copy work is disabled until cumulative accounting is implemented"
            }
            Self::InvalidAuthenticatedTime => "authenticated work time or evidence is malformed",
            Self::AuthenticatedTimeRollback => {
                "authenticated work time moved behind the retained watermark"
            }
            Self::AuthenticatedAuthorityEpochRollback => {
                "authenticated work authority epoch moved behind the retained watermark"
            }
            Self::InvalidAssignmentAuthorization => {
                "assignment source or authenticated-time proof is invalid"
            }
            Self::AssignmentSourceAlreadyConsumed => {
                "assignment funding or capacity source was already consumed"
            }
            Self::AssignmentAuthorizationIndeterminate => {
                "assignment source persistence is indeterminate"
            }
            Self::AdmissionExpired => "work or funding admission horizon has expired",
            Self::DuplicateAssignment => {
                "assignment identifier exists with different immutable inputs"
            }
            Self::RunnerNotAllowlisted => "runner is not allowlisted",
            Self::FundingAlreadyUsed => "funding authorization was already consumed",
            Self::CapacityAlreadyUsed => "physical capacity authorization was already consumed",
            Self::ManifestAlreadyAssigned => "manifest was already assigned",
            Self::FundingNotFinal => "funding is not anchor-final",
            Self::FundingMismatch => "funding does not match the work manifest",
            Self::CapacityNotCommitted => "physical provider capacity is not committed",
            Self::CapacityWindowInactive => {
                "physical provider capacity window is not currently active"
            }
            Self::CapacityMismatch => "physical capacity does not match the assignment",
            Self::SelfCreatedOrConflictedDemand => "demand is self-created or role-conflicted",
            Self::InsufficientIndependentVerifiers => "insufficient independent verifiers",
            Self::UnknownAssignment => "assignment does not exist",
            Self::DuplicateEvidence => "provider evidence was already submitted",
            Self::WrongProvider => "evidence came from the wrong provider",
            Self::InvalidEvidence => "provider evidence is invalid",
            Self::InvalidEvidenceTime => {
                "provider evidence time is unauthenticated or outside its window"
            }
            Self::InvalidTransitionAuthorization => {
                "work role command or authenticated-time proof is invalid"
            }
            Self::EvidenceNotSubmitted => "provider evidence is not available",
            Self::VerifierConflict => "verifier is ineligible or conflicted",
            Self::DuplicateVerifierVote => "verifier already voted",
            Self::InvalidAcceptedUnits => "accepted units exceed evidence or funding",
            Self::InvalidTransitionTime => "authenticated transition time is invalid",
            Self::FundingHorizonElapsed => "funding terminal horizon has elapsed",
            Self::PhysicalHorizonElapsed => "physical-capacity horizon has elapsed",
            Self::OutcomeAlreadyFinal => "work outcome is already final",
            Self::PermitAlreadyUsed => "permit identifier was already used",
            Self::CompetingPermit => "a competing earned-work permit already exists",
            Self::WorkNotAccepted => "work has not reached an accepting quorum",
        })
    }
}

impl Error for WorkError {}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    const TEST_AUTHORITY_EPOCH: u64 = 7;

    #[derive(Default)]
    struct TestVerifier;

    impl WorkTransitionVerifier for TestVerifier {
        fn verify_authenticated_work_transition(
            &self,
            canonical_transition: &[u8],
            time: &AuthenticatedWorkTime,
        ) -> bool {
            !canonical_transition.is_empty() && time.evidence == canonical_transition
        }
    }

    impl WorkAssignmentVerifier for TestVerifier {
        fn verify_and_consume_assignment(
            &mut self,
            canonical_assignment: &[u8],
            time: &AuthenticatedWorkTime,
        ) -> Result<(), WorkAssignmentRejection> {
            if self.verify_authenticated_work_transition(canonical_assignment, time) {
                Ok(())
            } else {
                Err(WorkAssignmentRejection::InvalidProofOrPolicy)
            }
        }
    }

    struct PanicVerifier;

    impl WorkTransitionVerifier for PanicVerifier {
        fn verify_authenticated_work_transition(
            &self,
            _canonical_transition: &[u8],
            _time: &AuthenticatedWorkTime,
        ) -> bool {
            panic!("exact retained retry reached a rotated verifier")
        }
    }

    impl WorkAssignmentVerifier for PanicVerifier {
        fn verify_and_consume_assignment(
            &mut self,
            _canonical_assignment: &[u8],
            _time: &AuthenticatedWorkTime,
        ) -> Result<(), WorkAssignmentRejection> {
            panic!("exact retained assignment retry reached a rotated verifier")
        }
    }

    struct CountingRejectVerifier(Cell<usize>);

    impl WorkTransitionVerifier for CountingRejectVerifier {
        fn verify_authenticated_work_transition(
            &self,
            _canonical_transition: &[u8],
            _time: &AuthenticatedWorkTime,
        ) -> bool {
            self.0.set(self.0.get() + 1);
            false
        }
    }

    struct RejectAssignmentVerifier {
        calls: usize,
        rejection: WorkAssignmentRejection,
    }

    impl WorkAssignmentVerifier for RejectAssignmentVerifier {
        fn verify_and_consume_assignment(
            &mut self,
            _canonical_assignment: &[u8],
            _time: &AuthenticatedWorkTime,
        ) -> Result<(), WorkAssignmentRejection> {
            self.calls += 1;
            Err(self.rejection)
        }
    }

    fn signed_time(canonical: Vec<u8>, now_ms: u64, authority_epoch: u64) -> AuthenticatedWorkTime {
        AuthenticatedWorkTime::new(now_ms, authority_epoch, canonical)
            .expect("valid authenticated-time fixture")
    }

    fn assignment_time(
        assignment_id: WorkId,
        manifest: &WorkUnitManifest,
        funding: FundingAuthorization,
        capacity: ProviderCapacityAuthorization,
        parties: AssignmentParties,
        now_ms: u64,
        authority_epoch: u64,
    ) -> AuthenticatedWorkTime {
        signed_time(
            canonical_assignment_transition(
                assignment_id,
                manifest,
                funding,
                capacity,
                parties,
                now_ms,
                authority_epoch,
            ),
            now_ms,
            authority_epoch,
        )
    }

    fn assign_at(
        coordinator: &mut WorkCoordinator,
        assignment_id: WorkId,
        manifest: WorkUnitManifest,
        funding: FundingAuthorization,
        capacity: ProviderCapacityAuthorization,
        parties: AssignmentParties,
        now_ms: u64,
    ) -> Result<(), WorkError> {
        let time = assignment_time(
            assignment_id,
            &manifest,
            funding,
            capacity,
            parties,
            now_ms,
            TEST_AUTHORITY_EPOCH,
        );
        coordinator.assign(
            assignment_id,
            manifest,
            funding,
            capacity,
            parties,
            time,
            &mut TestVerifier,
        )
    }

    fn submit_at(
        coordinator: &mut WorkCoordinator,
        assignment_id: WorkId,
        evidence: WorkEvidence,
        now_ms: u64,
    ) -> Result<(), WorkError> {
        let time = signed_time(
            canonical_evidence_transition(assignment_id, evidence, now_ms, TEST_AUTHORITY_EPOCH),
            now_ms,
            TEST_AUTHORITY_EPOCH,
        );
        coordinator.submit_evidence(assignment_id, evidence, time, &TestVerifier)
    }

    fn validate_at(
        coordinator: &mut WorkCoordinator,
        assignment_id: WorkId,
        verifier: OperatorId,
        decision: ValidationDecision,
        now_ms: u64,
    ) -> Result<WorkOutcome, WorkError> {
        let evidence_commitment = coordinator
            .assignments
            .get(&assignment_id)
            .and_then(|assignment| assignment.evidence.as_ref())
            .map_or([0; 32], |(evidence, _)| evidence.output_commitment);
        let time = signed_time(
            canonical_validation_transition(
                assignment_id,
                verifier,
                decision,
                evidence_commitment,
                now_ms,
                TEST_AUTHORITY_EPOCH,
            ),
            now_ms,
            TEST_AUTHORITY_EPOCH,
        );
        coordinator.validate(assignment_id, verifier, decision, time, &TestVerifier)
    }

    fn permit_at(
        coordinator: &mut WorkCoordinator,
        assignment_id: WorkId,
        permit_id: WorkId,
        now_ms: u64,
    ) -> Result<EarnedWorkPermit, WorkError> {
        let assignment = coordinator
            .assignments
            .get(&assignment_id)
            .ok_or(WorkError::UnknownAssignment)?;
        let evidence_commitment = assignment
            .evidence
            .as_ref()
            .map(|(evidence, _)| evidence.output_commitment)
            .ok_or(WorkError::EvidenceNotSubmitted)?;
        let WorkOutcome::Accepted { units } = assignment.outcome else {
            // The production method owns the authoritative error and still
            // receives a well-shaped, deliberately nonauthorizing proof.
            return coordinator.issue_earned_permit(
                assignment_id,
                permit_id,
                signed_time(vec![1], now_ms, TEST_AUTHORITY_EPOCH),
                &TestVerifier,
            );
        };
        let permit = EarnedWorkPermit {
            permit_id,
            assignment_id,
            beneficiary: assignment.parties.beneficiary,
            resource: assignment.manifest.resource,
            compatibility: assignment.manifest.compatibility,
            units,
            terminal_horizon_ms: assignment.funding.terminal_horizon_ms,
        };
        let time = signed_time(
            canonical_earned_permit_transition(
                permit,
                evidence_commitment,
                now_ms,
                TEST_AUTHORITY_EPOCH,
            ),
            now_ms,
            TEST_AUTHORITY_EPOCH,
        );
        coordinator.issue_earned_permit(assignment_id, permit_id, time, &TestVerifier)
    }

    fn id(value: u128) -> WorkId {
        WorkId::new(value).expect("nonzero fixture")
    }

    fn operator(byte: u8) -> OperatorId {
        OperatorId::from_policy_digest([byte; 32]).expect("nonzero fixture")
    }

    fn indexed_operator(index: usize) -> OperatorId {
        let value = u64::try_from(index).expect("fixture index fits u64") + 1;
        let mut bytes = [0_u8; 32];
        bytes[24..].copy_from_slice(&value.to_be_bytes());
        OperatorId::from_policy_digest(bytes).expect("nonzero fixture")
    }

    fn runner() -> RunnerId {
        RunnerId::new("fixed-cpu-sha256-v1").expect("valid fixture")
    }

    fn alternate_runner() -> RunnerId {
        RunnerId::new("fixed-cpu-blake3-v1").expect("valid fixture")
    }

    fn compatibility() -> CompatibilityClass {
        CompatibilityClass::new("cpu:x86_64:deterministic-v1").expect("valid fixture")
    }

    fn policy() -> VerificationPolicy {
        VerificationPolicy {
            roster: BTreeSet::from([
                operator(10),
                operator(11),
                operator(12),
                operator(13),
                operator(14),
                operator(15),
            ]),
            quorum: 4,
            max_byzantine: 1,
            max_unavailable: 1,
            comparator: "exact-output-v1",
        }
    }

    fn manifest() -> WorkUnitManifest {
        WorkUnitManifest {
            manifest_id: id(1),
            requester: operator(1),
            runner: runner(),
            resource: ResourceKind::Cpu,
            compatibility: compatibility(),
            issuance_ceiling: 1_000,
            deadline_ms: 5_000,
            max_copies: 1,
            input_commitment: [1; 32],
            output_schema_commitment: [2; 32],
            data_policy: DataPolicy::PublicNonSensitive,
            verification: policy(),
        }
    }

    fn funding() -> FundingAuthorization {
        FundingAuthorization {
            budget_id: id(2),
            requester: operator(1),
            resource: ResourceKind::Cpu,
            compatibility: compatibility(),
            max_units: 1_000,
            terminal_horizon_ms: 10_000,
            anchor_final: true,
        }
    }

    fn parties() -> AssignmentParties {
        AssignmentParties {
            scheduler: operator(2),
            provider: operator(3),
            beneficiary: operator(4),
        }
    }

    fn capacity() -> ProviderCapacityAuthorization {
        ProviderCapacityAuthorization {
            reservation_id: id(20),
            provider: operator(3),
            resource: ResourceKind::Cpu,
            compatibility: compatibility(),
            window_start_ms: 1_000,
            window_end_ms: 10_000,
            ledger_generation: 1,
            finality: CapacityFinality::InstallationLedgerCommitted,
        }
    }

    fn alternate_inputs(
        seed: u128,
    ) -> (
        WorkId,
        WorkUnitManifest,
        FundingAuthorization,
        ProviderCapacityAuthorization,
    ) {
        let mut manifest = manifest();
        manifest.manifest_id = id(seed);
        let mut funding = funding();
        funding.budget_id = id(seed + 1);
        let mut capacity = capacity();
        capacity.reservation_id = id(seed + 2);
        (id(seed + 3), manifest, funding, capacity)
    }

    fn assigned() -> WorkCoordinator {
        let mut coordinator = WorkCoordinator::default();
        coordinator.allow_runner(runner());
        assign_at(
            &mut coordinator,
            id(3),
            manifest(),
            funding(),
            capacity(),
            parties(),
            1_000,
        )
        .expect("valid assignment");
        coordinator
    }

    fn accepted_at(now_ms: u64) -> WorkCoordinator {
        let mut coordinator = assigned();
        submit_at(
            &mut coordinator,
            id(3),
            WorkEvidence {
                provider: operator(3),
                output_commitment: [8; 32],
                claimed_units: 900,
                submitted_at_ms: 4_000,
            },
            4_000,
        )
        .expect("valid evidence");
        for verifier in [operator(10), operator(11), operator(12)] {
            validate_at(
                &mut coordinator,
                id(3),
                verifier,
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                now_ms,
            )
            .expect("valid pending vote");
        }
        assert_eq!(
            validate_at(
                &mut coordinator,
                id(3),
                operator(13),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                now_ms,
            ),
            Ok(WorkOutcome::Accepted { units: 800 })
        );
        coordinator
    }

    #[test]
    fn verifier_policy_enforces_safety_and_liveness() {
        assert_eq!(policy().validate(), Ok(()));
        let mut unsafe_policy = policy();
        unsafe_policy.quorum = 3;
        assert_eq!(
            unsafe_policy.validate(),
            Err(WorkError::InvalidVerifierPolicy)
        );
        let mut unavailable = policy();
        unavailable.max_unavailable = 2;
        assert_eq!(
            unavailable.validate(),
            Err(WorkError::InvalidVerifierPolicy)
        );
    }

    #[test]
    fn coordinator_limits_reject_unsafe_configuration_and_bound_runners() {
        let invalid = WorkCoordinatorLimits {
            max_allowlisted_runners: HARD_MAX_ALLOWLISTED_RUNNERS + 1,
            ..WorkCoordinatorLimits::default()
        };
        assert_eq!(
            WorkCoordinator::<&'static str>::with_limits(invalid),
            Err(WorkError::InvalidCoordinatorLimits)
        );

        let limits = WorkCoordinatorLimits {
            max_allowlisted_runners: 1,
            max_assignments: 1,
            max_tombstones: 4,
            max_retained_control_bytes: HARD_MAX_RETAINED_WORK_CONTROL_BYTES,
        };
        let mut coordinator = WorkCoordinator::with_limits(limits).expect("valid tight limits");
        coordinator
            .try_allow_runner(runner())
            .expect("first reviewed runner fits");
        let at_limit = coordinator.clone();
        coordinator
            .try_allow_runner(runner())
            .expect("exact runner retry survives the limit");
        assert_eq!(coordinator, at_limit);
        assert_eq!(
            coordinator.try_allow_runner(alternate_runner()),
            Err(WorkError::RunnerLimitReached)
        );
        assert_eq!(coordinator, at_limit);
    }

    #[test]
    fn m0_rejects_multiple_copies_before_source_consumption() {
        let mut coordinator = WorkCoordinator::default();
        coordinator.allow_runner(runner());
        let mut replicated = manifest();
        replicated.max_copies = 2;
        let time = assignment_time(
            id(3),
            &replicated,
            funding(),
            capacity(),
            parties(),
            1_000,
            TEST_AUTHORITY_EPOCH,
        );
        let before = coordinator.clone();
        assert_eq!(
            coordinator.assign(
                id(3),
                replicated,
                funding(),
                capacity(),
                parties(),
                time,
                &mut PanicVerifier,
            ),
            Err(WorkError::MultipleCopiesUnsupported)
        );
        assert_eq!(coordinator, before);
    }

    #[test]
    fn assignment_limit_preserves_exact_retry_and_rejects_before_verifier() {
        let limits = WorkCoordinatorLimits {
            max_allowlisted_runners: 1,
            max_assignments: 1,
            max_tombstones: 4,
            max_retained_control_bytes: HARD_MAX_RETAINED_WORK_CONTROL_BYTES,
        };
        let mut coordinator = WorkCoordinator::with_limits(limits).expect("valid tight limits");
        coordinator.try_allow_runner(runner()).unwrap();
        assign_at(
            &mut coordinator,
            id(3),
            manifest(),
            funding(),
            capacity(),
            parties(),
            1_000,
        )
        .unwrap();
        assert_eq!(coordinator.assignment_count(), 1);
        assert_eq!(coordinator.tombstone_count(), 3);

        let exact_time = assignment_time(
            id(3),
            &manifest(),
            funding(),
            capacity(),
            parties(),
            1_000,
            TEST_AUTHORITY_EPOCH,
        );
        let at_limit = coordinator.clone();
        assert_eq!(
            coordinator.assign(
                id(3),
                manifest(),
                funding(),
                capacity(),
                parties(),
                exact_time,
                &mut PanicVerifier,
            ),
            Ok(())
        );
        assert_eq!(coordinator, at_limit);

        let (assignment_id, manifest, funding, capacity) = alternate_inputs(100);
        let fresh_time = assignment_time(
            assignment_id,
            &manifest,
            funding,
            capacity,
            parties(),
            1_001,
            TEST_AUTHORITY_EPOCH,
        );
        assert_eq!(
            coordinator.assign(
                assignment_id,
                manifest,
                funding,
                capacity,
                parties(),
                fresh_time,
                &mut PanicVerifier,
            ),
            Err(WorkError::AssignmentLimitReached)
        );
        assert_eq!(coordinator, at_limit);
    }

    #[test]
    fn retained_byte_limit_is_exact_atomic_and_precedes_transition_hook() {
        let assignment_id = id(3);
        let manifest = manifest();
        let funding = funding();
        let capacity = capacity();
        let parties = parties();
        let time = assignment_time(
            assignment_id,
            &manifest,
            funding,
            capacity,
            parties,
            1_000,
            TEST_AUTHORITY_EPOCH,
        );
        let canonical =
            canonical_assignment(assignment_id, &manifest, funding, capacity, parties, &time);
        let exact_limit = retained_runner_bytes(&runner())
            .and_then(|runner_bytes| {
                retained_transition_bytes(&canonical, &time, 3).and_then(|record_bytes| {
                    runner_bytes
                        .checked_add(record_bytes)
                        .ok_or(WorkError::ArithmeticOverflow)
                })
            })
            .expect("fixture retained bytes fit");
        let limits = WorkCoordinatorLimits {
            max_allowlisted_runners: 1,
            max_assignments: 1,
            max_tombstones: 4,
            max_retained_control_bytes: exact_limit,
        };
        let mut coordinator = WorkCoordinator::with_limits(limits).expect("valid exact limit");
        coordinator.try_allow_runner(runner()).unwrap();
        coordinator
            .assign(
                assignment_id,
                manifest,
                funding,
                capacity,
                parties,
                time,
                &mut TestVerifier,
            )
            .expect("boundary-sized assignment");
        assert_eq!(coordinator.retained_control_bytes(), exact_limit);

        let evidence = WorkEvidence {
            provider: operator(3),
            output_commitment: [8; 32],
            claimed_units: 900,
            submitted_at_ms: 4_000,
        };
        let evidence_time = signed_time(
            canonical_evidence_transition(assignment_id, evidence, 4_000, TEST_AUTHORITY_EPOCH),
            4_000,
            TEST_AUTHORITY_EPOCH,
        );
        let verifier = CountingRejectVerifier(Cell::new(0));
        let before = coordinator.clone();
        assert_eq!(
            coordinator.submit_evidence(assignment_id, evidence, evidence_time, &verifier),
            Err(WorkError::RetainedControlBytesLimitReached)
        );
        assert_eq!(verifier.0.get(), 0);
        assert_eq!(coordinator, before);
    }

    #[test]
    fn permit_tombstone_limit_rejects_before_transition_hook() {
        let limits = WorkCoordinatorLimits {
            max_allowlisted_runners: 1,
            max_assignments: 1,
            max_tombstones: 3,
            max_retained_control_bytes: HARD_MAX_RETAINED_WORK_CONTROL_BYTES,
        };
        let mut coordinator = WorkCoordinator::with_limits(limits).expect("valid tight limits");
        coordinator.try_allow_runner(runner()).unwrap();
        assign_at(
            &mut coordinator,
            id(3),
            manifest(),
            funding(),
            capacity(),
            parties(),
            1_000,
        )
        .unwrap();
        let evidence = WorkEvidence {
            provider: operator(3),
            output_commitment: [8; 32],
            claimed_units: 900,
            submitted_at_ms: 4_000,
        };
        submit_at(&mut coordinator, id(3), evidence, 4_000).unwrap();
        for verifier in [operator(10), operator(11), operator(12), operator(13)] {
            validate_at(
                &mut coordinator,
                id(3),
                verifier,
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                4_500,
            )
            .unwrap();
        }
        let permit = EarnedWorkPermit {
            permit_id: id(4),
            assignment_id: id(3),
            beneficiary: operator(4),
            resource: ResourceKind::Cpu,
            compatibility: compatibility(),
            units: 800,
            terminal_horizon_ms: 10_000,
        };
        let permit_time = signed_time(
            canonical_earned_permit_transition(
                permit,
                evidence.output_commitment,
                4_600,
                TEST_AUTHORITY_EPOCH,
            ),
            4_600,
            TEST_AUTHORITY_EPOCH,
        );
        let verifier = CountingRejectVerifier(Cell::new(0));
        let before = coordinator.clone();
        assert_eq!(
            coordinator.issue_earned_permit(id(3), id(4), permit_time, &verifier),
            Err(WorkError::TombstoneLimitReached)
        );
        assert_eq!(verifier.0.get(), 0);
        assert_eq!(coordinator, before);
    }

    #[test]
    fn oversized_verifier_roster_fails_without_mutation() {
        let mut coordinator = WorkCoordinator::default();
        coordinator.allow_runner(runner());
        let before = coordinator.clone();
        let mut oversized = manifest();
        oversized.verification.roster = (0..=MAX_VERIFIER_ROSTER).map(indexed_operator).collect();
        assert_eq!(
            assign_at(
                &mut coordinator,
                id(3),
                oversized,
                funding(),
                capacity(),
                parties(),
                1_000,
            ),
            Err(WorkError::InvalidVerifierPolicy)
        );
        assert_eq!(coordinator, before);
    }

    #[test]
    fn exact_assignment_retry_is_idempotent_and_changed_retry_is_atomic() {
        let mut coordinator = assigned();
        let before = coordinator.clone();
        assert_eq!(
            assign_at(
                &mut coordinator,
                id(3),
                manifest(),
                funding(),
                capacity(),
                parties(),
                1_000,
            ),
            Ok(())
        );
        assert_eq!(coordinator, before);

        let mut changed_capacity = capacity();
        changed_capacity.ledger_generation = 2;
        assert_eq!(
            assign_at(
                &mut coordinator,
                id(3),
                manifest(),
                funding(),
                changed_capacity,
                parties(),
                1_000,
            ),
            Err(WorkError::DuplicateAssignment)
        );
        assert_eq!(coordinator, before);
    }

    #[test]
    fn idle_offer_and_self_created_demand_cannot_earn() {
        let mut coordinator = WorkCoordinator::default();
        coordinator.allow_runner(runner());
        assert_eq!(
            permit_at(&mut coordinator, id(3), id(4), 1_000),
            Err(WorkError::UnknownAssignment)
        );
        let mut conflicted = parties();
        conflicted.provider = operator(1);
        let mut conflicted_capacity = capacity();
        conflicted_capacity.provider = operator(1);
        assert_eq!(
            assign_at(
                &mut coordinator,
                id(3),
                manifest(),
                funding(),
                conflicted_capacity,
                conflicted,
                1_000,
            ),
            Err(WorkError::SelfCreatedOrConflictedDemand)
        );
    }

    #[test]
    fn unreviewed_runner_and_provisional_funding_fail_closed() {
        let mut coordinator = WorkCoordinator::default();
        assert_eq!(
            assign_at(
                &mut coordinator,
                id(3),
                manifest(),
                funding(),
                capacity(),
                parties(),
                1_000,
            ),
            Err(WorkError::RunnerNotAllowlisted)
        );
        coordinator.allow_runner(runner());
        let mut provisional = funding();
        provisional.anchor_final = false;
        assert_eq!(
            assign_at(
                &mut coordinator,
                id(3),
                manifest(),
                provisional,
                capacity(),
                parties(),
                1_000,
            ),
            Err(WorkError::FundingNotFinal)
        );
        let mut proposed_capacity = capacity();
        proposed_capacity.finality = CapacityFinality::Proposed;
        assert_eq!(
            assign_at(
                &mut coordinator,
                id(3),
                manifest(),
                funding(),
                proposed_capacity,
                parties(),
                1_000,
            ),
            Err(WorkError::CapacityNotCommitted)
        );
    }

    #[test]
    fn stale_or_backdated_capacity_fails_without_consuming_authorizations() {
        let mut coordinator = WorkCoordinator::default();
        coordinator.allow_runner(runner());

        let mut expired_capacity = capacity();
        expired_capacity.window_start_ms = 500;
        expired_capacity.window_end_ms = 900;
        assert_eq!(
            assign_at(
                &mut coordinator,
                id(3),
                manifest(),
                funding(),
                expired_capacity,
                parties(),
                1_000,
            ),
            Err(WorkError::CapacityWindowInactive)
        );

        let mut not_started = capacity();
        not_started.window_start_ms = 2_000;
        assert_eq!(
            assign_at(
                &mut coordinator,
                id(3),
                manifest(),
                funding(),
                not_started,
                parties(),
                1_000,
            ),
            Err(WorkError::CapacityWindowInactive)
        );

        assert_eq!(
            AuthenticatedWorkTime::new(0, TEST_AUTHORITY_EPOCH, vec![1]),
            Err(WorkError::InvalidAuthenticatedTime)
        );
        assert_eq!(
            assign_at(
                &mut coordinator,
                id(3),
                manifest(),
                funding(),
                capacity(),
                parties(),
                5_000,
            ),
            Err(WorkError::AdmissionExpired)
        );

        assign_at(
            &mut coordinator,
            id(3),
            manifest(),
            funding(),
            capacity(),
            parties(),
            1_000,
        )
        .expect("failed stale attempts consumed no identifiers or capacity");
    }

    #[test]
    fn physical_binding_accessors_preserve_exact_values() {
        assert_eq!(operator(7).as_bytes(), &[7; 32]);
        assert_eq!(compatibility().as_str(), "cpu:x86_64:deterministic-v1");
    }

    #[test]
    fn evidence_time_is_authenticated_and_failures_are_atomic() {
        let mut coordinator = assigned();
        let before = coordinator.clone();
        assert_eq!(
            submit_at(
                &mut coordinator,
                id(3),
                WorkEvidence {
                    provider: operator(3),
                    output_commitment: [8; 32],
                    claimed_units: 900,
                    submitted_at_ms: 3_999,
                },
                4_000,
            ),
            Err(WorkError::InvalidEvidenceTime)
        );
        assert_eq!(coordinator, before);

        assert_eq!(
            submit_at(
                &mut coordinator,
                id(3),
                WorkEvidence {
                    provider: operator(3),
                    output_commitment: [8; 32],
                    claimed_units: 900,
                    submitted_at_ms: 5_000,
                },
                5_000,
            ),
            Err(WorkError::InvalidEvidenceTime)
        );
        assert_eq!(coordinator, before);
        submit_at(
            &mut coordinator,
            id(3),
            WorkEvidence {
                provider: operator(3),
                output_commitment: [8; 32],
                claimed_units: 900,
                submitted_at_ms: 4_000,
            },
            4_000,
        )
        .expect("failed timestamp checks stored no evidence");

        let mut deadline_coordinator = WorkCoordinator::default();
        deadline_coordinator.allow_runner(runner());
        let mut extended_capacity = capacity();
        extended_capacity.window_end_ms = 6_000;
        assign_at(
            &mut deadline_coordinator,
            id(3),
            manifest(),
            funding(),
            extended_capacity,
            parties(),
            1_000,
        )
        .expect("valid extended physical window");
        let before = deadline_coordinator.clone();
        assert_eq!(
            submit_at(
                &mut deadline_coordinator,
                id(3),
                WorkEvidence {
                    provider: operator(3),
                    output_commitment: [8; 32],
                    claimed_units: 900,
                    submitted_at_ms: 5_001,
                },
                5_001,
            ),
            Err(WorkError::InvalidEvidenceTime)
        );
        assert_eq!(deadline_coordinator, before);
        assert_eq!(
            submit_at(
                &mut deadline_coordinator,
                id(3),
                WorkEvidence {
                    provider: operator(3),
                    output_commitment: [8; 32],
                    claimed_units: 900,
                    submitted_at_ms: 5_000,
                },
                5_000,
            ),
            Err(WorkError::InvalidEvidenceTime),
            "job deadline is end-exclusive even when physical capacity remains active"
        );
        assert_eq!(deadline_coordinator, before);
    }

    #[test]
    fn validation_time_failures_do_not_consume_votes() {
        let mut coordinator = assigned();
        submit_at(
            &mut coordinator,
            id(3),
            WorkEvidence {
                provider: operator(3),
                output_commitment: [8; 32],
                claimed_units: 900,
                submitted_at_ms: 4_000,
            },
            4_000,
        )
        .expect("valid evidence");

        let before = coordinator.clone();
        assert_eq!(
            validate_at(
                &mut coordinator,
                id(3),
                operator(10),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                3_999,
            ),
            Err(WorkError::AuthenticatedTimeRollback)
        );
        assert_eq!(coordinator, before);
        assert_eq!(
            validate_at(
                &mut coordinator,
                id(3),
                operator(10),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                10_000,
            ),
            Err(WorkError::FundingHorizonElapsed)
        );
        assert_eq!(coordinator, before);

        assert_eq!(
            validate_at(
                &mut coordinator,
                id(3),
                operator(10),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                9_000,
            ),
            Ok(WorkOutcome::Pending)
        );
        let before = coordinator.clone();
        assert_eq!(
            validate_at(
                &mut coordinator,
                id(3),
                operator(11),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                8_999,
            ),
            Err(WorkError::AuthenticatedTimeRollback)
        );
        assert_eq!(coordinator, before);
        assert_eq!(
            validate_at(
                &mut coordinator,
                id(3),
                operator(11),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                9_000,
            ),
            Ok(WorkOutcome::Pending)
        );
    }

    #[test]
    fn funding_horizon_blocks_fresh_permits_without_mutation() {
        let mut coordinator = accepted_at(9_000);
        let before = coordinator.clone();
        assert_eq!(
            permit_at(&mut coordinator, id(3), id(4), 8_999),
            Err(WorkError::AuthenticatedTimeRollback)
        );
        assert_eq!(coordinator, before);
        assert_eq!(
            permit_at(&mut coordinator, id(3), id(4), 10_000),
            Err(WorkError::FundingHorizonElapsed)
        );
        assert_eq!(coordinator, before);
        let permit = permit_at(&mut coordinator, id(3), id(4), 9_999)
            .expect("failed horizon check consumed no permit identifier");
        let after_issue = coordinator.clone();
        assert_eq!(permit_at(&mut coordinator, id(3), id(4), 9_999), Ok(permit));
        assert_eq!(coordinator, after_issue);
    }

    #[test]
    fn accepted_work_earns_once_for_precommitted_beneficiary() {
        let mut coordinator = assigned();
        submit_at(
            &mut coordinator,
            id(3),
            WorkEvidence {
                provider: operator(3),
                output_commitment: [8; 32],
                claimed_units: 900,
                submitted_at_ms: 4_000,
            },
            4_000,
        )
        .expect("valid evidence");
        for verifier in [operator(10), operator(11), operator(12)] {
            assert_eq!(
                validate_at(
                    &mut coordinator,
                    id(3),
                    verifier,
                    ValidationDecision::Accept {
                        accepted_units: 800,
                    },
                    6_000,
                ),
                Ok(WorkOutcome::Pending)
            );
        }
        assert_eq!(
            validate_at(
                &mut coordinator,
                id(3),
                operator(13),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                6_000,
            ),
            Ok(WorkOutcome::Accepted { units: 800 })
        );
        let permit =
            permit_at(&mut coordinator, id(3), id(4), 7_000).expect("accepted work permit");
        assert_eq!(permit.units, 800);
        assert_eq!(permit.beneficiary, operator(4));
        assert_eq!(permit_at(&mut coordinator, id(3), id(4), 7_000), Ok(permit));
        assert_eq!(
            permit_at(&mut coordinator, id(3), id(5), 7_000),
            Err(WorkError::CompetingPermit)
        );
    }

    #[test]
    fn conflicts_overclaim_and_inconclusive_votes_earn_zero() {
        let mut coordinator = assigned();
        submit_at(
            &mut coordinator,
            id(3),
            WorkEvidence {
                provider: operator(3),
                output_commitment: [8; 32],
                claimed_units: 900,
                submitted_at_ms: 4_000,
            },
            4_000,
        )
        .expect("valid evidence");
        assert_eq!(
            validate_at(
                &mut coordinator,
                id(3),
                operator(3),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                6_000,
            ),
            Err(WorkError::VerifierConflict)
        );
        assert_eq!(
            validate_at(
                &mut coordinator,
                id(3),
                operator(10),
                ValidationDecision::Accept {
                    accepted_units: 901,
                },
                6_000,
            ),
            Err(WorkError::InvalidAcceptedUnits)
        );
        for verifier in [operator(10), operator(11), operator(12), operator(13)] {
            assert_eq!(
                validate_at(
                    &mut coordinator,
                    id(3),
                    verifier,
                    ValidationDecision::Inconclusive,
                    6_000,
                ),
                Ok(WorkOutcome::Pending)
            );
        }
        assert_eq!(
            permit_at(&mut coordinator, id(3), id(4), 7_000),
            Err(WorkError::WorkNotAccepted)
        );
    }

    #[test]
    fn authenticated_role_proofs_are_bounded_exact_and_atomic() {
        assert_eq!(
            AuthenticatedWorkTime::new(1, 1, Vec::new()),
            Err(WorkError::InvalidAuthenticatedTime)
        );
        assert_eq!(
            AuthenticatedWorkTime::new(
                1,
                1,
                vec![0; MAX_AUTHENTICATED_WORK_TIME_EVIDENCE_BYTES + 1],
            ),
            Err(WorkError::InvalidAuthenticatedTime)
        );

        let mut coordinator = assigned();
        let evidence = WorkEvidence {
            provider: operator(3),
            output_commitment: [8; 32],
            claimed_units: 900,
            submitted_at_ms: 4_000,
        };
        let forged_time = signed_time(
            canonical_evidence_transition(
                id(3),
                WorkEvidence {
                    output_commitment: [9; 32],
                    ..evidence
                },
                4_000,
                TEST_AUTHORITY_EPOCH,
            ),
            4_000,
            TEST_AUTHORITY_EPOCH,
        );
        let before = coordinator.clone();
        assert_eq!(
            coordinator.submit_evidence(id(3), evidence, forged_time, &TestVerifier),
            Err(WorkError::InvalidTransitionAuthorization)
        );
        assert_eq!(coordinator, before);

        let counting = CountingRejectVerifier(Cell::new(0));
        let shaped_but_rejected = signed_time(
            canonical_evidence_transition(id(3), evidence, 4_000, TEST_AUTHORITY_EPOCH),
            4_000,
            TEST_AUTHORITY_EPOCH,
        );
        assert_eq!(
            coordinator.submit_evidence(id(3), evidence, shaped_but_rejected, &counting),
            Err(WorkError::InvalidTransitionAuthorization)
        );
        assert_eq!(
            counting.0.get(),
            1,
            "one command performs one reviewed hook call"
        );
        assert_eq!(coordinator, before);

        submit_at(&mut coordinator, id(3), evidence, 4_000).unwrap();
        let forged_vote_time = signed_time(
            canonical_validation_transition(
                id(3),
                operator(11),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                evidence.output_commitment,
                4_500,
                TEST_AUTHORITY_EPOCH,
            ),
            4_500,
            TEST_AUTHORITY_EPOCH,
        );
        let before = coordinator.clone();
        assert_eq!(
            coordinator.validate(
                id(3),
                operator(10),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                forged_vote_time,
                &TestVerifier,
            ),
            Err(WorkError::InvalidTransitionAuthorization)
        );
        assert_eq!(coordinator, before);
    }

    #[test]
    fn global_time_and_authority_watermarks_allow_equality_but_reject_rollback() {
        let mut coordinator = assigned();
        assert_eq!(
            coordinator.authenticated_time_watermark(),
            Some(WorkTimeWatermark {
                unix_ms: 1_000,
                authority_epoch: TEST_AUTHORITY_EPOCH,
            })
        );

        let (assignment_id, manifest, funding, capacity) = alternate_inputs(100);
        assign_at(
            &mut coordinator,
            assignment_id,
            manifest,
            funding,
            capacity,
            parties(),
            1_000,
        )
        .expect("equal consensus time and authority epoch are valid");

        let (assignment_id, manifest, funding, capacity) = alternate_inputs(200);
        let rollback_time = assignment_time(
            assignment_id,
            &manifest,
            funding,
            capacity,
            parties(),
            999,
            TEST_AUTHORITY_EPOCH,
        );
        let before = coordinator.clone();
        assert_eq!(
            coordinator.assign(
                assignment_id,
                manifest,
                funding,
                capacity,
                parties(),
                rollback_time,
                &mut PanicVerifier,
            ),
            Err(WorkError::AuthenticatedTimeRollback)
        );
        assert_eq!(coordinator, before);

        let (assignment_id, manifest, funding, capacity) = alternate_inputs(300);
        let epoch_rollback = assignment_time(
            assignment_id,
            &manifest,
            funding,
            capacity,
            parties(),
            1_001,
            TEST_AUTHORITY_EPOCH - 1,
        );
        assert_eq!(
            coordinator.assign(
                assignment_id,
                manifest,
                funding,
                capacity,
                parties(),
                epoch_rollback,
                &mut PanicVerifier,
            ),
            Err(WorkError::AuthenticatedAuthorityEpochRollback)
        );
        assert_eq!(coordinator, before);
    }

    #[test]
    fn exact_retries_survive_verifier_rotation_without_rechecking_proofs() {
        let mut coordinator = assigned();
        let exact_assignment_time = assignment_time(
            id(3),
            &manifest(),
            funding(),
            capacity(),
            parties(),
            1_000,
            TEST_AUTHORITY_EPOCH,
        );
        assert_eq!(
            coordinator.assign(
                id(3),
                manifest(),
                funding(),
                capacity(),
                parties(),
                exact_assignment_time,
                &mut PanicVerifier,
            ),
            Ok(())
        );

        let evidence = WorkEvidence {
            provider: operator(3),
            output_commitment: [8; 32],
            claimed_units: 900,
            submitted_at_ms: 4_000,
        };
        submit_at(&mut coordinator, id(3), evidence, 4_000).unwrap();
        let retained_evidence_time = coordinator.assignments[&id(3)]
            .evidence
            .as_ref()
            .unwrap()
            .1
            .clone();
        assert_eq!(
            coordinator.submit_evidence(id(3), evidence, retained_evidence_time, &PanicVerifier,),
            Ok(())
        );

        validate_at(
            &mut coordinator,
            id(3),
            operator(10),
            ValidationDecision::Accept {
                accepted_units: 800,
            },
            4_500,
        )
        .unwrap();
        let retained_vote_time = coordinator.assignments[&id(3)].votes[&operator(10)]
            .1
            .clone();
        assert_eq!(
            coordinator.validate(
                id(3),
                operator(10),
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                retained_vote_time,
                &PanicVerifier,
            ),
            Ok(WorkOutcome::Pending)
        );

        for verifier in [operator(11), operator(12), operator(13)] {
            validate_at(
                &mut coordinator,
                id(3),
                verifier,
                ValidationDecision::Accept {
                    accepted_units: 800,
                },
                4_500,
            )
            .unwrap();
        }
        let permit = permit_at(&mut coordinator, id(3), id(4), 4_600).unwrap();
        let retained_permit_time = coordinator.assignments[&id(3)]
            .permit
            .as_ref()
            .unwrap()
            .1
            .clone();
        assert_eq!(
            coordinator.issue_earned_permit(id(3), id(4), retained_permit_time, &PanicVerifier,),
            Ok(permit)
        );
    }

    #[test]
    fn assignment_source_rejections_are_single_call_and_atomic() {
        for (rejection, expected) in [
            (
                WorkAssignmentRejection::InvalidProofOrPolicy,
                WorkError::InvalidAssignmentAuthorization,
            ),
            (
                WorkAssignmentRejection::FundingOrCapacityAlreadyConsumed,
                WorkError::AssignmentSourceAlreadyConsumed,
            ),
            (
                WorkAssignmentRejection::Indeterminate,
                WorkError::AssignmentAuthorizationIndeterminate,
            ),
        ] {
            let mut coordinator = WorkCoordinator::default();
            coordinator.allow_runner(runner());
            let before = coordinator.clone();
            let time = assignment_time(
                id(3),
                &manifest(),
                funding(),
                capacity(),
                parties(),
                1_000,
                TEST_AUTHORITY_EPOCH,
            );
            let mut verifier = RejectAssignmentVerifier {
                calls: 0,
                rejection,
            };
            assert_eq!(
                coordinator.assign(
                    id(3),
                    manifest(),
                    funding(),
                    capacity(),
                    parties(),
                    time,
                    &mut verifier,
                ),
                Err(expected)
            );
            assert_eq!(verifier.calls, 1);
            assert_eq!(coordinator, before);
        }
    }
}
