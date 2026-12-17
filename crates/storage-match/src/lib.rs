//! Verified one-for-one storage reciprocity.
//!
//! The account in this crate admits third-party provider byte-time only after
//! independently assigned, audited, retrievable contribution evidence matures.
//! Balances never cross credentials and weaker storage cannot buy a stronger
//! service class. Integrators must durably journal the complete account and
//! authenticate its credential on every spending/settlement command. One-use
//! assignment and object/lease commitments are enforced within an account;
//! cross-account reuse and Sybil/operator quotas require a durable integrating
//! coordinator.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt::{Display, Formatter};

/// Absolute bound on any proof or authenticated-time evidence presented to a
/// storage verifier. Deployments may configure a smaller bound.
pub const HARD_MAX_VERIFICATION_EVIDENCE_BYTES: usize = 64 * 1024;

/// Absolute retained-record bound for each account map. Long-lived
/// deployments must compact only through a separately anchored state
/// transition; silently forgetting identifiers would reopen replay attacks.
pub const HARD_MAX_RETAINED_RECORDS: usize = 65_536;

/// Maximum physical provider bytes credited or reserved by one record.
pub const HARD_MAX_PROVIDER_BYTES_PER_RECORD: u64 = 1 << 50;
/// Maximum completed or reserved storage interval (366 days).
pub const HARD_MAX_STORAGE_INTERVAL_MS: u64 = 366 * 24 * 60 * 60 * 1_000;
/// Maximum delay between evidence verification and vesting (366 days).
pub const HARD_MAX_HOLDBACK_MS: u64 = 366 * 24 * 60 * 60 * 1_000;
/// Maximum slash appeal window (90 days).
pub const HARD_MAX_APPEAL_WINDOW_MS: u64 = 90 * 24 * 60 * 60 * 1_000;
/// Maximum accepted forward movement from a nonzero authenticated watermark
/// in one transition (366 days).
pub const HARD_MAX_TIME_FORWARD_JUMP_MS: u64 = 366 * 24 * 60 * 60 * 1_000;

/// Provider byte-milliseconds, used instead of advertised logical bytes.
pub type ProviderByteMillis = u128;

/// Per-account denial-of-service limits.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageMatchLimits {
    /// Maximum accepted contribution-evidence tombstones.
    pub max_evidence_records: usize,
    /// Maximum retained active and terminal reservation records.
    pub max_reservation_records: usize,
    /// Maximum retained slash and appeal records.
    pub max_slash_records: usize,
    /// Maximum proof or authenticated-time evidence length.
    pub max_verification_evidence_bytes: usize,
    /// Maximum physical bytes in one contribution or consumer lease record.
    pub max_provider_bytes_per_record: u64,
    /// Maximum duration of one contribution or consumer lease.
    pub max_storage_interval_ms: u64,
    /// Maximum evidence holdback and future reservation lead.
    pub max_holdback_ms: u64,
    /// Maximum time allowed for an appeal decision.
    pub max_appeal_window_ms: u64,
    /// Maximum forward movement of an established authenticated-time watermark
    /// in one transition.
    pub max_time_forward_jump_ms: u64,
}

impl Default for StorageMatchLimits {
    fn default() -> Self {
        Self {
            max_evidence_records: 16_384,
            max_reservation_records: 16_384,
            max_slash_records: 16_384,
            max_verification_evidence_bytes: 16 * 1024,
            max_provider_bytes_per_record: 16 * 1_024 * 1_024 * 1_024 * 1_024,
            max_storage_interval_ms: 90 * 24 * 60 * 60 * 1_000,
            max_holdback_ms: 30 * 24 * 60 * 60 * 1_000,
            max_appeal_window_ms: 30 * 24 * 60 * 60 * 1_000,
            max_time_forward_jump_ms: 30 * 24 * 60 * 60 * 1_000,
        }
    }
}

impl StorageMatchLimits {
    fn validate(self) -> Result<(), MatchError> {
        if self.max_evidence_records == 0
            || self.max_reservation_records == 0
            || self.max_slash_records == 0
            || self.max_verification_evidence_bytes == 0
            || self.max_provider_bytes_per_record == 0
            || self.max_storage_interval_ms == 0
            || self.max_holdback_ms == 0
            || self.max_appeal_window_ms == 0
            || self.max_time_forward_jump_ms == 0
            || self.max_evidence_records > HARD_MAX_RETAINED_RECORDS
            || self.max_reservation_records > HARD_MAX_RETAINED_RECORDS
            || self.max_slash_records > HARD_MAX_RETAINED_RECORDS
            || self.max_verification_evidence_bytes > HARD_MAX_VERIFICATION_EVIDENCE_BYTES
            || self.max_provider_bytes_per_record > HARD_MAX_PROVIDER_BYTES_PER_RECORD
            || self.max_storage_interval_ms > HARD_MAX_STORAGE_INTERVAL_MS
            || self.max_holdback_ms > HARD_MAX_HOLDBACK_MS
            || self.max_appeal_window_ms > HARD_MAX_APPEAL_WINDOW_MS
            || self.max_time_forward_jump_ms > HARD_MAX_TIME_FORWARD_JUMP_MS
        {
            return Err(MatchError::UnsafeLimits);
        }
        Ok(())
    }
}

/// Opaque local identifier. Its randomness/uniqueness is supplied by callers.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct RecordId(u128);

impl RecordId {
    /// Creates a nonzero record identifier.
    ///
    /// # Errors
    ///
    /// Returns [`MatchError::ZeroIdentifier`] for the reserved zero value.
    pub const fn new(value: u128) -> Result<Self, MatchError> {
        if value == 0 {
            return Err(MatchError::ZeroIdentifier);
        }
        Ok(Self(value))
    }
}

/// Credential-local accounting scope. It is never a portable bearer credit.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CredentialId([u8; 32]);

impl CredentialId {
    /// Creates a credential identifier from an already authenticated digest.
    ///
    /// # Errors
    ///
    /// Returns [`MatchError::ZeroIdentifier`] for the all-zero sentinel.
    pub fn from_authenticated_digest(bytes: [u8; 32]) -> Result<Self, MatchError> {
        if bytes == [0; 32] {
            return Err(MatchError::ZeroIdentifier);
        }
        Ok(Self(bytes))
    }
}

/// Ordered service classes. Larger values are compatible with weaker requests.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum StorageClass {
    /// Intermittently reachable archival storage.
    Cold,
    /// Routinely reachable durable storage with repair obligations.
    Durable,
    /// Continuously reachable mailbox-class storage.
    AlwaysOnMailbox,
}

impl StorageClass {
    fn funding_order(self) -> &'static [Self] {
        match self {
            Self::Cold => &[Self::Cold, Self::Durable, Self::AlwaysOnMailbox],
            Self::Durable => &[Self::Durable, Self::AlwaysOnMailbox],
            Self::AlwaysOnMailbox => &[Self::AlwaysOnMailbox],
        }
    }
}

/// Whether work came from an independent assignment authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AssignmentStatus {
    /// The contributor did not select or originate the stored object.
    IndependentlyAssigned,
    /// The contributor selected its own work or the assignment is unproven.
    SelfSelectedOrUnproven,
}

/// Result of the required authenticated audit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AuditStatus {
    /// The audit passed under the declared challenge epoch.
    Passed,
    /// The audit failed or was inconclusive.
    FailedOrInconclusive,
}

/// Evidence that opaque bytes remained assigned and retrievable for an interval.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageEvidence {
    /// One-use evidence identifier.
    pub evidence_id: RecordId,
    /// One-use assignment/work identifier. A changed evidence ID cannot make
    /// this physical assignment earn twice within the account.
    pub assignment_use_id: RecordId,
    /// Nonzero commitment to the assigned opaque object and provider lease.
    pub object_lease_commitment: [u8; 32],
    /// Credential that physically provided the storage.
    pub contributor: CredentialId,
    /// Credential/domain that independently assigned the opaque bytes.
    pub assignment_owner: CredentialId,
    /// Quality class actually delivered.
    pub class: StorageClass,
    /// Physical provider bytes, after replication expansion.
    pub provider_bytes: u64,
    /// Inclusive beginning of the completed storage interval.
    pub interval_start_ms: u64,
    /// Exclusive end of the completed storage interval.
    pub interval_end_ms: u64,
    /// Nonzero assignment-authority challenge/audit epoch.
    pub challenge_epoch: u64,
    /// Numerator of the signed quality discount.
    pub quality_numerator: u32,
    /// Denominator of the signed quality discount.
    pub quality_denominator: u32,
    /// Time at which the audit was finalized.
    pub verified_at_ms: u64,
    /// Earliest time the holdback may vest.
    pub holdback_until_ms: u64,
    /// Independent-assignment result.
    pub assignment: AssignmentStatus,
    /// Audit result.
    pub audit: AuditStatus,
}

impl StorageEvidence {
    /// Returns the versioned canonical bytes that an assignment/audit
    /// authority must authenticate. Every field, including the contributor,
    /// assignment owner, quality discount, and holdback, is covered.
    #[must_use]
    pub fn canonical_message(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(160);
        push_domain(&mut bytes, b"wobbegong/storage-match/contribution/v2");
        push_record_id(&mut bytes, self.evidence_id);
        push_record_id(&mut bytes, self.assignment_use_id);
        bytes.extend_from_slice(&self.object_lease_commitment);
        push_credential(&mut bytes, self.contributor);
        push_credential(&mut bytes, self.assignment_owner);
        bytes.push(storage_class_code(self.class));
        bytes.extend_from_slice(&self.provider_bytes.to_be_bytes());
        bytes.extend_from_slice(&self.interval_start_ms.to_be_bytes());
        bytes.extend_from_slice(&self.interval_end_ms.to_be_bytes());
        bytes.extend_from_slice(&self.challenge_epoch.to_be_bytes());
        bytes.extend_from_slice(&self.quality_numerator.to_be_bytes());
        bytes.extend_from_slice(&self.quality_denominator.to_be_bytes());
        bytes.extend_from_slice(&self.verified_at_ms.to_be_bytes());
        bytes.extend_from_slice(&self.holdback_until_ms.to_be_bytes());
        bytes.push(match self.assignment {
            AssignmentStatus::IndependentlyAssigned => 1,
            AssignmentStatus::SelfSelectedOrUnproven => 2,
        });
        bytes.push(match self.audit {
            AuditStatus::Passed => 1,
            AuditStatus::FailedOrInconclusive => 2,
        });
        bytes
    }
}

/// Consensus- or authority-authenticated wall time. The opaque evidence is
/// bounded before the verifier is called and is not included in the signed
/// canonical message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AuthenticatedStorageTime {
    unix_ms: u64,
    authority_epoch: u64,
    evidence: Vec<u8>,
}

impl AuthenticatedStorageTime {
    /// Creates a nonzero authenticated-time claim with bounded evidence.
    /// Account policy may impose a smaller evidence limit.
    ///
    /// # Errors
    ///
    /// Rejects zero time/epoch or missing/oversized evidence.
    pub fn new(unix_ms: u64, authority_epoch: u64, evidence: Vec<u8>) -> Result<Self, MatchError> {
        if unix_ms == 0 || authority_epoch == 0 || evidence.is_empty() {
            return Err(MatchError::UnauthenticatedTime);
        }
        if evidence.len() > HARD_MAX_VERIFICATION_EVIDENCE_BYTES {
            return Err(MatchError::VerificationEvidenceTooLarge);
        }
        Ok(Self {
            unix_ms,
            authority_epoch,
            evidence,
        })
    }

    /// Authenticated Unix time in milliseconds.
    #[must_use]
    pub const fn unix_ms(&self) -> u64 {
        self.unix_ms
    }

    /// Monotonic authority/key epoch.
    #[must_use]
    pub const fn authority_epoch(&self) -> u64 {
        self.authority_epoch
    }

    /// Opaque authentication evidence.
    #[must_use]
    pub fn evidence(&self) -> &[u8] {
        &self.evidence
    }
}

/// Returns the versioned canonical message authenticated by a time authority.
/// The credential prevents a time proof issued for one accounting scope from
/// being silently transplanted into another.
#[must_use]
pub fn canonical_time_message(
    credential: CredentialId,
    unix_ms: u64,
    authority_epoch: u64,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(96);
    push_domain(&mut bytes, b"wobbegong/storage-match/time/v1");
    push_credential(&mut bytes, credential);
    bytes.extend_from_slice(&unix_ms.to_be_bytes());
    bytes.extend_from_slice(&authority_epoch.to_be_bytes());
    bytes
}

/// Exact authority decision for a failed, previously vested contribution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageSlashDecision {
    /// One-use slash identifier.
    pub slash_id: RecordId,
    /// Vested evidence whose credited units failed later audit/retrieval.
    pub failed_evidence_id: RecordId,
    /// Units removed, bounded by that exact evidence record.
    pub units: ProviderByteMillis,
    /// Authenticated decision time.
    pub decided_at_ms: u64,
    /// End-exclusive deadline for a terminal appeal decision.
    pub appeal_until_ms: u64,
}

/// Exact authority decision resolving one slash appeal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageAppealResolution {
    /// Slash being resolved.
    pub slash_id: RecordId,
    /// Terminal outcome.
    pub decision: AppealDecision,
    /// Authenticated decision time.
    pub decided_at_ms: u64,
}

/// Mandatory reviewed boundary for contribution, reservation, consumption,
/// cancellation, clock, slash, and appeal authority. A production
/// implementation must validate signatures/quorums, durable global assignment
/// use, provider acceptance, assignment independence, and operator conflicts;
/// accepting arbitrary caller booleans here defeats storage reciprocity.
pub trait ReviewedStorageMatchVerifier {
    /// Authenticates the complete canonical contribution/audit record.
    fn verify_contribution(&self, canonical_message: &[u8], proof: &[u8]) -> bool;

    /// Authenticates the credential-bound time and authority epoch.
    fn verify_time(&self, canonical_message: &[u8], evidence: &[u8]) -> bool;

    /// Authenticates exact consumer, provider, object/lease, interval, class,
    /// units, and admission time before reciprocal value is locked.
    fn verify_reservation_admission(&self, canonical_message: &[u8], proof: &[u8]) -> bool;

    /// Authenticates independently measured nonzero provider storage actually
    /// consumed by the exact retained reservation.
    fn verify_settlement(&self, canonical_message: &[u8], proof: &[u8]) -> bool;

    /// Authenticates authority to cancel the exact reservation with no use.
    fn verify_cancellation(&self, canonical_message: &[u8], proof: &[u8]) -> bool;

    /// Authenticates a slash bound to the complete original evidence.
    fn verify_slash(&self, canonical_message: &[u8], proof: &[u8]) -> bool;

    /// Authenticates a terminal appeal resolution bound to the retained slash.
    fn verify_appeal(&self, canonical_message: &[u8], proof: &[u8]) -> bool;
}

fn push_domain(bytes: &mut Vec<u8>, domain: &[u8]) {
    let length = u32::try_from(domain.len()).expect("canonical domain length fits u32");
    bytes.extend_from_slice(&length.to_be_bytes());
    bytes.extend_from_slice(domain);
}

fn push_record_id(bytes: &mut Vec<u8>, id: RecordId) {
    bytes.extend_from_slice(&id.0.to_be_bytes());
}

fn push_credential(bytes: &mut Vec<u8>, credential: CredentialId) {
    bytes.extend_from_slice(&credential.0);
}

const fn storage_class_code(class: StorageClass) -> u8 {
    match class {
        StorageClass::Cold => 1,
        StorageClass::Durable => 2,
        StorageClass::AlwaysOnMailbox => 3,
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum EvidenceState {
    Pending,
    Vested,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct EvidenceRecord {
    evidence: StorageEvidence,
    discounted_units: ProviderByteMillis,
    slashed_units: ProviderByteMillis,
    state: EvidenceState,
}

/// Current counters for one contributed quality class.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ClassBalance {
    /// Matured useful contribution.
    pub vested: ProviderByteMillis,
    /// Active third-party reservations funded from this class.
    pub locked: ProviderByteMillis,
    /// Completed third-party provider byte-time.
    pub consumed: ProviderByteMillis,
    /// Bounded contribution value removed by finalized failures.
    pub slashed: ProviderByteMillis,
}

impl ClassBalance {
    /// Spendable units after consumption, locks, and slashing.
    #[must_use]
    pub fn available(self) -> ProviderByteMillis {
        self.effective_entitlement()
            .saturating_sub(self.obligations())
    }

    /// Obligations exceeding the remaining verified entitlement.
    #[must_use]
    pub fn deficit(self) -> ProviderByteMillis {
        self.obligations()
            .saturating_sub(self.effective_entitlement())
    }

    fn effective_entitlement(self) -> ProviderByteMillis {
        self.vested.saturating_sub(self.slashed)
    }

    fn obligations(self) -> ProviderByteMillis {
        self.locked.saturating_add(self.consumed)
    }
}

/// One class-preserving funding slice within a reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct FundingSlice {
    /// Contributed class whose value is locked.
    pub funded_from: StorageClass,
    /// Locked provider byte-milliseconds.
    pub units: ProviderByteMillis,
}

/// Exact provider lease requested against verified reciprocal entitlement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageReservationRequest {
    /// One-use reservation identifier.
    pub reservation_id: RecordId,
    /// Exact third-party provider authorized to serve the lease.
    pub provider: CredentialId,
    /// Nonzero commitment to the consumer object and provider lease terms.
    pub object_lease_commitment: [u8; 32],
    /// Requested service quality.
    pub requested_class: StorageClass,
    /// Physical provider bytes, after replication expansion.
    pub provider_bytes: u64,
    /// Inclusive lease beginning.
    pub interval_start_ms: u64,
    /// Exclusive lease end.
    pub interval_end_ms: u64,
}

/// Independently verified actual storage consumed by one reservation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageSettlementDecision {
    pub reservation_id: RecordId,
    pub actual_provider_bytes: u64,
    pub interval_start_ms: u64,
    pub interval_end_ms: u64,
    pub decided_at_ms: u64,
}

/// Authorized cancellation of a reservation without consumed provider units.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageCancellationDecision {
    pub reservation_id: RecordId,
    pub decided_at_ms: u64,
}

/// Terminal state for one reservation identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReservationState {
    /// Units are locked and service may proceed.
    Active,
    /// Actual provider byte-time was consumed; unused units were released.
    Settled {
        /// Actual provider byte-milliseconds consumed.
        actual_units: ProviderByteMillis,
        /// Complete independently accepted use decision.
        decision: StorageSettlementDecision,
        /// Authenticated time-authority epoch of the decision.
        authority_epoch: u64,
    },
    /// No provider byte-time was consumed.
    Cancelled {
        /// Complete authorized cancellation.
        decision: StorageCancellationDecision,
        /// Authenticated time-authority epoch of the decision.
        authority_epoch: u64,
    },
}

/// Credential-local third-party storage reservation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageMatchReservation {
    /// Complete immutable provider lease request.
    pub request: StorageReservationRequest,
    /// Total maximum provider byte-time.
    pub reserved_units: ProviderByteMillis,
    /// Exact contributed-class sources.
    pub funding: Vec<FundingSlice>,
    /// Authenticated reservation-admission time.
    pub admitted_at_ms: u64,
    /// Authenticated time-authority epoch at admission.
    pub admission_authority_epoch: u64,
    /// Current one-outcome state.
    pub state: ReservationState,
}

fn push_reservation_request(bytes: &mut Vec<u8>, request: StorageReservationRequest) {
    push_record_id(bytes, request.reservation_id);
    push_credential(bytes, request.provider);
    bytes.extend_from_slice(&request.object_lease_commitment);
    bytes.push(storage_class_code(request.requested_class));
    bytes.extend_from_slice(&request.provider_bytes.to_be_bytes());
    bytes.extend_from_slice(&request.interval_start_ms.to_be_bytes());
    bytes.extend_from_slice(&request.interval_end_ms.to_be_bytes());
}

/// Canonical reservation admission authenticated by the reviewed provider and
/// accounting policy.
#[must_use]
pub fn canonical_reservation_admission_message(
    credential: CredentialId,
    request: StorageReservationRequest,
    admitted_at_ms: u64,
    authority_epoch: u64,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(160);
    push_domain(
        &mut bytes,
        b"wobbegong/storage-match/reservation-admission/v1",
    );
    push_credential(&mut bytes, credential);
    push_reservation_request(&mut bytes, request);
    bytes.extend_from_slice(&admitted_at_ms.to_be_bytes());
    bytes.extend_from_slice(&authority_epoch.to_be_bytes());
    bytes
}

/// Canonical independently accepted storage-consumption decision.
#[must_use]
pub fn canonical_settlement_message(
    credential: CredentialId,
    reservation: &StorageMatchReservation,
    decision: StorageSettlementDecision,
    authority_epoch: u64,
) -> Vec<u8> {
    let admission = canonical_reservation_admission_message(
        credential,
        reservation.request,
        reservation.admitted_at_ms,
        reservation.admission_authority_epoch,
    );
    let mut bytes = Vec::with_capacity(224);
    push_domain(
        &mut bytes,
        b"wobbegong/storage-match/reservation-settlement/v1",
    );
    let admission_length = u64::try_from(admission.len()).unwrap_or(u64::MAX);
    bytes.extend_from_slice(&admission_length.to_be_bytes());
    bytes.extend_from_slice(&admission);
    push_record_id(&mut bytes, decision.reservation_id);
    bytes.extend_from_slice(&decision.actual_provider_bytes.to_be_bytes());
    bytes.extend_from_slice(&decision.interval_start_ms.to_be_bytes());
    bytes.extend_from_slice(&decision.interval_end_ms.to_be_bytes());
    bytes.extend_from_slice(&decision.decided_at_ms.to_be_bytes());
    bytes.extend_from_slice(&authority_epoch.to_be_bytes());
    bytes
}

/// Canonical authorized no-use cancellation decision.
#[must_use]
pub fn canonical_cancellation_message(
    credential: CredentialId,
    reservation: &StorageMatchReservation,
    decision: StorageCancellationDecision,
    authority_epoch: u64,
) -> Vec<u8> {
    let admission = canonical_reservation_admission_message(
        credential,
        reservation.request,
        reservation.admitted_at_ms,
        reservation.admission_authority_epoch,
    );
    let mut bytes = Vec::with_capacity(192);
    push_domain(
        &mut bytes,
        b"wobbegong/storage-match/reservation-cancellation/v1",
    );
    let admission_length = u64::try_from(admission.len()).unwrap_or(u64::MAX);
    bytes.extend_from_slice(&admission_length.to_be_bytes());
    bytes.extend_from_slice(&admission);
    push_record_id(&mut bytes, decision.reservation_id);
    bytes.extend_from_slice(&decision.decided_at_ms.to_be_bytes());
    bytes.extend_from_slice(&authority_epoch.to_be_bytes());
    bytes
}

/// Appeal result for a slash record.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AppealDecision {
    /// No appeal outcome has committed.
    Unresolved,
    /// The slash remains in force.
    Upheld,
    /// The slash is reversed exactly once.
    Reversed,
}

/// Bounded slash applied to already vested contribution.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StorageSlashRecord {
    /// One-use slash identifier.
    pub slash_id: RecordId,
    /// Exact contribution evidence that later failed.
    pub failed_evidence_id: RecordId,
    /// Class whose evidence failed.
    pub class: StorageClass,
    /// Removed provider byte-time.
    pub units: ProviderByteMillis,
    /// Authenticated slash decision time.
    pub decided_at_ms: u64,
    /// End-exclusive appeal deadline.
    pub appeal_until_ms: u64,
    /// Current appeal result.
    pub appeal: AppealDecision,
    /// Authenticated terminal appeal time, if resolved.
    pub appeal_decided_at_ms: Option<u64>,
}

/// Returns the canonical slash message. Including the complete original
/// evidence prevents an authority proof for one assignment/class/discount
/// from being replayed against another record.
#[must_use]
pub fn canonical_slash_message(
    credential: CredentialId,
    decision: StorageSlashDecision,
    original_evidence: &StorageEvidence,
) -> Vec<u8> {
    let original = original_evidence.canonical_message();
    let mut bytes = Vec::with_capacity(128 + original.len());
    push_domain(&mut bytes, b"wobbegong/storage-match/slash/v1");
    push_credential(&mut bytes, credential);
    push_record_id(&mut bytes, decision.slash_id);
    push_record_id(&mut bytes, decision.failed_evidence_id);
    bytes.extend_from_slice(&decision.units.to_be_bytes());
    bytes.extend_from_slice(&decision.decided_at_ms.to_be_bytes());
    bytes.extend_from_slice(&decision.appeal_until_ms.to_be_bytes());
    bytes.extend_from_slice(&original);
    bytes
}

/// Returns the canonical terminal appeal message, bound to every retained
/// field of the original slash.
#[must_use]
pub fn canonical_appeal_message(
    credential: CredentialId,
    resolution: StorageAppealResolution,
    slash: &StorageSlashRecord,
) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(160);
    push_domain(&mut bytes, b"wobbegong/storage-match/appeal/v1");
    push_credential(&mut bytes, credential);
    push_record_id(&mut bytes, resolution.slash_id);
    push_record_id(&mut bytes, slash.failed_evidence_id);
    bytes.push(storage_class_code(slash.class));
    bytes.extend_from_slice(&slash.units.to_be_bytes());
    bytes.extend_from_slice(&slash.decided_at_ms.to_be_bytes());
    bytes.extend_from_slice(&slash.appeal_until_ms.to_be_bytes());
    bytes.push(match resolution.decision {
        AppealDecision::Unresolved => 0,
        AppealDecision::Upheld => 1,
        AppealDecision::Reversed => 2,
    });
    bytes.extend_from_slice(&resolution.decided_at_ms.to_be_bytes());
    bytes
}

/// Same-credential, class-preserving storage reciprocity state machine.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StorageMatchAccount {
    credential: CredentialId,
    limits: StorageMatchLimits,
    latest_authenticated_time_ms: u64,
    latest_time_authority_epoch: u64,
    evidence: BTreeMap<RecordId, EvidenceRecord>,
    assignment_uses: BTreeMap<RecordId, RecordId>,
    contribution_leases: BTreeMap<[u8; 32], RecordId>,
    balances: BTreeMap<StorageClass, ClassBalance>,
    reservations: BTreeMap<RecordId, StorageMatchReservation>,
    reservation_leases: BTreeMap<[u8; 32], RecordId>,
    slashes: BTreeMap<RecordId, StorageSlashRecord>,
}

impl StorageMatchAccount {
    /// Creates an empty account bound to one credential with conservative
    /// default denial-of-service limits.
    #[must_use]
    pub fn new(credential: CredentialId) -> Self {
        Self {
            credential,
            limits: StorageMatchLimits::default(),
            latest_authenticated_time_ms: 0,
            latest_time_authority_epoch: 0,
            evidence: BTreeMap::new(),
            assignment_uses: BTreeMap::new(),
            contribution_leases: BTreeMap::new(),
            balances: BTreeMap::new(),
            reservations: BTreeMap::new(),
            reservation_leases: BTreeMap::new(),
            slashes: BTreeMap::new(),
        }
    }

    /// Creates an empty account with explicit bounded retention/proof limits.
    ///
    /// # Errors
    ///
    /// Rejects zero or protocol-maximum-exceeding limits.
    pub fn with_limits(
        credential: CredentialId,
        limits: StorageMatchLimits,
    ) -> Result<Self, MatchError> {
        limits.validate()?;
        Ok(Self {
            credential,
            limits,
            latest_authenticated_time_ms: 0,
            latest_time_authority_epoch: 0,
            evidence: BTreeMap::new(),
            assignment_uses: BTreeMap::new(),
            contribution_leases: BTreeMap::new(),
            balances: BTreeMap::new(),
            reservations: BTreeMap::new(),
            reservation_leases: BTreeMap::new(),
            slashes: BTreeMap::new(),
        })
    }

    /// Latest accepted authenticated wall time and authority epoch.
    #[must_use]
    pub const fn authenticated_time_watermark(&self) -> (u64, u64) {
        (
            self.latest_authenticated_time_ms,
            self.latest_time_authority_epoch,
        )
    }

    /// Returns one class's current counters.
    #[must_use]
    pub fn balance(&self, class: StorageClass) -> ClassBalance {
        self.balances.get(&class).copied().unwrap_or_default()
    }

    /// Returns a retained reservation, including its terminal result.
    #[must_use]
    pub fn reservation(&self, id: RecordId) -> Option<&StorageMatchReservation> {
        self.reservations.get(&id)
    }

    /// Returns a retained slash and its terminal appeal state.
    #[must_use]
    pub fn slash_record(&self, id: RecordId) -> Option<&StorageSlashRecord> {
        self.slashes.get(&id)
    }

    /// Validates and records useful-work evidence behind its holdback.
    /// `proof` must authenticate the exact bytes returned by
    /// [`StorageEvidence::canonical_message`].
    ///
    /// # Errors
    ///
    /// An exact retry is idempotent. Rejects changed-ID reuse, self-selected,
    /// unaudited, self-owned, malformed, unverified, over-limit, or overflowing
    /// evidence without changing the account.
    pub fn submit_evidence<V: ReviewedStorageMatchVerifier>(
        &mut self,
        evidence: StorageEvidence,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), MatchError> {
        if let Some(existing) = self.evidence.get(&evidence.evidence_id) {
            return if existing.evidence == evidence {
                Ok(())
            } else {
                Err(MatchError::DuplicateEvidence)
            };
        }
        if self
            .assignment_uses
            .contains_key(&evidence.assignment_use_id)
        {
            return Err(MatchError::DuplicateAssignment);
        }
        if self
            .contribution_leases
            .contains_key(&evidence.object_lease_commitment)
        {
            return Err(MatchError::DuplicateObjectLease);
        }
        if self.evidence.len() >= self.limits.max_evidence_records {
            return Err(MatchError::EvidenceRecordLimitReached);
        }
        self.validate_verification_evidence(proof)?;
        if evidence.contributor != self.credential {
            return Err(MatchError::WrongCredential);
        }
        if evidence.assignment_owner == self.credential
            || evidence.assignment != AssignmentStatus::IndependentlyAssigned
        {
            return Err(MatchError::NotIndependentWork);
        }
        if evidence.audit != AuditStatus::Passed {
            return Err(MatchError::AuditNotAccepted);
        }
        let interval_ms = evidence
            .interval_end_ms
            .checked_sub(evidence.interval_start_ms)
            .ok_or(MatchError::MalformedEvidence)?;
        let holdback_ms = evidence
            .holdback_until_ms
            .checked_sub(evidence.verified_at_ms)
            .ok_or(MatchError::MalformedEvidence)?;
        if evidence.object_lease_commitment == [0; 32]
            || evidence.provider_bytes == 0
            || interval_ms == 0
            || evidence.challenge_epoch == 0
            || evidence.quality_denominator == 0
            || evidence.quality_numerator == 0
            || evidence.quality_numerator > evidence.quality_denominator
            || evidence.verified_at_ms == 0
            || evidence.interval_end_ms > evidence.verified_at_ms
        {
            return Err(MatchError::MalformedEvidence);
        }
        if evidence.provider_bytes > self.limits.max_provider_bytes_per_record
            || interval_ms > self.limits.max_storage_interval_ms
            || holdback_ms > self.limits.max_holdback_ms
        {
            return Err(MatchError::EvidencePolicyExceeded);
        }
        let raw_units = u128::from(evidence.provider_bytes)
            .checked_mul(u128::from(interval_ms))
            .ok_or(MatchError::ArithmeticOverflow)?;
        let discounted_units = raw_units
            .checked_mul(u128::from(evidence.quality_numerator))
            .ok_or(MatchError::ArithmeticOverflow)?
            / u128::from(evidence.quality_denominator);
        if discounted_units == 0 {
            return Err(MatchError::MalformedEvidence);
        }
        let canonical = evidence.canonical_message();
        if !verifier.verify_contribution(&canonical, proof) {
            return Err(MatchError::VerificationRejected);
        }

        self.assignment_uses
            .insert(evidence.assignment_use_id, evidence.evidence_id);
        self.contribution_leases
            .insert(evidence.object_lease_commitment, evidence.evidence_id);
        self.evidence.insert(
            evidence.evidence_id,
            EvidenceRecord {
                evidence,
                discounted_units,
                slashed_units: 0,
                state: EvidenceState::Pending,
            },
        );
        Ok(())
    }

    /// Vests every pending evidence record whose holdback has elapsed.
    ///
    /// # Errors
    ///
    /// Returns [`MatchError::ArithmeticOverflow`] without partially vesting a
    /// batch if aggregate counters cannot represent the result.
    pub fn mature<V: ReviewedStorageMatchVerifier>(
        &mut self,
        now: &AuthenticatedStorageTime,
        verifier: &V,
    ) -> Result<ProviderByteMillis, MatchError> {
        self.validate_authenticated_time(now, verifier)?;
        let now_ms = now.unix_ms;
        let ready: Vec<(RecordId, StorageClass, ProviderByteMillis)> = self
            .evidence
            .iter()
            .filter_map(|(id, record)| {
                (record.state == EvidenceState::Pending
                    && record.evidence.holdback_until_ms <= now_ms)
                    .then_some((*id, record.evidence.class, record.discounted_units))
            })
            .collect();

        let mut additions: BTreeMap<StorageClass, ProviderByteMillis> = BTreeMap::new();
        let mut total = 0_u128;
        for (_, class, units) in &ready {
            let entry = additions.entry(*class).or_default();
            *entry = entry
                .checked_add(*units)
                .ok_or(MatchError::ArithmeticOverflow)?;
            total = total
                .checked_add(*units)
                .ok_or(MatchError::ArithmeticOverflow)?;
        }
        for (class, units) in &additions {
            self.balance(*class)
                .vested
                .checked_add(*units)
                .ok_or(MatchError::ArithmeticOverflow)?;
        }

        self.commit_authenticated_time(now);
        for (class, units) in additions {
            let balance = self.balances.entry(class).or_default();
            balance.vested += units;
        }
        for (id, _, _) in ready {
            self.evidence
                .get_mut(&id)
                .ok_or(MatchError::InvariantViolation)?
                .state = EvidenceState::Vested;
        }
        Ok(total)
    }

    /// Atomically locks no more provider byte-time than this credential earned.
    ///
    /// Exact-class value is consumed first, followed only by explicitly
    /// compatible stronger classes. Weaker value never funds a stronger class.
    ///
    /// # Errors
    ///
    /// Rejects reused IDs/lease commitments, unauthenticated provider terms or
    /// time, self-service, unsafe bytes/duration/lead, insufficient verified
    /// entitlement, or arithmetic overflow without locking a partial request.
    pub fn reserve<V: ReviewedStorageMatchVerifier>(
        &mut self,
        request: StorageReservationRequest,
        now: &AuthenticatedStorageTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<&StorageMatchReservation, MatchError> {
        if self.reservations.contains_key(&request.reservation_id) {
            let exact = self
                .reservations
                .get(&request.reservation_id)
                .is_some_and(|existing| {
                    existing.request == request
                        && existing.admitted_at_ms == now.unix_ms
                        && existing.admission_authority_epoch == now.authority_epoch
                });
            if !exact {
                return Err(MatchError::DuplicateReservation);
            }
            return self
                .reservations
                .get(&request.reservation_id)
                .ok_or(MatchError::InvariantViolation);
        }
        if self
            .reservation_leases
            .contains_key(&request.object_lease_commitment)
        {
            return Err(MatchError::DuplicateReservationLease);
        }
        if self.reservations.len() >= self.limits.max_reservation_records {
            return Err(MatchError::ReservationRecordLimitReached);
        }
        self.validate_verification_evidence(proof)?;
        let units = self.validate_reservation_request(request, now.unix_ms)?;

        let mut remaining = units;
        let mut funding = Vec::new();
        for class in request.requested_class.funding_order() {
            let take = remaining.min(self.balance(*class).available());
            if take > 0 {
                funding.push(FundingSlice {
                    funded_from: *class,
                    units: take,
                });
                remaining -= take;
            }
        }
        if remaining != 0 {
            return Err(MatchError::InsufficientVerifiedMatch);
        }
        for slice in &funding {
            self.balance(slice.funded_from)
                .locked
                .checked_add(slice.units)
                .ok_or(MatchError::ArithmeticOverflow)?;
        }
        self.validate_authenticated_time(now, verifier)?;
        let canonical = canonical_reservation_admission_message(
            self.credential,
            request,
            now.unix_ms,
            now.authority_epoch,
        );
        if !verifier.verify_reservation_admission(&canonical, proof) {
            return Err(MatchError::VerificationRejected);
        }

        self.commit_authenticated_time(now);
        for slice in &funding {
            self.balances.entry(slice.funded_from).or_default().locked += slice.units;
        }
        self.reservation_leases
            .insert(request.object_lease_commitment, request.reservation_id);
        self.reservations.insert(
            request.reservation_id,
            StorageMatchReservation {
                request,
                reserved_units: units,
                funding,
                admitted_at_ms: now.unix_ms,
                admission_authority_epoch: now.authority_epoch,
                state: ReservationState::Active,
            },
        );
        self.reservations
            .get(&request.reservation_id)
            .ok_or(MatchError::InvariantViolation)
    }

    /// Settles actual third-party provider byte-time and releases the remainder.
    ///
    /// Retrying the identical terminal transition is idempotent.
    ///
    /// # Errors
    ///
    /// Rejects missing reservations, zero/unverified use, inconsistent
    /// authenticated time, use above the exact provider lease, or a conflicting
    /// terminal outcome.
    pub fn settle<V: ReviewedStorageMatchVerifier>(
        &mut self,
        decision: StorageSettlementDecision,
        now: &AuthenticatedStorageTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), MatchError> {
        let reservation = self
            .reservations
            .get(&decision.reservation_id)
            .cloned()
            .ok_or(MatchError::UnknownReservation)?;
        match reservation.state {
            ReservationState::Settled {
                decision: previous,
                authority_epoch,
                ..
            } if previous == decision
                && previous.decided_at_ms == now.unix_ms
                && authority_epoch == now.authority_epoch =>
            {
                return Ok(());
            }
            ReservationState::Active => {}
            _ => return Err(MatchError::ConflictingOutcome),
        }
        self.validate_verification_evidence(proof)?;
        let duration_ms = decision
            .interval_end_ms
            .checked_sub(decision.interval_start_ms)
            .ok_or(MatchError::MalformedSettlement)?;
        if decision.actual_provider_bytes == 0
            || duration_ms == 0
            || decision.decided_at_ms != now.unix_ms
            || decision.decided_at_ms < reservation.admitted_at_ms
            || decision.interval_start_ms < reservation.request.interval_start_ms
            || decision.interval_end_ms > reservation.request.interval_end_ms
            || decision.interval_end_ms > decision.decided_at_ms
        {
            return Err(MatchError::MalformedSettlement);
        }
        if decision.actual_provider_bytes > reservation.request.provider_bytes {
            return Err(MatchError::UseExceedsReservation);
        }
        let actual_units = u128::from(decision.actual_provider_bytes)
            .checked_mul(u128::from(duration_ms))
            .ok_or(MatchError::ArithmeticOverflow)?;
        if actual_units > reservation.reserved_units {
            return Err(MatchError::UseExceedsReservation);
        }

        let mut next_balances = self.balances.clone();
        let mut remaining_actual = actual_units;
        for slice in &reservation.funding {
            let consumed = remaining_actual.min(slice.units);
            let balance = next_balances
                .get_mut(&slice.funded_from)
                .ok_or(MatchError::InvariantViolation)?;
            if balance.locked < slice.units {
                return Err(MatchError::InvariantViolation);
            }
            balance.consumed = balance
                .consumed
                .checked_add(consumed)
                .ok_or(MatchError::ArithmeticOverflow)?;
            balance.locked -= slice.units;
            remaining_actual -= consumed;
        }
        if remaining_actual != 0 {
            return Err(MatchError::InvariantViolation);
        }
        let mut terminal_reservation = reservation.clone();
        terminal_reservation.state = ReservationState::Settled {
            actual_units,
            decision,
            authority_epoch: now.authority_epoch,
        };
        self.validate_authenticated_time(now, verifier)?;
        let canonical = canonical_settlement_message(
            self.credential,
            &reservation,
            decision,
            now.authority_epoch,
        );
        if !verifier.verify_settlement(&canonical, proof) {
            return Err(MatchError::VerificationRejected);
        }

        self.commit_authenticated_time(now);
        self.balances = next_balances;
        self.reservations
            .insert(decision.reservation_id, terminal_reservation);
        Ok(())
    }

    /// Cancels an unused active reservation and unlocks every funding slice.
    ///
    /// Retrying a cancellation is idempotent.
    ///
    /// # Errors
    ///
    /// Rejects a missing reservation, unauthenticated authority/time, malformed
    /// cancellation, or a conflicting settled outcome.
    pub fn cancel<V: ReviewedStorageMatchVerifier>(
        &mut self,
        decision: StorageCancellationDecision,
        now: &AuthenticatedStorageTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), MatchError> {
        let reservation = self
            .reservations
            .get(&decision.reservation_id)
            .cloned()
            .ok_or(MatchError::UnknownReservation)?;
        match reservation.state {
            ReservationState::Cancelled {
                decision: previous,
                authority_epoch,
            } if previous == decision
                && previous.decided_at_ms == now.unix_ms
                && authority_epoch == now.authority_epoch =>
            {
                return Ok(());
            }
            ReservationState::Active => {}
            _ => return Err(MatchError::ConflictingOutcome),
        }
        self.validate_verification_evidence(proof)?;
        if decision.decided_at_ms != now.unix_ms
            || decision.decided_at_ms < reservation.admitted_at_ms
        {
            return Err(MatchError::MalformedCancellation);
        }
        let mut next_balances = self.balances.clone();
        for slice in &reservation.funding {
            let balance = next_balances
                .get_mut(&slice.funded_from)
                .ok_or(MatchError::InvariantViolation)?;
            if balance.locked < slice.units {
                return Err(MatchError::InvariantViolation);
            }
            balance.locked -= slice.units;
        }
        let mut terminal_reservation = reservation.clone();
        terminal_reservation.state = ReservationState::Cancelled {
            decision,
            authority_epoch: now.authority_epoch,
        };
        self.validate_authenticated_time(now, verifier)?;
        let canonical = canonical_cancellation_message(
            self.credential,
            &reservation,
            decision,
            now.authority_epoch,
        );
        if !verifier.verify_cancellation(&canonical, proof) {
            return Err(MatchError::VerificationRejected);
        }

        self.commit_authenticated_time(now);
        self.balances = next_balances;
        self.reservations
            .insert(decision.reservation_id, terminal_reservation);
        Ok(())
    }

    /// Applies an authenticated one-use slash to exact already-vested
    /// contribution evidence.
    ///
    /// # Errors
    ///
    /// Exact retries are idempotent. Rejects changed ID reuse, missing or
    /// oversized proof, clock rollback, zero/excess units, nonvested evidence,
    /// or arithmetic overflow. A slash may create a visible deficit but never
    /// deletes an active object.
    pub fn slash<V: ReviewedStorageMatchVerifier>(
        &mut self,
        decision: StorageSlashDecision,
        now: &AuthenticatedStorageTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), MatchError> {
        if let Some(existing) = self.slashes.get(&decision.slash_id) {
            return if existing.failed_evidence_id == decision.failed_evidence_id
                && existing.units == decision.units
                && existing.decided_at_ms == decision.decided_at_ms
                && existing.appeal_until_ms == decision.appeal_until_ms
            {
                Ok(())
            } else {
                Err(MatchError::DuplicateSlash)
            };
        }
        if self.slashes.len() >= self.limits.max_slash_records {
            return Err(MatchError::SlashRecordLimitReached);
        }
        self.validate_verification_evidence(proof)?;
        if decision.units == 0 {
            return Err(MatchError::ZeroUnits);
        }
        let appeal_window_ms = decision
            .appeal_until_ms
            .checked_sub(decision.decided_at_ms)
            .ok_or(MatchError::MalformedSlashDecision)?;
        if decision.decided_at_ms != now.unix_ms || appeal_window_ms == 0 {
            return Err(MatchError::MalformedSlashDecision);
        }
        if appeal_window_ms > self.limits.max_appeal_window_ms {
            return Err(MatchError::AppealWindowTooLong);
        }
        let failed = self
            .evidence
            .get(&decision.failed_evidence_id)
            .ok_or(MatchError::UnknownEvidence)?;
        if failed.state != EvidenceState::Vested {
            return Err(MatchError::EvidenceNotVested);
        }
        let evidence_remaining = failed.discounted_units.saturating_sub(failed.slashed_units);
        if decision.units > evidence_remaining {
            return Err(MatchError::SlashExceedsEvidence);
        }
        let class = failed.evidence.class;
        let original_evidence = failed.evidence;
        let balance = self.balance(class);
        let remaining_slashable = balance.vested.saturating_sub(balance.slashed);
        if decision.units > remaining_slashable {
            return Err(MatchError::SlashExceedsVested);
        }
        balance
            .slashed
            .checked_add(decision.units)
            .ok_or(MatchError::ArithmeticOverflow)?;
        failed
            .slashed_units
            .checked_add(decision.units)
            .ok_or(MatchError::ArithmeticOverflow)?;
        self.validate_authenticated_time(now, verifier)?;
        let canonical = canonical_slash_message(self.credential, decision, &original_evidence);
        if !verifier.verify_slash(&canonical, proof) {
            return Err(MatchError::VerificationRejected);
        }

        self.commit_authenticated_time(now);
        self.evidence
            .get_mut(&decision.failed_evidence_id)
            .ok_or(MatchError::InvariantViolation)?
            .slashed_units += decision.units;
        self.balances.entry(class).or_default().slashed += decision.units;
        self.slashes.insert(
            decision.slash_id,
            StorageSlashRecord {
                slash_id: decision.slash_id,
                failed_evidence_id: decision.failed_evidence_id,
                class,
                units: decision.units,
                decided_at_ms: decision.decided_at_ms,
                appeal_until_ms: decision.appeal_until_ms,
                appeal: AppealDecision::Unresolved,
                appeal_decided_at_ms: None,
            },
        );
        Ok(())
    }

    /// Commits the single appeal outcome for a slash.
    ///
    /// Retrying the same decision is idempotent; reversal restores only the
    /// units removed by this exact slash.
    ///
    /// # Errors
    ///
    /// Rejects a missing slash, unauthenticated/late decision, clock rollback,
    /// or a conflicting second decision.
    pub fn resolve_appeal<V: ReviewedStorageMatchVerifier>(
        &mut self,
        resolution: StorageAppealResolution,
        now: &AuthenticatedStorageTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), MatchError> {
        if resolution.decision == AppealDecision::Unresolved {
            return Err(MatchError::InvalidAppealDecision);
        }
        let record = self
            .slashes
            .get(&resolution.slash_id)
            .copied()
            .ok_or(MatchError::UnknownSlash)?;
        if record.appeal == resolution.decision
            && record.appeal_decided_at_ms == Some(resolution.decided_at_ms)
        {
            return Ok(());
        }
        if record.appeal != AppealDecision::Unresolved {
            return Err(MatchError::ConflictingOutcome);
        }
        self.validate_verification_evidence(proof)?;
        if resolution.decided_at_ms != now.unix_ms
            || resolution.decided_at_ms < record.decided_at_ms
            || resolution.decided_at_ms >= record.appeal_until_ms
        {
            return Err(MatchError::AppealOutsideWindow);
        }
        self.validate_authenticated_time(now, verifier)?;
        let canonical = canonical_appeal_message(self.credential, resolution, &record);
        if !verifier.verify_appeal(&canonical, proof) {
            return Err(MatchError::VerificationRejected);
        }
        if resolution.decision == AppealDecision::Reversed {
            let balance = self
                .balances
                .get(&record.class)
                .ok_or(MatchError::InvariantViolation)?;
            let failed = self
                .evidence
                .get(&record.failed_evidence_id)
                .ok_or(MatchError::InvariantViolation)?;
            if balance.slashed < record.units || failed.slashed_units < record.units {
                return Err(MatchError::InvariantViolation);
            }
        }

        self.commit_authenticated_time(now);
        if resolution.decision == AppealDecision::Reversed {
            self.balances
                .get_mut(&record.class)
                .ok_or(MatchError::InvariantViolation)?
                .slashed -= record.units;
            self.evidence
                .get_mut(&record.failed_evidence_id)
                .ok_or(MatchError::InvariantViolation)?
                .slashed_units -= record.units;
        }
        let retained = self
            .slashes
            .get_mut(&resolution.slash_id)
            .ok_or(MatchError::InvariantViolation)?;
        retained.appeal = resolution.decision;
        retained.appeal_decided_at_ms = Some(resolution.decided_at_ms);
        Ok(())
    }

    fn validate_verification_evidence(&self, evidence: &[u8]) -> Result<(), MatchError> {
        if evidence.is_empty() {
            return Err(MatchError::MissingVerificationEvidence);
        }
        if evidence.len() > self.limits.max_verification_evidence_bytes
            || evidence.len() > HARD_MAX_VERIFICATION_EVIDENCE_BYTES
        {
            return Err(MatchError::VerificationEvidenceTooLarge);
        }
        Ok(())
    }

    fn validate_reservation_request(
        &self,
        request: StorageReservationRequest,
        admitted_at_ms: u64,
    ) -> Result<ProviderByteMillis, MatchError> {
        let duration_ms = request
            .interval_end_ms
            .checked_sub(request.interval_start_ms)
            .ok_or(MatchError::MalformedReservation)?;
        let scheduling_lead_ms = request
            .interval_start_ms
            .checked_sub(admitted_at_ms)
            .ok_or(MatchError::MalformedReservation)?;
        if request.provider == self.credential
            || request.object_lease_commitment == [0; 32]
            || request.provider_bytes == 0
            || duration_ms == 0
        {
            return Err(MatchError::MalformedReservation);
        }
        if request.provider_bytes > self.limits.max_provider_bytes_per_record
            || duration_ms > self.limits.max_storage_interval_ms
            || scheduling_lead_ms > self.limits.max_holdback_ms
        {
            return Err(MatchError::ReservationPolicyExceeded);
        }
        u128::from(request.provider_bytes)
            .checked_mul(u128::from(duration_ms))
            .ok_or(MatchError::ArithmeticOverflow)
    }

    fn validate_authenticated_time<V: ReviewedStorageMatchVerifier>(
        &self,
        now: &AuthenticatedStorageTime,
        verifier: &V,
    ) -> Result<(), MatchError> {
        self.validate_verification_evidence(now.evidence())?;
        if now.unix_ms < self.latest_authenticated_time_ms
            || now.authority_epoch < self.latest_time_authority_epoch
        {
            return Err(MatchError::TimeRollback);
        }
        if self.latest_authenticated_time_ms != 0
            && now.unix_ms - self.latest_authenticated_time_ms
                > self.limits.max_time_forward_jump_ms
        {
            return Err(MatchError::TimeForwardJump);
        }
        let canonical = canonical_time_message(self.credential, now.unix_ms, now.authority_epoch);
        if !verifier.verify_time(&canonical, now.evidence()) {
            return Err(MatchError::UnauthenticatedTime);
        }
        Ok(())
    }

    fn commit_authenticated_time(&mut self, now: &AuthenticatedStorageTime) {
        self.latest_authenticated_time_ms = now.unix_ms;
        self.latest_time_authority_epoch = now.authority_epoch;
    }
}

/// Deterministic storage-match transition failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatchError {
    /// A configured account limit is zero or exceeds the protocol maximum.
    UnsafeLimits,
    /// A reserved zero identifier was supplied.
    ZeroIdentifier,
    /// The evidence ID was already consumed.
    DuplicateEvidence,
    /// A physical assignment/use identifier was already credited.
    DuplicateAssignment,
    /// An assigned object/lease commitment was already credited.
    DuplicateObjectLease,
    /// Retained contribution-evidence capacity is exhausted.
    EvidenceRecordLimitReached,
    /// A referenced contribution-evidence record does not exist.
    UnknownEvidence,
    /// A slash referenced evidence that has not vested.
    EvidenceNotVested,
    /// Evidence belongs to another contribution credential.
    WrongCredential,
    /// Work was self-selected, self-owned, or not independently assigned.
    NotIndependentWork,
    /// The audit did not conclusively pass.
    AuditNotAccepted,
    /// Evidence contains invalid units, discounts, or times.
    MalformedEvidence,
    /// Evidence exceeds configured physical-byte, interval, or holdback limits.
    EvidencePolicyExceeded,
    /// Checked arithmetic failed.
    ArithmeticOverflow,
    /// A required proof/evidence byte string was empty.
    MissingVerificationEvidence,
    /// Proof/evidence bytes exceed the configured or protocol limit.
    VerificationEvidenceTooLarge,
    /// The reviewed authority rejected a canonical record.
    VerificationRejected,
    /// Authenticated time was absent or rejected.
    UnauthenticatedTime,
    /// Time or its authority epoch moved behind the durable watermark.
    TimeRollback,
    /// Authenticated time advanced farther than one configured safe step.
    TimeForwardJump,
    /// A reservation ID was already used.
    DuplicateReservation,
    /// A consumer object/lease commitment was already reserved.
    DuplicateReservationLease,
    /// Retained reservation capacity is exhausted.
    ReservationRecordLimitReached,
    /// A transition requested no resource units.
    ZeroUnits,
    /// Reservation provider, commitment, interval, or units are malformed.
    MalformedReservation,
    /// Reservation physical bytes, duration, or scheduling lead exceed policy.
    ReservationPolicyExceeded,
    /// Verified same-or-stronger contribution cannot cover the request.
    InsufficientVerifiedMatch,
    /// No reservation has this identifier.
    UnknownReservation,
    /// Actual service exceeds the amount locked before service.
    UseExceedsReservation,
    /// Settlement contains zero/unbounded use or inconsistent time/interval.
    MalformedSettlement,
    /// Cancellation time is inconsistent with the admitted reservation.
    MalformedCancellation,
    /// A different top-level terminal outcome already committed.
    ConflictingOutcome,
    /// A slash ID was already used.
    DuplicateSlash,
    /// Retained slash/appeal capacity is exhausted.
    SlashRecordLimitReached,
    /// A slash decision has inconsistent timestamps or fields.
    MalformedSlashDecision,
    /// A slash appeal window exceeds configured policy.
    AppealWindowTooLong,
    /// A slash exceeds the units credited by its exact evidence record.
    SlashExceedsEvidence,
    /// A slash exceeds all remaining unslashed vested contribution.
    SlashExceedsVested,
    /// No slash has this identifier.
    UnknownSlash,
    /// `Unresolved` cannot be submitted as a terminal appeal decision.
    InvalidAppealDecision,
    /// An appeal decision falls outside its authenticated end-exclusive window.
    AppealOutsideWindow,
    /// Retained state violated an internal transition invariant.
    InvariantViolation,
}

impl Display for MatchError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::UnsafeLimits => "storage-match limits are unsafe",
            Self::ZeroIdentifier => "identifier must be nonzero",
            Self::DuplicateEvidence => "evidence identifier was already used",
            Self::DuplicateAssignment => "assignment/use identifier was already credited",
            Self::DuplicateObjectLease => "object/lease commitment was already credited",
            Self::EvidenceRecordLimitReached => "evidence record limit reached",
            Self::UnknownEvidence => "storage evidence does not exist",
            Self::EvidenceNotVested => "storage evidence has not vested",
            Self::WrongCredential => "evidence belongs to another credential",
            Self::NotIndependentWork => "work was not independently assigned",
            Self::AuditNotAccepted => "storage audit did not pass",
            Self::MalformedEvidence => "storage evidence is malformed",
            Self::EvidencePolicyExceeded => "storage evidence exceeds policy limits",
            Self::ArithmeticOverflow => "storage accounting arithmetic overflow",
            Self::MissingVerificationEvidence => "verification evidence is required",
            Self::VerificationEvidenceTooLarge => "verification evidence exceeds its limit",
            Self::VerificationRejected => "reviewed storage verifier rejected the record",
            Self::UnauthenticatedTime => "storage time evidence was not authenticated",
            Self::TimeRollback => "authenticated storage time moved backwards",
            Self::TimeForwardJump => "authenticated storage time moved too far forward",
            Self::DuplicateReservation => "reservation identifier was already used",
            Self::DuplicateReservationLease => {
                "consumer object/lease commitment was already reserved"
            }
            Self::ReservationRecordLimitReached => "reservation record limit reached",
            Self::ZeroUnits => "resource units must be nonzero",
            Self::MalformedReservation => "storage reservation is malformed",
            Self::ReservationPolicyExceeded => "storage reservation exceeds policy limits",
            Self::InsufficientVerifiedMatch => "insufficient verified storage match",
            Self::UnknownReservation => "reservation does not exist",
            Self::UseExceedsReservation => "actual use exceeds the reservation",
            Self::MalformedSettlement => "storage settlement is malformed",
            Self::MalformedCancellation => "storage cancellation is malformed",
            Self::ConflictingOutcome => "a conflicting terminal outcome already committed",
            Self::DuplicateSlash => "slash identifier was already used",
            Self::SlashRecordLimitReached => "slash record limit reached",
            Self::MalformedSlashDecision => "slash decision is malformed",
            Self::AppealWindowTooLong => "slash appeal window exceeds policy",
            Self::SlashExceedsEvidence => "slash exceeds its exact evidence credit",
            Self::SlashExceedsVested => "slash exceeds vested contribution",
            Self::UnknownSlash => "slash does not exist",
            Self::InvalidAppealDecision => "appeal decision is not terminal",
            Self::AppealOutsideWindow => "appeal decision is outside its window",
            Self::InvariantViolation => "storage-match state invariant was violated",
        })
    }
}

impl Error for MatchError {}

#[cfg(test)]
mod tests {
    use super::*;

    struct TestVerifier;

    impl ReviewedStorageMatchVerifier for TestVerifier {
        fn verify_contribution(&self, canonical_message: &[u8], proof: &[u8]) -> bool {
            proof == test_proof(canonical_message)
        }

        fn verify_time(&self, canonical_message: &[u8], evidence: &[u8]) -> bool {
            evidence == test_proof(canonical_message)
        }

        fn verify_reservation_admission(&self, canonical_message: &[u8], proof: &[u8]) -> bool {
            proof == test_proof(canonical_message)
        }

        fn verify_settlement(&self, canonical_message: &[u8], proof: &[u8]) -> bool {
            proof == test_proof(canonical_message)
        }

        fn verify_cancellation(&self, canonical_message: &[u8], proof: &[u8]) -> bool {
            proof == test_proof(canonical_message)
        }

        fn verify_slash(&self, canonical_message: &[u8], proof: &[u8]) -> bool {
            proof == test_proof(canonical_message)
        }

        fn verify_appeal(&self, canonical_message: &[u8], proof: &[u8]) -> bool {
            proof == test_proof(canonical_message)
        }
    }

    fn test_proof(message: &[u8]) -> Vec<u8> {
        let mut state = [0_u8; 32];
        for (index, byte) in message.iter().copied().enumerate() {
            let slot = index % state.len();
            let other = (index.wrapping_mul(11).wrapping_add(7)) % state.len();
            state[slot] = state[slot]
                .wrapping_add(byte)
                .rotate_left(u32::try_from(index % 8).expect("bounded rotation"));
            state[other] ^= byte.wrapping_add(u8::try_from(index % 251).expect("bounded byte"));
        }
        state.to_vec()
    }

    fn id(value: u128) -> RecordId {
        RecordId::new(value).expect("nonzero fixture")
    }

    fn credential(byte: u8) -> CredentialId {
        CredentialId::from_authenticated_digest([byte; 32]).expect("nonzero fixture")
    }

    fn evidence(
        evidence_id: u128,
        contributor: CredentialId,
        class: StorageClass,
        bytes: u64,
    ) -> StorageEvidence {
        StorageEvidence {
            evidence_id: id(evidence_id),
            assignment_use_id: id(evidence_id + 10_000),
            object_lease_commitment: [u8::try_from((evidence_id % 251) + 1)
                .expect("bounded commitment byte"); 32],
            contributor,
            assignment_owner: credential(9),
            class,
            provider_bytes: bytes,
            interval_start_ms: 0,
            interval_end_ms: 1_000,
            challenge_epoch: 1,
            quality_numerator: 1,
            quality_denominator: 1,
            verified_at_ms: 1_000,
            holdback_until_ms: 1_100,
            assignment: AssignmentStatus::IndependentlyAssigned,
            audit: AuditStatus::Passed,
        }
    }

    fn submit(account: &mut StorageMatchAccount, value: StorageEvidence) {
        let proof = test_proof(&value.canonical_message());
        account
            .submit_evidence(value, &proof, &TestVerifier)
            .expect("valid reviewed contribution");
    }

    fn time(owner: CredentialId, unix_ms: u64, epoch: u64) -> AuthenticatedStorageTime {
        let proof = test_proof(&canonical_time_message(owner, unix_ms, epoch));
        AuthenticatedStorageTime::new(unix_ms, epoch, proof).expect("valid time fixture")
    }

    fn reservation_request(
        reservation_id: u128,
        requested_class: StorageClass,
        units: ProviderByteMillis,
        starts_at_ms: u64,
    ) -> StorageReservationRequest {
        StorageReservationRequest {
            reservation_id: id(reservation_id),
            provider: credential(8),
            object_lease_commitment: [u8::try_from((reservation_id % 251) + 1)
                .expect("bounded commitment byte"); 32],
            requested_class,
            provider_bytes: u64::try_from(units).expect("test units fit provider bytes"),
            interval_start_ms: starts_at_ms,
            interval_end_ms: starts_at_ms + 1,
        }
    }

    fn reserve_match(
        account: &mut StorageMatchAccount,
        owner: CredentialId,
        request: StorageReservationRequest,
        admitted_at_ms: u64,
    ) -> Result<(), MatchError> {
        let now = time(owner, admitted_at_ms, 1);
        let proof = test_proof(&canonical_reservation_admission_message(
            owner,
            request,
            admitted_at_ms,
            1,
        ));
        account
            .reserve(request, &now, &proof, &TestVerifier)
            .map(|_| ())
    }

    fn settle_match(
        account: &mut StorageMatchAccount,
        owner: CredentialId,
        decision: StorageSettlementDecision,
    ) -> Result<(), MatchError> {
        let now = time(owner, decision.decided_at_ms, 1);
        let reservation = account
            .reservation(decision.reservation_id)
            .expect("settlement reservation fixture")
            .clone();
        let proof = test_proof(&canonical_settlement_message(
            owner,
            &reservation,
            decision,
            1,
        ));
        account.settle(decision, &now, &proof, &TestVerifier)
    }

    fn cancel_match(
        account: &mut StorageMatchAccount,
        owner: CredentialId,
        decision: StorageCancellationDecision,
    ) -> Result<(), MatchError> {
        let now = time(owner, decision.decided_at_ms, 1);
        let reservation = account
            .reservation(decision.reservation_id)
            .expect("cancellation reservation fixture")
            .clone();
        let proof = test_proof(&canonical_cancellation_message(
            owner,
            &reservation,
            decision,
            1,
        ));
        account.cancel(decision, &now, &proof, &TestVerifier)
    }

    fn slash(
        account: &mut StorageMatchAccount,
        owner: CredentialId,
        decision: StorageSlashDecision,
        original: &StorageEvidence,
    ) -> Result<(), MatchError> {
        let now = time(owner, decision.decided_at_ms, 1);
        let proof = test_proof(&canonical_slash_message(owner, decision, original));
        account.slash(decision, &now, &proof, &TestVerifier)
    }

    fn appeal(
        account: &mut StorageMatchAccount,
        owner: CredentialId,
        resolution: StorageAppealResolution,
    ) -> Result<(), MatchError> {
        let retained = *account
            .slash_record(resolution.slash_id)
            .expect("slash fixture exists");
        let now = time(owner, resolution.decided_at_ms, 1);
        let proof = test_proof(&canonical_appeal_message(owner, resolution, &retained));
        account.resolve_appeal(resolution, &now, &proof, &TestVerifier)
    }

    #[test]
    fn enforces_verified_one_for_one_storage() {
        let owner = credential(1);
        let mut account = StorageMatchAccount::new(owner);
        submit(
            &mut account,
            evidence(1, owner, StorageClass::Durable, 1_000),
        );

        assert_eq!(
            reserve_match(
                &mut account,
                owner,
                reservation_request(2, StorageClass::Durable, 1, 1_100),
                1_100,
            ),
            Err(MatchError::InsufficientVerifiedMatch)
        );
        assert_eq!(account.mature(&time(owner, 1_099, 1), &TestVerifier), Ok(0));
        assert_eq!(
            account.mature(&time(owner, 1_100, 1), &TestVerifier),
            Ok(1_000_000)
        );
        reserve_match(
            &mut account,
            owner,
            reservation_request(2, StorageClass::Durable, 1_000_000, 1_100),
            1_100,
        )
        .expect("exact match");
        assert_eq!(
            reserve_match(
                &mut account,
                owner,
                reservation_request(3, StorageClass::Durable, 1, 1_100),
                1_100,
            ),
            Err(MatchError::InsufficientVerifiedMatch)
        );
    }

    #[test]
    fn rejects_self_assigned_and_failed_evidence() {
        let owner = credential(1);
        let mut account = StorageMatchAccount::new(owner);
        let mut self_assigned = evidence(1, owner, StorageClass::Cold, 100);
        self_assigned.assignment_owner = owner;
        let proof = test_proof(&self_assigned.canonical_message());
        assert_eq!(
            account.submit_evidence(self_assigned, &proof, &TestVerifier),
            Err(MatchError::NotIndependentWork)
        );
        let mut failed = evidence(2, owner, StorageClass::Cold, 100);
        failed.audit = AuditStatus::FailedOrInconclusive;
        let proof = test_proof(&failed.canonical_message());
        assert_eq!(
            account.submit_evidence(failed, &proof, &TestVerifier),
            Err(MatchError::AuditNotAccepted)
        );

        let accepted = evidence(3, owner, StorageClass::Cold, 100);
        assert_eq!(
            account.submit_evidence(accepted, b"forged", &TestVerifier),
            Err(MatchError::VerificationRejected)
        );
        assert_eq!(account.balance(StorageClass::Cold).vested, 0);
    }

    #[test]
    fn quality_discount_and_class_direction_are_preserved() {
        let owner = credential(1);
        let mut account = StorageMatchAccount::new(owner);
        let mut cold = evidence(1, owner, StorageClass::Cold, 1_000);
        cold.quality_numerator = 1;
        cold.quality_denominator = 2;
        submit(&mut account, cold);
        account
            .mature(&time(owner, 1_100, 1), &TestVerifier)
            .expect("matures");
        assert_eq!(account.balance(StorageClass::Cold).available(), 500_000);
        assert_eq!(
            reserve_match(
                &mut account,
                owner,
                reservation_request(2, StorageClass::Durable, 1, 1_100),
                1_100,
            ),
            Err(MatchError::InsufficientVerifiedMatch)
        );

        submit(
            &mut account,
            evidence(3, owner, StorageClass::AlwaysOnMailbox, 1_000),
        );
        account
            .mature(&time(owner, 1_100, 1), &TestVerifier)
            .expect("matures");
        reserve_match(
            &mut account,
            owner,
            reservation_request(4, StorageClass::Durable, 1_000_000, 1_100),
            1_100,
        )
        .expect("stronger class can fund weaker request");
    }

    #[test]
    fn settlement_is_bounded_and_idempotent() {
        let owner = credential(1);
        let mut account = StorageMatchAccount::new(owner);
        submit(
            &mut account,
            evidence(1, owner, StorageClass::Durable, 1_000),
        );
        account
            .mature(&time(owner, 1_100, 1), &TestVerifier)
            .expect("matures");
        reserve_match(
            &mut account,
            owner,
            reservation_request(2, StorageClass::Durable, 800_000, 1_100),
            1_100,
        )
        .expect("reservation");
        let overuse = StorageSettlementDecision {
            reservation_id: id(2),
            actual_provider_bytes: 800_001,
            interval_start_ms: 1_100,
            interval_end_ms: 1_101,
            decided_at_ms: 1_101,
        };
        assert_eq!(
            settle_match(&mut account, owner, overuse),
            Err(MatchError::UseExceedsReservation)
        );
        let accepted = StorageSettlementDecision {
            actual_provider_bytes: 600_000,
            ..overuse
        };
        settle_match(&mut account, owner, accepted).expect("settles");
        settle_match(&mut account, owner, accepted).expect("identical retry is idempotent");
        assert_eq!(
            cancel_match(
                &mut account,
                owner,
                StorageCancellationDecision {
                    reservation_id: id(2),
                    decided_at_ms: 1_101,
                },
            ),
            Err(MatchError::ConflictingOutcome)
        );
        assert_eq!(account.balance(StorageClass::Durable).consumed, 600_000);
        assert_eq!(account.balance(StorageClass::Durable).available(), 400_000);
    }

    #[test]
    fn slash_creates_deficit_and_appeal_reverses_once() {
        let owner = credential(1);
        let mut account = StorageMatchAccount::new(owner);
        let original = evidence(1, owner, StorageClass::Durable, 1_000);
        submit(&mut account, original);
        account
            .mature(&time(owner, 1_100, 1), &TestVerifier)
            .expect("matures");
        reserve_match(
            &mut account,
            owner,
            reservation_request(2, StorageClass::Durable, 900_000, 1_100),
            1_100,
        )
        .expect("reservation");
        settle_match(
            &mut account,
            owner,
            StorageSettlementDecision {
                reservation_id: id(2),
                actual_provider_bytes: 900_000,
                interval_start_ms: 1_100,
                interval_end_ms: 1_101,
                decided_at_ms: 1_101,
            },
        )
        .expect("settles");
        let slash_decision = StorageSlashDecision {
            slash_id: id(3),
            failed_evidence_id: original.evidence_id,
            units: 200_000,
            decided_at_ms: 1_200,
            appeal_until_ms: 1_400,
        };
        slash(&mut account, owner, slash_decision, &original).expect("bounded slash");
        slash(&mut account, owner, slash_decision, &original).expect("exact retry");
        assert_eq!(account.balance(StorageClass::Durable).deficit(), 100_000);
        assert_eq!(
            reserve_match(
                &mut account,
                owner,
                reservation_request(4, StorageClass::Durable, 1, 1_200),
                1_200,
            ),
            Err(MatchError::InsufficientVerifiedMatch)
        );
        let resolution = StorageAppealResolution {
            slash_id: id(3),
            decision: AppealDecision::Reversed,
            decided_at_ms: 1_300,
        };
        appeal(&mut account, owner, resolution).expect("appeal succeeds");
        appeal(&mut account, owner, resolution).expect("retry is idempotent");
        assert_eq!(account.balance(StorageClass::Durable).deficit(), 0);
        assert_eq!(account.balance(StorageClass::Durable).available(), 100_000);
    }

    #[test]
    fn authenticated_time_is_monotonic_and_failures_are_atomic() {
        let owner = credential(1);
        let mut account = StorageMatchAccount::new(owner);
        submit(
            &mut account,
            evidence(1, owner, StorageClass::Durable, 1_000),
        );
        account
            .mature(&time(owner, 1_150, 2), &TestVerifier)
            .expect("first authenticated time");
        let before = account.clone();
        assert_eq!(
            account.mature(&time(owner, 1_149, 2), &TestVerifier),
            Err(MatchError::TimeRollback)
        );
        assert_eq!(account, before);

        let forged = AuthenticatedStorageTime::new(1_200, 2, b"forged".to_vec())
            .expect("structurally bounded");
        assert_eq!(
            account.mature(&forged, &TestVerifier),
            Err(MatchError::UnauthenticatedTime)
        );
        assert_eq!(account, before);
    }

    #[test]
    fn slash_is_bound_to_exact_evidence_and_appeal_window_is_end_exclusive() {
        let owner = credential(1);
        let mut account = StorageMatchAccount::new(owner);
        let first = evidence(1, owner, StorageClass::Durable, 100);
        let second = evidence(2, owner, StorageClass::Durable, 100);
        submit(&mut account, first);
        submit(&mut account, second);
        account
            .mature(&time(owner, 1_100, 1), &TestVerifier)
            .expect("matures");

        let too_large = StorageSlashDecision {
            slash_id: id(3),
            failed_evidence_id: first.evidence_id,
            units: 100_001,
            decided_at_ms: 1_200,
            appeal_until_ms: 1_300,
        };
        assert_eq!(
            slash(&mut account, owner, too_large, &first),
            Err(MatchError::SlashExceedsEvidence)
        );

        let accepted = StorageSlashDecision {
            units: 100_000,
            ..too_large
        };
        slash(&mut account, owner, accepted, &first).expect("exact evidence slash");
        let late = StorageAppealResolution {
            slash_id: accepted.slash_id,
            decision: AppealDecision::Reversed,
            decided_at_ms: accepted.appeal_until_ms,
        };
        assert_eq!(
            appeal(&mut account, owner, late),
            Err(MatchError::AppealOutsideWindow)
        );
        assert_eq!(account.balance(StorageClass::Durable).slashed, 100_000);
    }

    #[test]
    fn exact_evidence_retry_is_idempotent_but_changed_reuse_and_caps_fail() {
        let owner = credential(1);
        let limits = StorageMatchLimits {
            max_evidence_records: 1,
            max_reservation_records: 1,
            max_slash_records: 1,
            max_verification_evidence_bytes: 64,
            ..StorageMatchLimits::default()
        };
        let mut account = StorageMatchAccount::with_limits(owner, limits).expect("safe limits");
        let first = evidence(1, owner, StorageClass::Cold, 100);
        let proof = test_proof(&first.canonical_message());
        account
            .submit_evidence(first, &proof, &TestVerifier)
            .expect("first record");
        account
            .submit_evidence(first, b"ignored exact retry", &TestVerifier)
            .expect("exact retry does not reverify");

        let mut changed = first;
        changed.provider_bytes += 1;
        assert_eq!(
            account.submit_evidence(changed, &proof, &TestVerifier),
            Err(MatchError::DuplicateEvidence)
        );
        let second = evidence(2, owner, StorageClass::Cold, 100);
        let second_proof = test_proof(&second.canonical_message());
        assert_eq!(
            account.submit_evidence(second, &second_proof, &TestVerifier),
            Err(MatchError::EvidenceRecordLimitReached)
        );
    }

    #[test]
    fn assignment_and_object_lease_are_one_use_before_verification() {
        let owner = credential(1);
        let mut account = StorageMatchAccount::new(owner);
        let first = evidence(1, owner, StorageClass::Durable, 100);
        submit(&mut account, first);

        let mut changed_evidence_id = evidence(2, owner, StorageClass::Durable, 100);
        changed_evidence_id.assignment_use_id = first.assignment_use_id;
        let proof = test_proof(&changed_evidence_id.canonical_message());
        let before = account.clone();
        assert_eq!(
            account.submit_evidence(changed_evidence_id, &proof, &TestVerifier),
            Err(MatchError::DuplicateAssignment)
        );
        assert_eq!(account, before);

        let mut changed_assignment = evidence(3, owner, StorageClass::Durable, 100);
        changed_assignment.object_lease_commitment = first.object_lease_commitment;
        let proof = test_proof(&changed_assignment.canonical_message());
        assert_eq!(
            account.submit_evidence(changed_assignment, &proof, &TestVerifier),
            Err(MatchError::DuplicateObjectLease)
        );
        assert_eq!(account, before);
    }

    #[test]
    fn reservation_and_terminal_transitions_require_exact_authority() {
        let owner = credential(1);
        let mut account = StorageMatchAccount::new(owner);
        submit(
            &mut account,
            evidence(1, owner, StorageClass::Durable, 1_000),
        );
        account
            .mature(&time(owner, 1_100, 1), &TestVerifier)
            .expect("matures");
        let request = reservation_request(2, StorageClass::Durable, 800_000, 1_100);
        let admission_time = time(owner, 1_100, 1);
        let before_admission = account.clone();
        assert!(matches!(
            account.reserve(request, &admission_time, b"forged", &TestVerifier),
            Err(MatchError::VerificationRejected)
        ));
        assert_eq!(account, before_admission);

        reserve_match(&mut account, owner, request, 1_100).expect("authorized reservation");
        let after_admission = account.clone();
        account
            .reserve(request, &admission_time, b"rotated", &TestVerifier)
            .expect("retained exact retry");
        assert_eq!(account, after_admission);
        let changed = StorageReservationRequest {
            provider_bytes: request.provider_bytes - 1,
            ..request
        };
        assert!(matches!(
            account.reserve(changed, &admission_time, b"ignored", &TestVerifier),
            Err(MatchError::DuplicateReservation)
        ));

        let zero = StorageSettlementDecision {
            reservation_id: request.reservation_id,
            actual_provider_bytes: 0,
            interval_start_ms: 1_100,
            interval_end_ms: 1_101,
            decided_at_ms: 1_101,
        };
        let outcome_time = time(owner, 1_101, 1);
        let retained = account.reservation(request.reservation_id).unwrap().clone();
        let proof = test_proof(&canonical_settlement_message(owner, &retained, zero, 1));
        let before_terminal = account.clone();
        assert_eq!(
            account.settle(zero, &outcome_time, &proof, &TestVerifier),
            Err(MatchError::MalformedSettlement)
        );
        assert_eq!(account, before_terminal);

        let cancellation = StorageCancellationDecision {
            reservation_id: request.reservation_id,
            decided_at_ms: 1_101,
        };
        assert_eq!(
            account.cancel(cancellation, &outcome_time, b"forged", &TestVerifier),
            Err(MatchError::VerificationRejected)
        );
        assert_eq!(account, before_terminal);
        cancel_match(&mut account, owner, cancellation).expect("authorized cancellation");
        let cancelled = account.clone();
        account
            .cancel(cancellation, &outcome_time, b"rotated", &TestVerifier)
            .expect("retained exact cancellation retry");
        assert_eq!(account, cancelled);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn policy_and_record_caps_fail_atomically() {
        let owner = credential(1);
        let limits = StorageMatchLimits {
            max_evidence_records: 1,
            max_reservation_records: 1,
            max_slash_records: 1,
            max_verification_evidence_bytes: 64,
            max_provider_bytes_per_record: 100,
            max_storage_interval_ms: 1_000,
            max_holdback_ms: 100,
            max_appeal_window_ms: 100,
            max_time_forward_jump_ms: 50,
        };
        let mut account = StorageMatchAccount::with_limits(owner, limits).expect("safe limits");
        let mut extreme = evidence(1, owner, StorageClass::Durable, 101);
        let proof = test_proof(&extreme.canonical_message());
        let empty = account.clone();
        assert_eq!(
            account.submit_evidence(extreme, &proof, &TestVerifier),
            Err(MatchError::EvidencePolicyExceeded)
        );
        assert_eq!(account, empty);
        extreme.holdback_until_ms = 1_101;
        extreme.interval_end_ms = 1_001;
        extreme.verified_at_ms = 1_001;
        let proof = test_proof(&extreme.canonical_message());
        assert_eq!(
            account.submit_evidence(extreme, &proof, &TestVerifier),
            Err(MatchError::EvidencePolicyExceeded)
        );
        assert_eq!(account, empty);
        extreme.provider_bytes = 100;
        extreme.holdback_until_ms = 1_101;
        let proof = test_proof(&extreme.canonical_message());
        assert_eq!(
            account.submit_evidence(extreme, &proof, &TestVerifier),
            Err(MatchError::EvidencePolicyExceeded)
        );
        assert_eq!(account, empty);

        let accepted = evidence(1, owner, StorageClass::Durable, 100);
        submit(&mut account, accepted);
        let before_evidence_cap = account.clone();
        let second = evidence(2, owner, StorageClass::Durable, 100);
        let proof = test_proof(&second.canonical_message());
        assert_eq!(
            account.submit_evidence(second, &proof, &TestVerifier),
            Err(MatchError::EvidenceRecordLimitReached)
        );
        assert_eq!(account, before_evidence_cap);
        account
            .mature(&time(owner, 1_100, 1), &TestVerifier)
            .expect("matures");
        let before_jump = account.clone();
        assert_eq!(
            account.mature(&time(owner, 1_151, 1), &TestVerifier),
            Err(MatchError::TimeForwardJump)
        );
        assert_eq!(account, before_jump);

        let future = reservation_request(3, StorageClass::Durable, 100, 1_201);
        let now = time(owner, 1_100, 1);
        let proof = test_proof(&canonical_reservation_admission_message(
            owner, future, 1_100, 1,
        ));
        assert!(matches!(
            account.reserve(future, &now, &proof, &TestVerifier),
            Err(MatchError::ReservationPolicyExceeded)
        ));
        assert_eq!(account, before_jump);

        let first_reservation = reservation_request(3, StorageClass::Durable, 100, 1_100);
        reserve_match(&mut account, owner, first_reservation, 1_100).expect("bounded reservation");
        let before_reservation_cap = account.clone();
        let second_reservation = reservation_request(4, StorageClass::Durable, 100, 1_100);
        let proof = test_proof(&canonical_reservation_admission_message(
            owner,
            second_reservation,
            1_100,
            1,
        ));
        assert_eq!(
            account
                .reserve(second_reservation, &now, &proof, &TestVerifier)
                .map(|_| ()),
            Err(MatchError::ReservationRecordLimitReached)
        );
        assert_eq!(account, before_reservation_cap);

        let too_long = StorageSlashDecision {
            slash_id: id(5),
            failed_evidence_id: accepted.evidence_id,
            units: 10,
            decided_at_ms: 1_150,
            appeal_until_ms: 1_251,
        };
        let before_appeal_limit = account.clone();
        assert_eq!(
            slash(&mut account, owner, too_long, &accepted),
            Err(MatchError::AppealWindowTooLong)
        );
        assert_eq!(account, before_appeal_limit);
        let bounded = StorageSlashDecision {
            appeal_until_ms: 1_250,
            ..too_long
        };
        slash(&mut account, owner, bounded, &accepted).expect("bounded slash");
        let before_slash_cap = account.clone();
        let second_slash = StorageSlashDecision {
            slash_id: id(6),
            ..bounded
        };
        assert_eq!(
            slash(&mut account, owner, second_slash, &accepted),
            Err(MatchError::SlashRecordLimitReached)
        );
        assert_eq!(account, before_slash_cap);
    }

    #[test]
    fn unsafe_and_oversized_limits_or_proofs_reject() {
        let owner = credential(1);
        let unsafe_limits = StorageMatchLimits {
            max_evidence_records: HARD_MAX_RETAINED_RECORDS + 1,
            ..StorageMatchLimits::default()
        };
        assert_eq!(
            StorageMatchAccount::with_limits(owner, unsafe_limits),
            Err(MatchError::UnsafeLimits)
        );
        let unsafe_physical_limits = StorageMatchLimits {
            max_provider_bytes_per_record: HARD_MAX_PROVIDER_BYTES_PER_RECORD + 1,
            ..StorageMatchLimits::default()
        };
        assert_eq!(
            StorageMatchAccount::with_limits(owner, unsafe_physical_limits),
            Err(MatchError::UnsafeLimits)
        );

        let limits = StorageMatchLimits {
            max_verification_evidence_bytes: 4,
            ..StorageMatchLimits::default()
        };
        let mut account = StorageMatchAccount::with_limits(owner, limits).expect("safe limits");
        let value = evidence(1, owner, StorageClass::Cold, 100);
        assert_eq!(
            account.submit_evidence(value, &[1; 5], &TestVerifier),
            Err(MatchError::VerificationEvidenceTooLarge)
        );
        assert_eq!(
            account.submit_evidence(value, &[], &TestVerifier),
            Err(MatchError::MissingVerificationEvidence)
        );
    }
}
