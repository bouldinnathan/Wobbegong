//! Typed, fail-closed adapters from recovered useful-service receipts into the
//! legacy M0 economics settlement boundary.
//!
//! A work permit or relay receipt is only a provisional local outcome.  This
//! module preserves or looks up the complete recovered source, requires an
//! explicit reviewed typed economic mapping, and separates a stable one-use
//! 256-bit source nullifier from the request-specific authorization. The live
//! economy changes only after clone validation, a durable exact source claim,
//! and the applied marker in the caller-supplied outer composite journal. The
//! public apply/replay helpers own that ordering. Local application is not
//! external finality and must not release a mint output.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::Path;

use thiserror::Error;
use wobbegong_federation_economics::{
    AccountingError, BeneficiaryId, EconomicTransitionAuthorization, EconomicTransitionVerifier,
    Economy, IssuanceRatio, JobSettlementReceipt, JobSettlementRequest,
    MAX_CREDIT_TERM_COMPONENT_BYTES, MAX_ECONOMIC_AUTHORIZATION_EVIDENCE_BYTES, PermitId,
    PurposeId,
};
use wobbegong_federation_state_store::{
    ApplyError, ApplyOutcome, CommandKey, FederationStateStore, ReplayReport, StoreError,
    StoreLimits, TransitionDisposition,
};
use wobbegong_relay_pool::{DeliveryVerification, RelaySettlementReceipt};
use wobbegong_work_verification::{
    EarnedWorkReceipt, MAX_AUTHENTICATED_WORK_TIME_EVIDENCE_BYTES, ResourceKind,
};

use crate::encoding::Encoder;
use crate::{CapacityBankError, MAX_CANONICAL_BYTES};

const EXACT_RECEIPT_DOMAIN: &str = "wobbegong/capacity-bank/service-receipt/v2";
const RECEIPT_COMMAND_DOMAIN: &str = "wobbegong/capacity-bank/service-receipt-command/v2";
const WORK_RECEIPT_DOMAIN: &[u8] = b"wobbegong/work-earned-permit-transition/v1";
const WORK_SOURCE_ENVELOPE_DOMAIN: &str = "wobbegong/capacity-bank/recovered-work-receipt/v1";
const RELAY_RECEIPT_DOMAIN: &[u8] = b"wobbegong/relay-provisional-settlement-receipt/v1";
const MAX_MAPPING_REVIEW_EVIDENCE_BYTES: usize = 4_096;
const CLAIM_STORE_GENESIS_FILE: &str = "service-receipt-claims.genesis";
const CLAIM_STORE_JOURNAL_FILE: &str = "federation-state-store.journal";
const CLAIM_STORE_GENESIS_MAGIC: &[u8; 16] = b"WOBCAPCLAIMSv2\0\0";
const CLAIM_STORE_GENESIS_BYTES: usize = 64;

/// Canonical source class for independently verified unique Relay bytes.
pub const RELAY_VERIFIED_BYTES_CLASS: &str = "bandwidth/relay-verified-unique-bytes/v1";

/// Origin of one useful-service receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceReceiptKind {
    /// Conflict-filtered fixed-runner work accepted by its verifier quorum.
    Work,
    /// Independently verified delivery against a funded relay reservation.
    Relay,
}

impl ServiceReceiptKind {
    const fn tag(self) -> u8 {
        match self {
            Self::Work => 1,
            Self::Relay => 2,
        }
    }

    fn from_tag(tag: u8) -> Result<Self, ServiceReceiptError> {
        match tag {
            1 => Ok(Self::Work),
            2 => Ok(Self::Relay),
            _ => Err(ServiceReceiptError::InvalidCommand),
        }
    }
}

/// Stable one-use lineage identifier derived from only the producer receipt.
///
/// Unlike the request-specific economics authorization, this value cannot
/// change when a caller changes a purpose, output permit, beneficiary, or
/// settlement split for the same Work/Relay source.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ServiceReceiptSourceNullifier([u8; 32]);

impl ServiceReceiptSourceNullifier {
    fn new(bytes: [u8; 32]) -> Result<Self, ServiceReceiptError> {
        if bytes == [0; 32] {
            return Err(ServiceReceiptError::SourceNullifierMismatch);
        }
        Ok(Self(bytes))
    }

    /// Returns all 256 bits of the reviewed source-lineage identifier.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Typed producer identity and resource class covered by a reviewed economic
/// mapping.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ServiceReceiptSourceBinding {
    /// Useful Work paid to the precommitted operator and compatibility class.
    Work {
        /// Producer-side beneficiary/operator bucket.
        operator: [u8; 32],
        /// Exact Work resource kind.
        resource: ResourceKind,
        /// Exact compatibility/SLO class admitted before execution.
        compatibility: String,
    },
    /// Independently verified Relay delivery measured in unique bytes.
    RelayBandwidth {
        /// Relay offer's authenticated operator bucket.
        operator: [u8; 32],
        /// Fixed canonical byte-accounting class.
        bandwidth_class: String,
    },
}

impl ServiceReceiptSourceBinding {
    /// Constructs the exact binding carried by one Work receipt.
    #[must_use]
    pub fn for_work(receipt: &EarnedWorkReceipt) -> Self {
        Self::Work {
            operator: *receipt.permit.beneficiary.as_bytes(),
            resource: receipt.permit.resource,
            compatibility: receipt.permit.compatibility.as_str().to_owned(),
        }
    }

    /// Constructs the fixed verified-byte binding carried by one Relay receipt.
    #[must_use]
    pub fn for_relay(receipt: &RelaySettlementReceipt) -> Self {
        Self::RelayBandwidth {
            operator: *receipt.offer_operator.as_bytes(),
            bandwidth_class: RELAY_VERIFIED_BYTES_CLASS.to_owned(),
        }
    }
}

/// Unit rule authenticated by the reviewed source-to-economics mapping.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceUnitPolicy {
    /// One verified source unit maps to at most one earned economic unit and no
    /// separately caller-claimed overhead is supported.
    ExactVerifiedUnits,
    /// A named typed conversion review explicitly bounded a non-identity map.
    /// The mapping verifier must authenticate the accompanying review evidence.
    ReviewedConversion {
        /// Maximum separately supported overhead for this exact projection.
        maximum_overhead: u64,
        /// Maximum earned economic units for this exact projection.
        maximum_earned_units: u64,
    },
}

/// Explicit reviewed mapping from a typed producer receipt to legacy-M0 terms.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReviewedServiceEconomicMapping {
    source: ServiceReceiptSourceBinding,
    economic_resource_class: String,
    earned_beneficiary: BeneficiaryId,
    unit_policy: ServiceUnitPolicy,
    review_evidence: Vec<u8>,
}

impl ReviewedServiceEconomicMapping {
    /// Constructs a shaped mapping. Authenticity is established separately by
    /// [`ServiceReceiptPolicy::verify_service_economic_mapping`].
    ///
    /// # Errors
    ///
    /// Rejects malformed classes, beneficiaries, conversion bounds, or missing
    /// or oversized review evidence.
    pub fn new(
        source: ServiceReceiptSourceBinding,
        economic_resource_class: impl Into<String>,
        earned_beneficiary: BeneficiaryId,
        unit_policy: ServiceUnitPolicy,
        review_evidence: Vec<u8>,
    ) -> Result<Self, ServiceReceiptError> {
        let value = Self {
            source,
            economic_resource_class: economic_resource_class.into(),
            earned_beneficiary,
            unit_policy,
            review_evidence,
        };
        validate_mapping_shape(&value)?;
        Ok(value)
    }

    /// Returns the exact producer-side resource and operator binding.
    #[must_use]
    pub const fn source(&self) -> &ServiceReceiptSourceBinding {
        &self.source
    }

    /// Returns the exact economic resource class that must fund the output.
    #[must_use]
    pub fn economic_resource_class(&self) -> &str {
        &self.economic_resource_class
    }

    /// Returns the reviewed economic beneficiary for the earned output.
    #[must_use]
    pub const fn earned_beneficiary(&self) -> BeneficiaryId {
        self.earned_beneficiary
    }

    /// Returns the exact verified-unit conversion rule.
    #[must_use]
    pub const fn unit_policy(&self) -> ServiceUnitPolicy {
        self.unit_policy
    }

    /// Returns the opaque bounded mapping-review proof.
    #[must_use]
    pub fn review_evidence(&self) -> &[u8] {
        &self.review_evidence
    }
}

/// Canonical source receipt plus its exact legacy M0 economic settlement.
///
/// Fields are private so callers cannot manufacture a decoded projection
/// without going through structural validation.  Cryptographic authenticity
/// is still established only by [`ServiceReceiptVerifier`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExactServiceReceiptObject {
    kind: ServiceReceiptKind,
    source_receipt: Vec<u8>,
    source_units: u64,
    source_settled_at_ms: u64,
    source_authority_epoch: u64,
    source_terminal_horizon_ms: u64,
    mapping: ReviewedServiceEconomicMapping,
    request: JobSettlementRequest,
}

impl ExactServiceReceiptObject {
    #[must_use]
    pub const fn kind(&self) -> ServiceReceiptKind {
        self.kind
    }

    #[must_use]
    pub fn request(&self) -> &JobSettlementRequest {
        &self.request
    }

    #[must_use]
    pub fn source_receipt(&self) -> &[u8] {
        &self.source_receipt
    }

    /// Returns the reviewed typed producer-to-economics mapping.
    #[must_use]
    pub const fn mapping(&self) -> &ReviewedServiceEconomicMapping {
        &self.mapping
    }

    /// Stable bytes signed/attested before an economic authorization is
    /// issued.  They include the complete source receipt and economic split.
    ///
    /// # Errors
    ///
    /// Returns an error if the canonical command exceeds its hard bound.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, ServiceReceiptError> {
        encode_exact_receipt(self).map_err(ServiceReceiptError::from)
    }
}

/// Verified projection suitable for the crash-safe composite command journal.
///
/// Decoding a command reconstructs this value but does not trust it.  Every
/// application re-runs identifier derivation, receipt verification, and the
/// economics verifier.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ServiceReceiptProjection {
    exact_receipt: ExactServiceReceiptObject,
    source_nullifier: ServiceReceiptSourceNullifier,
    authorization: EconomicTransitionAuthorization,
    receipt_commitment: [u8; 32],
    canonical_command: Vec<u8>,
}

impl ServiceReceiptProjection {
    #[must_use]
    pub fn exact_receipt(&self) -> &ExactServiceReceiptObject {
        &self.exact_receipt
    }

    #[must_use]
    pub fn request(&self) -> &JobSettlementRequest {
        self.exact_receipt.request()
    }

    #[must_use]
    pub fn authorization(&self) -> &EconomicTransitionAuthorization {
        &self.authorization
    }

    /// Returns the stable producer-source nullifier used by the durable claim
    /// store, independent of this projection's economic request.
    #[must_use]
    pub const fn source_nullifier(&self) -> ServiceReceiptSourceNullifier {
        self.source_nullifier
    }

    #[must_use]
    pub const fn receipt_commitment(&self) -> &[u8; 32] {
        &self.receipt_commitment
    }

    #[must_use]
    pub fn canonical_command(&self) -> &[u8] {
        &self.canonical_command
    }
}

/// Immutable reviewed authentication and mapping policy for a recovered source
/// receipt and its exact economics transition.
///
/// Implementations must use collision-resistant domain-separated derivations,
/// authenticate the supplied time/authority epoch, validate the complete
/// recovered source, and review its explicit typed economic mapping. They must
/// not merely hash caller-controlled bytes. No permissive policy is supplied.
pub trait ServiceReceiptPolicy: EconomicTransitionVerifier {
    /// Returns a nonzero stable commitment to this exact policy and derivation
    /// generation. Implementations must change it whenever source lookup,
    /// nullifier/authorization derivation, receipt authentication, mapping
    /// review, or economics-transition verification changes incompatibly.
    fn service_receipt_policy_generation_commitment(&self) -> [u8; 32];

    /// Confirms that the complete receipt came from the recovered authoritative
    /// Work/Relay store. Work envelopes include their bounded issuance-time
    /// evidence; Relay policies must additionally look up the exact retained
    /// settlement because its producer receipt intentionally carries no proof.
    /// Missing producer state must return `false`.
    fn verify_recovered_service_source(
        &self,
        kind: ServiceReceiptKind,
        canonical_source_receipt: &[u8],
    ) -> bool;

    /// Derives the stable one-use source nullifier from only `kind` and the
    /// complete canonical producer receipt. Economic request bytes are not an
    /// input to this derivation.
    fn derive_service_receipt_source_nullifier(
        &self,
        kind: ServiceReceiptKind,
        canonical_source_receipt: &[u8],
    ) -> Option<[u8; 32]>;

    /// Derives the request-specific authorization ID from the complete exact
    /// receipt, including its reviewed economic mapping and settlement.
    fn derive_service_receipt_authorization_id(
        &self,
        kind: ServiceReceiptKind,
        canonical_exact_receipt: &[u8],
    ) -> Option<[u8; 32]>;

    fn verify_service_receipt(
        &self,
        kind: ServiceReceiptKind,
        canonical_exact_receipt: &[u8],
        authorization: &EconomicTransitionAuthorization,
    ) -> Option<[u8; 32]>;

    /// Authenticates the explicit producer-resource/operator to economic
    /// resource/beneficiary/unit mapping and its bounded review evidence.
    fn verify_service_economic_mapping(
        &self,
        kind: ServiceReceiptKind,
        mapping: &ReviewedServiceEconomicMapping,
    ) -> bool;
}

/// Mutable security boundary that must durably claim one exact projection for
/// every stable producer-source nullifier before live economics state commits.
pub trait ServiceReceiptVerifier: ServiceReceiptPolicy {
    /// Durably binds `source_nullifier` to `canonical_projection`. An exact byte
    /// retry succeeds; any other projection for the source fails permanently.
    ///
    /// # Errors
    ///
    /// Returns a conflict for changed bytes, persistence/ambiguity for an
    /// indeterminate journal result, or invalid-claim for unauthenticated input.
    fn claim_service_receipt_source(
        &mut self,
        source_nullifier: ServiceReceiptSourceNullifier,
        canonical_projection: &[u8],
    ) -> Result<ServiceReceiptSourceClaimOutcome, ServiceReceiptSourceClaimError>;
}

/// Result of durably claiming one stable producer source locally.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ServiceReceiptSourceClaimOutcome {
    /// A new source-to-projection binding was synced locally.
    LocallyClaimed,
    /// The exact canonical projection was already durably bound to the source.
    ExactReplay,
}

/// Fail-closed result from the mandatory durable source-claim boundary.
#[derive(Clone, Copy, Debug, Error, Eq, PartialEq)]
pub enum ServiceReceiptSourceClaimError {
    /// The stable source already belongs to different projection bytes.
    #[error("producer source is already bound to a competing economic projection")]
    CompetingProjection,
    /// The claim journal could not durably determine or retain the result.
    #[error("producer source claim persistence failed or is indeterminate")]
    Persistence,
    /// Pinned claim-journal capacity definitively cannot retain this source.
    #[error("producer source claim exceeds the pinned claim-journal capacity")]
    ClaimStoreCapacityExceeded,
    /// The proposed or retained claim is malformed or fails authentication.
    #[error("producer source claim is malformed or unauthenticated")]
    InvalidClaim,
}

/// Pinned bounds for the local durable source-claim journal.
pub type ServiceReceiptClaimStoreLimits = StoreLimits;

/// A reviewed policy coupled to a bounded, lifetime-exclusive durable source
/// claim journal.
///
/// Reopening validates/replays the claim journal before returning. This local
/// store is a crash/replay fence, not rollback resistance or external finality;
/// it must be covered by the integrating complete-state checkpoint and anchors.
pub struct DurableServiceReceiptVerifier<P> {
    policy: P,
    claims: FederationStateStore,
}

/// Failure while opening and recovering a durable service-receipt verifier.
#[derive(Debug, Error)]
pub enum DurableServiceReceiptVerifierError {
    /// Filesystem initialization or genesis-marker failure.
    #[error("service-receipt claim-store filesystem failed: {0}")]
    Io(#[source] io::Error),
    /// Claim-journal storage or lock failure.
    #[error("service-receipt claim journal failed: {0}")]
    Store(#[source] StoreError),
    /// A retained claim cannot be completely recovered and reauthenticated.
    #[error("retained service-receipt claim is invalid: {0}")]
    InvalidRetainedClaim(#[source] ServiceReceiptError),
    /// An existing store was required, but its genesis or journal is absent.
    #[error("existing service-receipt claim store is missing; refusing implicit genesis")]
    MissingExistingStore,
    /// The wrapper genesis is malformed or pins other bounds/policy generation.
    #[error("service-receipt claim-store genesis marker is invalid or mismatched")]
    InvalidGenesis,
    /// The reviewed policy did not identify a concrete derivation generation.
    #[error("service-receipt policy/derivation generation commitment is zero")]
    InvalidPolicyGenerationCommitment,
}

impl<P: ServiceReceiptPolicy> DurableServiceReceiptVerifier<P> {
    /// Explicitly creates a new bounded source-claim journal in a directory that
    /// does not already exist.
    ///
    /// # Errors
    ///
    /// Rejects a zero policy-generation commitment, an existing path, or any
    /// failure to sync the store and its pinned wrapper genesis marker. Callers
    /// must never select this path merely because an expected prior store is
    /// missing.
    pub fn create(
        directory: impl AsRef<Path>,
        limits: ServiceReceiptClaimStoreLimits,
        policy: P,
    ) -> Result<Self, DurableServiceReceiptVerifierError> {
        let policy_commitment = policy.service_receipt_policy_generation_commitment();
        if policy_commitment == [0; 32] {
            return Err(DurableServiceReceiptVerifierError::InvalidPolicyGenerationCommitment);
        }
        let directory = directory.as_ref();
        fs::create_dir(directory).map_err(DurableServiceReceiptVerifierError::Io)?;
        let claims = FederationStateStore::create(directory, limits)
            .map_err(DurableServiceReceiptVerifierError::Store)?;
        write_claim_store_genesis(directory, limits, policy_commitment)
            .map_err(DurableServiceReceiptVerifierError::Io)?;
        Ok(Self { policy, claims })
    }

    /// Opens and fully recovers a previously created bounded claim journal.
    ///
    /// Missing wrapper genesis or journal state fails closed instead of silently
    /// becoming a new empty store. A valid clean-prefix rollback of both files
    /// still cannot be detected locally; the caller must compare the enclosing
    /// complete-state checkpoint with its externally retained anchor evidence.
    ///
    /// # Errors
    ///
    /// Rejects missing/held/malformed storage, mismatched bounds/policy
    /// generation, or any retained claim that cannot be completely looked up
    /// and reauthenticated. A failed retained check is not tombstoned, so a
    /// transient producer-store outage can be retried on a later open.
    pub fn open_existing(
        directory: impl AsRef<Path>,
        limits: ServiceReceiptClaimStoreLimits,
        policy: P,
    ) -> Result<Self, DurableServiceReceiptVerifierError> {
        let policy_commitment = policy.service_receipt_policy_generation_commitment();
        if policy_commitment == [0; 32] {
            return Err(DurableServiceReceiptVerifierError::InvalidPolicyGenerationCommitment);
        }
        let directory = directory.as_ref();
        require_claim_store_genesis(directory, limits, policy_commitment)?;
        let mut claims = FederationStateStore::open_existing(directory, limits)
            .map_err(DurableServiceReceiptVerifierError::Store)?;
        if claims.replay_required() {
            let recovery = claims
                .replay_all_classified(|command| {
                    match validate_retained_source_claim(
                        &policy,
                        command.key(),
                        command.canonical_bytes(),
                    ) {
                        Ok(()) => TransitionDisposition::Applied(()),
                        Err(error) => TransitionDisposition::Indeterminate(error),
                    }
                })
                .map_err(DurableServiceReceiptVerifierError::Store)?;
            match recovery {
                TransitionDisposition::Applied(_) => {}
                TransitionDisposition::Rejected(error)
                | TransitionDisposition::Indeterminate(error) => {
                    return Err(DurableServiceReceiptVerifierError::InvalidRetainedClaim(
                        error,
                    ));
                }
            }
        }
        Ok(Self { policy, claims })
    }

    /// Returns the underlying immutable reviewed policy.
    #[must_use]
    pub const fn policy(&self) -> &P {
        &self.policy
    }
}

fn claim_store_genesis_bytes(
    limits: StoreLimits,
    policy_commitment: [u8; 32],
) -> [u8; CLAIM_STORE_GENESIS_BYTES] {
    let mut bytes = [0_u8; CLAIM_STORE_GENESIS_BYTES];
    bytes[..16].copy_from_slice(CLAIM_STORE_GENESIS_MAGIC);
    bytes[16..20].copy_from_slice(&limits.max_command_bytes.to_be_bytes());
    bytes[20..24].copy_from_slice(&limits.max_commands.to_be_bytes());
    bytes[24..32].copy_from_slice(&limits.max_total_command_bytes.to_be_bytes());
    bytes[32..].copy_from_slice(&policy_commitment);
    bytes
}

fn write_claim_store_genesis(
    directory: &Path,
    limits: StoreLimits,
    policy_commitment: [u8; 32],
) -> io::Result<()> {
    let path = directory.join(CLAIM_STORE_GENESIS_FILE);
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(&claim_store_genesis_bytes(limits, policy_commitment))?;
    file.sync_all()?;
    sync_directory(directory)
}

fn require_claim_store_genesis(
    directory: &Path,
    limits: StoreLimits,
    policy_commitment: [u8; 32],
) -> Result<(), DurableServiceReceiptVerifierError> {
    let genesis_path = directory.join(CLAIM_STORE_GENESIS_FILE);
    let journal_path = directory.join(CLAIM_STORE_JOURNAL_FILE);
    if !directory.is_dir() || !genesis_path.is_file() || !journal_path.is_file() {
        return Err(DurableServiceReceiptVerifierError::MissingExistingStore);
    }
    let expected = claim_store_genesis_bytes(limits, policy_commitment);
    let mut file = File::open(genesis_path).map_err(DurableServiceReceiptVerifierError::Io)?;
    let actual_length = file
        .metadata()
        .map_err(DurableServiceReceiptVerifierError::Io)?
        .len();
    if actual_length != CLAIM_STORE_GENESIS_BYTES as u64 {
        return Err(DurableServiceReceiptVerifierError::InvalidGenesis);
    }
    let mut actual = [0_u8; CLAIM_STORE_GENESIS_BYTES];
    file.read_exact(&mut actual)
        .map_err(DurableServiceReceiptVerifierError::Io)?;
    let mut trailing = [0_u8; 1];
    if file
        .read(&mut trailing)
        .map_err(DurableServiceReceiptVerifierError::Io)?
        != 0
    {
        return Err(DurableServiceReceiptVerifierError::InvalidGenesis);
    }
    if actual != expected {
        return Err(DurableServiceReceiptVerifierError::InvalidGenesis);
    }
    Ok(())
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> io::Result<()> {
    Ok(())
}

impl<P: ServiceReceiptPolicy> EconomicTransitionVerifier for DurableServiceReceiptVerifier<P> {
    fn verify_economic_transition(
        &self,
        canonical_transition: &[u8],
        evidence: &[u8],
    ) -> Option<[u8; 32]> {
        self.policy
            .verify_economic_transition(canonical_transition, evidence)
    }
}

impl<P: ServiceReceiptPolicy> ServiceReceiptPolicy for DurableServiceReceiptVerifier<P> {
    fn service_receipt_policy_generation_commitment(&self) -> [u8; 32] {
        self.policy.service_receipt_policy_generation_commitment()
    }

    fn verify_recovered_service_source(
        &self,
        kind: ServiceReceiptKind,
        canonical_source_receipt: &[u8],
    ) -> bool {
        self.policy
            .verify_recovered_service_source(kind, canonical_source_receipt)
    }

    fn derive_service_receipt_source_nullifier(
        &self,
        kind: ServiceReceiptKind,
        canonical_source_receipt: &[u8],
    ) -> Option<[u8; 32]> {
        self.policy
            .derive_service_receipt_source_nullifier(kind, canonical_source_receipt)
    }

    fn derive_service_receipt_authorization_id(
        &self,
        kind: ServiceReceiptKind,
        canonical_exact_receipt: &[u8],
    ) -> Option<[u8; 32]> {
        self.policy
            .derive_service_receipt_authorization_id(kind, canonical_exact_receipt)
    }

    fn verify_service_receipt(
        &self,
        kind: ServiceReceiptKind,
        canonical_exact_receipt: &[u8],
        authorization: &EconomicTransitionAuthorization,
    ) -> Option<[u8; 32]> {
        self.policy
            .verify_service_receipt(kind, canonical_exact_receipt, authorization)
    }

    fn verify_service_economic_mapping(
        &self,
        kind: ServiceReceiptKind,
        mapping: &ReviewedServiceEconomicMapping,
    ) -> bool {
        self.policy.verify_service_economic_mapping(kind, mapping)
    }
}

impl<P: ServiceReceiptPolicy> ServiceReceiptVerifier for DurableServiceReceiptVerifier<P> {
    fn claim_service_receipt_source(
        &mut self,
        source_nullifier: ServiceReceiptSourceNullifier,
        canonical_projection: &[u8],
    ) -> Result<ServiceReceiptSourceClaimOutcome, ServiceReceiptSourceClaimError> {
        validate_fresh_source_claim(&self.policy, source_nullifier, canonical_projection)
            .map_err(|_| ServiceReceiptSourceClaimError::InvalidClaim)?;
        let policy = &self.policy;
        let key = CommandKey::new(source_nullifier.0);
        let outcome = self
            .claims
            .apply_checked(
                key,
                canonical_projection,
                |bytes| validate_retained_source_claim(policy, key, bytes),
                |_| (),
            )
            .map_err(|error| map_source_claim_error(&error))?;
        Ok(match outcome {
            ApplyOutcome::LocallyApplied { .. } => ServiceReceiptSourceClaimOutcome::LocallyClaimed,
            ApplyOutcome::ExactReplay { .. } => ServiceReceiptSourceClaimOutcome::ExactReplay,
        })
    }
}

/// Builds the exact work-receipt object used for authorization.
///
/// # Errors
///
/// Rejects malformed provisional receipts, unit truncation, or an inconsistent
/// economic request before any durable journal quota is consumed.
pub fn exact_work_service_receipt(
    receipt: &EarnedWorkReceipt,
    request: JobSettlementRequest,
    mapping: ReviewedServiceEconomicMapping,
) -> Result<ExactServiceReceiptObject, ServiceReceiptError> {
    if receipt.output_commitment == [0; 32]
        || receipt.authenticated_time.unix_ms == 0
        || receipt.authenticated_time.authority_epoch == 0
        || receipt.authenticated_time.evidence.is_empty()
        || receipt.permit.units == 0
        || receipt.permit.terminal_horizon_ms <= receipt.authenticated_time.unix_ms
    {
        return Err(ServiceReceiptError::InvalidSourceReceipt);
    }
    let source_receipt = encode_complete_work_source_receipt(receipt)?;
    if source_receipt.is_empty() || source_receipt.len() > MAX_CANONICAL_BYTES {
        return Err(ServiceReceiptError::InvalidSourceReceipt);
    }
    let facts = parse_source_receipt(ServiceReceiptKind::Work, &source_receipt)?;
    let source_units = u64::try_from(receipt.permit.units)
        .map_err(|_| ServiceReceiptError::SourceUnitsOutOfRange)?;
    if facts.units != source_units
        || facts.settled_at_ms != receipt.authenticated_time.unix_ms
        || facts.authority_epoch != receipt.authenticated_time.authority_epoch
        || facts.terminal_horizon_ms != receipt.permit.terminal_horizon_ms
    {
        return Err(ServiceReceiptError::InvalidSourceReceipt);
    }
    validate_mapping_and_settlement(&mapping, &facts.binding, &request, source_units)?;
    Ok(ExactServiceReceiptObject {
        kind: ServiceReceiptKind::Work,
        source_receipt,
        source_units,
        source_settled_at_ms: receipt.authenticated_time.unix_ms,
        source_authority_epoch: receipt.authenticated_time.authority_epoch,
        source_terminal_horizon_ms: receipt.permit.terminal_horizon_ms,
        mapping,
        request,
    })
}

/// Builds the exact relay-receipt object used for authorization.
///
/// # Errors
///
/// Rejects malformed or internally inconsistent relay receipts, unit
/// truncation, or an inconsistent economic request.
pub fn exact_relay_service_receipt(
    receipt: RelaySettlementReceipt,
    request: JobSettlementRequest,
    mapping: ReviewedServiceEconomicMapping,
) -> Result<ExactServiceReceiptObject, ServiceReceiptError> {
    validate_relay_receipt(&receipt)?;
    let source_receipt = receipt.canonical_bytes();
    if source_receipt.is_empty() || source_receipt.len() > MAX_CANONICAL_BYTES {
        return Err(ServiceReceiptError::InvalidSourceReceipt);
    }
    let facts = parse_source_receipt(ServiceReceiptKind::Relay, &source_receipt)?;
    let source_units = u64::try_from(receipt.verified_bytes)
        .map_err(|_| ServiceReceiptError::SourceUnitsOutOfRange)?;
    if facts.units != source_units
        || facts.settled_at_ms != receipt.settled_at_ms
        || facts.authority_epoch != receipt.settlement_authority_epoch
        || facts.terminal_horizon_ms != receipt.consumer_allocation_terminal_horizon_ms
    {
        return Err(ServiceReceiptError::InvalidSourceReceipt);
    }
    validate_mapping_and_settlement(&mapping, &facts.binding, &request, source_units)?;
    Ok(ExactServiceReceiptObject {
        kind: ServiceReceiptKind::Relay,
        source_receipt,
        source_units,
        source_settled_at_ms: receipt.settled_at_ms,
        source_authority_epoch: receipt.settlement_authority_epoch,
        source_terminal_horizon_ms: receipt.consumer_allocation_terminal_horizon_ms,
        mapping,
        request,
    })
}

/// Authenticates and projects one accepted work receipt.
///
/// # Errors
///
/// Rejects malformed input, a noncanonical authorization identifier, stale
/// time, or a receipt proof mismatch.
pub fn project_work_service_receipt<P: ServiceReceiptPolicy>(
    receipt: &EarnedWorkReceipt,
    request: JobSettlementRequest,
    mapping: ReviewedServiceEconomicMapping,
    authorization: EconomicTransitionAuthorization,
    policy: &P,
) -> Result<ServiceReceiptProjection, ServiceReceiptError> {
    project_service_receipt(
        exact_work_service_receipt(receipt, request, mapping)?,
        authorization,
        policy,
    )
}

/// Authenticates and projects one verified relay-delivery receipt.
///
/// # Errors
///
/// Rejects malformed input, a noncanonical authorization identifier, stale
/// time, or a receipt proof mismatch.
pub fn project_relay_service_receipt<P: ServiceReceiptPolicy>(
    receipt: RelaySettlementReceipt,
    request: JobSettlementRequest,
    mapping: ReviewedServiceEconomicMapping,
    authorization: EconomicTransitionAuthorization,
    policy: &P,
) -> Result<ServiceReceiptProjection, ServiceReceiptError> {
    project_service_receipt(
        exact_relay_service_receipt(receipt, request, mapping)?,
        authorization,
        policy,
    )
}

/// Decodes a versioned journal command into an untrusted projection.
///
/// The decoder is bounded, rejects unknown versions/tags and trailing bytes,
/// and requires a byte-for-byte canonical round trip.  Call
/// [`apply_service_receipt_projection`] to reauthenticate it before mutation.
///
/// # Errors
///
/// Returns [`ServiceReceiptError::InvalidCommand`] for malformed input.
pub fn decode_service_receipt_command(
    canonical_command: &[u8],
) -> Result<ServiceReceiptProjection, ServiceReceiptError> {
    if canonical_command.is_empty() || canonical_command.len() > MAX_CANONICAL_BYTES {
        return Err(ServiceReceiptError::InvalidCommand);
    }
    let mut decoder = Decoder::new(canonical_command);
    decoder.expect_string(RECEIPT_COMMAND_DOMAIN)?;
    let exact_bytes = decoder.bytes(MAX_CANONICAL_BYTES)?;
    let exact_receipt = decode_exact_receipt(&exact_bytes)?;
    let source_nullifier = ServiceReceiptSourceNullifier::new(decoder.array_32()?)?;
    let authorization = EconomicTransitionAuthorization {
        authorization_id: decoder.array_32()?,
        unix_seconds: decoder.u64()?,
        authority_epoch: decoder.u64()?,
        evidence: decoder.bytes(MAX_ECONOMIC_AUTHORIZATION_EVIDENCE_BYTES)?,
    };
    let receipt_commitment = decoder.array_32()?;
    decoder.finish()?;
    validate_authorization(&exact_receipt, &authorization)?;
    let projection = ServiceReceiptProjection {
        exact_receipt,
        source_nullifier,
        authorization,
        receipt_commitment,
        canonical_command: canonical_command.to_vec(),
    };
    if encode_receipt_command(&projection)? != canonical_command {
        return Err(ServiceReceiptError::NonCanonicalCommand);
    }
    Ok(projection)
}

/// Classified result of submitting one durable service-receipt command.
pub type ServiceReceiptApplyDisposition =
    TransitionDisposition<ApplyOutcome<JobSettlementReceipt>, ServiceReceiptError>;

/// Classified result of rebuilding all durable service-receipt commands.
pub type ServiceReceiptReplayDisposition = TransitionDisposition<ReplayReport, ServiceReceiptError>;

/// Durably records and locally applies one receipt projection to economics.
///
/// This is the public mutation boundary: it owns the outer
/// [`FederationStateStore`] interaction instead of relying on callers to record
/// an intent. Replay, conflict, and journal bounds are checked before expensive
/// policy work; the projection and isolated [`Economy`] successor are then
/// prevalidated before fresh journal quota is consumed. The outer intent is then synced,
/// the stable producer source is claimed, the outer applied marker is synced,
/// and only then is the successor installed. An indeterminate inner claim
/// leaves the outer intent pending; all definite transition failures reject.
///
/// Success remains `RequiresFullStateAnchorFinality` and must not be exposed as
/// spendable or mintable value. Neither local journal supplies rollback
/// resistance without the independently anchored complete-state checkpoint.
///
/// # Errors
///
/// Returns an outer journal storage, conflict, quota, replay, or lock error.
/// Projection, economics, and source-claim failures are returned as classified
/// dispositions.
pub fn apply_service_receipt_projection<V: ServiceReceiptVerifier>(
    outer_store: &mut FederationStateStore,
    economy: &mut Economy,
    projection: &ServiceReceiptProjection,
    verifier: &mut V,
) -> Result<ServiceReceiptApplyDisposition, StoreError> {
    let key = CommandKey::new(*projection.source_nullifier.as_bytes());
    if let Some(receipt) = outer_store.preflight_command(key, projection.canonical_command())? {
        return Ok(TransitionDisposition::Applied(ApplyOutcome::ExactReplay {
            receipt,
        }));
    }
    let (staged, receipt) = match stage_service_receipt_projection(economy, projection, &*verifier)
    {
        Ok(staged) => staged,
        Err(error) => return Ok(TransitionDisposition::Rejected(error)),
    };
    let disposition = outer_store.apply_classified(key, projection.canonical_command(), |_| {
        match verifier.claim_service_receipt_source(
            projection.source_nullifier,
            projection.canonical_command(),
        ) {
            Ok(_) => TransitionDisposition::Applied(receipt),
            Err(error) => classify_source_claim_error(error),
        }
    })?;
    if matches!(
        &disposition,
        TransitionDisposition::Applied(ApplyOutcome::LocallyApplied { .. })
    ) {
        *economy = staged;
    }
    Ok(disposition)
}

/// Rebuilds economics from every retained outer service-receipt command.
///
/// The complete replay runs against an isolated economy clone. Applied and
/// pending commands are fully decoded, reauthenticated, economically staged,
/// and exact-claimed in intent order. Only a fully applied replay replaces the
/// caller's economy. Ambiguous source claims and failures to revalidate a
/// previously accepted command leave its outer intent pending and discard the
/// entire staged reconstruction. Only a durable competing source claim or
/// pinned claim-store capacity failure is a definite replay rejection.
///
/// # Errors
///
/// Returns an outer journal error. Definite or indeterminate transition
/// outcomes are preserved in [`ServiceReceiptReplayDisposition`].
pub fn replay_service_receipt_projections<V: ServiceReceiptVerifier>(
    outer_store: &mut FederationStateStore,
    economy: &mut Economy,
    verifier: &mut V,
) -> Result<ServiceReceiptReplayDisposition, StoreError> {
    let mut staged = economy.clone();
    let disposition = outer_store.replay_all_classified(|command| {
        let projection = match decode_service_receipt_command(command.canonical_bytes()) {
            Ok(projection) => projection,
            // This command was already durably accepted by the outer store.
            // A decoder/revalidation failure can reflect unavailable retained
            // dependencies or integration-state drift, so it must not erase a
            // pending source-consumption intent.
            Err(error) => return TransitionDisposition::Indeterminate(error),
        };
        if projection.source_nullifier.as_bytes() != command.key().as_bytes() {
            return TransitionDisposition::Indeterminate(
                ServiceReceiptError::SourceNullifierMismatch,
            );
        }
        match apply_service_receipt_projection_mutation(&mut staged, &projection, verifier) {
            TransitionDisposition::Applied(_) => TransitionDisposition::Applied(()),
            TransitionDisposition::Rejected(error) => classify_retained_replay_error(error),
            TransitionDisposition::Indeterminate(error) => {
                TransitionDisposition::Indeterminate(error)
            }
        }
    })?;
    if matches!(&disposition, TransitionDisposition::Applied(_)) {
        *economy = staged;
    }
    Ok(disposition)
}

fn stage_service_receipt_projection<P: ServiceReceiptPolicy>(
    economy: &Economy,
    projection: &ServiceReceiptProjection,
    policy: &P,
) -> Result<(Economy, JobSettlementReceipt), ServiceReceiptError> {
    verify_projection(
        &projection.exact_receipt,
        Some(projection.source_nullifier),
        &projection.authorization,
        Some(projection.receipt_commitment),
        policy,
    )?;
    let mut staged = economy.clone();
    let receipt = staged
        .settle_job_authorized(
            projection.exact_receipt.request.clone(),
            &projection.authorization,
            policy,
        )
        .map_err(ServiceReceiptError::Economics)?;
    validate_economic_output(&projection.exact_receipt, &receipt)?;
    Ok((staged, receipt))
}

fn apply_service_receipt_projection_mutation<V: ServiceReceiptVerifier>(
    economy: &mut Economy,
    projection: &ServiceReceiptProjection,
    verifier: &mut V,
) -> TransitionDisposition<JobSettlementReceipt, ServiceReceiptError> {
    let (staged, receipt) = match stage_service_receipt_projection(economy, projection, &*verifier)
    {
        Ok(staged) => staged,
        Err(error) => return TransitionDisposition::Rejected(error),
    };
    match verifier
        .claim_service_receipt_source(projection.source_nullifier, projection.canonical_command())
    {
        Ok(_) => {
            *economy = staged;
            TransitionDisposition::Applied(receipt)
        }
        Err(error) => classify_source_claim_error(error),
    }
}

fn classify_source_claim_error<T>(
    error: ServiceReceiptSourceClaimError,
) -> TransitionDisposition<T, ServiceReceiptError> {
    match error {
        ServiceReceiptSourceClaimError::Persistence => TransitionDisposition::Indeterminate(
            ServiceReceiptError::SourceClaim(ServiceReceiptSourceClaimError::Persistence),
        ),
        definite => TransitionDisposition::Rejected(ServiceReceiptError::SourceClaim(definite)),
    }
}

fn classify_retained_replay_error<T>(
    error: ServiceReceiptError,
) -> TransitionDisposition<T, ServiceReceiptError> {
    match error {
        // These two outcomes are durable and cannot become successful by
        // restoring a temporarily unavailable producer/policy dependency.
        ServiceReceiptError::SourceClaim(
            ServiceReceiptSourceClaimError::CompetingProjection
            | ServiceReceiptSourceClaimError::ClaimStoreCapacityExceeded,
        ) => TransitionDisposition::Rejected(error),
        // A retained outer command was prevalidated before its Intent was
        // synced. Do not permanently tombstone it merely because producer
        // lookup, policy evidence, or deterministic reconstruction is
        // temporarily unavailable or inconsistent during restart.
        _ => TransitionDisposition::Indeterminate(error),
    }
}

fn project_service_receipt<P: ServiceReceiptPolicy>(
    exact_receipt: ExactServiceReceiptObject,
    authorization: EconomicTransitionAuthorization,
    policy: &P,
) -> Result<ServiceReceiptProjection, ServiceReceiptError> {
    let (source_nullifier, receipt_commitment) =
        verify_projection(&exact_receipt, None, &authorization, None, policy)?;
    let mut projection = ServiceReceiptProjection {
        exact_receipt,
        source_nullifier,
        authorization,
        receipt_commitment,
        canonical_command: Vec::new(),
    };
    projection.canonical_command = encode_receipt_command(&projection)?;
    Ok(projection)
}

fn verify_projection<P: ServiceReceiptPolicy>(
    exact_receipt: &ExactServiceReceiptObject,
    expected_source_nullifier: Option<ServiceReceiptSourceNullifier>,
    authorization: &EconomicTransitionAuthorization,
    expected_commitment: Option<[u8; 32]>,
    policy: &P,
) -> Result<(ServiceReceiptSourceNullifier, [u8; 32]), ServiceReceiptError> {
    validate_authorization(exact_receipt, authorization)?;
    let canonical = exact_receipt.canonical_bytes()?;
    if !policy.verify_recovered_service_source(exact_receipt.kind, &exact_receipt.source_receipt) {
        return Err(ServiceReceiptError::RecoveredSourceUnavailable);
    }
    let source_nullifier = ServiceReceiptSourceNullifier::new(
        policy
            .derive_service_receipt_source_nullifier(
                exact_receipt.kind,
                &exact_receipt.source_receipt,
            )
            .ok_or(ServiceReceiptError::SourceNullifierMismatch)?,
    )?;
    if expected_source_nullifier.is_some_and(|expected| expected != source_nullifier) {
        return Err(ServiceReceiptError::SourceNullifierMismatch);
    }
    let Some(derived_id) =
        policy.derive_service_receipt_authorization_id(exact_receipt.kind, &canonical)
    else {
        return Err(ServiceReceiptError::AuthorizationIdMismatch);
    };
    if derived_id == [0; 32] || derived_id != authorization.authorization_id {
        return Err(ServiceReceiptError::AuthorizationIdMismatch);
    }
    let Some(commitment) =
        policy.verify_service_receipt(exact_receipt.kind, &canonical, authorization)
    else {
        return Err(ServiceReceiptError::ReceiptVerificationFailed);
    };
    if commitment == [0; 32] || expected_commitment.is_some_and(|expected| expected != commitment) {
        return Err(ServiceReceiptError::ReceiptVerificationFailed);
    }
    if !policy.verify_service_economic_mapping(exact_receipt.kind, &exact_receipt.mapping) {
        return Err(ServiceReceiptError::EconomicMappingVerificationFailed);
    }
    Ok((source_nullifier, commitment))
}

fn validate_authorization(
    exact_receipt: &ExactServiceReceiptObject,
    authorization: &EconomicTransitionAuthorization,
) -> Result<(), ServiceReceiptError> {
    if authorization.authorization_id == [0; 32]
        || authorization.unix_seconds == 0
        || authorization.authority_epoch == 0
        || authorization.evidence.is_empty()
        || authorization.evidence.len() > MAX_ECONOMIC_AUTHORIZATION_EVIDENCE_BYTES
    {
        return Err(ServiceReceiptError::InvalidAuthorization);
    }
    let transition_ms = authorization
        .unix_seconds
        .checked_mul(1_000)
        .ok_or(ServiceReceiptError::TimeConversionOverflow)?;
    if transition_ms < exact_receipt.source_settled_at_ms
        || transition_ms >= exact_receipt.source_terminal_horizon_ms
        || authorization.authority_epoch < exact_receipt.source_authority_epoch
    {
        return Err(ServiceReceiptError::AuthorizationOutsideSourceHorizon);
    }
    Ok(())
}

fn validate_settlement_request(
    request: &JobSettlementRequest,
    source_units: u64,
) -> Result<(), ServiceReceiptError> {
    if request.purpose_id.0 == 0
        || source_units == 0
        || request.useful_service != source_units
        || request.earned == 0
        || request.earned_beneficiary.0 == 0
        || request.refund_beneficiary.0 == 0
        || request.earned_permit_id.is_none_or(|permit| permit.0 == 0)
        || request.refund > 0 && request.refund_permit_id.is_none_or(|permit| permit.0 == 0)
        || request.refund == 0 && request.refund_permit_id.is_some()
        || request.earned_permit_id == request.refund_permit_id
    {
        return Err(ServiceReceiptError::SettlementMismatch);
    }
    request
        .useful_service
        .checked_add(request.overhead)
        .ok_or(ServiceReceiptError::SettlementArithmeticOverflow)?;
    request
        .earned
        .checked_add(request.refund)
        .and_then(|value| value.checked_add(request.burn))
        .ok_or(ServiceReceiptError::SettlementArithmeticOverflow)?;
    IssuanceRatio::new(
        request.issuance_ratio.numerator,
        request.issuance_ratio.denominator,
    )
    .map_err(|_| ServiceReceiptError::SettlementMismatch)?;
    Ok(())
}

fn validate_mapping_shape(
    mapping: &ReviewedServiceEconomicMapping,
) -> Result<(), ServiceReceiptError> {
    let valid_source = match &mapping.source {
        ServiceReceiptSourceBinding::Work {
            operator,
            compatibility,
            ..
        } => {
            *operator != [0; 32]
                && valid_mapping_class(compatibility)
                && compatibility
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/+".contains(&byte))
        }
        ServiceReceiptSourceBinding::RelayBandwidth {
            operator,
            bandwidth_class,
        } => *operator != [0; 32] && bandwidth_class == RELAY_VERIFIED_BYTES_CLASS,
    };
    let valid_unit_policy = match mapping.unit_policy {
        ServiceUnitPolicy::ExactVerifiedUnits => true,
        ServiceUnitPolicy::ReviewedConversion {
            maximum_overhead: _,
            maximum_earned_units,
        } => maximum_earned_units > 0,
    };
    if !valid_source
        || !valid_mapping_class(&mapping.economic_resource_class)
        || mapping.earned_beneficiary.0 == 0
        || !valid_unit_policy
        || mapping.review_evidence.is_empty()
        || mapping.review_evidence.len() > MAX_MAPPING_REVIEW_EVIDENCE_BYTES
    {
        return Err(ServiceReceiptError::InvalidEconomicMapping);
    }
    Ok(())
}

fn valid_mapping_class(value: &str) -> bool {
    !value.is_empty() && value.len() <= MAX_CREDIT_TERM_COMPONENT_BYTES
}

fn validate_mapping_and_settlement(
    mapping: &ReviewedServiceEconomicMapping,
    actual_source: &ServiceReceiptSourceBinding,
    request: &JobSettlementRequest,
    source_units: u64,
) -> Result<(), ServiceReceiptError> {
    validate_mapping_shape(mapping)?;
    validate_settlement_request(request, source_units)?;
    if &mapping.source != actual_source || request.earned_beneficiary != mapping.earned_beneficiary
    {
        return Err(ServiceReceiptError::EconomicMappingMismatch);
    }
    match mapping.unit_policy {
        ServiceUnitPolicy::ExactVerifiedUnits => {
            if request.overhead != 0 || request.earned > source_units {
                return Err(ServiceReceiptError::UnsupportedUnitConversion);
            }
        }
        ServiceUnitPolicy::ReviewedConversion {
            maximum_overhead,
            maximum_earned_units,
        } => {
            if request.overhead > maximum_overhead || request.earned > maximum_earned_units {
                return Err(ServiceReceiptError::UnsupportedUnitConversion);
            }
        }
    }
    Ok(())
}

fn validate_economic_output(
    exact: &ExactServiceReceiptObject,
    receipt: &JobSettlementReceipt,
) -> Result<(), ServiceReceiptError> {
    if receipt.purpose_id != exact.request.purpose_id || receipt.burned != exact.request.burn {
        return Err(ServiceReceiptError::EconomicOutputMismatch);
    }
    let earned = receipt
        .earned_permit
        .as_ref()
        .ok_or(ServiceReceiptError::EconomicOutputMismatch)?;
    let terminal_horizon_ms = earned
        .terminal_horizon
        .checked_mul(1_000)
        .ok_or(ServiceReceiptError::TimeConversionOverflow)?;
    if earned.units != exact.request.earned
        || earned.beneficiary != exact.mapping.earned_beneficiary
        || earned.terms.resource_class != exact.mapping.economic_resource_class
        || terminal_horizon_ms > exact.source_terminal_horizon_ms
    {
        return Err(ServiceReceiptError::EconomicOutputMismatch);
    }
    Ok(())
}

const fn resource_tag(resource: ResourceKind) -> u8 {
    match resource {
        ResourceKind::SharedStore => 1,
        ResourceKind::Bandwidth => 2,
        ResourceKind::Cpu => 3,
        ResourceKind::Gpu => 4,
    }
}

fn resource_from_tag(tag: u8) -> Result<ResourceKind, ServiceReceiptError> {
    match tag {
        1 => Ok(ResourceKind::SharedStore),
        2 => Ok(ResourceKind::Bandwidth),
        3 => Ok(ResourceKind::Cpu),
        4 => Ok(ResourceKind::Gpu),
        _ => Err(ServiceReceiptError::InvalidCommand),
    }
}

fn validate_relay_receipt(receipt: &RelaySettlementReceipt) -> Result<(), ServiceReceiptError> {
    let evidence = receipt.evidence;
    let measured_duration = evidence
        .interval_end_ms
        .checked_sub(evidence.interval_start_ms)
        .ok_or(ServiceReceiptError::InvalidSourceReceipt)?;
    if receipt.offer_generation == 0
        || receipt.consumer_allocation_commitment == [0; 32]
        || receipt.consumer_allocation_terminal_horizon_ms == 0
        || receipt.settled_at_ms == 0
        || receipt.settlement_authority_epoch == 0
        || receipt.verified_bytes == 0
        || receipt.reservation_id != evidence.reservation_id
        || receipt.consumer_allocation_id != evidence.consumer_allocation_id
        || receipt.verified_bytes != evidence.delivered_bytes
        || evidence.verification != DeliveryVerification::Accepted
        || evidence.delivered_duration_ms == 0
        || evidence.delivered_duration_ms != measured_duration
        || evidence.interval_end_ms > receipt.settled_at_ms
        || receipt.settled_at_ms >= receipt.consumer_allocation_terminal_horizon_ms
    {
        return Err(ServiceReceiptError::InvalidSourceReceipt);
    }
    Ok(())
}

struct SourceReceiptFacts {
    binding: ServiceReceiptSourceBinding,
    units: u64,
    settled_at_ms: u64,
    authority_epoch: u64,
    terminal_horizon_ms: u64,
}

fn parse_source_receipt(
    kind: ServiceReceiptKind,
    bytes: &[u8],
) -> Result<SourceReceiptFacts, ServiceReceiptError> {
    match kind {
        ServiceReceiptKind::Work => parse_work_source_receipt(bytes),
        ServiceReceiptKind::Relay => parse_relay_source_receipt(bytes),
    }
}

fn encode_complete_work_source_receipt(
    receipt: &EarnedWorkReceipt,
) -> Result<Vec<u8>, ServiceReceiptError> {
    let mut encoder = Encoder::default();
    encoder.string(WORK_SOURCE_ENVELOPE_DOMAIN)?;
    encoder.bytes(&receipt.canonical_transition())?;
    encoder.bytes(&receipt.authenticated_time.evidence)?;
    encoder.finish_bounded().map_err(ServiceReceiptError::from)
}

fn parse_work_source_receipt(bytes: &[u8]) -> Result<SourceReceiptFacts, ServiceReceiptError> {
    let mut envelope = Decoder::new(bytes);
    envelope.expect_string(WORK_SOURCE_ENVELOPE_DOMAIN)?;
    let transition = envelope.bytes(MAX_CANONICAL_BYTES)?;
    let time_evidence = envelope.bytes(MAX_AUTHENTICATED_WORK_TIME_EVIDENCE_BYTES)?;
    envelope.finish()?;
    if time_evidence.is_empty() {
        return Err(ServiceReceiptError::InvalidSourceReceipt);
    }
    parse_work_source_transition(&transition)
}

fn parse_work_source_transition(bytes: &[u8]) -> Result<SourceReceiptFacts, ServiceReceiptError> {
    let mut decoder = Decoder::new(bytes);
    decoder.expect_raw(WORK_RECEIPT_DOMAIN)?;
    let permit_id = decoder.u128()?;
    let assignment_id = decoder.u128()?;
    let operator = decoder.array_32()?;
    let resource = resource_from_tag(decoder.u8()?)?;
    let compatibility = decoder.string(MAX_CREDIT_TERM_COMPONENT_BYTES)?;
    let source_units =
        u64::try_from(decoder.u128()?).map_err(|_| ServiceReceiptError::SourceUnitsOutOfRange)?;
    let terminal_horizon_ms = decoder.u64()?;
    let output_commitment = decoder.array_32()?;
    let settled_at_ms = decoder.u64()?;
    let authority_epoch = decoder.u64()?;
    decoder.finish()?;
    if permit_id == 0
        || assignment_id == 0
        || operator == [0; 32]
        || source_units == 0
        || output_commitment == [0; 32]
        || settled_at_ms == 0
        || authority_epoch == 0
        || terminal_horizon_ms <= settled_at_ms
        || !valid_mapping_class(&compatibility)
        || !compatibility
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:/+".contains(&byte))
    {
        return Err(ServiceReceiptError::InvalidSourceReceipt);
    }
    Ok(SourceReceiptFacts {
        binding: ServiceReceiptSourceBinding::Work {
            operator,
            resource,
            compatibility,
        },
        units: source_units,
        settled_at_ms,
        authority_epoch,
        terminal_horizon_ms,
    })
}

fn parse_relay_source_receipt(bytes: &[u8]) -> Result<SourceReceiptFacts, ServiceReceiptError> {
    let mut decoder = Decoder::new(bytes);
    decoder.expect_raw(RELAY_RECEIPT_DOMAIN)?;
    let reservation_id = decoder.u128()?;
    let consumer_allocation_id = decoder.u128()?;
    let offer_id = decoder.u128()?;
    let offer_generation = decoder.u64()?;
    let operator = decoder.array_32()?;
    let physical_link = decoder.array_32()?;
    let consumer_commitment = decoder.array_32()?;
    let terminal_horizon_ms = decoder.u64()?;
    let evidence_reservation_id = decoder.u128()?;
    let evidence_allocation_id = decoder.u128()?;
    let delivered_bytes =
        u64::try_from(decoder.u128()?).map_err(|_| ServiceReceiptError::SourceUnitsOutOfRange)?;
    let interval_start_ms = decoder.u64()?;
    let interval_end_ms = decoder.u64()?;
    let delivered_duration_ms = decoder.u64()?;
    let verification = decoder.u8()?;
    let settled_at_ms = decoder.u64()?;
    let authority_epoch = decoder.u64()?;
    let verified_bytes =
        u64::try_from(decoder.u128()?).map_err(|_| ServiceReceiptError::SourceUnitsOutOfRange)?;
    decoder.finish()?;
    let measured_duration = interval_end_ms
        .checked_sub(interval_start_ms)
        .ok_or(ServiceReceiptError::InvalidSourceReceipt)?;
    if reservation_id == 0
        || consumer_allocation_id == 0
        || offer_id == 0
        || offer_generation == 0
        || operator == [0; 32]
        || physical_link == [0; 32]
        || consumer_commitment == [0; 32]
        || terminal_horizon_ms == 0
        || evidence_reservation_id != reservation_id
        || evidence_allocation_id != consumer_allocation_id
        || delivered_bytes == 0
        || delivered_bytes != verified_bytes
        || delivered_duration_ms == 0
        || delivered_duration_ms != measured_duration
        || verification != 1
        || interval_end_ms > settled_at_ms
        || settled_at_ms == 0
        || authority_epoch == 0
        || settled_at_ms >= terminal_horizon_ms
    {
        return Err(ServiceReceiptError::InvalidSourceReceipt);
    }
    Ok(SourceReceiptFacts {
        binding: ServiceReceiptSourceBinding::RelayBandwidth {
            operator,
            bandwidth_class: RELAY_VERIFIED_BYTES_CLASS.to_owned(),
        },
        units: verified_bytes,
        settled_at_ms,
        authority_epoch,
        terminal_horizon_ms,
    })
}

fn encode_exact_receipt(exact: &ExactServiceReceiptObject) -> Result<Vec<u8>, CapacityBankError> {
    let mut encoder = Encoder::default();
    encoder.string(EXACT_RECEIPT_DOMAIN)?;
    encoder.u8(exact.kind.tag());
    encoder.bytes(&exact.source_receipt)?;
    encoder.u64(exact.source_units);
    encoder.u64(exact.source_settled_at_ms);
    encoder.u64(exact.source_authority_epoch);
    encoder.u64(exact.source_terminal_horizon_ms);
    encode_economic_mapping(&mut encoder, &exact.mapping)?;
    encode_settlement_request(&mut encoder, &exact.request);
    encoder.finish_bounded()
}

fn encode_receipt_command(
    projection: &ServiceReceiptProjection,
) -> Result<Vec<u8>, ServiceReceiptError> {
    let mut encoder = Encoder::default();
    encoder.string(RECEIPT_COMMAND_DOMAIN)?;
    encoder.bytes(&projection.exact_receipt.canonical_bytes()?)?;
    encoder.fixed(projection.source_nullifier.as_bytes());
    encoder.fixed(&projection.authorization.authorization_id);
    encoder.u64(projection.authorization.unix_seconds);
    encoder.u64(projection.authorization.authority_epoch);
    encoder.bytes(&projection.authorization.evidence)?;
    encoder.fixed(&projection.receipt_commitment);
    encoder.finish_bounded().map_err(ServiceReceiptError::from)
}

fn encode_economic_mapping(
    encoder: &mut Encoder,
    mapping: &ReviewedServiceEconomicMapping,
) -> Result<(), CapacityBankError> {
    encode_source_binding(encoder, &mapping.source)?;
    encoder.string(&mapping.economic_resource_class)?;
    encoder.u128(mapping.earned_beneficiary.0);
    match mapping.unit_policy {
        ServiceUnitPolicy::ExactVerifiedUnits => encoder.u8(1),
        ServiceUnitPolicy::ReviewedConversion {
            maximum_overhead,
            maximum_earned_units,
        } => {
            encoder.u8(2);
            encoder.u64(maximum_overhead);
            encoder.u64(maximum_earned_units);
        }
    }
    encoder.bytes(&mapping.review_evidence)
}

fn encode_source_binding(
    encoder: &mut Encoder,
    source: &ServiceReceiptSourceBinding,
) -> Result<(), CapacityBankError> {
    match source {
        ServiceReceiptSourceBinding::Work {
            operator,
            resource,
            compatibility,
        } => {
            encoder.u8(1);
            encoder.fixed(operator);
            encoder.u8(resource_tag(*resource));
            encoder.string(compatibility)?;
        }
        ServiceReceiptSourceBinding::RelayBandwidth {
            operator,
            bandwidth_class,
        } => {
            encoder.u8(2);
            encoder.fixed(operator);
            encoder.string(bandwidth_class)?;
        }
    }
    Ok(())
}

fn encode_settlement_request(encoder: &mut Encoder, request: &JobSettlementRequest) {
    encoder.u128(request.purpose_id.0);
    for value in [
        request.useful_service,
        request.overhead,
        request.earned,
        request.refund,
        request.burn,
        request.issuance_ratio.numerator,
        request.issuance_ratio.denominator,
    ] {
        encoder.u64(value);
    }
    encode_optional_permit(encoder, request.earned_permit_id);
    encode_optional_permit(encoder, request.refund_permit_id);
    encoder.u128(request.earned_beneficiary.0);
    encoder.u128(request.refund_beneficiary.0);
}

fn encode_optional_permit(encoder: &mut Encoder, permit: Option<PermitId>) {
    if let Some(permit) = permit {
        encoder.u8(1);
        encoder.u128(permit.0);
    } else {
        encoder.u8(0);
    }
}

fn decode_exact_receipt(bytes: &[u8]) -> Result<ExactServiceReceiptObject, ServiceReceiptError> {
    let mut decoder = Decoder::new(bytes);
    decoder.expect_string(EXACT_RECEIPT_DOMAIN)?;
    let kind = ServiceReceiptKind::from_tag(decoder.u8()?)?;
    let source_receipt = decoder.bytes(MAX_CANONICAL_BYTES)?;
    let source_units = decoder.u64()?;
    let source_settled_at_ms = decoder.u64()?;
    let source_authority_epoch = decoder.u64()?;
    let source_terminal_horizon_ms = decoder.u64()?;
    let mapping = decode_economic_mapping(&mut decoder)?;
    let request = decode_settlement_request(&mut decoder)?;
    decoder.finish()?;
    if source_receipt.is_empty()
        || source_units == 0
        || source_settled_at_ms == 0
        || source_authority_epoch == 0
        || source_terminal_horizon_ms <= source_settled_at_ms
    {
        return Err(ServiceReceiptError::InvalidCommand);
    }
    let facts = parse_source_receipt(kind, &source_receipt)?;
    if facts.units != source_units
        || facts.settled_at_ms != source_settled_at_ms
        || facts.authority_epoch != source_authority_epoch
        || facts.terminal_horizon_ms != source_terminal_horizon_ms
    {
        return Err(ServiceReceiptError::InvalidCommand);
    }
    validate_mapping_and_settlement(&mapping, &facts.binding, &request, source_units)?;
    let exact = ExactServiceReceiptObject {
        kind,
        source_receipt,
        source_units,
        source_settled_at_ms,
        source_authority_epoch,
        source_terminal_horizon_ms,
        mapping,
        request,
    };
    if exact.canonical_bytes()? != bytes {
        return Err(ServiceReceiptError::NonCanonicalCommand);
    }
    Ok(exact)
}

fn decode_economic_mapping(
    decoder: &mut Decoder<'_>,
) -> Result<ReviewedServiceEconomicMapping, ServiceReceiptError> {
    let source = decode_source_binding(decoder)?;
    let economic_resource_class = decoder.string(MAX_CREDIT_TERM_COMPONENT_BYTES)?;
    let earned_beneficiary = BeneficiaryId(decoder.u128()?);
    let unit_policy = match decoder.u8()? {
        1 => ServiceUnitPolicy::ExactVerifiedUnits,
        2 => ServiceUnitPolicy::ReviewedConversion {
            maximum_overhead: decoder.u64()?,
            maximum_earned_units: decoder.u64()?,
        },
        _ => return Err(ServiceReceiptError::InvalidCommand),
    };
    let review_evidence = decoder.bytes(MAX_MAPPING_REVIEW_EVIDENCE_BYTES)?;
    ReviewedServiceEconomicMapping::new(
        source,
        economic_resource_class,
        earned_beneficiary,
        unit_policy,
        review_evidence,
    )
    .map_err(|_| ServiceReceiptError::InvalidCommand)
}

fn decode_source_binding(
    decoder: &mut Decoder<'_>,
) -> Result<ServiceReceiptSourceBinding, ServiceReceiptError> {
    match decoder.u8()? {
        1 => {
            let operator = decoder.array_32()?;
            let resource = resource_from_tag(decoder.u8()?)?;
            let compatibility = decoder.string(MAX_CREDIT_TERM_COMPONENT_BYTES)?;
            Ok(ServiceReceiptSourceBinding::Work {
                operator,
                resource,
                compatibility,
            })
        }
        2 => Ok(ServiceReceiptSourceBinding::RelayBandwidth {
            operator: decoder.array_32()?,
            bandwidth_class: decoder.string(MAX_CREDIT_TERM_COMPONENT_BYTES)?,
        }),
        _ => Err(ServiceReceiptError::InvalidCommand),
    }
}

fn decode_settlement_request(
    decoder: &mut Decoder<'_>,
) -> Result<JobSettlementRequest, ServiceReceiptError> {
    let purpose_id = PurposeId(decoder.u128()?);
    let useful_service = decoder.u64()?;
    let overhead = decoder.u64()?;
    let earned = decoder.u64()?;
    let refund = decoder.u64()?;
    let burn = decoder.u64()?;
    let numerator = decoder.u64()?;
    let denominator = decoder.u64()?;
    let issuance_ratio = IssuanceRatio::new(numerator, denominator)
        .map_err(|_| ServiceReceiptError::InvalidCommand)?;
    let earned_permit_id = decode_optional_permit(decoder)?;
    let refund_permit_id = decode_optional_permit(decoder)?;
    let earned_beneficiary = BeneficiaryId(decoder.u128()?);
    let refund_beneficiary = BeneficiaryId(decoder.u128()?);
    Ok(JobSettlementRequest {
        purpose_id,
        useful_service,
        overhead,
        earned,
        refund,
        burn,
        issuance_ratio,
        earned_permit_id,
        refund_permit_id,
        earned_beneficiary,
        refund_beneficiary,
    })
}

fn decode_optional_permit(
    decoder: &mut Decoder<'_>,
) -> Result<Option<PermitId>, ServiceReceiptError> {
    match decoder.u8()? {
        0 => Ok(None),
        1 => Ok(Some(PermitId(decoder.u128()?))),
        _ => Err(ServiceReceiptError::InvalidCommand),
    }
}

struct Decoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Decoder<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], ServiceReceiptError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or(ServiceReceiptError::InvalidCommand)?;
        if end > self.bytes.len() {
            return Err(ServiceReceiptError::InvalidCommand);
        }
        let result = &self.bytes[self.position..end];
        self.position = end;
        Ok(result)
    }

    fn u8(&mut self) -> Result<u8, ServiceReceiptError> {
        Ok(self.take(1)?[0])
    }

    fn u32(&mut self) -> Result<u32, ServiceReceiptError> {
        Ok(u32::from_be_bytes(
            self.take(4)?
                .try_into()
                .map_err(|_| ServiceReceiptError::InvalidCommand)?,
        ))
    }

    fn u64(&mut self) -> Result<u64, ServiceReceiptError> {
        Ok(u64::from_be_bytes(
            self.take(8)?
                .try_into()
                .map_err(|_| ServiceReceiptError::InvalidCommand)?,
        ))
    }

    fn u128(&mut self) -> Result<u128, ServiceReceiptError> {
        Ok(u128::from_be_bytes(
            self.take(16)?
                .try_into()
                .map_err(|_| ServiceReceiptError::InvalidCommand)?,
        ))
    }

    fn array_32(&mut self) -> Result<[u8; 32], ServiceReceiptError> {
        self.take(32)?
            .try_into()
            .map_err(|_| ServiceReceiptError::InvalidCommand)
    }

    fn bytes(&mut self, maximum: usize) -> Result<Vec<u8>, ServiceReceiptError> {
        let length =
            usize::try_from(self.u32()?).map_err(|_| ServiceReceiptError::InvalidCommand)?;
        if length > maximum {
            return Err(ServiceReceiptError::InvalidCommand);
        }
        Ok(self.take(length)?.to_vec())
    }

    fn string(&mut self, maximum: usize) -> Result<String, ServiceReceiptError> {
        String::from_utf8(self.bytes(maximum)?).map_err(|_| ServiceReceiptError::InvalidCommand)
    }

    fn expect_raw(&mut self, expected: &[u8]) -> Result<(), ServiceReceiptError> {
        if self.take(expected.len())? == expected {
            Ok(())
        } else {
            Err(ServiceReceiptError::InvalidCommand)
        }
    }

    fn expect_string(&mut self, expected: &str) -> Result<(), ServiceReceiptError> {
        if self.bytes(expected.len())? == expected.as_bytes() {
            Ok(())
        } else {
            Err(ServiceReceiptError::InvalidCommand)
        }
    }

    fn finish(self) -> Result<(), ServiceReceiptError> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err(ServiceReceiptError::InvalidCommand)
        }
    }
}

fn validate_fresh_source_claim<P: ServiceReceiptPolicy>(
    policy: &P,
    expected_source_nullifier: ServiceReceiptSourceNullifier,
    canonical_projection: &[u8],
) -> Result<(), ServiceReceiptError> {
    let projection = decode_service_receipt_command(canonical_projection)?;
    if projection.source_nullifier != expected_source_nullifier {
        return Err(ServiceReceiptError::SourceNullifierMismatch);
    }
    verify_projection(
        &projection.exact_receipt,
        Some(projection.source_nullifier),
        &projection.authorization,
        Some(projection.receipt_commitment),
        policy,
    )?;
    Ok(())
}

fn validate_retained_source_claim<P: ServiceReceiptPolicy>(
    policy: &P,
    key: CommandKey,
    canonical_projection: &[u8],
) -> Result<(), ServiceReceiptError> {
    let projection = decode_service_receipt_command(canonical_projection)?;
    if projection.source_nullifier.as_bytes() != key.as_bytes() {
        return Err(ServiceReceiptError::SourceNullifierMismatch);
    }
    verify_projection(
        &projection.exact_receipt,
        Some(projection.source_nullifier),
        &projection.authorization,
        Some(projection.receipt_commitment),
        policy,
    )?;
    Ok(())
}

fn map_source_claim_error(
    error: &ApplyError<ServiceReceiptError>,
) -> ServiceReceiptSourceClaimError {
    match error {
        ApplyError::Store(StoreError::ConflictingCommand(_) | StoreError::CommandRejected(_)) => {
            ServiceReceiptSourceClaimError::CompetingProjection
        }
        ApplyError::Store(
            StoreError::CommandTooLarge { .. }
            | StoreError::CommandCountExhausted { .. }
            | StoreError::TotalCommandBytesExceeded { .. }
            | StoreError::GenerationExhausted
            | StoreError::RecordTooLarge,
        ) => ServiceReceiptSourceClaimError::ClaimStoreCapacityExceeded,
        ApplyError::Store(_) => ServiceReceiptSourceClaimError::Persistence,
        ApplyError::Transition(_) => ServiceReceiptSourceClaimError::InvalidClaim,
    }
}

/// Failure at the provisional-receipt to economics boundary.
#[derive(Clone, Debug, Error, Eq, PartialEq)]
pub enum ServiceReceiptError {
    #[error("source service receipt is malformed or internally inconsistent")]
    InvalidSourceReceipt,
    #[error("complete producer receipt is absent from the recovered authoritative source store")]
    RecoveredSourceUnavailable,
    #[error("source service units do not fit the legacy M0 accounting width")]
    SourceUnitsOutOfRange,
    #[error("economic settlement does not exactly match the verified service receipt")]
    SettlementMismatch,
    #[error("economic settlement arithmetic overflowed")]
    SettlementArithmeticOverflow,
    #[error("reviewed producer-to-economics mapping is malformed")]
    InvalidEconomicMapping,
    #[error("economic beneficiary or source class differs from its reviewed mapping")]
    EconomicMappingMismatch,
    #[error("positive overhead or earned-unit expansion lacks a bounded typed conversion review")]
    UnsupportedUnitConversion,
    #[error("reviewed producer-to-economics mapping proof did not verify")]
    EconomicMappingVerificationFailed,
    #[error("service-receipt authorization is malformed")]
    InvalidAuthorization,
    #[error("service-receipt authorization time is outside the source horizon")]
    AuthorizationOutsideSourceHorizon,
    #[error("service-receipt authorization time conversion overflowed")]
    TimeConversionOverflow,
    #[error("service-receipt authorization ID is not its reviewed full-width derivation")]
    AuthorizationIdMismatch,
    #[error("service-receipt source nullifier is not its stable full-width derivation")]
    SourceNullifierMismatch,
    #[error("service-receipt proof or retained receipt commitment did not verify")]
    ReceiptVerificationFailed,
    #[error("durable service-receipt source claim failed: {0}")]
    SourceClaim(ServiceReceiptSourceClaimError),
    #[error("staged economic output differs from the reviewed source mapping")]
    EconomicOutputMismatch,
    #[error("service-receipt journal command is malformed or unsupported")]
    InvalidCommand,
    #[error("service-receipt journal command is not canonical")]
    NonCanonicalCommand,
    #[error("canonical service-receipt value exceeds its protocol bound")]
    CanonicalValueTooLarge,
    #[error("economics rejected the authenticated service settlement: {0}")]
    Economics(AccountingError),
}

impl From<CapacityBankError> for ServiceReceiptError {
    fn from(error: CapacityBankError) -> Self {
        match error {
            CapacityBankError::CanonicalValueTooLarge => Self::CanonicalValueTooLarge,
            _ => Self::InvalidCommand,
        }
    }
}
