//! Fail-closed adapters between clearing, economic accounting, and the
//! installation-root physical resource ledger.
//!
//! Most adapters remain pure. The Work/Relay receipt boundary additionally
//! coordinates its caller-supplied outer federation journal with its durable
//! source-claim journal and exposes exact apply/rebuild helpers; callers cannot
//! invoke its raw economy mutation path. A projected economics command is not
//! externally final merely because
//! [`wobbegong_federation_economics::Economy::redeem`] accepted it locally.
//! Integrators must include the resulting complete state in the next
//! anchor-final checkpoint before releasing externally final effects.

mod economics;
mod encoding;
mod mint;
mod physical;
mod receipts;

use thiserror::Error;

pub use economics::{
    AuthenticatedEconomicsTime, EconomicsProjection, ExactPurposeObject, OutputCommitmentVerifier,
    PurposeContext, exact_purpose_object, project_anchor_final_redemption,
};
pub use mint::{
    ExactMintPermitObject, MintPermitCommitmentVerifier, MintProjection, MintProjectionContext,
    canonical_mint_permit_id_source, exact_mint_permit_object, project_anchor_final_output_permit,
};
pub use physical::{
    AuthenticatedUnixTimeWindow, ExactRelayProjection, ExactWorkProjection, InstallationNamespace,
    LedgerStorePhysicalVerifier, PhysicalCapacityVerifier, PhysicalProjection,
    PhysicalProjectionPolicyError, PhysicalProjectionRejection, PhysicalReservationClaim,
    ProjectedOpaqueId, RelayPhysicalCapacityAuthorization, RelayReservationContext,
    ReviewedPhysicalProjectionPolicy, WorkPhysicalCapacityAuthorization, WorkProjectionApplyError,
    WorkProjectionContext, exact_relay_projection_object, exact_work_projection_object,
    physical_reservation_claim, project_relay_capacity, project_work_capacity,
};
pub use receipts::{
    DurableServiceReceiptVerifier, DurableServiceReceiptVerifierError, ExactServiceReceiptObject,
    RELAY_VERIFIED_BYTES_CLASS, ReviewedServiceEconomicMapping, ServiceReceiptApplyDisposition,
    ServiceReceiptClaimStoreLimits, ServiceReceiptError, ServiceReceiptKind, ServiceReceiptPolicy,
    ServiceReceiptProjection, ServiceReceiptReplayDisposition, ServiceReceiptSourceBinding,
    ServiceReceiptSourceClaimError, ServiceReceiptSourceClaimOutcome,
    ServiceReceiptSourceNullifier, ServiceReceiptVerifier, ServiceUnitPolicy,
    apply_service_receipt_projection, decode_service_receipt_command, exact_relay_service_receipt,
    exact_work_service_receipt, project_relay_service_receipt, project_work_service_receipt,
    replay_service_receipt_projections,
};

/// Hard bound inherited from clearing's maximum supported batch size.
pub const MAX_PROJECTED_NULLIFIERS: usize = 65_536;
/// Proofs are opaque signatures/certificates, never unbounded caller payloads.
pub const MAX_PROOF_BYTES: usize = 4_096;
/// Finality certificates may carry quorum and anchor receipts, but remain
/// bounded before they reach a verifier.
pub const MAX_FINALITY_EVIDENCE_BYTES: usize = 1_048_576;
/// Current-time certificates are bounded independently from checkpoint
/// finality certificates before invoking any cryptographic verifier.
pub const MAX_AUTHENTICATED_ECONOMICS_TIME_EVIDENCE_BYTES: usize = 65_536;
/// Upper bound for every canonical adapter object or journal command.
pub const MAX_CANONICAL_BYTES: usize = 4_194_304;
/// Maximum independent verifier members retained in a role projection.
pub const MAX_ROLE_ROSTER_MEMBERS: usize = 256;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum CapacityBankError {
    #[error("clearing authorization is provisional, not anchor-final")]
    ProvisionalAuthorization,
    #[error("clearing authorization finality evidence is empty or exceeds protocol bounds")]
    InvalidAuthorizationFinalityEvidence,
    #[error("clearing authorization finality evidence does not verify over the complete record")]
    AuthorizationFinalityMismatch,
    #[error("clearing authorization is malformed: {0}")]
    InvalidAuthorization(&'static str),
    #[error("purpose context is malformed or exceeds the retained horizon")]
    InvalidPurposeContext,
    #[error("purpose-object output commitment does not verify")]
    OutputCommitmentMismatch,
    #[error("authenticated economics time is malformed or exceeds protocol bounds")]
    InvalidAuthenticatedEconomicsTime,
    #[error("authenticated economics current-time evidence does not verify")]
    AuthenticatedEconomicsTimeMismatch,
    #[error("economics import time predates clearing acceptance")]
    EconomicsTransitionPredatesAcceptance,
    #[error("economics import authority epoch predates clearing acceptance")]
    EconomicsAuthorityEpochPredatesAcceptance,
    #[error("economics import time is outside the end-exclusive work/window phase")]
    EconomicsTransitionOutsideWorkWindow,
    #[error("economics import time is outside the end-exclusive source horizon")]
    EconomicsTransitionOutsideSourceHorizon,
    #[error("economics output permit is malformed or internally inconsistent")]
    InvalidEconomicOutputPermit,
    #[error("economics output permit is absent from the authoritative economics state")]
    UnknownEconomicOutputPermit,
    #[error("economics resource-class encoding is not canonical or supported")]
    UnsupportedEconomicResourceEncoding,
    #[error("mint projection input is malformed or exceeds protocol bounds")]
    InvalidMintProjectionContext,
    #[error("economics output permit lacks an explicit anchor-final upstream gate")]
    MintUpstreamNotAnchorFinal,
    #[error("exact mint permit commitment proof does not verify")]
    MintProjectionCommitmentMismatch,
    #[error("mint permit ID is not the reviewed deterministic economic-source derivation")]
    MintPermitIdDerivationMismatch,
    #[error("economics output is permanently bound to a different mint projection")]
    MintProjectionAlreadyClaimed,
    #[error("mint projection claim is malformed")]
    InvalidMintProjectionClaim,
    #[error("mint liability retirement horizon does not satisfy authenticated policy")]
    MintRetirementPolicyMismatch,
    #[error("canonical value exceeds its protocol bound")]
    CanonicalValueTooLarge,
    #[error("installation namespace must be in 1..2^48")]
    InvalidInstallationNamespace,
    #[error("resource-ledger snapshot requires reconciliation")]
    ResourceLedgerRequiresReconciliation,
    #[error("resource-ledger reservation was not found")]
    UnknownPhysicalReservation,
    #[error("resource-ledger reservation is not an active durable claim")]
    PhysicalReservationNotActive,
    #[error("physical reservation record is internally inconsistent")]
    InvalidPhysicalReservation,
    #[error("physical reservation proof is empty or too large")]
    InvalidPhysicalProof,
    #[error("physical reservation proof does not verify")]
    PhysicalProofMismatch,
    #[error("authenticated root-clock to Unix-millisecond conversion is malformed")]
    InvalidClockConversion,
    #[error("physical reservation is no longer live in the authoritative root ledger")]
    PhysicalReservationNoLongerLive,
    #[error("physical reservation was already consumed by a downstream role projection")]
    PhysicalProjectionAlreadyConsumed,
    #[error("physical projection journal outcome is indeterminate; external effects are blocked")]
    PhysicalProjectionIndeterminate,
    #[error("physical reservation class or vector cannot authorize this projection")]
    PhysicalClassMismatch,
    #[error("relay projection requires equal nonzero ingress and egress bandwidth")]
    InvalidRelayBandwidth,
    #[error("relay request identifiers collide across logical namespaces")]
    RelayIdentifierCollision,
    #[error("relay consumer-allocation finality evidence is empty or exceeds protocol bounds")]
    InvalidRelayFundingFinalityEvidence,
    #[error("relay consumer allocation lacks an exact typed funding commitment")]
    InvalidRelayFundingAllocation,
    #[error("work funding finality evidence is empty or exceeds protocol bounds")]
    InvalidWorkFundingFinalityEvidence,
    #[error("work projection contains malformed or inconsistent immutable assignment input")]
    InvalidWorkProjectionContext,
    #[error("relay offer projection is malformed or incompatible with the exact target")]
    InvalidRelayOfferProjection,
    #[error("target identifier construction failed")]
    InvalidTargetIdentifier,
    #[error(
        "local application is not externally final; composite durable apply and a subsequent full-state anchor are required"
    )]
    ExternalFinalityRequiresCompositeAnchor,
}

/// Explicitly rejects the unsafe shortcut from a locally applied economics
/// transition to an externally final result.
///
/// The future composite state-store integration, not this pure adapter, is the
/// authority that may prove durable apply plus the subsequent full-state anchor.
///
/// # Errors
///
/// Always returns [`CapacityBankError::ExternalFinalityRequiresCompositeAnchor`].
pub const fn reject_local_apply_as_external_final() -> Result<(), CapacityBankError> {
    Err(CapacityBankError::ExternalFinalityRequiresCompositeAnchor)
}
