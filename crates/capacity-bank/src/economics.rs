use std::collections::BTreeSet;

use wobbegong_federation_clearing::{
    AuthorizationView, CanonicalEncode, Finality, Purpose, ResourceClass,
};
use wobbegong_federation_economics::{
    AuthenticatedTransitionTime, BeneficiaryId, ClearedRedemptionRequest, ClearingAuthorizationId,
    CreditTerms, Lifecycle, Nullifier, PurposeId, RedemptionPurpose, SharedIssuanceContext,
};

use crate::encoding::Encoder;
use crate::{
    CapacityBankError, MAX_AUTHENTICATED_ECONOMICS_TIME_EVIDENCE_BYTES,
    MAX_FINALITY_EVIDENCE_BYTES, MAX_PROJECTED_NULLIFIERS,
};

/// Caller-selected fields of the exact purpose object.  They are accepted only
/// if the holder's clearing `output_commitment` verifies over the complete
/// canonical object assembled by this crate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PurposeContext {
    pub purpose_id: PurposeId,
    pub lifecycle: Lifecycle,
    pub beneficiary: BeneficiaryId,
}

/// Current-time evidence authenticated by the deployment's clock/consensus
/// authority for one exact clearing-to-economics import.
///
/// `unix_seconds` is not trusted merely because it appears here. The mandatory
/// [`OutputCommitmentVerifier`] must bind the time, authority epoch, complete
/// authorization record, and exact purpose object to `evidence` and return a
/// reviewed nonzero commitment before a projection can be produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedEconomicsTime {
    pub unix_seconds: u64,
    pub authority_epoch: u64,
    pub evidence: Vec<u8>,
}

/// Pre-clearing purpose object committed by the note holder.
///
/// Authorization/request identifiers are intentionally absent: clearing derives
/// them from the redemption binding containing `output_commitment`, so including
/// either here would make commitment construction circular.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExactPurposeObject {
    pub purpose_id: PurposeId,
    pub purpose: Purpose,
    pub federation_id: [u8; 32],
    pub mint_key_id: [u8; 32],
    pub token_epoch: u64,
    pub canonical_note_version: u16,
    pub resource_class: ResourceClass,
    pub vintage: u64,
    pub expiry: u64,
    pub backing_policy_generation: u64,
    pub backing_horizon: u64,
    pub terminal_horizon: u64,
    pub shared_issuance_context: [u8; 32],
    pub nullifiers: Vec<[u8; 32]>,
    pub aggregate_units: u64,
    pub destination: String,
    pub lifecycle: Lifecycle,
    pub beneficiary: BeneficiaryId,
}

impl ExactPurposeObject {
    /// Stable bounded bytes supplied directly to the commitment verifier.
    ///
    /// # Errors
    ///
    /// Returns [`CapacityBankError::CanonicalValueTooLarge`] if a variable field
    /// cannot be represented by the canonical 32-bit length prefix.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, CapacityBankError> {
        let mut encoder = Encoder::default();
        encoder.string("wobbegong/capacity-bank/exact-purpose/v2")?;
        encoder.u128(self.purpose_id.0);
        encoder.u8(purpose_tag(self.purpose));
        encoder.fixed(&self.federation_id);
        encoder.fixed(&self.mint_key_id);
        encoder.u64(self.token_epoch);
        encoder.u16(self.canonical_note_version);
        let resource = self.resource_class.canonical_bytes();
        encoder.bytes(&resource)?;
        encoder.u64(self.vintage);
        encoder.u64(self.expiry);
        encoder.u64(self.backing_policy_generation);
        encoder.u64(self.backing_horizon);
        encoder.u64(self.terminal_horizon);
        encoder.fixed(&self.shared_issuance_context);
        let count = u32::try_from(self.nullifiers.len())
            .map_err(|_| CapacityBankError::CanonicalValueTooLarge)?;
        encoder.u32(count);
        for nullifier in &self.nullifiers {
            encoder.fixed(nullifier);
        }
        encoder.u64(self.aggregate_units);
        encoder.string(&self.destination)?;
        encode_lifecycle(&mut encoder, self.lifecycle);
        encoder.u128(self.beneficiary.0);
        encoder.finish_bounded()
    }
}

/// Mandatory verifier for both clearing finality provenance and the holder-
/// created exact purpose-object commitment. No permissive implementation is
/// supplied.
pub trait OutputCommitmentVerifier {
    /// Verifies quorum/checkpoint/anchor evidence over the complete canonical
    /// authorization record. The public [`Finality`] enum is only a cheap gate.
    fn verify_anchor_final_authorization(
        &self,
        canonical_authorization_record: &[u8],
        finality_evidence: &[u8],
    ) -> bool;

    fn verify_output_commitment(
        &self,
        expected_commitment: &[u8; 32],
        canonical_exact_purpose_object: &[u8],
    ) -> bool;

    /// Verifies live current-time evidence for this exact import and returns a
    /// nonzero, collision-resistant commitment chosen by the reviewed suite.
    /// Implementations must reject cached/stale proofs and bind the complete
    /// authorization record, exact purpose object, Unix time, authority epoch,
    /// federation, and transition domain.
    fn verify_authenticated_economics_time(
        &self,
        canonical_authorization_record: &[u8],
        canonical_exact_purpose_object: &[u8],
        time: &AuthenticatedEconomicsTime,
    ) -> Option<[u8; 32]>;
}

/// Pure command projection.  `request` may be applied to economics only inside
/// the composite durable intent/applied protocol.  `canonical_command` is the
/// bounded deterministic payload that protocol can digest and journal.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EconomicsProjection {
    pub request: ClearedRedemptionRequest,
    pub exact_purpose: ExactPurposeObject,
    pub canonical_command: Vec<u8>,
}

/// Builds the exact purpose object without asserting finality or verifying its
/// commitment.  Wallets can use the resulting canonical bytes before clearing;
/// trusted application code should use [`project_anchor_final_redemption`].
///
/// # Errors
///
/// Rejects malformed authorization records or purpose contexts outside the
/// retained source/backing terminal horizon.
pub fn exact_purpose_object(
    view: &AuthorizationView,
    context: PurposeContext,
) -> Result<ExactPurposeObject, CapacityBankError> {
    validate_authorization_shape(view)?;
    validate_context(view, context)?;
    let record = &view.record;
    let horizon = &record.horizon;
    Ok(ExactPurposeObject {
        purpose_id: context.purpose_id,
        purpose: record.purpose,
        federation_id: horizon.federation_id.0,
        mint_key_id: horizon.mint_key_id.0,
        token_epoch: horizon.token_epoch,
        canonical_note_version: horizon.canonical_version,
        resource_class: horizon.resource_class.clone(),
        vintage: horizon.vintage,
        expiry: horizon.expiry,
        backing_policy_generation: horizon.backing_policy_generation,
        backing_horizon: horizon.backing_horizon,
        terminal_horizon: horizon.terminal_horizon(),
        shared_issuance_context: horizon.shared_issuance_context.0,
        nullifiers: record
            .nullifiers
            .iter()
            .map(|nullifier| nullifier.0)
            .collect(),
        aggregate_units: record.amount,
        destination: record.destination.0.clone(),
        lifecycle: context.lifecycle,
        beneficiary: context.beneficiary,
    })
}

/// Converts exactly one anchor-final clearing authorization into economics input.
///
/// # Errors
///
/// Rejects provisional/malformed authorizations, invalid contexts, oversized
/// canonical values, or an output commitment that does not verify exactly.
pub fn project_anchor_final_redemption<V: OutputCommitmentVerifier>(
    view: &AuthorizationView,
    context: PurposeContext,
    finality_evidence: &[u8],
    transition_time: &AuthenticatedEconomicsTime,
    verifier: &V,
) -> Result<EconomicsProjection, CapacityBankError> {
    if view.finality != Finality::AnchorFinal {
        return Err(CapacityBankError::ProvisionalAuthorization);
    }
    if finality_evidence.is_empty() || finality_evidence.len() > MAX_FINALITY_EVIDENCE_BYTES {
        return Err(CapacityBankError::InvalidAuthorizationFinalityEvidence);
    }
    validate_authorization_shape(view)?;
    validate_transition_time_shape(transition_time)?;
    let exact_purpose = exact_purpose_object(view, context)?;
    let exact_bytes = exact_purpose.canonical_bytes()?;
    let authorization_bytes = view.record.canonical_bytes();
    if !verifier.verify_anchor_final_authorization(&authorization_bytes, finality_evidence) {
        return Err(CapacityBankError::AuthorizationFinalityMismatch);
    }
    if !verifier.verify_output_commitment(&view.record.output_commitment.0, &exact_bytes) {
        return Err(CapacityBankError::OutputCommitmentMismatch);
    }
    validate_transition_time(view, context, transition_time)?;
    let Some(time_evidence_commitment) = verifier.verify_authenticated_economics_time(
        &authorization_bytes,
        &exact_bytes,
        transition_time,
    ) else {
        return Err(CapacityBankError::AuthenticatedEconomicsTimeMismatch);
    };
    if time_evidence_commitment == [0; 32] {
        return Err(CapacityBankError::AuthenticatedEconomicsTimeMismatch);
    }

    let horizon = &view.record.horizon;
    let request = ClearedRedemptionRequest {
        authorization_id: ClearingAuthorizationId::new(view.record.authorization_id.0),
        purpose_id: context.purpose_id,
        purpose: economics_purpose(view.record.purpose),
        nullifiers: view
            .record
            .nullifiers
            .iter()
            .map(|nullifier| Nullifier::new(nullifier.0))
            .collect(),
        terms: CreditTerms {
            canonical_version: horizon.canonical_version,
            federation_id: hex::encode(horizon.federation_id.0),
            mint_key_id: hex::encode(horizon.mint_key_id.0),
            token_epoch: horizon.token_epoch,
            resource_class: canonical_resource_label(&horizon.resource_class),
            vintage: horizon.vintage,
            expiry: horizon.expiry,
            backing_policy_generation: horizon.backing_policy_generation,
            backing_horizon: horizon.backing_horizon,
            shared_issuance_context: SharedIssuanceContext::new(horizon.shared_issuance_context.0),
        },
        units: view.record.amount,
        accepted_at: view.record.accepted_at,
        transition_time: AuthenticatedTransitionTime {
            unix_seconds: transition_time.unix_seconds,
            authority_epoch: transition_time.authority_epoch,
            evidence_commitment: time_evidence_commitment,
        },
        lifecycle: context.lifecycle,
        beneficiary: context.beneficiary,
    };

    let mut command = Encoder::default();
    command.string("wobbegong/capacity-bank/economics-command/v3")?;
    command.fixed(&view.record.authorization_id.0);
    command.fixed(&view.record.request_id.0);
    command.fixed(&view.record.response_key_commitment.0);
    command.u64(view.record.transition_sequence);
    command.bytes(&authorization_bytes)?;
    command.bytes(finality_evidence)?;
    command.bytes(&exact_bytes)?;
    command.u64(transition_time.unix_seconds);
    command.u64(transition_time.authority_epoch);
    command.bytes(&transition_time.evidence)?;
    command.fixed(&time_evidence_commitment);

    Ok(EconomicsProjection {
        request,
        exact_purpose,
        canonical_command: command.finish_bounded()?,
    })
}

fn validate_authorization_shape(view: &AuthorizationView) -> Result<(), CapacityBankError> {
    let record = &view.record;
    if record.amount == 0 {
        return Err(CapacityBankError::InvalidAuthorization(
            "zero aggregate units",
        ));
    }
    if record.nullifiers.is_empty() || record.nullifiers.len() > MAX_PROJECTED_NULLIFIERS {
        return Err(CapacityBankError::InvalidAuthorization(
            "nullifier count outside protocol bounds",
        ));
    }
    if !record
        .nullifiers
        .windows(2)
        .all(|window| window[0] < window[1])
    {
        return Err(CapacityBankError::InvalidAuthorization(
            "nullifiers are duplicated or not canonical-sorted",
        ));
    }
    if record.horizon.expiry == 0
        || record.horizon.backing_horizon == 0
        || record.accepted_at == 0
        || record.accepted_authority_epoch == 0
        || record.accepted_time_evidence_commitment == wobbegong_federation_clearing::Digest::ZERO
        || record.destination.0.is_empty()
        || record.destination.0.len() > 512
        || !valid_resource_class(&record.horizon.resource_class)
    {
        return Err(CapacityBankError::InvalidAuthorization(
            "invalid horizon, destination, or resource class",
        ));
    }
    let distinct: BTreeSet<_> = record.nullifiers.iter().collect();
    if distinct.len() != record.nullifiers.len() {
        return Err(CapacityBankError::InvalidAuthorization(
            "duplicate nullifier",
        ));
    }
    Ok(())
}

fn validate_context(
    view: &AuthorizationView,
    context: PurposeContext,
) -> Result<(), CapacityBankError> {
    if context.purpose_id.0 == 0
        || context.beneficiary.0 == 0
        || view.record.accepted_at >= view.record.horizon.terminal_horizon()
        || context.lifecycle.work_or_window_end <= view.record.accepted_at
    {
        return Err(CapacityBankError::InvalidPurposeContext);
    }
    let terminal = [
        context.lifecycle.evidence,
        context.lifecycle.appeal,
        context.lifecycle.settlement,
        context.lifecycle.output_mint_delivery,
        context.lifecycle.safety,
    ]
    .into_iter()
    .try_fold(context.lifecycle.work_or_window_end, u64::checked_add)
    .ok_or(CapacityBankError::InvalidPurposeContext)?;
    if terminal > view.record.horizon.terminal_horizon() {
        return Err(CapacityBankError::InvalidPurposeContext);
    }
    Ok(())
}

fn validate_transition_time(
    view: &AuthorizationView,
    context: PurposeContext,
    time: &AuthenticatedEconomicsTime,
) -> Result<(), CapacityBankError> {
    validate_transition_time_shape(time)?;
    if time.unix_seconds < view.record.accepted_at {
        return Err(CapacityBankError::EconomicsTransitionPredatesAcceptance);
    }
    if time.authority_epoch < view.record.accepted_authority_epoch {
        return Err(CapacityBankError::EconomicsAuthorityEpochPredatesAcceptance);
    }
    if time.unix_seconds >= view.record.horizon.terminal_horizon() {
        return Err(CapacityBankError::EconomicsTransitionOutsideSourceHorizon);
    }
    if time.unix_seconds >= context.lifecycle.work_or_window_end {
        return Err(CapacityBankError::EconomicsTransitionOutsideWorkWindow);
    }
    Ok(())
}

fn validate_transition_time_shape(
    time: &AuthenticatedEconomicsTime,
) -> Result<(), CapacityBankError> {
    if time.unix_seconds == 0
        || time.authority_epoch == 0
        || time.evidence.is_empty()
        || time.evidence.len() > MAX_AUTHENTICATED_ECONOMICS_TIME_EVIDENCE_BYTES
    {
        return Err(CapacityBankError::InvalidAuthenticatedEconomicsTime);
    }
    Ok(())
}

fn valid_resource_class(resource: &ResourceClass) -> bool {
    fn component(value: &str) -> bool {
        !value.is_empty()
            && value.len() <= 128
            && value.bytes().all(|byte| {
                byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
            })
    }
    match resource {
        ResourceClass::Store { quality } => component(quality),
        ResourceClass::Bandwidth { lane, slo } => component(lane) && component(slo),
        ResourceClass::Cpu { compatibility } | ResourceClass::Gpu { compatibility } => {
            component(compatibility)
        }
    }
}

fn canonical_resource_label(resource: &ResourceClass) -> String {
    format!(
        "wobbegong-resource-v1:{}",
        hex::encode(resource.canonical_bytes())
    )
}

const fn economics_purpose(purpose: Purpose) -> RedemptionPurpose {
    match purpose {
        Purpose::JobBudget => RedemptionPurpose::JobBudget,
        Purpose::ExchangeInput => RedemptionPurpose::ExchangeInput,
        Purpose::ReservationFunding => RedemptionPurpose::ReservationFunding,
        Purpose::ReservationBond => RedemptionPurpose::ReservationBond,
    }
}

const fn purpose_tag(purpose: Purpose) -> u8 {
    match purpose {
        Purpose::JobBudget => 1,
        Purpose::ExchangeInput => 2,
        Purpose::ReservationFunding => 3,
        Purpose::ReservationBond => 4,
    }
}

fn encode_lifecycle(encoder: &mut Encoder, lifecycle: Lifecycle) {
    encoder.u64(lifecycle.work_or_window_end);
    encoder.u64(lifecycle.evidence);
    encoder.u64(lifecycle.appeal);
    encoder.u64(lifecycle.settlement);
    encoder.u64(lifecycle.output_mint_delivery);
    encoder.u64(lifecycle.safety);
}
