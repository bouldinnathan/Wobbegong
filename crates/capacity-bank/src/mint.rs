use wobbegong_federation_economics::{
    AccountingError, Economy, MintProjectionClaim, OutputPermit as EconomicOutputPermit,
    OutputReason as EconomicOutputReason, OutputSource, PermitId as EconomicPermitId,
};
use wobbegong_federation_mint::{
    Digest, FederationId, LiabilityCommitment, LiabilityPartition, MintEpoch, MintKeyId,
    OutputPermit as MintOutputPermit, OutputReason as MintOutputReason, PermitId as MintPermitId,
    PublicMetadata, ResourceClass, RosterEpoch,
};

use crate::encoding::Encoder;
use crate::{
    CapacityBankError, MAX_FINALITY_EVIDENCE_BYTES, MAX_PROJECTED_NULLIFIERS, MAX_PROOF_BYTES,
};

const RESOURCE_PREFIX: &str = "wobbegong-resource-v1:";

/// Caller-supplied mint commitments and policy coordinates. Every field except
/// `commitment_proof` is included in [`ExactMintPermitObject`] and must be
/// authenticated by the injected verifier.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintProjectionContext {
    pub upstream_anchor_final: bool,
    /// Full-width identifier deterministically derived by the reviewed verifier
    /// from [`canonical_mint_permit_id_source`]. Arbitrary caller allocation is
    /// rejected by the authorizing projection path.
    pub mint_permit_id: [u8; 32],
    /// Policy horizon covering note expiry plus clock, checkpoint, key-rotation,
    /// and replay-safety margins.
    pub liability_retirement_not_before: u64,
    pub denominations: Vec<u64>,
    pub blinded_batch_commitment: [u8; 32],
    pub beneficiary_authorization_id: [u8; 32],
    pub beneficiary_key_commitment: [u8; 32],
    pub response_key_commitment: [u8; 32],
    pub roster_epoch: u64,
    pub clearing_and_mint_roster_digest: [u8; 32],
    pub anchor_finality_evidence: Vec<u8>,
    pub commitment_proof: Vec<u8>,
}

/// Complete non-circular object whose authenticated proof authorizes the caller-
/// supplied blinded-batch and cohort commitments for one economic output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExactMintPermitObject {
    pub mint_permit_id: [u8; 32],
    pub upstream_anchor_final: bool,
    pub economic_permit_id: u128,
    pub source: OutputSource,
    pub reason: EconomicOutputReason,
    pub federation_id: [u8; 32],
    pub mint_key_id: [u8; 32],
    pub mint_epoch: u64,
    pub resource_class: ResourceClass,
    pub vintage: u64,
    pub source_expiry: u64,
    pub liability_retirement_not_before: u64,
    pub backing_policy_generation: u64,
    pub backing_horizon: u64,
    pub terminal_horizon: u64,
    pub beneficiary: u128,
    pub output_units: u64,
    pub canonical_version: u16,
    pub denominations: Vec<u64>,
    pub shared_cohort_context: [u8; 32],
    pub blinded_batch_commitment: [u8; 32],
    pub beneficiary_authorization_id: [u8; 32],
    pub beneficiary_key_commitment: [u8; 32],
    pub response_key_commitment: [u8; 32],
    pub roster_epoch: u64,
    pub clearing_and_mint_roster_digest: [u8; 32],
    pub anchor_finality_evidence: Vec<u8>,
}

impl ExactMintPermitObject {
    /// Canonical bounded bytes verified before any mint permit is returned.
    ///
    /// # Errors
    ///
    /// Returns [`CapacityBankError::CanonicalValueTooLarge`] if an opaque field
    /// cannot fit its canonical length prefix.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, CapacityBankError> {
        let mut encoder = Encoder::default();
        encoder.string("wobbegong/capacity-bank/exact-mint-permit/v2")?;
        encoder.fixed(&self.mint_permit_id);
        encoder.u8(u8::from(self.upstream_anchor_final));
        encoder.u128(self.economic_permit_id);
        encode_output_source(&mut encoder, self.source);
        encoder.u8(economic_reason_tag(self.reason));
        encoder.fixed(&self.federation_id);
        encoder.fixed(&self.mint_key_id);
        encoder.u64(self.mint_epoch);
        encode_mint_resource_class(&mut encoder, &self.resource_class)?;
        encoder.u64(self.vintage);
        encoder.u64(self.source_expiry);
        encoder.u64(self.liability_retirement_not_before);
        encoder.u64(self.backing_policy_generation);
        encoder.u64(self.backing_horizon);
        encoder.u64(self.terminal_horizon);
        encoder.u128(self.beneficiary);
        encoder.u64(self.output_units);
        encoder.u16(self.canonical_version);
        let count = u32::try_from(self.denominations.len())
            .map_err(|_| CapacityBankError::CanonicalValueTooLarge)?;
        encoder.u32(count);
        for denomination in &self.denominations {
            encoder.u64(*denomination);
        }
        encoder.fixed(&self.shared_cohort_context);
        encoder.fixed(&self.blinded_batch_commitment);
        encoder.fixed(&self.beneficiary_authorization_id);
        encoder.fixed(&self.beneficiary_key_commitment);
        encoder.fixed(&self.response_key_commitment);
        encoder.u64(self.roster_epoch);
        encoder.fixed(&self.clearing_and_mint_roster_digest);
        encoder.bytes(&self.anchor_finality_evidence)?;
        encoder.finish_bounded()
    }
}

/// Mandatory verifier for upstream finality, liability-retirement policy, and
/// the exact batch/cohort/beneficiary projection proof.
pub trait MintPermitCommitmentVerifier {
    /// Derives the sole mint permit identifier authorized for this canonical
    /// economics source. The reviewed implementation must use a
    /// collision-resistant, domain-separated digest. Binding the full economic
    /// ID, federation, source lineage, mint key, and epoch lets threshold mint
    /// signers enforce one share per deterministic ID without waiting for a
    /// circular post-claim finality certificate.
    fn derive_mint_permit_id(&self, canonical_economic_source: &[u8]) -> Option<[u8; 32]>;

    /// Verifies the opaque evidence against the exact economic permit. A caller-
    /// supplied `upstream_anchor_final` boolean is never sufficient by itself.
    fn verify_upstream_anchor_finality(
        &self,
        economic_permit: &EconomicOutputPermit,
        anchor_finality_evidence: &[u8],
    ) -> bool;

    /// Confirms the exact retirement horizon required by deployment policy,
    /// including clock, checkpoint, rotation, and replay-safety margins.
    fn verify_liability_retirement_horizon(
        &self,
        economic_permit: &EconomicOutputPermit,
        retirement_not_before: u64,
    ) -> bool;

    /// Verifies the exact client/beneficiary projection proof and returns the
    /// reviewed suite's nonzero, collision-resistant, domain-separated
    /// commitment to the complete canonical object.
    ///
    /// Every replica must return the same commitment for the same canonical
    /// bytes. Returning `None` rejects the proof. This single operation avoids
    /// retaining an independently calculated or partially bound digest in the
    /// economics one-use claim.
    fn verify_exact_mint_permit(
        &self,
        canonical_exact_mint_permit: &[u8],
        proof: &[u8],
    ) -> Option<[u8; 32]>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintProjection {
    pub permit: MintOutputPermit,
    pub exact_permit: ExactMintPermitObject,
    /// Permanent economics-state binding that makes this projection one-use.
    pub claim: MintProjectionClaim,
    /// Suitable input to the composite durable intent/applied store.
    pub canonical_command: Vec<u8>,
}

/// Canonical input from which the one permissible full-width mint identifier
/// for an economic output is derived.
///
/// This is independent of caller-selected denominations, blinded messages, and
/// proof bytes. The exact projection remains permanently bound by
/// [`MintProjectionClaim`]; the deterministic ID prevents competing threshold-
/// signing attempts from being assigned different permit IDs before that claim
/// itself is checkpoint-final.
///
/// # Errors
///
/// Rejects malformed economics permits or unsupported resource encodings.
pub fn canonical_mint_permit_id_source(
    permit: &EconomicOutputPermit,
) -> Result<Vec<u8>, CapacityBankError> {
    let (federation_id, mint_key_id, _) = validate_economic_permit(permit)?;
    let mut encoder = Encoder::default();
    encoder.string("wobbegong/capacity-bank/mint-permit-id-source/v1")?;
    encoder.fixed(&federation_id);
    encoder.u128(permit.permit_id.0);
    encode_output_source(&mut encoder, permit.source);
    encoder.u8(economic_reason_tag(permit.reason));
    encoder.fixed(&mint_key_id);
    encoder.u64(permit.terms.token_epoch);
    encoder.u16(permit.terms.canonical_version);
    encoder.fixed(permit.terms.shared_issuance_context.as_bytes());
    encoder.u128(permit.beneficiary.0);
    encoder.finish_bounded()
}

/// Builds the exact mint-projection object without claiming upstream finality or
/// verifying its proof.
///
/// # Errors
///
/// Rejects malformed economics permits, unsupported resource encodings, and
/// malformed or nonconserving mint context.
pub fn exact_mint_permit_object(
    permit: &EconomicOutputPermit,
    context: &MintProjectionContext,
) -> Result<ExactMintPermitObject, CapacityBankError> {
    let (federation_id, mint_key_id, resource_class) = validate_economic_permit(permit)?;
    validate_mint_context(permit, context)?;
    Ok(ExactMintPermitObject {
        mint_permit_id: context.mint_permit_id,
        upstream_anchor_final: context.upstream_anchor_final,
        economic_permit_id: permit.permit_id.0,
        source: permit.source,
        reason: permit.reason,
        federation_id,
        mint_key_id,
        mint_epoch: permit.terms.token_epoch,
        resource_class,
        vintage: permit.terms.vintage,
        source_expiry: permit.terms.expiry,
        liability_retirement_not_before: context.liability_retirement_not_before,
        backing_policy_generation: permit.terms.backing_policy_generation,
        backing_horizon: permit.terms.backing_horizon,
        terminal_horizon: permit.terminal_horizon,
        beneficiary: permit.beneficiary.0,
        output_units: permit.units,
        canonical_version: permit.terms.canonical_version,
        denominations: context.denominations.clone(),
        shared_cohort_context: *permit.terms.shared_issuance_context.as_bytes(),
        blinded_batch_commitment: context.blinded_batch_commitment,
        beneficiary_authorization_id: context.beneficiary_authorization_id,
        beneficiary_key_commitment: context.beneficiary_key_commitment,
        response_key_commitment: context.response_key_commitment,
        roster_epoch: context.roster_epoch,
        clearing_and_mint_roster_digest: context.clearing_and_mint_roster_digest,
        anchor_finality_evidence: context.anchor_finality_evidence.clone(),
    })
}

/// Converts one retained economics output permit into mint input only after
/// independently verifying external finality and permanently claiming its one
/// exact mint projection in the supplied economics state.
///
/// The mutable [`Economy`] is mandatory: the normal authorization API cannot
/// project a detached permit statelessly. Integrators must stage this call
/// inside the durable composite intent/applied transition, commit the updated
/// economics full state, and include the retained claim in checkpoint rebuilds.
/// Exact retries return the same projection. A changed mint ID, blinded batch,
/// denomination vector, beneficiary binding, roster, horizon, or other exact
/// field conflicts with the permanent claim. `anchor_finality_evidence` proves
/// the pre-existing economic output, not this later claim; deterministic
/// source-bound IDs plus signer non-equivocation and safe quorum intersection
/// close that otherwise circular authorization gap.
///
/// # Errors
///
/// Rejects missing upstream finality, invalid/nonconserving fields, unsupported
/// resource encoding, unbounded proofs, or a proof that does not authenticate
/// the exact canonical batch/cohort object.
pub fn project_anchor_final_output_permit<V: MintPermitCommitmentVerifier>(
    economy: &mut Economy,
    economic_permit_id: EconomicPermitId,
    context: &MintProjectionContext,
    verifier: &V,
) -> Result<MintProjection, CapacityBankError> {
    let permit = economy
        .output_permit(economic_permit_id)
        .cloned()
        .ok_or(CapacityBankError::UnknownEconomicOutputPermit)?;
    let mint_id_source = canonical_mint_permit_id_source(&permit)?;
    let Some(derived_mint_permit_id) = verifier.derive_mint_permit_id(&mint_id_source) else {
        return Err(CapacityBankError::MintPermitIdDerivationMismatch);
    };
    if derived_mint_permit_id == [0; 32] || context.mint_permit_id != derived_mint_permit_id {
        return Err(CapacityBankError::MintPermitIdDerivationMismatch);
    }
    if !context.upstream_anchor_final {
        return Err(CapacityBankError::MintUpstreamNotAnchorFinal);
    }
    if context.commitment_proof.is_empty() || context.commitment_proof.len() > MAX_PROOF_BYTES {
        return Err(CapacityBankError::InvalidMintProjectionContext);
    }
    let exact_permit = exact_mint_permit_object(&permit, context)?;
    if !verifier.verify_upstream_anchor_finality(&permit, &context.anchor_finality_evidence) {
        return Err(CapacityBankError::MintUpstreamNotAnchorFinal);
    }
    if !verifier
        .verify_liability_retirement_horizon(&permit, context.liability_retirement_not_before)
    {
        return Err(CapacityBankError::MintRetirementPolicyMismatch);
    }
    let exact_bytes = exact_permit.canonical_bytes()?;
    let Some(exact_projection_commitment) =
        verifier.verify_exact_mint_permit(&exact_bytes, &context.commitment_proof)
    else {
        return Err(CapacityBankError::MintProjectionCommitmentMismatch);
    };
    if exact_projection_commitment == [0; 32] {
        return Err(CapacityBankError::MintProjectionCommitmentMismatch);
    }

    let expected_metadata = context
        .denominations
        .iter()
        .map(|denomination| PublicMetadata {
            canonical_version: exact_permit.canonical_version,
            federation_id: FederationId::new(exact_permit.federation_id),
            mint_key_id: MintKeyId::new(exact_permit.mint_key_id),
            mint_epoch: MintEpoch(exact_permit.mint_epoch),
            resource_class: exact_permit.resource_class.clone(),
            denomination: *denomination,
            vintage: exact_permit.vintage,
            expiry: exact_permit.source_expiry,
            backing_policy_generation: exact_permit.backing_policy_generation,
            backing_horizon: exact_permit.backing_horizon,
            shared_cohort_context: Digest::new(exact_permit.shared_cohort_context),
        })
        .collect();
    let mint_permit = MintOutputPermit {
        permit_id: MintPermitId::new(exact_permit.mint_permit_id),
        reason: mint_reason(permit.reason),
        expected_metadata,
        output_ceiling: permit.units,
        blinded_batch_commitment: Digest::new(context.blinded_batch_commitment),
        beneficiary_authorization_id: Digest::new(context.beneficiary_authorization_id),
        beneficiary_key_commitment: Digest::new(context.beneficiary_key_commitment),
        response_key_commitment: Digest::new(context.response_key_commitment),
        roster_epoch: RosterEpoch(context.roster_epoch),
        clearing_and_mint_roster_digest: Digest::new(context.clearing_and_mint_roster_digest),
        liability: LiabilityCommitment {
            partition: LiabilityPartition::BearerOrMintPending,
            units: permit.units,
            retirement_not_before: exact_permit.liability_retirement_not_before,
        },
        anchor_finality_evidence: context.anchor_finality_evidence.clone(),
    };
    let mut command = Encoder::default();
    command.string("wobbegong/capacity-bank/mint-claim-command/v3")?;
    command.u128(economic_permit_id.0);
    command.fixed(mint_permit.permit_id.as_bytes());
    command.fixed(&exact_projection_commitment);
    command.bytes(&exact_bytes)?;
    let canonical_command = command.finish_bounded()?;
    let claim = MintProjectionClaim {
        economic_permit_id,
        mint_permit_id: exact_permit.mint_permit_id,
        exact_projection_commitment,
    };
    let retained_claim = economy
        .claim_output_for_mint(claim)
        .map_err(|error| map_mint_claim_error(&error))?;
    Ok(MintProjection {
        permit: mint_permit,
        exact_permit,
        claim: retained_claim,
        canonical_command,
    })
}

fn map_mint_claim_error(error: &AccountingError) -> CapacityBankError {
    match error {
        AccountingError::UnknownOutputPermit(_) => CapacityBankError::UnknownEconomicOutputPermit,
        AccountingError::ConflictingMintProjectionClaim(_)
        | AccountingError::MintPermitIdAlreadyClaimed { .. } => {
            CapacityBankError::MintProjectionAlreadyClaimed
        }
        AccountingError::InvalidMintProjectionClaim => {
            CapacityBankError::InvalidMintProjectionClaim
        }
        _ => CapacityBankError::InvalidEconomicOutputPermit,
    }
}

fn validate_economic_permit(
    permit: &EconomicOutputPermit,
) -> Result<([u8; 32], [u8; 32], ResourceClass), CapacityBankError> {
    if permit.permit_id.0 == 0
        || permit.beneficiary.0 == 0
        || permit.units == 0
        || permit.terms.canonical_version == 0
        || permit.terms.shared_issuance_context.is_zero()
        || permit.terms.token_epoch == 0
        || permit.terms.expiry == 0
        || permit.terms.backing_horizon == 0
        || permit.terminal_horizon != permit.terms.terminal_horizon()
        || !reason_matches_source(permit.reason, permit.source)
    {
        return Err(CapacityBankError::InvalidEconomicOutputPermit);
    }
    let federation_id = decode_32(&permit.terms.federation_id)?;
    let mint_key_id = decode_32(&permit.terms.mint_key_id)?;
    let resource = decode_resource_class(&permit.terms.resource_class)?;
    Ok((federation_id, mint_key_id, resource))
}

fn validate_mint_context(
    permit: &EconomicOutputPermit,
    context: &MintProjectionContext,
) -> Result<(), CapacityBankError> {
    if context.mint_permit_id == [0; 32]
        || context.liability_retirement_not_before <= permit.terms.expiry
        || context.denominations.is_empty()
        || context.denominations.len() > MAX_PROJECTED_NULLIFIERS
        || context.denominations.contains(&0)
        || context.blinded_batch_commitment == [0; 32]
        || context.beneficiary_authorization_id == [0; 32]
        || context.beneficiary_key_commitment == [0; 32]
        || context.response_key_commitment == [0; 32]
        || context.roster_epoch == 0
        || context.clearing_and_mint_roster_digest == [0; 32]
        || context.anchor_finality_evidence.is_empty()
        || context.anchor_finality_evidence.len() > MAX_FINALITY_EVIDENCE_BYTES
    {
        return Err(CapacityBankError::InvalidMintProjectionContext);
    }
    let total = context
        .denominations
        .iter()
        .try_fold(0u64, |sum, value| sum.checked_add(*value))
        .ok_or(CapacityBankError::InvalidMintProjectionContext)?;
    if total > permit.units {
        return Err(CapacityBankError::InvalidMintProjectionContext);
    }
    Ok(())
}

fn decode_32(encoded: &str) -> Result<[u8; 32], CapacityBankError> {
    if encoded.len() != 64 {
        return Err(CapacityBankError::InvalidEconomicOutputPermit);
    }
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(encoded, &mut bytes)
        .map_err(|_| CapacityBankError::InvalidEconomicOutputPermit)?;
    if bytes == [0; 32] || hex::encode(bytes) != encoded {
        return Err(CapacityBankError::InvalidEconomicOutputPermit);
    }
    Ok(bytes)
}

fn decode_resource_class(encoded: &str) -> Result<ResourceClass, CapacityBankError> {
    let hex_value = encoded
        .strip_prefix(RESOURCE_PREFIX)
        .ok_or(CapacityBankError::UnsupportedEconomicResourceEncoding)?;
    let bytes = hex::decode(hex_value)
        .map_err(|_| CapacityBankError::UnsupportedEconomicResourceEncoding)?;
    if hex::encode(&bytes) != hex_value {
        return Err(CapacityBankError::UnsupportedEconomicResourceEncoding);
    }
    let mut cursor = Cursor::new(&bytes);
    let tag = cursor.u8()?;
    let first = cursor.string()?;
    let resource = match tag {
        1 => ResourceClass::Store { quality: first },
        2 => ResourceClass::Bandwidth {
            lane: first,
            slo: cursor.string()?,
        },
        3 => ResourceClass::Cpu {
            compatibility: first,
        },
        4 => ResourceClass::Gpu {
            compatibility: first,
        },
        _ => return Err(CapacityBankError::UnsupportedEconomicResourceEncoding),
    };
    if !cursor.finished() {
        return Err(CapacityBankError::UnsupportedEconomicResourceEncoding);
    }
    let mut canonical = Encoder::default();
    encode_mint_resource_class(&mut canonical, &resource)?;
    if canonical.finish() != bytes {
        return Err(CapacityBankError::UnsupportedEconomicResourceEncoding);
    }
    Ok(resource)
}

const fn reason_matches_source(reason: EconomicOutputReason, source: OutputSource) -> bool {
    matches!(
        (reason, source),
        (
            EconomicOutputReason::GenesisSponsor,
            OutputSource::Genesis(_)
        ) | (EconomicOutputReason::EarnedWork, OutputSource::JobEarned(_))
            | (
                EconomicOutputReason::TerminalRefund,
                OutputSource::JobRefund(_)
            )
            | (
                EconomicOutputReason::ReservationSettlement,
                OutputSource::ReservationSettlement(_)
            )
            | (
                EconomicOutputReason::ReservationRefund,
                OutputSource::ReservationRefund(_)
            )
            | (
                EconomicOutputReason::ReservationBondReturn,
                OutputSource::ReservationBondReturn(_, _)
            )
            | (
                EconomicOutputReason::ReservationCompensation,
                OutputSource::ReservationCompensation(_, _)
            )
    )
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn u8(&mut self) -> Result<u8, CapacityBankError> {
        let value = *self
            .bytes
            .get(self.position)
            .ok_or(CapacityBankError::UnsupportedEconomicResourceEncoding)?;
        self.position += 1;
        Ok(value)
    }

    fn string(&mut self) -> Result<String, CapacityBankError> {
        let length_end = self
            .position
            .checked_add(4)
            .ok_or(CapacityBankError::UnsupportedEconomicResourceEncoding)?;
        let length_bytes: [u8; 4] = self
            .bytes
            .get(self.position..length_end)
            .ok_or(CapacityBankError::UnsupportedEconomicResourceEncoding)?
            .try_into()
            .map_err(|_| CapacityBankError::UnsupportedEconomicResourceEncoding)?;
        self.position = length_end;
        let length = usize::try_from(u32::from_be_bytes(length_bytes))
            .map_err(|_| CapacityBankError::UnsupportedEconomicResourceEncoding)?;
        if length == 0 || length > 128 {
            return Err(CapacityBankError::UnsupportedEconomicResourceEncoding);
        }
        let end = self
            .position
            .checked_add(length)
            .ok_or(CapacityBankError::UnsupportedEconomicResourceEncoding)?;
        let value = std::str::from_utf8(
            self.bytes
                .get(self.position..end)
                .ok_or(CapacityBankError::UnsupportedEconomicResourceEncoding)?,
        )
        .map_err(|_| CapacityBankError::UnsupportedEconomicResourceEncoding)?;
        if !value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
        }) {
            return Err(CapacityBankError::UnsupportedEconomicResourceEncoding);
        }
        self.position = end;
        Ok(value.to_owned())
    }

    fn finished(&self) -> bool {
        self.position == self.bytes.len()
    }
}

const fn mint_reason(reason: EconomicOutputReason) -> MintOutputReason {
    match reason {
        EconomicOutputReason::EarnedWork => MintOutputReason::EarnedWork,
        EconomicOutputReason::TerminalRefund => MintOutputReason::TerminalRefund,
        EconomicOutputReason::ExchangeOutput => MintOutputReason::ExchangeOutput,
        EconomicOutputReason::ReservationSettlement => MintOutputReason::ReservationSettlement,
        EconomicOutputReason::ReservationRefund => MintOutputReason::ReservationRefund,
        EconomicOutputReason::ReservationBondReturn => MintOutputReason::ReservationBondReturn,
        EconomicOutputReason::ReservationCompensation => MintOutputReason::ReservationCompensation,
        EconomicOutputReason::GenesisSponsor => MintOutputReason::GenesisSponsor,
    }
}

const fn economic_reason_tag(reason: EconomicOutputReason) -> u8 {
    match reason {
        EconomicOutputReason::EarnedWork => 1,
        EconomicOutputReason::TerminalRefund => 2,
        EconomicOutputReason::ExchangeOutput => 3,
        EconomicOutputReason::ReservationSettlement => 4,
        EconomicOutputReason::ReservationRefund => 5,
        EconomicOutputReason::ReservationBondReturn => 6,
        EconomicOutputReason::ReservationCompensation => 7,
        EconomicOutputReason::GenesisSponsor => 8,
    }
}

fn encode_output_source(encoder: &mut Encoder, source: OutputSource) {
    match source {
        OutputSource::Genesis(id) => {
            encoder.u8(1);
            encoder.u128(id.0);
        }
        OutputSource::JobEarned(id) => {
            encoder.u8(2);
            encoder.u128(id.0);
        }
        OutputSource::JobRefund(id) => {
            encoder.u8(3);
            encoder.u128(id.0);
        }
        OutputSource::ReservationSettlement(id) => {
            encoder.u8(4);
            encoder.u128(id.0);
        }
        OutputSource::ReservationRefund(id) => {
            encoder.u8(5);
            encoder.u128(id.0);
        }
        OutputSource::ReservationBondReturn(reservation, purpose) => {
            encoder.u8(6);
            encoder.u128(reservation.0);
            encoder.u128(purpose.0);
        }
        OutputSource::ReservationCompensation(reservation, purpose) => {
            encoder.u8(7);
            encoder.u128(reservation.0);
            encoder.u128(purpose.0);
        }
    }
}

fn encode_mint_resource_class(
    encoder: &mut Encoder,
    resource: &ResourceClass,
) -> Result<(), CapacityBankError> {
    match resource {
        ResourceClass::Store { quality } => {
            encoder.u8(1);
            encoder.string(quality)?;
        }
        ResourceClass::Bandwidth { lane, slo } => {
            encoder.u8(2);
            encoder.string(lane)?;
            encoder.string(slo)?;
        }
        ResourceClass::Cpu { compatibility } => {
            encoder.u8(3);
            encoder.string(compatibility)?;
        }
        ResourceClass::Gpu { compatibility } => {
            encoder.u8(4);
            encoder.string(compatibility)?;
        }
    }
    Ok(())
}
