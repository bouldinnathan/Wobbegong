use crate::model::{
    BeneficiaryAuthorization, BeneficiaryBinding, BlindedBatch, BlindedNoteRequest, Digest,
    FederationId, LiabilityCommitment, LiabilityPartition, MemberId, MintEpoch, MintKeyId,
    OutputPermit, OutputReason, PermitId, PublicMetadata, ResourceClass, RosterEpoch,
};

/// Minimal deterministic encoder for values passed to reviewed cryptographic
/// hooks. Lengths are fixed-width and strings are UTF-8 bytes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Encoder {
    bytes: Vec<u8>,
}

impl Encoder {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    pub fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn u64(&mut self, value: u64) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    pub fn fixed(&mut self, bytes: &[u8; 32]) {
        self.bytes.extend_from_slice(bytes);
    }

    pub fn bytes(&mut self, bytes: &[u8]) {
        self.length(bytes.len());
        self.bytes.extend_from_slice(bytes);
    }

    pub fn string(&mut self, value: &str) {
        self.bytes(value.as_bytes());
    }

    pub fn item<T: CanonicalEncode>(&mut self, value: &T) {
        value.encode(self);
    }

    /// Encodes a collection length as an unsigned 64-bit value.
    ///
    /// # Panics
    ///
    /// Panics only on a hypothetical target whose addressable collection can
    /// exceed `u64::MAX`; supported deployments use 32- or 64-bit `usize`.
    pub fn length(&mut self, length: usize) {
        self.u64(u64::try_from(length).expect("canonical length exceeds u64"));
    }

    #[must_use]
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

pub trait CanonicalEncode {
    fn encode(&self, encoder: &mut Encoder);

    #[must_use]
    fn canonical_bytes(&self) -> Vec<u8> {
        let mut encoder = Encoder::new();
        self.encode(&mut encoder);
        encoder.finish()
    }
}

macro_rules! fixed_encode {
    ($($name:ty),+ $(,)?) => {
        $(
            impl CanonicalEncode for $name {
                fn encode(&self, encoder: &mut Encoder) {
                    encoder.fixed(self.as_bytes());
                }
            }
        )+
    };
}

fixed_encode!(Digest, FederationId, MintKeyId, PermitId, MemberId);

impl CanonicalEncode for MintEpoch {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u64(self.0);
    }
}

impl CanonicalEncode for RosterEpoch {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u64(self.0);
    }
}

impl CanonicalEncode for ResourceClass {
    fn encode(&self, encoder: &mut Encoder) {
        match self {
            Self::Store { quality } => {
                encoder.u8(1);
                encoder.string(quality);
            }
            Self::Bandwidth { lane, slo } => {
                encoder.u8(2);
                encoder.string(lane);
                encoder.string(slo);
            }
            Self::Cpu { compatibility } => {
                encoder.u8(3);
                encoder.string(compatibility);
            }
            Self::Gpu { compatibility } => {
                encoder.u8(4);
                encoder.string(compatibility);
            }
        }
    }
}

impl CanonicalEncode for PublicMetadata {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u16(self.canonical_version);
        encoder.item(&self.federation_id);
        encoder.item(&self.mint_key_id);
        encoder.item(&self.mint_epoch);
        encoder.item(&self.resource_class);
        encoder.u64(self.denomination);
        encoder.u64(self.vintage);
        encoder.u64(self.expiry);
        encoder.u64(self.backing_policy_generation);
        encoder.u64(self.backing_horizon);
        encoder.item(&self.shared_cohort_context);
    }
}

impl CanonicalEncode for OutputReason {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(match self {
            Self::EarnedWork => 1,
            Self::TerminalRefund => 2,
            Self::ExchangeOutput => 3,
            Self::ReservationSettlement => 4,
            Self::ReservationRefund => 5,
            Self::ReservationBondReturn => 6,
            Self::ReservationCompensation => 7,
            Self::GenesisSponsor => 8,
        });
    }
}

impl CanonicalEncode for LiabilityPartition {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(match self {
            Self::BearerOrMintPending => 1,
        });
    }
}

impl CanonicalEncode for LiabilityCommitment {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.item(&self.partition);
        encoder.u64(self.units);
        encoder.u64(self.retirement_not_before);
    }
}

impl CanonicalEncode for OutputPermit {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.string("wobbegong/federation-output-permit/v1");
        encoder.item(&self.permit_id);
        encoder.item(&self.reason);
        encoder.length(self.expected_metadata.len());
        for metadata in &self.expected_metadata {
            encoder.item(metadata);
        }
        encoder.u64(self.output_ceiling);
        encoder.item(&self.blinded_batch_commitment);
        encoder.item(&self.beneficiary_authorization_id);
        encoder.item(&self.beneficiary_key_commitment);
        encoder.item(&self.response_key_commitment);
        encoder.item(&self.roster_epoch);
        encoder.item(&self.clearing_and_mint_roster_digest);
        encoder.item(&self.liability);
        encoder.bytes(&self.anchor_finality_evidence);
    }
}

impl CanonicalEncode for BeneficiaryAuthorization {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.string("wobbegong/beneficiary-authorization/v1");
        encoder.item(&self.authorization_id);
        encoder.item(&self.beneficiary_key_commitment);
        encoder.item(&self.permit_id);
        encoder.item(&self.blinded_batch_commitment);
        encoder.item(&self.response_key_commitment);
        encoder.item(&self.resource_class);
        encoder.u64(self.maximum_units);
        encoder.u64(self.maximum_expiry);
        encoder.bytes(&self.signature);
    }
}

impl CanonicalEncode for BeneficiaryBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.string("wobbegong/beneficiary-binding/v1");
        encoder.item(&self.authorization_id);
        encoder.item(&self.beneficiary_key_commitment);
        encoder.item(&self.permit_id);
        encoder.item(&self.blinded_batch_commitment);
        encoder.item(&self.response_key_commitment);
        encoder.item(&self.metadata_digest);
        encoder.u64(self.requested_units);
        encoder.u64(self.output_ceiling);
        encoder.item(&self.mint_epoch);
    }
}

impl CanonicalEncode for BlindedNoteRequest {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.item(&self.public_metadata);
        encoder.bytes(&self.blinded_message);
        encoder.bytes(&self.binding_proof);
    }
}

impl CanonicalEncode for BlindedBatch {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.string("wobbegong/blinded-batch/v1");
        encoder.item(&self.commitment);
        encoder.item(&self.response_key_commitment);
        encoder.length(self.items.len());
        for item in &self.items {
            encoder.item(item);
        }
    }
}

pub(crate) fn metadata_vector_bytes(metadata: &[PublicMetadata]) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder.string("wobbegong/public-metadata-vector/v1");
    encoder.length(metadata.len());
    for item in metadata {
        encoder.item(item);
    }
    encoder.finish()
}

pub(crate) fn issuance_request_bytes(
    permit_digest: Digest,
    authorization: &BeneficiaryAuthorization,
    binding: &BeneficiaryBinding,
    batch: &BlindedBatch,
) -> Vec<u8> {
    let mut encoder = Encoder::new();
    encoder.string("wobbegong/mint-share-request/v1");
    encoder.item(&permit_digest);
    encoder.item(authorization);
    encoder.item(binding);
    encoder.item(batch);
    encoder.finish()
}
