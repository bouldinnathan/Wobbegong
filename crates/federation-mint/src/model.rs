use std::collections::BTreeSet;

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
            pub fn is_zero(&self) -> bool {
                self.0 == [0; 32]
            }
        }
    };
}

fixed_id!(Digest);
fixed_id!(FederationId);
fixed_id!(MintKeyId);
fixed_id!(PermitId);
fixed_id!(MemberId);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct MintEpoch(pub u64);

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RosterEpoch(pub u64);

/// Exact resource compatibility/SLO class carried as public note metadata.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum ResourceClass {
    Store { quality: String },
    Bandwidth { lane: String, slo: String },
    Cpu { compatibility: String },
    Gpu { compatibility: String },
}

/// Every public field that the partially blind construction must bind for one
/// note position. Only the nonce and redemption-key commitment remain hidden.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PublicMetadata {
    pub canonical_version: u16,
    pub federation_id: FederationId,
    pub mint_key_id: MintKeyId,
    pub mint_epoch: MintEpoch,
    pub resource_class: ResourceClass,
    pub denomination: u64,
    pub vintage: u64,
    pub expiry: u64,
    pub backing_policy_generation: u64,
    pub backing_horizon: u64,
    /// A policy-derived, cohort-wide nonsemantic context. It must not be unique
    /// to a permit, assignment, beneficiary, member, or client.
    pub shared_cohort_context: Digest,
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
pub enum LiabilityPartition {
    BearerOrMintPending,
}

/// Liability already committed by the anchor-final clearing transition.
/// Minting does not create, release, cancel, or refund this value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LiabilityCommitment {
    pub partition: LiabilityPartition,
    /// The full permit ceiling, even when the submitted denominations sum to a
    /// smaller value or delivery becomes ambiguous.
    pub units: u64,
    /// Backing/liability retirement is forbidden before this timestamp.
    pub retirement_not_before: u64,
}

/// Fresh federation-authority or consensus time used by a mint transition.
///
/// `evidence` must authenticate the exact timestamp, authority epoch, and mint
/// context. It is deliberately opaque here and is accepted only through the
/// injected reviewed verification hook.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AuthenticatedTime {
    pub unix_seconds: u64,
    pub authority_epoch: u64,
    pub evidence: Vec<u8>,
}

/// Anchor-final authorization for exactly one blinded batch commitment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutputPermit {
    pub permit_id: PermitId,
    pub reason: OutputReason,
    /// Exact ordered public tuple for every permitted blinded note position.
    pub expected_metadata: Vec<PublicMetadata>,
    pub output_ceiling: u64,
    pub blinded_batch_commitment: Digest,
    pub beneficiary_authorization_id: Digest,
    pub beneficiary_key_commitment: Digest,
    pub response_key_commitment: Digest,
    pub roster_epoch: RosterEpoch,
    pub clearing_and_mint_roster_digest: Digest,
    pub liability: LiabilityCommitment,
    /// Opaque quorum/checkpoint/anchor evidence verified only by the injected
    /// reviewed hook. Its bytes are never treated as self-authenticating.
    pub anchor_finality_evidence: Vec<u8>,
}

/// Assignment-local authorization over the exact permit/batch binding.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeneficiaryAuthorization {
    pub authorization_id: Digest,
    pub beneficiary_key_commitment: Digest,
    pub permit_id: PermitId,
    pub blinded_batch_commitment: Digest,
    pub response_key_commitment: Digest,
    pub resource_class: ResourceClass,
    pub maximum_units: u64,
    pub maximum_expiry: u64,
    pub signature: Vec<u8>,
}

/// Canonical exact message that the injected hook verifies under the
/// assignment-local beneficiary key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BeneficiaryBinding {
    pub authorization_id: Digest,
    pub beneficiary_key_commitment: Digest,
    pub permit_id: PermitId,
    pub blinded_batch_commitment: Digest,
    pub response_key_commitment: Digest,
    pub metadata_digest: Digest,
    pub requested_units: u64,
    pub output_ceiling: u64,
    pub mint_epoch: MintEpoch,
}

/// One partially blind request position. `binding_proof` must prove that the
/// hidden message uses `public_metadata`; opaque bytes alone are insufficient.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlindedNoteRequest {
    pub public_metadata: PublicMetadata,
    pub blinded_message: Vec<u8>,
    pub binding_proof: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlindedBatch {
    pub commitment: Digest,
    pub response_key_commitment: Digest,
    pub items: Vec<BlindedNoteRequest>,
}

/// The only roster is both the clearing and mint roster for the initial
/// profile. Contributions, note balances, or node count do not alter it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuorumPolicy {
    pub roster_epoch: RosterEpoch,
    pub roster_digest: Digest,
    pub members: BTreeSet<MemberId>,
    pub threshold: usize,
    pub max_byzantine: usize,
    pub max_unavailable: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintConfig {
    pub federation_id: FederationId,
    pub mint_key_id: MintKeyId,
    pub mint_epoch: MintEpoch,
    pub local_member: MemberId,
    pub reviewed_suite_id: String,
    pub accepted_canonical_versions: BTreeSet<u16>,
    pub allowed_shared_cohort_contexts: BTreeSet<Digest>,
    pub quorum: QuorumPolicy,
    pub max_batch_items: usize,
    /// Aggregate bytes across every blinded message and binding proof.
    pub max_batch_total_bytes: usize,
    /// Upper bound on reviewed cryptographic hook invocations for one request.
    pub max_crypto_work_units: usize,
    pub max_blinded_message_bytes: usize,
    pub max_binding_proof_bytes: usize,
    pub max_authorization_signature_bytes: usize,
    pub max_finality_evidence_bytes: usize,
    pub max_authenticated_time_evidence_bytes: usize,
    pub max_share_bytes: usize,
    /// Pinned durable ceiling for this member's retained share records.
    pub max_retained_share_records: u64,
    /// Pinned durable ceiling for logical bytes in retained share vectors.
    pub max_retained_share_variable_bytes: u64,
    pub max_combined_signature_bytes: usize,
}

/// Repository key deliberately omits batch and epoch: one member can never
/// escape non-equivocation by presenting the same permit under altered fields.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ShareRecordKey {
    pub permit_id: PermitId,
    pub member_id: MemberId,
}

/// Durable member output. The complete binding digests allow exact retries and
/// make a different batch, beneficiary, permit, member, or epoch conflicting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MintShareRecord {
    pub key: ShareRecordKey,
    pub federation_id: FederationId,
    pub mint_key_id: MintKeyId,
    pub mint_epoch: MintEpoch,
    pub roster_epoch: RosterEpoch,
    pub permit_digest: Digest,
    pub request_digest: Digest,
    pub blinded_batch_commitment: Digest,
    pub beneficiary_authorization_id: Digest,
    pub requested_units: u64,
    pub liability: LiabilityCommitment,
    pub share: Vec<u8>,
}

pub type MemberShare = MintShareRecord;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CombinedBatch {
    pub permit_id: PermitId,
    pub request_digest: Digest,
    pub blinded_batch_commitment: Digest,
    pub requested_units: u64,
    pub liability: LiabilityCommitment,
    pub contributing_members: Vec<MemberId>,
    /// Opaque result of the injected reviewed threshold combiner.
    pub threshold_signature: Vec<u8>,
}
