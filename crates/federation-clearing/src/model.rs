use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::canonical::{CanonicalEncode, Encoder};

pub const CANONICAL_NOTE_VERSION: u16 = 1;
pub const HARD_MAX_ANCHOR_ROSTER_MEMBERS: usize = 256;
pub const HARD_MAX_SUPPORTED_CANONICAL_VERSIONS: usize = 256;
pub const HARD_MAX_CHECKPOINT_SNAPSHOT_BYTES: usize = 8 * 1024 * 1024;
pub const HARD_MAX_PERSISTED_ENVELOPE_BYTES: usize = 64 * 1024 * 1024;
/// Hard aggregate processing-byte ceiling for one redemption request.
pub const HARD_MAX_REDEMPTION_REQUEST_BYTES: usize = 16 * 1024 * 1024;
/// Hard ceiling on worst-case cryptographic hook calls charged to one redemption.
pub const HARD_MAX_REDEMPTION_CRYPTO_WORK_UNITS: usize = 16_384;
/// Hard ceiling for one opaque federation/consensus time attestation.
pub const HARD_MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES: usize = 64 * 1024;
pub(crate) const REDEMPTION_CRYPTO_WORK_PER_NOTE: usize = 4;
pub(crate) const REDEMPTION_BASE_CRYPTO_WORK_UNITS: usize = 8;
pub(crate) const MAX_COMPONENT_LENGTH: usize = 128;
pub(crate) const MAX_DESTINATION_LENGTH: usize = 512;

macro_rules! fixed_id {
    ($name:ident) => {
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(pub [u8; 32]);

        impl $name {
            pub const ZERO: Self = Self([0; 32]);

            pub const fn new(bytes: [u8; 32]) -> Self {
                Self(bytes)
            }

            pub const fn as_bytes(&self) -> &[u8; 32] {
                &self.0
            }
        }

        impl From<[u8; 32]> for $name {
            fn from(value: [u8; 32]) -> Self {
                Self(value)
            }
        }

        impl Serialize for $name {
            fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
            where
                S: serde::Serializer,
            {
                serializer.serialize_str(&hex::encode(self.0))
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
            where
                D: serde::Deserializer<'de>,
            {
                let encoded = String::deserialize(deserializer)?;
                if encoded.len() != 64 {
                    return Err(serde::de::Error::custom(
                        "32-byte identifier must have 64 hex characters",
                    ));
                }
                let mut bytes = [0u8; 32];
                hex::decode_to_slice(&encoded, &mut bytes).map_err(serde::de::Error::custom)?;
                Ok(Self(bytes))
            }
        }

        impl CanonicalEncode for $name {
            fn encode(&self, encoder: &mut Encoder) {
                encoder.fixed(&self.0);
            }
        }
    };
}

fixed_id!(Digest);
fixed_id!(FederationId);
fixed_id!(MintKeyId);
fixed_id!(TokenNonce);

/// Fresh federation/consensus time for one exact clearing transition.
///
/// The coordinates and opaque evidence are untrusted until the mandatory
/// [`crate::VerificationHooks::verify_authenticated_time`] hook accepts the
/// complete domain-separated redemption transition. There is intentionally no
/// constructor from a bare timestamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthenticatedClearingTime {
    pub unix_seconds: u64,
    pub authority_epoch: u64,
    pub evidence: Vec<u8>,
}

/// Durable component-wise floor for authenticated clearing time.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AuthenticatedTimeWatermark {
    pub unix_seconds: u64,
    pub authority_epoch: u64,
}
fixed_id!(Nullifier);
fixed_id!(RequestId);
fixed_id!(AuthorizationId);
fixed_id!(AnchorId);

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ResourceClass {
    Store { quality: String },
    Bandwidth { lane: String, slo: String },
    Cpu { compatibility: String },
    Gpu { compatibility: String },
}

impl ResourceClass {
    pub(crate) fn validate(&self) -> bool {
        fn component(value: &str) -> bool {
            !value.is_empty()
                && value.len() <= MAX_COMPONENT_LENGTH
                && value.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-' | b'/' | b':')
                })
        }

        match self {
            Self::Store { quality } => component(quality),
            Self::Bandwidth { lane, slo } => component(lane) && component(slo),
            Self::Cpu { compatibility } | Self::Gpu { compatibility } => component(compatibility),
        }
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BearerNote {
    pub canonical_version: u16,
    pub federation_id: FederationId,
    pub mint_key_id: MintKeyId,
    pub token_epoch: u64,
    pub resource_class: ResourceClass,
    pub denomination: u64,
    pub vintage: u64,
    pub expiry: u64,
    /// Identifies the exact liability-backing policy that authorized issuance.
    pub backing_policy_generation: u64,
    /// Absolute last time allowed by that backing policy.  Descendants use the
    /// nonextending minimum of this value and `expiry`.
    pub backing_horizon: u64,
    /// Cohort-wide context.  It must not be unique per note, or it becomes a
    /// correlation tag that defeats partially blind issuance.
    pub shared_issuance_context: Digest,
    pub token_nonce: TokenNonce,
    pub redemption_public_key_commitment: Digest,
    pub threshold_signature: Vec<u8>,
}

impl BearerNote {
    /// Canonical immutable note message covered by the mint signature and used
    /// to derive its destination-independent nullifier.
    #[must_use]
    pub fn canonical_message(&self) -> Vec<u8> {
        let mut encoder = Encoder::new();
        encoder.string("wobbegong/federation-note/v1");
        encoder.u16(self.canonical_version);
        encoder.item(&self.federation_id);
        encoder.item(&self.mint_key_id);
        encoder.u64(self.token_epoch);
        encoder.item(&self.resource_class);
        encoder.u64(self.denomination);
        encoder.u64(self.vintage);
        encoder.u64(self.expiry);
        encoder.u64(self.backing_policy_generation);
        encoder.u64(self.backing_horizon);
        encoder.item(&self.shared_issuance_context);
        encoder.item(&self.token_nonce);
        encoder.item(&self.redemption_public_key_commitment);
        encoder.finish()
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresentedNote {
    pub note: BearerNote,
    pub redemption_public_key: Vec<u8>,
    pub commitment_opening: Vec<u8>,
    /// Signature by the note's redemption key over [`RedemptionBinding`].
    pub holder_signature: Vec<u8>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Purpose {
    JobBudget,
    ExchangeInput,
    ReservationFunding,
    ReservationBond,
}

impl CanonicalEncode for Purpose {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u8(match self {
            Self::JobBudget => 1,
            Self::ExchangeInput => 2,
            Self::ReservationFunding => 3,
            Self::ReservationBond => 4,
        });
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DestinationId(pub String);

impl DestinationId {
    pub(crate) fn validate(&self) -> bool {
        !self.0.is_empty()
            && self.0.len() <= MAX_DESTINATION_LENGTH
            && self
                .0
                .bytes()
                .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
    }
}

impl CanonicalEncode for DestinationId {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.string(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedemptionRequest {
    pub federation_id: FederationId,
    pub policy_epoch: u64,
    pub notes: Vec<PresentedNote>,
    pub purpose: Purpose,
    /// Commitment to the one purpose-specific object that will be created.
    pub output_commitment: Digest,
    pub destination: DestinationId,
    pub challenge: Vec<u8>,
    pub request_expiry: u64,
    pub response_encryption_key: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RedemptionBinding {
    pub federation_id: FederationId,
    pub policy_epoch: u64,
    pub sorted_token_set_digest: Digest,
    pub purpose: Purpose,
    pub output_commitment: Digest,
    pub destination: DestinationId,
    pub challenge: Vec<u8>,
    pub request_expiry: u64,
    pub response_encryption_key: Vec<u8>,
}

impl CanonicalEncode for RedemptionBinding {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.string("wobbegong/redemption-binding/v1");
        encoder.item(&self.federation_id);
        encoder.u64(self.policy_epoch);
        encoder.item(&self.sorted_token_set_digest);
        encoder.item(&self.purpose);
        encoder.item(&self.output_commitment);
        encoder.item(&self.destination);
        encoder.bytes(&self.challenge);
        encoder.u64(self.request_expiry);
        encoder.bytes(&self.response_encryption_key);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Horizon {
    pub canonical_version: u16,
    pub federation_id: FederationId,
    pub mint_key_id: MintKeyId,
    pub token_epoch: u64,
    pub resource_class: ResourceClass,
    pub vintage: u64,
    pub expiry: u64,
    pub backing_policy_generation: u64,
    pub backing_horizon: u64,
    pub shared_issuance_context: Digest,
}

impl Horizon {
    #[must_use]
    pub fn from_note(note: &BearerNote) -> Self {
        Self {
            canonical_version: note.canonical_version,
            federation_id: note.federation_id,
            mint_key_id: note.mint_key_id,
            token_epoch: note.token_epoch,
            resource_class: note.resource_class.clone(),
            vintage: note.vintage,
            expiry: note.expiry,
            backing_policy_generation: note.backing_policy_generation,
            backing_horizon: note.backing_horizon,
            shared_issuance_context: note.shared_issuance_context,
        }
    }

    /// The source may never outlive either its note expiry or its liability
    /// backing.  Downstream budgets, locks, escrows, and bonds must preserve this
    /// value or shorten it; they must never refresh it.
    #[must_use]
    pub fn terminal_horizon(&self) -> u64 {
        self.expiry.min(self.backing_horizon)
    }
}

impl CanonicalEncode for Horizon {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u16(self.canonical_version);
        encoder.item(&self.federation_id);
        encoder.item(&self.mint_key_id);
        encoder.u64(self.token_epoch);
        encoder.item(&self.resource_class);
        encoder.u64(self.vintage);
        encoder.u64(self.expiry);
        encoder.u64(self.backing_policy_generation);
        encoder.u64(self.backing_horizon);
        encoder.item(&self.shared_issuance_context);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicy {
    pub anchor_epoch: u64,
    pub roster: BTreeSet<AnchorId>,
    pub receipt_threshold: usize,
    pub max_byzantine: usize,
    pub max_unavailable: usize,
}

impl AnchorPolicy {
    /// Validates quorum safety, liveness, and hard roster bounds.
    ///
    /// # Errors
    ///
    /// Returns a description when the roster, threshold, or fault bounds are
    /// empty, oversized, unsafe, or unavailable.
    pub fn validate(&self) -> Result<(), String> {
        let count = self.roster.len();
        if count == 0 {
            return Err("anchor roster must not be empty".into());
        }
        if count > HARD_MAX_ANCHOR_ROSTER_MEMBERS {
            return Err(format!(
                "anchor roster exceeds hard maximum {HARD_MAX_ANCHOR_ROSTER_MEMBERS}"
            ));
        }
        if self.receipt_threshold == 0 || self.receipt_threshold > count {
            return Err("anchor receipt threshold is outside the roster".into());
        }
        let fault_sum = self
            .max_byzantine
            .checked_add(self.max_unavailable)
            .ok_or_else(|| "anchor fault bounds overflow".to_string())?;
        if self.receipt_threshold <= fault_sum {
            return Err("receipt threshold must exceed Byzantine plus unavailable bounds".into());
        }
        let survivors = count
            .checked_sub(fault_sum)
            .ok_or_else(|| "anchor fault bounds exceed roster".to_string())?;
        if self.receipt_threshold > survivors {
            return Err("receipt threshold cannot be met under the declared fault bounds".into());
        }
        Ok(())
    }
}

impl CanonicalEncode for AnchorPolicy {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.u64(self.anchor_epoch);
        encoder.u32(u32::try_from(self.roster.len()).expect("anchor roster exceeds u32"));
        for anchor in &self.roster {
            encoder.item(anchor);
        }
        encoder.u64(u64::try_from(self.receipt_threshold).expect("threshold exceeds u64"));
        encoder.u64(u64::try_from(self.max_byzantine).expect("bound exceeds u64"));
        encoder.u64(u64::try_from(self.max_unavailable).expect("bound exceeds u64"));
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearingConfig {
    pub federation_id: FederationId,
    pub supported_canonical_versions: BTreeSet<u16>,
    pub mint_epoch: u64,
    pub clearing_epoch: u64,
    pub policy_epoch: u64,
    pub max_notes_per_redemption: usize,
    pub max_crypto_blob_length: usize,
    /// Maximum aggregate deterministic processing-byte charge for a redemption.
    pub max_redemption_request_bytes: usize,
    /// Maximum worst-case number of digest/verification hook calls for a redemption.
    pub max_redemption_crypto_work_units: usize,
    pub max_checkpoint_snapshot_bytes: usize,
    pub max_persisted_envelope_bytes: usize,
    pub max_request_lifetime: u64,
    pub anchor_policy: AnchorPolicy,
}

impl ClearingConfig {
    /// Validates all control-plane and resource-limit invariants.
    ///
    /// # Errors
    ///
    /// Returns a description when any local bound is empty, exceeds its hard
    /// ceiling, conflicts with another bound, or has an unsafe anchor policy.
    pub fn validate(&self) -> Result<(), String> {
        if self.supported_canonical_versions.is_empty()
            || self.supported_canonical_versions.len() > HARD_MAX_SUPPORTED_CANONICAL_VERSIONS
        {
            return Err(format!(
                "canonical version set is outside 1..={HARD_MAX_SUPPORTED_CANONICAL_VERSIONS}"
            ));
        }
        if self.max_notes_per_redemption == 0 || self.max_notes_per_redemption > 65_536 {
            return Err("max notes per redemption is outside 1..=65536".into());
        }
        if self.max_crypto_blob_length < 32 || self.max_crypto_blob_length > 1_048_576 {
            return Err("crypto blob bound is outside 32..=1048576".into());
        }
        if self.max_redemption_request_bytes == 0
            || self.max_redemption_request_bytes > HARD_MAX_REDEMPTION_REQUEST_BYTES
        {
            return Err(format!(
                "redemption request byte bound is outside 1..={HARD_MAX_REDEMPTION_REQUEST_BYTES}"
            ));
        }
        if self.max_redemption_crypto_work_units == 0
            || self.max_redemption_crypto_work_units > HARD_MAX_REDEMPTION_CRYPTO_WORK_UNITS
        {
            return Err(format!(
                "redemption crypto-work bound is outside 1..={HARD_MAX_REDEMPTION_CRYPTO_WORK_UNITS}"
            ));
        }
        if self.max_checkpoint_snapshot_bytes == 0
            || self.max_checkpoint_snapshot_bytes > HARD_MAX_CHECKPOINT_SNAPSHOT_BYTES
        {
            return Err(format!(
                "checkpoint snapshot bound is outside 1..={HARD_MAX_CHECKPOINT_SNAPSHOT_BYTES}"
            ));
        }
        if self.max_persisted_envelope_bytes < self.max_checkpoint_snapshot_bytes
            || self.max_persisted_envelope_bytes > HARD_MAX_PERSISTED_ENVELOPE_BYTES
        {
            return Err(format!(
                "persisted envelope bound is outside the checkpoint bound..={HARD_MAX_PERSISTED_ENVELOPE_BYTES}"
            ));
        }
        if self.max_request_lifetime == 0 {
            return Err("request lifetime must be nonzero".into());
        }
        self.anchor_policy.validate()
    }
}

impl CanonicalEncode for ClearingConfig {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.string("wobbegong/clearing-config/v2");
        encoder.item(&self.federation_id);
        encoder.u32(
            u32::try_from(self.supported_canonical_versions.len())
                .expect("version set exceeds u32"),
        );
        for version in &self.supported_canonical_versions {
            encoder.u16(*version);
        }
        encoder.u64(self.mint_epoch);
        encoder.u64(self.clearing_epoch);
        encoder.u64(self.policy_epoch);
        encoder.u64(u64::try_from(self.max_notes_per_redemption).expect("note bound exceeds u64"));
        encoder.u64(u64::try_from(self.max_crypto_blob_length).expect("blob bound exceeds u64"));
        encoder.u64(
            u64::try_from(self.max_redemption_request_bytes)
                .expect("redemption request byte bound exceeds u64"),
        );
        encoder.u64(
            u64::try_from(self.max_redemption_crypto_work_units)
                .expect("redemption crypto-work bound exceeds u64"),
        );
        encoder.u64(
            u64::try_from(self.max_checkpoint_snapshot_bytes).expect("snapshot bound exceeds u64"),
        );
        encoder.u64(
            u64::try_from(self.max_persisted_envelope_bytes).expect("envelope bound exceeds u64"),
        );
        encoder.u64(self.max_request_lifetime);
        encoder.item(&self.anchor_policy);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NullifierRecord {
    pub request_id: RequestId,
    pub authorization_id: AuthorizationId,
    pub transition_sequence: u64,
}

impl CanonicalEncode for NullifierRecord {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.item(&self.request_id);
        encoder.item(&self.authorization_id);
        encoder.u64(self.transition_sequence);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationRecord {
    pub authorization_id: AuthorizationId,
    pub request_id: RequestId,
    pub nullifiers: Vec<Nullifier>,
    pub amount: u64,
    /// Authenticated federation/consensus time at which clearing durably
    /// accepted this authorization. This is clearing-selected provenance, not
    /// a holder-supplied purpose timestamp.
    pub accepted_at: u64,
    /// Authenticated authority epoch paired with `accepted_at`.
    ///
    /// The default exists only so legacy snapshots can be decoded and rejected
    /// by loaded-state validation instead of failing ambiguously during JSON
    /// parsing. A retained non-genesis record with zero here is always corrupt.
    #[serde(default)]
    pub accepted_authority_epoch: u64,
    /// Reviewed suite's commitment to the exact accepted time proof and
    /// semantic redemption transition. Legacy zero values fail closed.
    #[serde(default)]
    pub accepted_time_evidence_commitment: Digest,
    pub horizon: Horizon,
    pub purpose: Purpose,
    pub output_commitment: Digest,
    pub destination: DestinationId,
    /// Digest only; the response key is not retained in clearing metadata.
    pub response_key_commitment: Digest,
    pub transition_sequence: u64,
}

impl CanonicalEncode for AuthorizationRecord {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.item(&self.authorization_id);
        encoder.item(&self.request_id);
        encoder.sequence(&self.nullifiers);
        encoder.u64(self.amount);
        encoder.u64(self.accepted_at);
        encoder.u64(self.accepted_authority_epoch);
        encoder.item(&self.accepted_time_evidence_commitment);
        encoder.item(&self.horizon);
        encoder.item(&self.purpose);
        encoder.item(&self.output_commitment);
        encoder.item(&self.destination);
        encoder.item(&self.response_key_commitment);
        encoder.u64(self.transition_sequence);
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Finality {
    Provisional,
    AnchorFinal,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizationView {
    pub record: AuthorizationRecord,
    pub finality: Finality,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClearingState {
    pub config: ClearingConfig,
    pub transition_sequence: u64,
    pub transition_chain_hash: Digest,
    /// Highest authenticated command time durably accepted for a fresh
    /// transition. Exact replays do not advance this watermark.
    pub time_watermark: u64,
    /// Highest authenticated authority epoch accepted for a fresh transition.
    /// This advances component-wise with `time_watermark`; neither coordinate
    /// may move backward. A missing legacy value decodes as zero and is accepted
    /// only for an empty genesis state.
    #[serde(default)]
    pub time_authority_epoch_watermark: u64,
    pub nullifiers: BTreeMap<Nullifier, NullifierRecord>,
    /// Digest-to-request index enforcing one challenge per semantic request.
    pub used_challenges: BTreeMap<Digest, RequestId>,
    pub replays: BTreeMap<RequestId, AuthorizationId>,
    pub authorizations: BTreeMap<AuthorizationId, AuthorizationRecord>,
}

impl CanonicalEncode for ClearingState {
    fn encode(&self, encoder: &mut Encoder) {
        encoder.string("wobbegong/clearing-state/v2");
        encoder.item(&self.config);
        encoder.u64(self.transition_sequence);
        encoder.item(&self.transition_chain_hash);
        encoder.u64(self.time_watermark);
        encoder.u64(self.time_authority_epoch_watermark);

        encoder.u32(u32::try_from(self.nullifiers.len()).expect("nullifier map exceeds u32"));
        for (nullifier, record) in &self.nullifiers {
            encoder.item(nullifier);
            encoder.item(record);
        }

        encoder.u32(u32::try_from(self.used_challenges.len()).expect("challenge map exceeds u32"));
        for (challenge, request) in &self.used_challenges {
            encoder.item(challenge);
            encoder.item(request);
        }

        encoder.u32(u32::try_from(self.replays.len()).expect("replay map exceeds u32"));
        for (request, authorization) in &self.replays {
            encoder.item(request);
            encoder.item(authorization);
        }

        encoder
            .u32(u32::try_from(self.authorizations.len()).expect("authorization map exceeds u32"));
        for (authorization, record) in &self.authorizations {
            encoder.item(authorization);
            encoder.item(record);
        }
    }
}
