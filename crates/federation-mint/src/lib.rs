//! Legacy, valueless M0 orchestration for Wobbegong's threshold partially blind
//! federation-mint fixture.
//!
//! ADR 0003 supersedes this mint path as the production-market design with one
//! mandatory-shielded fixed-supply token. The crypto-economic moratorium
//! forbids live issuance.
//!
//! This crate deliberately supplies no cryptographic implementation. A caller
//! must inject a reviewed suite through [`ReviewedMintCryptography`]. The suite
//! must bind every hidden request to the exact public metadata and implement
//! the federation policy's threshold scheme. Likewise, production callers must
//! inject a crash-safe [`ShareRepository`]; a member share is never returned
//! before that repository reports it durable or read-back resolves an
//! ambiguous write to the exact same record.
//!
//! Fresh issuance and combination require bounded [`AuthenticatedTime`]
//! authority/consensus evidence verified by the reviewed suite. The repository
//! durably fences both authenticated Unix time and authority epoch against
//! component-wise rollback across processes and restart. Exact retrieval of an
//! already-persisted share remains idempotent after a minting horizon because
//! it creates no fresh signature.
//!
//! Member-share retention is bounded by config-pinned record and logical-byte
//! ceilings below compiled hard caps. Fresh issuance performs an advisory
//! repository preflight before cryptography or time-fence advancement, while
//! the final insert atomically rechecks the key, pinned policy, and exact share
//! footprint. A concurrent writer can still win between those two calls; the
//! authoritative insert reports that race as full without returning a share.
//!
//! Output-permit finality and the corresponding `bearer_or_mint_pending`
//! liability transition happen upstream. This crate never cancels, refunds, or
//! releases that liability, including after ambiguous or missing delivery.

#![forbid(unsafe_code)]

mod canonical;
mod engine;
mod hooks;
mod model;
mod repository;

pub use canonical::{CanonicalEncode, Encoder};
pub use engine::{
    DEFAULT_MAX_RETAINED_MINT_SHARE_RECORDS, DEFAULT_MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES,
    MAX_ACCEPTED_CANONICAL_VERSIONS, MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES,
    MAX_MINT_BATCH_TOTAL_BYTES, MAX_MINT_CRYPTO_WORK_UNITS, MAX_MINT_ROSTER_MEMBERS,
    MAX_RETAINED_MINT_SHARE_RECORDS, MAX_RETAINED_MINT_SHARE_VARIABLE_BYTES,
    MAX_SHARED_COHORT_CONTEXTS, MintError, MintMember,
};
pub use hooks::ReviewedMintCryptography;
pub use model::{
    AuthenticatedTime, BeneficiaryAuthorization, BeneficiaryBinding, BlindedBatch,
    BlindedNoteRequest, CombinedBatch, Digest, FederationId, LiabilityCommitment,
    LiabilityPartition, MemberId, MemberShare, MintConfig, MintEpoch, MintKeyId, MintShareRecord,
    OutputPermit, OutputReason, PermitId, PublicMetadata, QuorumPolicy, ResourceClass, RosterEpoch,
    ShareRecordKey,
};
pub use repository::{
    CapacityPreflightOutcome, InsertOutcome, MintTimeFence, ShareRepository,
    ShareRetentionFootprint, ShareRetentionLimits, ShareRetentionStatus, ShareRetentionUsage,
    TimeFenceOutcome,
};
