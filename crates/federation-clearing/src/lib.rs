//! Legacy, valueless M0 federation bearer-note clearing primitives.
//!
//! ADR 0003 supersedes this bearer-note path as the production-market design
//! with one mandatory-shielded fixed-supply token. The crypto-economic
//! moratorium forbids live value use.
//!
//! This crate intentionally contains no cryptographic implementation.  A caller
//! must provide [`VerificationHooks`] backed by the federation's audited digest,
//! threshold-signature, holder-signature, challenge, quorum-certificate, and
//! anchor-receipt implementations.  This prevents a placeholder verifier from
//! accidentally becoming a production trust boundary.

mod canonical;
mod checkpoint;
mod engine;
mod model;
mod persistence;
mod verification;

pub use canonical::{CanonicalEncode, Encoder};
pub use checkpoint::{
    AnchorObservation, AnchorReceipt, AnchorReport, Checkpoint, CheckpointPackage,
    FinalizedCheckpoint, select_latest_anchor_final, validate_finalized_checkpoint,
};
pub use engine::{ClearingEngine, ClearingError};
pub use model::{
    AnchorId, AnchorPolicy, AuthenticatedClearingTime, AuthenticatedTimeWatermark, AuthorizationId,
    AuthorizationRecord, AuthorizationView, BearerNote, CANONICAL_NOTE_VERSION, ClearingConfig,
    ClearingState, DestinationId, Digest, FederationId, Finality, HARD_MAX_ANCHOR_ROSTER_MEMBERS,
    HARD_MAX_AUTHENTICATED_TIME_EVIDENCE_BYTES, HARD_MAX_CHECKPOINT_SNAPSHOT_BYTES,
    HARD_MAX_PERSISTED_ENVELOPE_BYTES, HARD_MAX_REDEMPTION_CRYPTO_WORK_UNITS,
    HARD_MAX_REDEMPTION_REQUEST_BYTES, HARD_MAX_SUPPORTED_CANONICAL_VERSIONS, Horizon, MintKeyId,
    Nullifier, NullifierRecord, PresentedNote, Purpose, RedemptionBinding, RedemptionRequest,
    RequestId, ResourceClass, TokenNonce,
};
pub use persistence::{MemoryStateRepository, StateRepository, StoreError, StoredSnapshot};
pub use verification::VerificationHooks;
