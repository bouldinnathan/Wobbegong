//! Crash-safe coordination journal for deterministic federation transitions.
//!
//! This crate stores bounded, opaque canonical command bytes. It deliberately
//! knows nothing about clearing, economics, minting, signatures, or secrets.
//! [`FederationStateStore::apply_checked`] purely validates attacker-controlled
//! commands before consuming journal quota, then syncs an intent before its
//! infallible staged transition. The lower-level [`FederationStateStore::apply`]
//! durably tombstones definite rejection; crashes and ambiguous application
//! remain pending for replay.
//! Restart replay retains only fixed-width command ordering metadata and clones
//! at most one canonical payload at a time. The optional diagnostic
//! [`FederationStateStore::snapshot`] instead returns an owned copy of every
//! retained payload and must not be called on an attacker-controlled schedule.
//! Genesis creation is an explicit [`FederationStateStore::create`] operation;
//! [`FederationStateStore::open_existing`] never creates or resets a missing,
//! empty, or incompletely initialized journal. Frame lengths carry an
//! independent bitwise complement so length corruption cannot erase a final
//! durable Intent by masquerading as an ordinary torn tail.
//! [`FederationStateStore::apply_classified`] and
//! [`FederationStateStore::replay_all_classified`] preserve an explicitly
//! indeterminate transition as a pending durable Intent; definite rejection is
//! the only callback outcome that receives a rejection tombstone.
//! [`FederationStateStore::preflight_command`] lets composed adapters reject
//! replay, conflicts, and quota exhaustion before invoking expensive policy;
//! the subsequent apply still rechecks every condition.
//!
//! A locally-applied marker is **not external finality**. In particular, no
//! value-bearing output, mint share, settlement, refund, authorization, or
//! response may be released merely because [`FederationStateStore::apply`]
//! succeeds. The integrating federation must still obtain its required
//! full-state quorum checkpoint and independent anchor finality.
//!
//! Commands must contain canonical public transition material or opaque
//! commitments only. Do not place wallet secrets, mint shares, plaintext task
//! data, content keys, or other secret material in this journal.

mod codec;
mod model;
mod store;

pub use model::{
    ApplyOutcome, CommandKey, CommandStatus, ExternalFinality, LocalApplyReceipt, ReplayReport,
    StoreLimits, StoreSnapshot, StoredCommand, TransitionDisposition,
};
pub use store::{ApplyError, FederationStateStore, StoreError};
