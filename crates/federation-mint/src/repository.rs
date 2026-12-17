use std::error::Error;

use crate::model::{MintShareRecord, ShareRecordKey};

/// Durable member-share retention policy pinned by [`crate::MintConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareRetentionLimits {
    pub max_records: u64,
    pub max_variable_bytes: u64,
}

/// Observable logical usage of the durable member-share store.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ShareRetentionUsage {
    pub records: u64,
    pub variable_bytes: u64,
}

/// One consistent repository view of its pinned limits and current usage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareRetentionStatus {
    pub limits: ShareRetentionLimits,
    pub usage: ShareRetentionUsage,
}

/// Logical state requested by one fresh member-share insert.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ShareRetentionFootprint {
    pub records: u64,
    pub variable_bytes: u64,
}

/// Advisory result of a read-only retained-capacity preflight.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CapacityPreflightOutcome {
    /// The requested footprint fit the returned consistent snapshot. This does
    /// not reserve capacity; a concurrent writer can still win before insert.
    Available(ShareRetentionStatus),
    /// The requested footprint did not fit the returned consistent snapshot.
    Full(ShareRetentionStatus),
    /// No trustworthy capacity snapshot could be established. No write was
    /// attempted, so retry is safe.
    Indeterminate,
}

/// Durable component-wise floor for authenticated mint time and its signing
/// authority generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MintTimeFence {
    pub unix_seconds: u64,
    pub authority_epoch: u64,
}

/// Outcome of atomically raising the durable authenticated-time watermark.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeFenceOutcome {
    /// Durable state now covers both supplied coordinates. This also represents
    /// an equal-to-current retry; neither coordinate ever moves backward.
    Advanced,
    /// At least one supplied coordinate is below the durable component-wise
    /// floor.
    Rollback { current: MintTimeFence },
    /// The caller cannot determine whether the watermark update committed.
    Ambiguous,
}

/// Outcome of an atomic insert-if-absent operation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InsertOutcome {
    /// The exact record is durably committed and the returned status is the
    /// consistent post-insert retained-capacity state.
    Inserted(ShareRetentionStatus),
    /// Another record already occupies the globally non-equivocating key.
    Existing(Box<MintShareRecord>),
    /// The key was empty, but the exact record did not fit the atomically
    /// enforced retained-state limits. No write occurred.
    Full(ShareRetentionStatus),
    /// The repository's durable policy differed from the expected pinned
    /// limits. No write occurred.
    PolicyMismatch { current: ShareRetentionLimits },
    /// The repository could not establish capacity before starting any write.
    /// No write occurred and retry is safe.
    Indeterminate,
    /// The caller cannot determine whether the supplied record committed.
    /// Implementations must use this for timeouts or I/O errors after a commit
    /// may have occurred; reporting a definitely-not-committed error is unsafe.
    Ambiguous,
}

/// Crash-safe persistence boundary for member mint shares.
///
/// Production implementations must atomically serialize
/// `insert_if_absent_capped` and `advance_time_fence` across every process using
/// this configured member repository. Limits, usage, records, and the time
/// watermark must survive acknowledged restart. `Err` is reserved for failures
/// known to occur before any write could commit; every uncertain post-write
/// outcome uses [`InsertOutcome::Ambiguous`] or
/// [`TimeFenceOutcome::Ambiguous`].
///
/// There is deliberately no eviction or deletion API. Reusing a permit/member
/// key after local pruning would violate mint non-equivocation.
pub trait ShareRepository {
    type Error: Error + Send + Sync + 'static;

    /// Reads the durable record occupying `key`, if any.
    ///
    /// # Errors
    ///
    /// Returns the repository implementation's error only when the read could
    /// not establish a result.
    fn get(&mut self, key: ShareRecordKey) -> Result<Option<MintShareRecord>, Self::Error>;

    /// Returns an observable read-only capacity snapshot for a fresh insert.
    ///
    /// This is an advisory denial-of-service guard, not a reservation. The
    /// authoritative cap is enforced again by [`Self::insert_if_absent_capped`]
    /// because another process may consume capacity after this method returns.
    /// Implementations must calculate logical variable bytes from retained
    /// `MintShareRecord::share` lengths, not allocation capacities.
    ///
    /// # Errors
    ///
    /// Returns the implementation error when the read-only query fails.
    fn preflight_insert(
        &mut self,
        footprint: ShareRetentionFootprint,
    ) -> Result<CapacityPreflightOutcome, Self::Error>;

    /// Atomically checks the key, pinned policy, and exact retained cap before
    /// writing `record`.
    ///
    /// The key lookup must occur first: an existing exact retry or conflict is
    /// reported even when the store is full. For an empty key, implementations
    /// must compare their durable policy to `expected_limits`, charge one record
    /// and exactly `record.share.len()` logical variable bytes, then either
    /// return `Full` without writing or commit the record and updated usage as
    /// one transaction. The policy must not be silently raised, lowered, or
    /// replaced between preflight and insert.
    ///
    /// # Errors
    ///
    /// Returns the implementation error only for a failure known to precede
    /// any possible commit. Uncertain post-write failures must return
    /// [`InsertOutcome::Ambiguous`].
    fn insert_if_absent_capped(
        &mut self,
        record: &MintShareRecord,
        expected_limits: ShareRetentionLimits,
    ) -> Result<InsertOutcome, Self::Error>;

    /// Atomically advances both coordinates and rejects rollback of either.
    ///
    /// The repository must return [`TimeFenceOutcome::Advanced`] only after a
    /// watermark with `unix_seconds >= supplied.unix_seconds` and
    /// `authority_epoch >= supplied.authority_epoch` is durable. It must reject
    /// when either supplied coordinate is below the durable floor; comparing
    /// the pair lexicographically is unsafe. Equal pairs are accepted so a
    /// failed fresh operation can safely retry. A repository instance must not
    /// be reset or replaced while retaining the same mint member key material.
    ///
    /// # Errors
    ///
    /// Returns the implementation error only for a failure known to precede
    /// any possible commit. Uncertain post-write failures must return
    /// [`TimeFenceOutcome::Ambiguous`].
    fn advance_time_fence(
        &mut self,
        supplied: MintTimeFence,
    ) -> Result<TimeFenceOutcome, Self::Error>;
}
