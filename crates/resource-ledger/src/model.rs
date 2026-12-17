use std::collections::BTreeMap;

use crate::quantity::{ResourceKind, ResourceVector};

/// Hard upper bound on durable reservation and replay records retained by one
/// installation ledger. Terminal records count toward the limit because
/// silently evicting their idempotency keys would make old work replayable.
pub const MAX_RETAINED_RESERVATIONS: usize = 4_096;

/// Hard upper bound on observations accepted by one atomic restart
/// reconciliation. The bound is checked before cloning the ledger.
pub const MAX_RECONCILIATION_BATCH: usize = 4_096;

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct ReservationId(pub u64);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimeWindow {
    /// Start in an installation-defined rollback-resistant monotonic clock domain.
    pub start: u64,
    /// Exclusive end in the same clock domain as `start`.
    pub end: u64,
}

impl TimeWindow {
    #[must_use]
    pub fn new(start: u64, end: u64) -> Option<Self> {
        (start < end).then_some(Self { start, end })
    }

    #[must_use]
    pub const fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    #[must_use]
    pub const fn contains(self, tick: u64) -> bool {
        self.start <= tick && tick < self.end
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReservationClass {
    Storage,
    Bandwidth,
    RepairAudit,
    Media,
    CpuCompute,
    GpuCompute,
    Verification,
    StagingCheckpoint,
    HardCapacity,
    Recovered,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReservationStatus {
    Active,
    /// Capacity is durably leased to one exact downstream projection and still
    /// counts as reserved until its root-clock window expires.
    Delegated,
    Released,
}

/// Policy-derived, domain-separated, collision-resistant cryptographic
/// commitment to one complete canonical downstream projection. It is not an
/// arbitrary or random identity: exact replay safety relies on every target
/// field changing this value.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct DelegationId([u8; 32]);

impl DelegationId {
    /// Wraps a nonzero reviewed projection commitment.
    #[must_use]
    pub fn new(bytes: [u8; 32]) -> Option<Self> {
        if bytes == [0; 32] {
            None
        } else {
            Some(Self(bytes))
        }
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Reservation {
    pub id: ReservationId,
    pub idempotency_key: String,
    pub owner: String,
    pub class: ReservationClass,
    pub window: TimeWindow,
    pub resources: ResourceVector,
    pub status: ReservationStatus,
    /// Retained after terminal expiry for idempotent handback/audit.
    pub delegation_id: Option<DelegationId>,
    /// Snapshot generation authenticated by the delegated projection. Retained
    /// so a fresh snapshot can reproduce the exact canonical retry.
    pub delegation_claim_generation: Option<u64>,
    pub created_generation: u64,
    pub terminal_generation: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReservationRequest {
    pub expected_generation: u64,
    pub idempotency_key: String,
    pub owner: String,
    pub class: ReservationClass,
    pub window: TimeWindow,
    pub resources: ResourceVector,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ObservedAllocation {
    pub recovery_key: String,
    pub owner: String,
    pub class: ReservationClass,
    pub window: TimeWindow,
    pub resources: ResourceVector,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InstallationLimits {
    pub capacity: ResourceVector,
    pub protected_headroom: ResourceVector,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapacityViolation {
    pub resource: ResourceKind,
    pub tick: u64,
    pub capacity: u64,
    pub protected_headroom: u64,
    pub already_reserved: u64,
    pub requested: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerSnapshot {
    pub generation: u64,
    pub limits: InstallationLimits,
    pub reconciliation_required: bool,
    pub reservations: BTreeMap<ReservationId, Reservation>,
}

impl LedgerSnapshot {
    pub fn active_reservations(&self) -> impl Iterator<Item = &Reservation> {
        self.reservations
            .values()
            .filter(|reservation| reservation.status != ReservationStatus::Released)
    }
}
