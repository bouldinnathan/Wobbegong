//! Installation-wide resource accounting for contributor roles.
//!
//! This crate deliberately owns one local root ledger. Storage, relay, media,
//! repair, compute, verification, staging, and hard-capacity reservations all
//! consume the same typed physical dimensions. Specialized provider ledgers
//! should be projections of this ledger rather than independent allocators.
//!
//! New installations and every later process session start admission-closed.
//! The integrating host observer must explicitly and durably reconcile all live
//! consumers before fresh reservations or delegations are admitted; an empty
//! observation is valid only when it is the result of that authoritative scan.
//!
//! Durable records, restart observations, labels, frames, and total journal
//! bytes are hard-bounded. Terminal replay records are never silently evicted:
//! exact retries remain valid at the retained-record limit while fresh
//! reservations fail closed. Reaching the append-only journal quota freezes
//! mutations before disk exhaustion. A production deployment must implement an
//! offline, externally anchored epoch rollover that commits retained replay
//! tombstones before replacing this journal; ordinary deletion or truncation is
//! not a safe compaction mechanism.
//!
//! [`LedgerStore::create`] is the sole genesis path and
//! [`LedgerStore::open_existing`] never recreates missing, empty, or incomplete
//! state. Local recovery is not rollback-resistant. A deployment crossing a
//! one-use or value-bearing boundary must use [`LedgerStore::open_verified`]
//! against an independently retained exact [`LedgerRecoveryTip`].

mod codec;
mod ledger;
mod model;
mod quantity;
mod store;

pub use ledger::InstallationResourceLedger;
pub use model::{
    CapacityViolation, DelegationId, InstallationLimits, LedgerSnapshot, MAX_RECONCILIATION_BATCH,
    MAX_RETAINED_RESERVATIONS, ObservedAllocation, Reservation, ReservationClass, ReservationId,
    ReservationRequest, ReservationStatus, TimeWindow,
};
pub use quantity::{
    BandwidthBps, ConcurrencySlots, Connections, CpuMillicores, GpuMilliDevices, Iops, MilliWatts,
    PacketsPerSecond, Processes, RamBytes, ResourceKind, ResourceVector, StorageBytes, VramBytes,
};
pub use store::{
    LedgerError, LedgerRecoveryMode, LedgerRecoveryTip, LedgerRecoveryTipVerifier, LedgerStore,
    MAX_JOURNAL_BYTES, MAX_LEDGER_RECOVERY_TIP_EVIDENCE_BYTES,
    MAX_LEDGER_RECOVERY_TIP_SNAPSHOT_BYTES,
};
