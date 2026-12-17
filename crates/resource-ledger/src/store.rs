use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::codec;
use crate::ledger::InstallationResourceLedger;
use crate::model::{
    CapacityViolation, DelegationId, InstallationLimits, LedgerSnapshot, ObservedAllocation,
    Reservation, ReservationId, ReservationRequest, TimeWindow,
};
use crate::quantity::{ResourceKind, ResourceVector};

use platform_lock::RootLock;

const LOCK_FILE: &str = "installation-resource-ledger.lock";
const JOURNAL_FILE: &str = "installation-resource-ledger.journal";
const LEGACY_FRAME_MAGIC: &[u8; 8] = b"WOBRES01";
const FRAME_MAGIC: &[u8; 8] = b"WOBRES02";
const MAGIC_BYTES: u64 = 8;
const LENGTH_BYTES: u64 = 8;
const HEADER_BYTES: u64 = MAGIC_BYTES + LENGTH_BYTES + LENGTH_BYTES;
const TRAILER_BYTES: u64 = 8;
const MAX_FRAME_BYTES: u64 = 64 * 1024 * 1024;
const RECOVERY_TIP_DOMAIN: &[u8] = b"wobbegong/resource-ledger/recovery-tip/v1";
const RECOVERY_TIP_FIXED_BYTES: usize = RECOVERY_TIP_DOMAIN.len() + 16;
/// Hard total quota for the append-only installation journal. Admission stops
/// before this threshold can be crossed; recovery requires an explicitly
/// authenticated offline compaction/epoch rollover rather than silent record
/// eviction.
pub const MAX_JOURNAL_BYTES: u64 = 256 * 1024 * 1024;
/// Hard bound on authentication evidence for one exact recovered ledger tip.
pub const MAX_LEDGER_RECOVERY_TIP_EVIDENCE_BYTES: usize = 1_048_576;
/// Hard bound on the canonical snapshot retained in one recovery tip.
pub const MAX_LEDGER_RECOVERY_TIP_SNAPSHOT_BYTES: u64 = MAX_FRAME_BYTES;

/// Recovery assurance attached to the current store handle.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LedgerRecoveryMode {
    /// Local frames were validated, but an older internally valid journal could
    /// still have replaced the latest state.
    LocalUnanchored,
    /// The exact recovered generation and snapshot were authenticated against
    /// an independently retained expectation before the new session began.
    ExternallyVerifiedTip,
}

/// Exact bounded material retained by an external checkpoint authority.
///
/// The snapshot bytes are canonical ledger state, not the journal's
/// non-cryptographic FNV corruption checksum.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerRecoveryTip {
    generation: u64,
    canonical_snapshot: Vec<u8>,
}

impl LedgerRecoveryTip {
    /// Returns the exact durable generation represented by this tip.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the exact bounded canonical ledger snapshot.
    #[must_use]
    pub fn canonical_snapshot(&self) -> &[u8] {
        &self.canonical_snapshot
    }

    /// Returns domain-separated material suitable for an external signature,
    /// quorum certificate, transparency log, or other reviewed authenticator.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut bytes =
            Vec::with_capacity(RECOVERY_TIP_FIXED_BYTES + self.canonical_snapshot.len());
        bytes.extend_from_slice(RECOVERY_TIP_DOMAIN);
        bytes.extend_from_slice(&self.generation.to_be_bytes());
        let snapshot_length = u64::try_from(self.canonical_snapshot.len()).unwrap_or(u64::MAX);
        bytes.extend_from_slice(&snapshot_length.to_be_bytes());
        bytes.extend_from_slice(&self.canonical_snapshot);
        bytes
    }

    /// Parses externally retained canonical tip material and validates the
    /// embedded snapshot before it can be used as a recovery expectation.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, oversized, non-canonical, or internally
    /// inconsistent material.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, LedgerError> {
        if bytes.len() < RECOVERY_TIP_FIXED_BYTES || !bytes.starts_with(RECOVERY_TIP_DOMAIN) {
            return Err(LedgerError::InvalidRecoveryTip(
                "tip domain or fixed fields are missing".into(),
            ));
        }
        let mut position = RECOVERY_TIP_DOMAIN.len();
        let generation =
            u64::from_be_bytes(bytes[position..position + 8].try_into().map_err(|_| {
                LedgerError::InvalidRecoveryTip("tip generation is missing".into())
            })?);
        position += 8;
        let snapshot_length = u64::from_be_bytes(
            bytes[position..position + 8]
                .try_into()
                .map_err(|_| LedgerError::InvalidRecoveryTip("tip length is missing".into()))?,
        );
        position += 8;
        if snapshot_length > MAX_LEDGER_RECOVERY_TIP_SNAPSHOT_BYTES {
            return Err(LedgerError::InvalidRecoveryTip(
                "tip snapshot exceeds the hard bound".into(),
            ));
        }
        let snapshot_length: usize = snapshot_length
            .try_into()
            .map_err(|_| LedgerError::InvalidRecoveryTip("tip length does not fit".into()))?;
        if bytes.len().checked_sub(position) != Some(snapshot_length) {
            return Err(LedgerError::InvalidRecoveryTip(
                "tip snapshot length is inconsistent".into(),
            ));
        }
        let canonical_snapshot = bytes[position..].to_vec();
        let decoded = codec::decode(&canonical_snapshot)?;
        if decoded.generation != generation {
            return Err(LedgerError::InvalidRecoveryTip(
                "tip generation differs from its canonical snapshot".into(),
            ));
        }
        if codec::encode(&decoded)? != canonical_snapshot {
            return Err(LedgerError::InvalidRecoveryTip(
                "tip snapshot is not canonically encoded".into(),
            ));
        }
        Ok(Self {
            generation,
            canonical_snapshot,
        })
    }
}

/// Mandatory external authentication boundary for rollback-resistant open.
///
/// Implementations must authenticate `canonical_tip`, which binds the
/// generation and exact snapshot. The FNV journal checksum is not an acceptable
/// authenticator.
pub trait LedgerRecoveryTipVerifier {
    fn verify_recovery_tip(
        &self,
        generation: u64,
        canonical_snapshot: &[u8],
        canonical_tip: &[u8],
        evidence: &[u8],
    ) -> bool;
}

#[derive(Debug)]
pub enum LedgerError {
    Io(io::Error),
    IndeterminatePersistence {
        write_error: io::Error,
        rollback_error: io::Error,
    },
    StorePoisoned,
    MissingJournal(PathBuf),
    AlreadyInitialized(PathBuf),
    AlreadyOpen(PathBuf),
    InvalidWindow(TimeWindow),
    InvalidLabel {
        label: &'static str,
    },
    EmptyReservation,
    HeadroomExceedsCapacity(ResourceKind),
    CapacityExceeded(CapacityViolation),
    ArithmeticOverflow(ResourceKind),
    StaleGeneration {
        expected: u64,
        actual: u64,
    },
    IdempotencyConflict(String),
    ReservationNotFound(ReservationId),
    ReservationNotActive(ReservationId),
    ReservationDelegated(ReservationId),
    DelegationConflict(ReservationId),
    ReconciliationRequired,
    ReservationRecordLimitReached {
        maximum: usize,
    },
    ReconciliationBatchTooLarge {
        actual: usize,
        maximum: usize,
    },
    JournalQuotaExceeded {
        current_bytes: u64,
        required_bytes: u64,
        maximum_bytes: u64,
    },
    GenerationExhausted,
    ReservationIdExhausted,
    SnapshotTooLarge,
    UnsupportedJournalVersion(u16),
    UnsupportedSnapshotVersion(u16),
    CorruptJournal(String),
    LimitsMismatch,
    InvalidRecoveryTip(String),
    RecoveryTipMismatch {
        expected_generation: u64,
        recovered_generation: u64,
    },
    RecoveryTipEvidenceRequired,
    RecoveryTipEvidenceTooLarge,
    RecoveryTipAuthenticationFailed,
    JournalLengthDrift {
        expected_bytes: u64,
        actual_bytes: u64,
    },
    UnsupportedLockPlatform,
}

impl fmt::Display for LedgerError {
    #[allow(clippy::too_many_lines)]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "resource-ledger I/O failed: {error}"),
            Self::IndeterminatePersistence {
                write_error,
                rollback_error,
            } => write!(
                f,
                "resource-ledger append failed ({write_error}) and rollback was ambiguous ({rollback_error})"
            ),
            Self::StorePoisoned => f.write_str(
                "resource-ledger persistence is indeterminate; reopen and reconcile before use",
            ),
            Self::MissingJournal(path) => write!(
                f,
                "resource-ledger recovery found no journal at {}",
                path.display()
            ),
            Self::AlreadyInitialized(path) => write!(
                f,
                "resource-ledger is already initialized at {}",
                path.display()
            ),
            Self::AlreadyOpen(path) => write!(
                f,
                "another installation resource ledger owns {}",
                path.display()
            ),
            Self::InvalidWindow(window) => write!(
                f,
                "invalid half-open time window [{}, {})",
                window.start, window.end
            ),
            Self::InvalidLabel { label } => write!(f, "invalid {label}"),
            Self::EmptyReservation => f.write_str("a reservation must consume a resource"),
            Self::HeadroomExceedsCapacity(kind) => {
                write!(f, "protected headroom exceeds capacity for {kind}")
            }
            Self::CapacityExceeded(violation) => write!(
                f,
                "{} capacity exceeded at tick {} (capacity {}, headroom {}, reserved {}, requested {})",
                violation.resource,
                violation.tick,
                violation.capacity,
                violation.protected_headroom,
                violation.already_reserved,
                violation.requested
            ),
            Self::ArithmeticOverflow(kind) => {
                write!(f, "resource arithmetic overflow for {kind}")
            }
            Self::StaleGeneration { expected, actual } => write!(
                f,
                "stale ledger generation {expected}; current generation is {actual}"
            ),
            Self::IdempotencyConflict(key) => {
                write!(f, "idempotency key {key:?} names different work")
            }
            Self::ReservationNotFound(id) => {
                write!(f, "reservation {} was not found", id.0)
            }
            Self::ReservationNotActive(id) => {
                write!(f, "reservation {} is no longer active", id.0)
            }
            Self::ReservationDelegated(id) => write!(
                f,
                "reservation {} is delegated and cannot be released directly",
                id.0
            ),
            Self::DelegationConflict(id) => {
                write!(f, "reservation {} has a different delegation", id.0)
            }
            Self::ReconciliationRequired => {
                f.write_str("restart reconciliation is required before admission")
            }
            Self::ReservationRecordLimitReached { maximum } => write!(
                f,
                "resource-ledger retained-record limit of {maximum} was reached"
            ),
            Self::ReconciliationBatchTooLarge { actual, maximum } => write!(
                f,
                "reconciliation batch contains {actual} observations; maximum is {maximum}"
            ),
            Self::JournalQuotaExceeded {
                current_bytes,
                required_bytes,
                maximum_bytes,
            } => write!(
                f,
                "resource-ledger journal quota exceeded (current {current_bytes} bytes, required total {required_bytes} bytes, maximum {maximum_bytes} bytes)"
            ),
            Self::GenerationExhausted => f.write_str("ledger generation exhausted"),
            Self::ReservationIdExhausted => f.write_str("reservation ID space exhausted"),
            Self::SnapshotTooLarge => f.write_str("resource-ledger snapshot is too large"),
            Self::UnsupportedJournalVersion(version) => {
                write!(f, "unsupported resource-ledger journal version {version}")
            }
            Self::UnsupportedSnapshotVersion(version) => {
                write!(f, "unsupported resource-ledger snapshot version {version}")
            }
            Self::CorruptJournal(reason) => {
                write!(f, "resource-ledger journal is corrupt: {reason}")
            }
            Self::LimitsMismatch => {
                f.write_str("persisted resource limits differ from requested limits")
            }
            Self::InvalidRecoveryTip(reason) => {
                write!(f, "resource-ledger recovery tip is invalid: {reason}")
            }
            Self::RecoveryTipMismatch {
                expected_generation,
                recovered_generation,
            } => write!(
                f,
                "resource-ledger recovery tip mismatch (expected generation {expected_generation}, recovered {recovered_generation})"
            ),
            Self::RecoveryTipEvidenceRequired => {
                f.write_str("resource-ledger verified recovery requires authentication evidence")
            }
            Self::RecoveryTipEvidenceTooLarge => {
                f.write_str("resource-ledger recovery-tip evidence exceeds its hard bound")
            }
            Self::RecoveryTipAuthenticationFailed => {
                f.write_str("resource-ledger recovery-tip authentication failed")
            }
            Self::JournalLengthDrift {
                expected_bytes,
                actual_bytes,
            } => write!(
                f,
                "resource-ledger journal length changed during recovery (expected {expected_bytes} bytes, observed {actual_bytes})"
            ),
            Self::UnsupportedLockPlatform => {
                f.write_str("this platform has no supported exclusive ledger lock")
            }
        }
    }
}

impl Error for LedgerError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::IndeterminatePersistence { write_error, .. } => Some(write_error),
            _ => None,
        }
    }
}

impl From<io::Error> for LedgerError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// A lifetime-exclusive, append-and-sync installation resource ledger.
///
/// One process owns the root lock and should expose reservations to specialized
/// contributor processes over its local control API. Every successful mutation
/// appends a checksummed complete successor state and calls `sync_all` before
/// returning. Genesis creation and existing-journal recovery are distinct, so a
/// missing, empty, or incomplete journal can never become replacement genesis.
/// A torn final frame after a complete initialization is discarded on restart.
/// Every prior session, including a clean one, closes admission until
/// [`Self::reconcile_untracked`] confirms current host state. A brand-new journal
/// is also admission-closed until its first explicit reconciliation.
pub struct LedgerStore {
    directory: PathBuf,
    _lock: RootLock,
    journal: File,
    ledger: InstallationResourceLedger,
    tip_snapshot: Vec<u8>,
    recovery_mode: LedgerRecoveryMode,
    poisoned: bool,
}

impl LedgerStore {
    /// Creates and durably initializes a new authoritative ledger.
    ///
    /// This is create-only: an existing journal always fails and is never
    /// opened, truncated, or reset. Genesis starts admission-closed; only an
    /// explicit, durably appended reconciliation opens admission.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, a held lifetime lock, an existing
    /// journal, journal quota exhaustion, or a filesystem/persistence failure.
    pub fn create(
        directory: impl AsRef<Path>,
        limits: InstallationLimits,
    ) -> Result<Self, LedgerError> {
        let ledger = InstallationResourceLedger::new(limits)?;
        let directory = directory.as_ref().to_path_buf();
        fs::create_dir_all(&directory)?;
        let lock_path = directory.join(LOCK_FILE);
        let lock = RootLock::acquire(&lock_path)?;
        let journal_path = directory.join(JOURNAL_FILE);
        let mut journal = match OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&journal_path)
        {
            Ok(journal) => journal,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                return Err(LedgerError::AlreadyInitialized(journal_path));
            }
            Err(error) => return Err(error.into()),
        };
        let tip_snapshot = append_snapshot(&mut journal, &ledger)?;
        sync_directory(&directory)?;

        Ok(Self {
            directory,
            _lock: lock,
            journal,
            ledger,
            tip_snapshot,
            recovery_mode: LedgerRecoveryMode::LocalUnanchored,
            poisoned: false,
        })
    }

    /// Opens an existing ledger using local structural validation only.
    ///
    /// Missing, empty, or incomplete initialization fails and is never replaced.
    /// This mode is explicitly **not rollback-resistant**: deletion of a complete
    /// suffix or replacement with an older internally valid journal is not
    /// detectable from the local checksum chain. Do not rely on this mode across
    /// a value-bearing or one-use authorization boundary.
    ///
    /// A successful recovery durably appends a new session generation and keeps
    /// admission closed until [`Self::reconcile_untracked`] completes.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid/mismatched limits, a missing or corrupt
    /// journal, held lock, quota exhaustion, or filesystem failure.
    pub fn open_existing(
        directory: impl AsRef<Path>,
        limits: InstallationLimits,
    ) -> Result<Self, LedgerError> {
        Self::open_existing_with(directory.as_ref(), limits, |_| {
            Ok(LedgerRecoveryMode::LocalUnanchored)
        })
    }

    /// Opens an existing ledger only when the exact recovered state matches and
    /// authenticates against an independently retained expected tip.
    ///
    /// The injected verifier must authenticate the domain-separated generation
    /// and exact canonical snapshot with nonempty bounded evidence. Successful
    /// recovery then appends a new admission-closed session generation.
    ///
    /// # Errors
    ///
    /// Returns an error for all existing-state recovery failures, an exact-tip
    /// mismatch, missing/oversized evidence, or rejected authentication.
    pub fn open_verified<V: LedgerRecoveryTipVerifier>(
        directory: impl AsRef<Path>,
        limits: InstallationLimits,
        expected_tip: &LedgerRecoveryTip,
        evidence: &[u8],
        verifier: &V,
    ) -> Result<Self, LedgerError> {
        if evidence.is_empty() {
            return Err(LedgerError::RecoveryTipEvidenceRequired);
        }
        if evidence.len() > MAX_LEDGER_RECOVERY_TIP_EVIDENCE_BYTES {
            return Err(LedgerError::RecoveryTipEvidenceTooLarge);
        }
        Self::open_existing_with(directory.as_ref(), limits, |actual_tip| {
            if actual_tip != expected_tip {
                return Err(LedgerError::RecoveryTipMismatch {
                    expected_generation: expected_tip.generation,
                    recovered_generation: actual_tip.generation,
                });
            }
            let canonical_tip = actual_tip.canonical_bytes();
            if !verifier.verify_recovery_tip(
                actual_tip.generation,
                &actual_tip.canonical_snapshot,
                &canonical_tip,
                evidence,
            ) {
                return Err(LedgerError::RecoveryTipAuthenticationFailed);
            }
            Ok(LedgerRecoveryMode::ExternallyVerifiedTip)
        })
    }

    fn open_existing_with(
        directory: &Path,
        limits: InstallationLimits,
        authenticate: impl FnOnce(&LedgerRecoveryTip) -> Result<LedgerRecoveryMode, LedgerError>,
    ) -> Result<Self, LedgerError> {
        // Validate caller limits before acquiring or creating any filesystem
        // artifact. The recovered ledger remains authoritative after equality.
        InstallationResourceLedger::new(limits)?;
        let directory = directory.to_path_buf();
        let journal_path = directory.join(JOURNAL_FILE);
        if !journal_path.is_file() {
            return Err(LedgerError::MissingJournal(journal_path));
        }
        let lock_path = directory.join(LOCK_FILE);
        let lock = RootLock::acquire(&lock_path)?;
        let mut journal = OpenOptions::new()
            .create(false)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&journal_path)?;
        let actual_length = journal.metadata()?.len();
        ensure_journal_room(actual_length, 0)?;
        if actual_length == 0 {
            return Err(LedgerError::CorruptJournal(
                "existing journal is empty; initialization did not complete".into(),
            ));
        }
        let loaded = load_latest(&mut journal)?;
        if loaded.latest.limits != limits {
            return Err(LedgerError::LimitsMismatch);
        }
        let actual_tip = LedgerRecoveryTip {
            generation: loaded.latest.generation,
            canonical_snapshot: loaded.latest_payload.clone(),
        };
        let mut ledger = loaded.latest;
        ledger.begin_session_unpersisted()?;
        // Pre-encode the deterministic session successor before authentication
        // or repair, so ordinary semantic/quota rejection cannot alter evidence.
        let next_payload = codec::encode(&ledger)?;
        let next_frame_length = frame_length(next_payload.len() as u64)?;
        ensure_journal_room(loaded.valid_length, next_frame_length)?;
        let recovery_mode = authenticate(&actual_tip)?;

        // Repair only after complete validation and optional authentication. A
        // failed anchored open therefore leaves the original journal untouched.
        let observed_length = journal.metadata()?.len();
        if observed_length != actual_length {
            return Err(LedgerError::JournalLengthDrift {
                expected_bytes: actual_length,
                actual_bytes: observed_length,
            });
        }
        if actual_length != loaded.valid_length {
            journal.set_len(loaded.valid_length)?;
            journal.sync_all()?;
        }
        let tip_snapshot = append_encoded_snapshot(&mut journal, &next_payload)?;

        Ok(Self {
            directory,
            _lock: lock,
            journal,
            ledger,
            tip_snapshot,
            recovery_mode,
            poisoned: false,
        })
    }

    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Returns whether this handle recovered from a local-unanchored or an
    /// externally authenticated exact tip.
    #[must_use]
    pub const fn recovery_mode(&self) -> LedgerRecoveryMode {
        self.recovery_mode
    }

    /// Returns exact bounded material for external authentication and retention.
    ///
    /// Callers must update their independent checkpoint after every successful
    /// mutation. Merely retaining this value beside the journal does not protect
    /// against whole-root rollback.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::StorePoisoned`] after indeterminate persistence so
    /// a stale pre-append tip cannot be externally anchored as the successor.
    pub fn recovery_tip(&self) -> Result<LedgerRecoveryTip, LedgerError> {
        self.ensure_usable()?;
        Ok(LedgerRecoveryTip {
            generation: self.ledger.generation,
            canonical_snapshot: self.tip_snapshot.clone(),
        })
    }

    /// Returns an owned snapshot unless a prior append left persistence
    /// indeterminate.
    ///
    /// # Errors
    ///
    /// Returns [`LedgerError::StorePoisoned`] after an append and rollback both
    /// fail; callers must reopen and reconcile instead of trusting memory.
    pub fn snapshot(&self) -> Result<LedgerSnapshot, LedgerError> {
        self.ensure_usable()?;
        Ok(self.ledger.snapshot())
    }

    /// Returns the minimum unreserved capacity across `window`.
    ///
    /// # Errors
    ///
    /// Returns an error when the window is invalid or persisted resource
    /// arithmetic is inconsistent.
    pub fn available(&self, window: TimeWindow) -> Result<ResourceVector, LedgerError> {
        self.ensure_usable()?;
        self.ledger.available(window)
    }

    /// Atomically persists a new resource reservation.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid input, stale generation, conflicting
    /// idempotency, required reconciliation, insufficient capacity, exhausted
    /// counters, retained-record/journal quota, or journal I/O failure.
    pub fn reserve(&mut self, request: ReservationRequest) -> Result<Reservation, LedgerError> {
        self.ensure_usable()?;
        if let Some(existing) = self.ledger.preflight_reserve(&request)? {
            return Ok(existing);
        }
        self.commit(|ledger| ledger.reserve_unpersisted(request))
    }

    /// Atomically marks a reservation released.
    ///
    /// # Errors
    ///
    /// Returns an error when the reservation is unknown, the generation is
    /// stale or exhausted, or the successor snapshot cannot be persisted.
    pub fn release(
        &mut self,
        id: ReservationId,
        expected_generation: u64,
    ) -> Result<Reservation, LedgerError> {
        self.commit(|ledger| ledger.release_unpersisted(id, expected_generation))
    }

    /// Durably leases one active reservation to an exact downstream role.
    /// Once delegated, ordinary release is permanently forbidden. The finite
    /// half-open window naturally stops capacity accounting after its end while
    /// the terminal record remains available for replay/audit.
    ///
    /// # Errors
    ///
    /// Rejects stale generations, terminal/already-differently-delegated
    /// reservations, reconciliation-required state, or persistence failure.
    pub fn delegate(
        &mut self,
        id: ReservationId,
        expected_generation: u64,
        delegation_id: DelegationId,
    ) -> Result<Reservation, LedgerError> {
        self.commit(|ledger| ledger.delegate_unpersisted(id, expected_generation, delegation_id))
    }

    /// Accounts for live consumers discovered during restart reconciliation.
    ///
    /// Known durable reservations remain conservative claims. Callers may
    /// explicitly release known-stale reservations first; each otherwise
    /// untracked live allocation is inserted atomically as a recovered claim.
    ///
    /// # Errors
    ///
    /// Returns an error for stale generation, invalid observations, duplicate
    /// recovery keys with different work, insufficient capacity, exhausted
    /// counters, or journal I/O failure. Failure leaves the ledger unchanged.
    pub fn reconcile_untracked(
        &mut self,
        expected_generation: u64,
        observed_untracked: Vec<ObservedAllocation>,
    ) -> Result<Vec<Reservation>, LedgerError> {
        self.ensure_usable()?;
        self.ledger
            .preflight_reconciliation(expected_generation, &observed_untracked)?;
        self.commit(|ledger| ledger.reconcile_unpersisted(expected_generation, observed_untracked))
    }

    /// Persists a clean stop marker for operator diagnostics and returns its
    /// exact tip for external checkpointing. Every later open still requires
    /// host reconciliation before admitting new work.
    ///
    /// # Errors
    ///
    /// Returns an error when the generation is exhausted or the clean marker
    /// cannot be durably appended.
    pub fn shutdown_clean(mut self) -> Result<LedgerRecoveryTip, LedgerError> {
        self.ensure_usable()?;
        let mut next = self.ledger.clone();
        next.mark_clean_unpersisted()?;
        self.tip_snapshot = append_snapshot(&mut self.journal, &next)?;
        self.ledger = next;
        self.recovery_tip()
    }

    fn commit<T>(
        &mut self,
        mutate: impl FnOnce(&mut InstallationResourceLedger) -> Result<T, LedgerError>,
    ) -> Result<T, LedgerError> {
        self.ensure_usable()?;
        let mut next = self.ledger.clone();
        let result = mutate(&mut next)?;
        if next == self.ledger {
            return Ok(result);
        }
        if next.generation <= self.ledger.generation {
            return Err(LedgerError::CorruptJournal(
                "a state mutation did not advance its generation".into(),
            ));
        }
        let tip_snapshot = match append_snapshot(&mut self.journal, &next) {
            Ok(payload) => payload,
            Err(error) => {
                if matches!(error, LedgerError::IndeterminatePersistence { .. }) {
                    self.poisoned = true;
                }
                return Err(error);
            }
        };
        self.ledger = next;
        self.tip_snapshot = tip_snapshot;
        Ok(result)
    }

    fn ensure_usable(&self) -> Result<(), LedgerError> {
        if self.poisoned {
            Err(LedgerError::StorePoisoned)
        } else {
            Ok(())
        }
    }
}

struct LoadedJournal {
    latest: InstallationResourceLedger,
    latest_payload: Vec<u8>,
    valid_length: u64,
}

fn load_latest(journal: &mut File) -> Result<LoadedJournal, LedgerError> {
    let file_length = journal.metadata()?.len();
    journal.seek(SeekFrom::Start(0))?;
    let mut latest = None;
    let mut latest_payload = None;
    let mut valid_length = 0_u64;
    let mut previous_generation = None;

    while valid_length < file_length {
        let frame_start = valid_length;
        let remaining = file_length - frame_start;
        if remaining < HEADER_BYTES {
            validate_incomplete_header(journal, frame_start, remaining)?;
            break;
        }

        let mut magic = [0_u8; 8];
        journal.read_exact(&mut magic)?;
        if &magic == LEGACY_FRAME_MAGIC {
            return Err(LedgerError::UnsupportedJournalVersion(1));
        }
        if &magic != FRAME_MAGIC {
            return Err(LedgerError::CorruptJournal(format!(
                "invalid frame magic at byte {frame_start}"
            )));
        }
        let payload_length = read_u64(journal)?;
        let payload_length_complement = read_u64(journal)?;
        if payload_length_complement != !payload_length {
            return Err(LedgerError::CorruptJournal(format!(
                "frame at byte {frame_start} has an invalid protected length"
            )));
        }
        if payload_length > MAX_FRAME_BYTES {
            return Err(LedgerError::CorruptJournal(format!(
                "frame at byte {frame_start} exceeds the size limit"
            )));
        }
        let complete_length = HEADER_BYTES
            .checked_add(payload_length)
            .and_then(|length| length.checked_add(TRAILER_BYTES))
            .ok_or_else(|| LedgerError::CorruptJournal("frame length overflow".into()))?;
        if complete_length > remaining {
            break;
        }

        let payload_size: usize = payload_length
            .try_into()
            .map_err(|_| LedgerError::SnapshotTooLarge)?;
        let mut payload = vec![0_u8; payload_size];
        journal.read_exact(&mut payload)?;
        let expected_checksum = read_u64(journal)?;
        let actual_checksum = checksum(&payload);
        if expected_checksum != actual_checksum {
            return Err(LedgerError::CorruptJournal(format!(
                "checksum mismatch at byte {frame_start}"
            )));
        }
        let decoded = codec::decode(&payload)?;
        if previous_generation.is_some_and(|generation| decoded.generation <= generation) {
            return Err(LedgerError::CorruptJournal(
                "journal generations are not strictly increasing".into(),
            ));
        }
        previous_generation = Some(decoded.generation);
        latest = Some(decoded);
        latest_payload = Some(payload);
        valid_length = frame_start + complete_length;
    }

    let latest = latest.ok_or_else(|| {
        LedgerError::CorruptJournal("journal has no complete initialization frame".into())
    })?;
    let latest_payload = latest_payload
        .ok_or_else(|| LedgerError::CorruptJournal("journal lost its latest payload".into()))?;
    Ok(LoadedJournal {
        latest,
        latest_payload,
        valid_length,
    })
}

fn append_snapshot(
    journal: &mut File,
    ledger: &InstallationResourceLedger,
) -> Result<Vec<u8>, LedgerError> {
    let payload = codec::encode(ledger)?;
    append_encoded_snapshot(journal, &payload)
}

fn append_encoded_snapshot(journal: &mut File, payload: &[u8]) -> Result<Vec<u8>, LedgerError> {
    if payload.len() as u64 > MAX_FRAME_BYTES {
        return Err(LedgerError::SnapshotTooLarge);
    }
    let frame_length = frame_length(payload.len() as u64)?;
    let original_length = journal.metadata()?.len();
    ensure_journal_room(original_length, frame_length)?;
    journal.seek(SeekFrom::End(0))?;
    let write_result = (|| -> io::Result<()> {
        journal.write_all(FRAME_MAGIC)?;
        journal.write_all(&(payload.len() as u64).to_le_bytes())?;
        journal.write_all(&(!(payload.len() as u64)).to_le_bytes())?;
        journal.write_all(payload)?;
        journal.write_all(&checksum(payload).to_le_bytes())?;
        journal.sync_all()
    })();
    if let Err(error) = write_result {
        if let Err(rollback_error) = journal
            .set_len(original_length)
            .and_then(|()| journal.sync_all())
        {
            return Err(LedgerError::IndeterminatePersistence {
                write_error: error,
                rollback_error,
            });
        }
        return Err(LedgerError::Io(error));
    }
    Ok(payload.to_vec())
}

fn frame_length(payload_length: u64) -> Result<u64, LedgerError> {
    HEADER_BYTES
        .checked_add(payload_length)
        .and_then(|length| length.checked_add(TRAILER_BYTES))
        .ok_or(LedgerError::SnapshotTooLarge)
}

fn validate_incomplete_header(
    journal: &mut File,
    frame_start: u64,
    remaining: u64,
) -> Result<(), LedgerError> {
    debug_assert!(remaining < HEADER_BYTES);
    let partial_size: usize = remaining
        .try_into()
        .map_err(|_| LedgerError::CorruptJournal("journal offset overflow".into()))?;
    let mut partial = vec![0_u8; partial_size];
    journal.seek(SeekFrom::Start(frame_start))?;
    journal.read_exact(&mut partial)?;

    let magic_prefix_length = partial.len().min(FRAME_MAGIC.len());
    if partial.len() >= LEGACY_FRAME_MAGIC.len()
        && partial[..LEGACY_FRAME_MAGIC.len()] == LEGACY_FRAME_MAGIC[..]
    {
        return Err(LedgerError::UnsupportedJournalVersion(1));
    }
    if partial[..magic_prefix_length] != FRAME_MAGIC[..magic_prefix_length] {
        return Err(LedgerError::CorruptJournal(format!(
            "invalid incomplete frame magic at byte {frame_start}"
        )));
    }

    let length_offset = FRAME_MAGIC.len();
    let protected_length_offset = length_offset + std::mem::size_of::<u64>();
    if partial.len() >= protected_length_offset {
        let mut length_bytes = [0_u8; 8];
        length_bytes.copy_from_slice(&partial[length_offset..protected_length_offset]);
        let payload_length = u64::from_le_bytes(length_bytes);
        if payload_length > MAX_FRAME_BYTES {
            return Err(LedgerError::CorruptJournal(format!(
                "incomplete frame at byte {frame_start} exceeds the size limit"
            )));
        }
        if partial.len() > protected_length_offset {
            let expected_complement = (!payload_length).to_le_bytes();
            let present_complement = &partial[protected_length_offset..];
            if present_complement != &expected_complement[..present_complement.len()] {
                return Err(LedgerError::CorruptJournal(format!(
                    "invalid incomplete protected length at byte {frame_start}"
                )));
            }
        }
    }
    Ok(())
}

fn ensure_journal_room(current_bytes: u64, additional_bytes: u64) -> Result<(), LedgerError> {
    let required_bytes = current_bytes.saturating_add(additional_bytes);
    if required_bytes > MAX_JOURNAL_BYTES {
        return Err(LedgerError::JournalQuotaExceeded {
            current_bytes,
            required_bytes,
            maximum_bytes: MAX_JOURNAL_BYTES,
        });
    }
    Ok(())
}

fn read_u64(file: &mut File) -> Result<u64, LedgerError> {
    let mut bytes = [0_u8; 8];
    file.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn checksum(bytes: &[u8]) -> u64 {
    // FNV-1a is a corruption/torn-write checksum, not an authenticity claim.
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0100_0000_01b3);
    }
    value
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    static NEXT_QUOTA_TEST: AtomicU64 = AtomicU64::new(1);

    #[test]
    fn journal_quota_accepts_boundary_and_rejects_growth_before_write() {
        assert!(ensure_journal_room(MAX_JOURNAL_BYTES - 1, 1).is_ok());
        assert!(matches!(
            ensure_journal_room(MAX_JOURNAL_BYTES, 1),
            Err(LedgerError::JournalQuotaExceeded {
                current_bytes,
                required_bytes,
                maximum_bytes,
            }) if current_bytes == MAX_JOURNAL_BYTES
                && required_bytes == MAX_JOURNAL_BYTES + 1
                && maximum_bytes == MAX_JOURNAL_BYTES
        ));
        assert!(matches!(
            ensure_journal_room(u64::MAX, 1),
            Err(LedgerError::JournalQuotaExceeded {
                required_bytes: u64::MAX,
                ..
            })
        ));
    }

    #[test]
    fn quota_rejection_leaves_existing_journal_bytes_unchanged() {
        let sequence = NEXT_QUOTA_TEST.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "wobbegong-resource-ledger-quota-{}-{sequence}",
            std::process::id()
        ));
        let mut journal = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)
            .expect("create isolated sparse quota fixture");
        let sentinel = b"unchanged";
        journal.write_all(sentinel).expect("write sentinel");
        journal
            .set_len(MAX_JOURNAL_BYTES)
            .expect("extend sparse quota fixture");

        let ledger = InstallationResourceLedger::new(InstallationLimits {
            capacity: ResourceVector::ZERO,
            protected_headroom: ResourceVector::ZERO,
        })
        .expect("zero limits are valid");
        assert!(matches!(
            append_snapshot(&mut journal, &ledger),
            Err(LedgerError::JournalQuotaExceeded {
                current_bytes,
                maximum_bytes,
                ..
            }) if current_bytes == MAX_JOURNAL_BYTES
                && maximum_bytes == MAX_JOURNAL_BYTES
        ));
        assert_eq!(
            journal.metadata().expect("journal metadata").len(),
            MAX_JOURNAL_BYTES
        );
        journal.seek(SeekFrom::Start(0)).expect("rewind fixture");
        let mut retained = vec![0_u8; sentinel.len()];
        journal
            .read_exact(&mut retained)
            .expect("read retained sentinel");
        assert_eq!(retained, sentinel);

        drop(journal);
        fs::remove_file(path).expect("remove sparse quota fixture");
    }

    #[test]
    fn poisoned_store_cannot_expose_a_stale_recovery_tip() {
        let sequence = NEXT_QUOTA_TEST.fetch_add(1, Ordering::Relaxed);
        let directory = std::env::temp_dir().join(format!(
            "wobbegong-resource-ledger-poisoned-tip-{}-{sequence}",
            std::process::id()
        ));
        let mut store = LedgerStore::create(
            &directory,
            InstallationLimits {
                capacity: ResourceVector::ZERO,
                protected_headroom: ResourceVector::ZERO,
            },
        )
        .expect("create isolated ledger");
        assert!(store.recovery_tip().is_ok());
        store.poisoned = true;
        assert!(matches!(
            store.recovery_tip(),
            Err(LedgerError::StorePoisoned)
        ));
        drop(store);
        fs::remove_dir_all(directory).expect("remove isolated ledger");
    }
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> Result<(), LedgerError> {
    File::open(directory)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> Result<(), LedgerError> {
    // The supported non-Unix filesystems persist the file metadata through the
    // journal handle's sync operation; directory handles are not portably openable.
    Ok(())
}

#[cfg(unix)]
mod platform_lock {
    use std::fs::{File, OpenOptions};
    use std::path::Path;

    use nix::errno::Errno;
    use nix::fcntl::{Flock, FlockArg};

    use super::LedgerError;

    pub(super) struct RootLock {
        _file: Flock<File>,
    }

    impl RootLock {
        pub(super) fn acquire(path: &Path) -> Result<Self, LedgerError> {
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)?;
            match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(file) => Ok(Self { _file: file }),
                Err((_file, error)) if error == Errno::EWOULDBLOCK => {
                    Err(LedgerError::AlreadyOpen(path.to_path_buf()))
                }
                Err((_file, error)) => Err(LedgerError::Io(std::io::Error::from_raw_os_error(
                    error as i32,
                ))),
            }
        }
    }
}

#[cfg(windows)]
mod platform_lock {
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    use super::LedgerError;

    pub(super) struct RootLock {
        _file: File,
    }

    impl RootLock {
        pub(super) fn acquire(path: &Path) -> Result<Self, LedgerError> {
            // A zero share mode makes the open file handle the lifetime lock.
            match OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .share_mode(0)
                .open(path)
            {
                Ok(file) => Ok(Self { _file: file }),
                Err(error) if matches!(error.raw_os_error(), Some(32 | 33)) => {
                    Err(LedgerError::AlreadyOpen(path.to_path_buf()))
                }
                Err(error) => Err(LedgerError::Io(error)),
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform_lock {
    use std::path::Path;

    use super::LedgerError;

    pub(super) struct RootLock;

    impl RootLock {
        pub(super) fn acquire(_path: &Path) -> Result<Self, LedgerError> {
            Err(LedgerError::UnsupportedLockPlatform)
        }
    }
}
