use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::codec::{self, PersistedRelayPool};
use crate::{
    AuthenticatedRelayTime, QualificationPolicy, RelayControlVerifier, RelayDeliveryEvidence,
    RelayDeliveryVerifier, RelayError, RelayId, RelayMeasurement, RelayOffer, RelayPool,
    RelayReservation, RelayReservationRequest, RelayReservationState, RelayReservationVerifier,
    RelaySettlementReceipt, RelayTerminalVerifier, ScaleReport,
};

use platform_lock::RootLock;

const LOCK_FILE: &str = "relay-pool.lock";
const JOURNAL_FILE: &str = "relay-pool.journal";
const FRAME_MAGIC: &[u8; 8] = b"WOBRLY01";
const HEADER_BYTES: u64 = 24;
const TRAILER_BYTES: u64 = 8;
const MAX_SNAPSHOT_BYTES: u64 = 256 * 1024 * 1024;
const RECOVERY_TIP_DOMAIN: &[u8] = b"wobbegong/relay-recovery-tip/v1";
const RECOVERY_TIP_FIXED_BYTES: usize = RECOVERY_TIP_DOMAIN.len() + 16;
/// Hard total quota for the append-only relay coordinator journal.
///
/// Exhaustion freezes mutations before disk capacity can be consumed. Safe
/// replacement requires a separately authenticated offline rollover that
/// preserves every replay tombstone; this store never silently compacts.
pub const MAX_RELAY_JOURNAL_BYTES: u64 = 1024 * 1024 * 1024;
/// Hard bound on externally supplied authentication evidence for one exact
/// recovered journal tip.
pub const MAX_RELAY_RECOVERY_TIP_EVIDENCE_BYTES: usize = 1_048_576;
/// Hard bound on the exact canonical snapshot carried by one recovery tip.
pub const MAX_RELAY_RECOVERY_TIP_SNAPSHOT_BYTES: u64 = MAX_SNAPSHOT_BYTES;

/// Recovery assurance attached to the currently open coordinator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RelayRecoveryMode {
    /// The local journal was validated structurally, but no external authority
    /// prevented replacement by an older or wholly rewritten valid journal.
    LocalUnanchored,
    /// The exact recovered generation and canonical snapshot bytes were
    /// matched to, and authenticated by, an externally retained tip.
    ExternallyVerifiedTip,
}

/// Bounded exact material that an external checkpoint service can authenticate
/// and retain. This is intentionally the canonical snapshot itself, not the
/// journal's non-cryptographic FNV framing checksum.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RelayRecoveryTip {
    generation: u64,
    canonical_snapshot: Vec<u8>,
}

impl RelayRecoveryTip {
    /// Returns the exact durable generation represented by this tip.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns the exact bounded canonical persisted snapshot.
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

    /// Parses externally retained canonical tip material and validates its
    /// embedded snapshot before it can be used as an expectation.
    ///
    /// # Errors
    ///
    /// Returns an error for malformed, oversized, non-canonical, or internally
    /// inconsistent tip material.
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, RelayStoreError> {
        if bytes.len() < RECOVERY_TIP_FIXED_BYTES || !bytes.starts_with(RECOVERY_TIP_DOMAIN) {
            return Err(RelayStoreError::InvalidRecoveryTip(
                "tip domain or fixed fields are missing".into(),
            ));
        }
        let mut position = RECOVERY_TIP_DOMAIN.len();
        let generation_bytes: [u8; 8] = bytes[position..position + 8]
            .try_into()
            .map_err(|_| RelayStoreError::InvalidRecoveryTip("tip generation is missing".into()))?;
        let generation = u64::from_be_bytes(generation_bytes);
        position += 8;
        let length_bytes: [u8; 8] = bytes[position..position + 8]
            .try_into()
            .map_err(|_| RelayStoreError::InvalidRecoveryTip("tip length is missing".into()))?;
        let snapshot_length = u64::from_be_bytes(length_bytes);
        position += 8;
        if snapshot_length > MAX_SNAPSHOT_BYTES {
            return Err(RelayStoreError::InvalidRecoveryTip(
                "tip snapshot exceeds the hard bound".into(),
            ));
        }
        let snapshot_length: usize = snapshot_length
            .try_into()
            .map_err(|_| RelayStoreError::InvalidRecoveryTip("tip length does not fit".into()))?;
        if bytes.len().checked_sub(position) != Some(snapshot_length) {
            return Err(RelayStoreError::InvalidRecoveryTip(
                "tip snapshot length is inconsistent".into(),
            ));
        }
        let canonical_snapshot = bytes[position..].to_vec();
        let decoded = codec::decode(&canonical_snapshot)?;
        if decoded.generation != generation {
            return Err(RelayStoreError::InvalidRecoveryTip(
                "tip generation differs from its canonical snapshot".into(),
            ));
        }
        if codec::encode(decoded.generation, &decoded.pool)? != canonical_snapshot {
            return Err(RelayStoreError::InvalidRecoveryTip(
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
/// Implementations must authenticate `canonical_tip`, which contains both the
/// generation and the exact `canonical_snapshot`; an FNV checksum is not an
/// acceptable implementation.
pub trait RelayRecoveryTipVerifier {
    fn verify_recovery_tip(
        &self,
        generation: u64,
        canonical_snapshot: &[u8],
        canonical_tip: &[u8],
        evidence: &[u8],
    ) -> bool;
}

/// Durable relay-coordinator or deterministic transition failure.
#[derive(Debug)]
pub enum RelayStoreError {
    /// Filesystem operation failed.
    Io(io::Error),
    /// An append failed and rollback could not establish the old journal end.
    IndeterminatePersistence {
        write_error: io::Error,
        rollback_error: io::Error,
    },
    /// A prior ambiguous append makes the in-memory state unusable.
    StorePoisoned,
    /// An open-existing operation found no journal and will never initialize
    /// one implicitly.
    MissingJournal(PathBuf),
    /// A create-only operation found an existing journal.
    AlreadyInitialized(PathBuf),
    /// Another coordinator holds the lifetime-exclusive root lock.
    AlreadyOpen(PathBuf),
    /// The requested policy differs from the recovered policy.
    PolicyMismatch,
    /// Externally retained tip material is malformed or non-canonical.
    InvalidRecoveryTip(String),
    /// The exact recovered generation or snapshot differs from the expected
    /// externally retained tip.
    RecoveryTipMismatch {
        expected_generation: u64,
        recovered_generation: u64,
    },
    /// Verified recovery requires nonempty bounded authentication evidence.
    RecoveryTipEvidenceRequired,
    /// Recovery-tip authentication evidence exceeds its hard bound.
    RecoveryTipEvidenceTooLarge,
    /// The injected verifier rejected the exact expected recovered tip.
    RecoveryTipAuthenticationFailed,
    /// The journal length changed outside this lifetime-exclusive handle.
    JournalLengthDrift {
        expected_bytes: u64,
        actual_bytes: u64,
    },
    /// A deterministic relay transition was rejected.
    Transition(RelayError),
    /// The durable generation counter cannot advance.
    GenerationExhausted,
    /// A complete snapshot exceeds its hard bound.
    SnapshotTooLarge,
    /// The journal cannot append without crossing its hard quota.
    JournalQuotaExceeded {
        current_bytes: u64,
        required_bytes: u64,
        maximum_bytes: u64,
    },
    /// The snapshot codec version is not understood by this binary.
    UnsupportedSnapshotVersion(u16),
    /// A complete frame or decoded state is corrupt.
    CorruptJournal(String),
    /// This target cannot provide a process-lifetime file lock.
    UnsupportedLockPlatform,
}

impl fmt::Display for RelayStoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "relay-pool I/O failed: {error}"),
            Self::IndeterminatePersistence {
                write_error,
                rollback_error,
            } => write!(
                formatter,
                "relay-pool append failed ({write_error}) and rollback was ambiguous ({rollback_error})"
            ),
            Self::StorePoisoned => formatter.write_str(
                "relay-pool persistence is indeterminate; discard the coordinator and recover",
            ),
            Self::MissingJournal(path) => write!(
                formatter,
                "relay-pool journal {} does not exist; open-existing never creates genesis",
                path.display()
            ),
            Self::AlreadyInitialized(path) => write!(
                formatter,
                "relay-pool journal {} already exists; create is genesis-only",
                path.display()
            ),
            Self::AlreadyOpen(path) => write!(
                formatter,
                "another relay-pool coordinator owns {}",
                path.display()
            ),
            Self::PolicyMismatch => {
                formatter.write_str("persisted relay policy differs from the requested policy")
            }
            Self::InvalidRecoveryTip(reason) => {
                write!(formatter, "invalid relay recovery tip: {reason}")
            }
            Self::RecoveryTipMismatch {
                expected_generation,
                recovered_generation,
            } => write!(
                formatter,
                "recovered relay tip generation {recovered_generation} does not exactly match expected generation {expected_generation} or its canonical snapshot",
            ),
            Self::RecoveryTipEvidenceRequired => formatter
                .write_str("verified relay recovery requires nonempty external tip evidence"),
            Self::RecoveryTipEvidenceTooLarge => formatter
                .write_str("relay recovery-tip authentication evidence exceeds its hard bound"),
            Self::RecoveryTipAuthenticationFailed => {
                formatter.write_str("external verifier rejected the exact recovered relay tip")
            }
            Self::JournalLengthDrift {
                expected_bytes,
                actual_bytes,
            } => write!(
                formatter,
                "relay-pool journal length changed outside the open handle (expected {expected_bytes} bytes, found {actual_bytes} bytes)",
            ),
            Self::Transition(error) => write!(formatter, "relay transition failed: {error}"),
            Self::GenerationExhausted => {
                formatter.write_str("relay-pool durable generation exhausted")
            }
            Self::SnapshotTooLarge => {
                formatter.write_str("relay-pool snapshot exceeds its hard bound")
            }
            Self::JournalQuotaExceeded {
                current_bytes,
                required_bytes,
                maximum_bytes,
            } => write!(
                formatter,
                "relay-pool journal quota exceeded (current {current_bytes} bytes, required total {required_bytes} bytes, maximum {maximum_bytes} bytes)"
            ),
            Self::UnsupportedSnapshotVersion(version) => {
                write!(
                    formatter,
                    "unsupported relay-pool snapshot version {version}"
                )
            }
            Self::CorruptJournal(reason) => {
                write!(formatter, "relay-pool journal is corrupt: {reason}")
            }
            Self::UnsupportedLockPlatform => {
                formatter.write_str("this platform has no supported exclusive relay-pool lock")
            }
        }
    }
}

impl Error for RelayStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::IndeterminatePersistence { write_error, .. } => Some(write_error),
            Self::Transition(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for RelayStoreError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<RelayError> for RelayStoreError {
    fn from(value: RelayError) -> Self {
        Self::Transition(value)
    }
}

/// Lifetime-exclusive, append-and-sync durable owner for one [`RelayPool`].
///
/// Genesis creation and existing-journal recovery are separate operations.
/// Existing recovery returns only after every retained frame and direct
/// successor have passed complete state/index invariants. Each successful
/// mutation is first applied to a clone, encoded as a complete successor
/// snapshot, appended, checksummed, and `sync_all`ed; only then does it replace
/// the visible state. The sole automatic repair is removal of one incomplete
/// final frame after at least one complete snapshot.
pub struct RelayPoolStore {
    directory: PathBuf,
    _lock: RootLock,
    journal: File,
    journal_bytes: u64,
    generation: u64,
    tip_snapshot: Vec<u8>,
    recovery_mode: RelayRecoveryMode,
    pool: RelayPool,
    poisoned: bool,
}

impl RelayPoolStore {
    /// Creates and durably initializes a new generation-zero coordinator.
    ///
    /// This is create-only: an existing journal always fails and is never
    /// opened, truncated, or reset.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid policy, held lock, an existing journal,
    /// filesystem failure, quota exhaustion, or persistence ambiguity.
    pub fn create(
        directory: impl AsRef<Path>,
        policy: QualificationPolicy,
    ) -> Result<Self, RelayStoreError> {
        policy.validate()?;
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
                return Err(RelayStoreError::AlreadyInitialized(journal_path));
            }
            Err(error) => return Err(error.into()),
        };
        let pool = RelayPool::new(policy)?;
        let appended = append_snapshot(&mut journal, 0, 0, &pool)?;
        sync_directory(&directory)?;

        Ok(Self {
            directory,
            _lock: lock,
            journal,
            journal_bytes: appended.frame_length,
            generation: 0,
            tip_snapshot: appended.payload,
            recovery_mode: RelayRecoveryMode::LocalUnanchored,
            pool,
            poisoned: false,
        })
    }

    /// Opens an existing coordinator using only local structural validation.
    ///
    /// Missing journals fail and are never recreated. This mode is explicitly
    /// **not rollback-resistant**: an older or wholly rewritten but internally
    /// valid journal can be accepted. Do not release recovered provisional
    /// receipts across a value-bearing boundary from this mode.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing journal, held lock, policy mismatch,
    /// quota exhaustion, unsupported versions, corruption, or I/O failure.
    pub fn open_local_unanchored(
        directory: impl AsRef<Path>,
        policy: QualificationPolicy,
    ) -> Result<Self, RelayStoreError> {
        Self::open_existing(directory.as_ref(), policy, |_| {
            Ok(RelayRecoveryMode::LocalUnanchored)
        })
    }

    /// Opens an existing coordinator only when its exact recovered generation
    /// and canonical snapshot match an expected tip and the injected verifier
    /// authenticates that exact material with nonempty bounded evidence.
    ///
    /// # Errors
    ///
    /// Returns an error for all local recovery failures, expectation mismatch,
    /// missing/oversized evidence, or rejected authentication.
    pub fn open_verified<V: RelayRecoveryTipVerifier>(
        directory: impl AsRef<Path>,
        policy: QualificationPolicy,
        expected_tip: &RelayRecoveryTip,
        evidence: &[u8],
        verifier: &V,
    ) -> Result<Self, RelayStoreError> {
        if evidence.is_empty() {
            return Err(RelayStoreError::RecoveryTipEvidenceRequired);
        }
        if evidence.len() > MAX_RELAY_RECOVERY_TIP_EVIDENCE_BYTES {
            return Err(RelayStoreError::RecoveryTipEvidenceTooLarge);
        }
        Self::open_existing(directory.as_ref(), policy, |actual_tip| {
            if actual_tip != expected_tip {
                return Err(RelayStoreError::RecoveryTipMismatch {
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
                return Err(RelayStoreError::RecoveryTipAuthenticationFailed);
            }
            Ok(RelayRecoveryMode::ExternallyVerifiedTip)
        })
    }

    fn open_existing(
        directory: &Path,
        policy: QualificationPolicy,
        authenticate: impl FnOnce(&RelayRecoveryTip) -> Result<RelayRecoveryMode, RelayStoreError>,
    ) -> Result<Self, RelayStoreError> {
        policy.validate()?;
        let directory = directory.to_path_buf();
        let journal_path = directory.join(JOURNAL_FILE);
        if !journal_path.is_file() {
            return Err(RelayStoreError::MissingJournal(journal_path));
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
            return Err(RelayStoreError::CorruptJournal(
                "existing journal is empty; initialization did not complete".into(),
            ));
        }
        let loaded = load_latest(&mut journal)?;
        let PersistedRelayPool {
            generation,
            mut pool,
        } = loaded.latest;
        if pool.policy != policy {
            return Err(RelayStoreError::PolicyMismatch);
        }
        // Retain the caller's byte-for-byte equal value so open-existing
        // consumes its policy just like explicit genesis creation.
        pool.policy = policy;
        let actual_tip = RelayRecoveryTip {
            generation,
            canonical_snapshot: loaded.latest_payload,
        };
        let recovery_mode = authenticate(&actual_tip)?;

        // Repair follows complete validation and optional external tip
        // authentication, so a failed anchored open never truncates evidence.
        let observed = journal.metadata()?.len();
        if observed != actual_length {
            return Err(RelayStoreError::JournalLengthDrift {
                expected_bytes: actual_length,
                actual_bytes: observed,
            });
        }
        if actual_length != loaded.valid_length {
            journal.set_len(loaded.valid_length)?;
            journal.sync_all()?;
        }

        Ok(Self {
            directory,
            _lock: lock,
            journal,
            journal_bytes: loaded.valid_length,
            generation,
            tip_snapshot: actual_tip.canonical_snapshot,
            recovery_mode,
            pool,
            poisoned: false,
        })
    }

    /// Returns the coordinator root directory.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Returns the last durably committed generation.
    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Returns whether this open began at a locally unanchored or externally
    /// authenticated exact tip.
    #[must_use]
    pub const fn recovery_mode(&self) -> RelayRecoveryMode {
        self.recovery_mode
    }

    /// Returns exact bounded tip material for external authentication and
    /// retention before relying on this generation after a later restart.
    ///
    /// # Errors
    ///
    /// Returns an error if persistence is poisoned or journal length drift is
    /// detected.
    pub fn recovery_tip(&self) -> Result<RelayRecoveryTip, RelayStoreError> {
        self.ensure_usable()?;
        Ok(RelayRecoveryTip {
            generation: self.generation,
            canonical_snapshot: self.tip_snapshot.clone(),
        })
    }

    /// Returns an owned complete state only while persistence is determinate.
    ///
    /// # Errors
    ///
    /// Returns [`RelayStoreError::StorePoisoned`] after an ambiguous append.
    pub fn snapshot(&self) -> Result<RelayPool, RelayStoreError> {
        self.ensure_usable()?;
        Ok(self.pool.clone())
    }

    /// Returns one complete retained reservation from recovered state.
    ///
    /// # Errors
    ///
    /// Returns [`RelayStoreError::StorePoisoned`] after an ambiguous append.
    pub fn reservation(
        &self,
        reservation_id: RelayId,
    ) -> Result<Option<RelayReservation>, RelayStoreError> {
        self.ensure_usable()?;
        Ok(self.pool.reservation(reservation_id).cloned())
    }

    /// Returns a recovered provisional settlement receipt, if present.
    ///
    /// The receipt remains non-mintable until a separate authenticated,
    /// durably coordinated downstream handoff reaches its required finality.
    /// The crypto-economic moratorium keeps that handoff disabled, and local-unanchored
    /// recovery additionally provides no malicious-rollback resistance.
    ///
    /// # Errors
    ///
    /// Returns [`RelayStoreError::StorePoisoned`] after an ambiguous append.
    pub fn settlement_receipt(
        &self,
        reservation_id: RelayId,
    ) -> Result<Option<RelaySettlementReceipt>, RelayStoreError> {
        self.ensure_usable()?;
        Ok(self.pool.settlement_receipt(reservation_id))
    }

    /// Reads qualified capacity from the recovered state.
    ///
    /// # Errors
    ///
    /// Returns an accounting or poisoned-store error.
    pub fn qualified_capacity(
        &self,
        offer_id: RelayId,
        now_ms: u64,
    ) -> Result<u64, RelayStoreError> {
        self.ensure_usable()?;
        self.pool
            .qualified_capacity(offer_id, now_ms)
            .map_err(Into::into)
    }

    /// Reads the conservative scale report from the recovered state.
    ///
    /// # Errors
    ///
    /// Returns an accounting or poisoned-store error.
    pub fn scale_report(
        &self,
        at_ms: u64,
        overhead_upper_bound_bps: u128,
    ) -> Result<ScaleReport, RelayStoreError> {
        self.ensure_usable()?;
        self.pool
            .scale_report(at_ms, overhead_upper_bound_bps)
            .map_err(Into::into)
    }

    /// Durably registers or renews an authenticated relay offer.
    ///
    /// # Errors
    ///
    /// Returns a deterministic transition or persistence error.
    pub fn register_offer<V: RelayControlVerifier>(
        &mut self,
        offer: RelayOffer,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), RelayStoreError> {
        self.commit(|pool| pool.register_offer(offer, authenticated_at, proof, verifier))
    }

    /// Durably records or refreshes one authenticated observer measurement.
    ///
    /// # Errors
    ///
    /// Returns a deterministic transition or persistence error.
    pub fn record_measurement<V: RelayControlVerifier>(
        &mut self,
        offer_id: RelayId,
        measurement: RelayMeasurement,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), RelayStoreError> {
        self.commit(|pool| {
            pool.record_measurement(offer_id, measurement, authenticated_at, proof, verifier)
        })
    }

    /// Durably locks one funded relay reservation.
    ///
    /// # Errors
    ///
    /// Returns a deterministic transition or persistence error.
    pub fn reserve<V: RelayReservationVerifier>(
        &mut self,
        request: RelayReservationRequest,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<RelayReservation, RelayStoreError> {
        self.commit(|pool| pool.reserve(request, authenticated_at, proof, verifier))
    }

    /// Durably locks capacity against an exact upstream offer projection.
    ///
    /// # Errors
    ///
    /// Returns a deterministic transition or persistence error.
    pub fn reserve_against_offer<V: RelayReservationVerifier>(
        &mut self,
        request: RelayReservationRequest,
        expected_offer: &RelayOffer,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<RelayReservation, RelayStoreError> {
        self.commit(|pool| {
            pool.reserve_against_offer(request, expected_offer, authenticated_at, proof, verifier)
        })
    }

    /// Durably settles independently verified delivery.
    ///
    /// The returned receipt remains provisional and is not directly mintable.
    ///
    /// # Errors
    ///
    /// Returns a deterministic transition or persistence error.
    pub fn settle_delivery<V: RelayDeliveryVerifier>(
        &mut self,
        evidence: RelayDeliveryEvidence,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<RelaySettlementReceipt, RelayStoreError> {
        self.commit(|pool| pool.settle_delivery(evidence, authenticated_at, proof, verifier))
    }

    /// Durably commits cancellation or expiry without earnings.
    ///
    /// # Errors
    ///
    /// Returns a deterministic transition or persistence error.
    pub fn close_without_delivery<V: RelayTerminalVerifier>(
        &mut self,
        reservation_id: RelayId,
        terminal: RelayReservationState,
        authenticated_at: &AuthenticatedRelayTime,
        proof: &[u8],
        verifier: &V,
    ) -> Result<(), RelayStoreError> {
        self.commit(|pool| {
            pool.close_without_delivery(reservation_id, terminal, authenticated_at, proof, verifier)
        })
    }

    fn commit<T>(
        &mut self,
        mutate: impl FnOnce(&mut RelayPool) -> Result<T, RelayError>,
    ) -> Result<T, RelayStoreError> {
        self.ensure_usable()?;
        let mut next = self.pool.clone();
        let result = mutate(&mut next)?;
        if next == self.pool {
            return Ok(result);
        }
        next.validate_recovered()
            .map_err(RelayStoreError::CorruptJournal)?;
        self.pool
            .validate_recovered_successor(&next)
            .map_err(RelayStoreError::CorruptJournal)?;
        let next_generation = self
            .generation
            .checked_add(1)
            .ok_or(RelayStoreError::GenerationExhausted)?;
        let appended = match append_snapshot(
            &mut self.journal,
            self.journal_bytes,
            next_generation,
            &next,
        ) {
            Ok(appended) => appended,
            Err(error) => {
                if matches!(
                    error,
                    RelayStoreError::IndeterminatePersistence { .. }
                        | RelayStoreError::JournalLengthDrift { .. }
                ) {
                    self.poisoned = true;
                }
                return Err(error);
            }
        };
        self.journal_bytes = self
            .journal_bytes
            .checked_add(appended.frame_length)
            .ok_or(RelayStoreError::GenerationExhausted)?;
        self.tip_snapshot = appended.payload;
        self.generation = next_generation;
        self.pool = next;
        Ok(result)
    }

    fn ensure_usable(&self) -> Result<(), RelayStoreError> {
        if self.poisoned {
            return Err(RelayStoreError::StorePoisoned);
        }
        let actual_bytes = self.journal.metadata()?.len();
        if actual_bytes != self.journal_bytes {
            return Err(RelayStoreError::JournalLengthDrift {
                expected_bytes: self.journal_bytes,
                actual_bytes,
            });
        }
        Ok(())
    }
}

struct LoadedJournal {
    latest: PersistedRelayPool,
    latest_payload: Vec<u8>,
    valid_length: u64,
}

struct DecodedFrame {
    persisted: PersistedRelayPool,
    payload: Vec<u8>,
    complete_length: u64,
}

fn load_latest(journal: &mut File) -> Result<LoadedJournal, RelayStoreError> {
    let file_length = journal.metadata()?.len();
    journal.seek(SeekFrom::Start(0))?;
    let mut latest: Option<PersistedRelayPool> = None;
    let mut latest_payload = Vec::new();
    let mut valid_length = 0_u64;

    while valid_length < file_length {
        let frame_start = valid_length;
        let remaining = file_length - frame_start;
        let Some(frame) = read_frame(journal, frame_start, remaining, latest.is_some())? else {
            break;
        };
        let DecodedFrame {
            persisted: decoded,
            payload,
            complete_length,
        } = frame;
        match latest.as_ref() {
            None => {
                if decoded.generation != 0 {
                    return Err(RelayStoreError::CorruptJournal(
                        "journal does not begin at generation zero".into(),
                    ));
                }
                let empty = RelayPool::new(decoded.pool.policy.clone()).map_err(|error| {
                    RelayStoreError::CorruptJournal(format!(
                        "generation-zero policy is invalid: {error}"
                    ))
                })?;
                if decoded.pool != empty {
                    return Err(RelayStoreError::CorruptJournal(
                        "generation zero is not the canonical empty genesis state".into(),
                    ));
                }
            }
            Some(previous) => {
                let expected = previous.generation.checked_add(1).ok_or_else(|| {
                    RelayStoreError::CorruptJournal(
                        "journal contains a successor after generation exhaustion".into(),
                    )
                })?;
                if decoded.generation != expected {
                    return Err(RelayStoreError::CorruptJournal(format!(
                        "journal generation {} does not directly follow {}",
                        decoded.generation, previous.generation
                    )));
                }
                previous
                    .pool
                    .validate_recovered_successor(&decoded.pool)
                    .map_err(RelayStoreError::CorruptJournal)?;
            }
        }
        valid_length = frame_start + complete_length;
        latest_payload = payload;
        latest = Some(decoded);
    }
    let latest = latest.ok_or_else(|| {
        RelayStoreError::CorruptJournal("journal contains no complete initialized snapshot".into())
    })?;
    Ok(LoadedJournal {
        latest,
        latest_payload,
        valid_length,
    })
}

fn read_frame(
    journal: &mut File,
    frame_start: u64,
    remaining: u64,
    has_prior: bool,
) -> Result<Option<DecodedFrame>, RelayStoreError> {
    if remaining < HEADER_BYTES {
        validate_torn_header_prefix(journal, remaining)?;
        if !has_prior {
            return Err(RelayStoreError::CorruptJournal(
                "initial snapshot frame is incomplete".into(),
            ));
        }
        return Ok(None);
    }

    let mut magic = [0_u8; 8];
    journal.read_exact(&mut magic)?;
    if &magic != FRAME_MAGIC {
        return Err(RelayStoreError::CorruptJournal(format!(
            "invalid frame magic at byte {frame_start}"
        )));
    }
    let payload_length = read_u64(journal)?;
    let complement = read_u64(journal)?;
    if complement != !payload_length {
        return Err(RelayStoreError::CorruptJournal(format!(
            "frame length check failed at byte {frame_start}"
        )));
    }
    if payload_length > MAX_SNAPSHOT_BYTES {
        return Err(RelayStoreError::CorruptJournal(format!(
            "frame at byte {frame_start} exceeds the snapshot size limit"
        )));
    }
    let complete_length = HEADER_BYTES
        .checked_add(payload_length)
        .and_then(|length| length.checked_add(TRAILER_BYTES))
        .ok_or_else(|| RelayStoreError::CorruptJournal("snapshot frame length overflow".into()))?;
    if complete_length > remaining {
        if !has_prior {
            return Err(RelayStoreError::CorruptJournal(
                "initial snapshot frame is incomplete".into(),
            ));
        }
        return Ok(None);
    }

    let payload_size: usize = payload_length
        .try_into()
        .map_err(|_| RelayStoreError::SnapshotTooLarge)?;
    let mut payload = vec![0_u8; payload_size];
    journal.read_exact(&mut payload)?;
    let expected_checksum = read_u64(journal)?;
    if expected_checksum != checksum(&payload) {
        return Err(RelayStoreError::CorruptJournal(format!(
            "checksum mismatch at byte {frame_start}"
        )));
    }
    let persisted = codec::decode(&payload)?;
    if codec::encode(persisted.generation, &persisted.pool)? != payload {
        return Err(RelayStoreError::CorruptJournal(format!(
            "snapshot at byte {frame_start} is not canonically encoded"
        )));
    }
    Ok(Some(DecodedFrame {
        persisted,
        payload,
        complete_length,
    }))
}

fn validate_torn_header_prefix(journal: &mut File, remaining: u64) -> Result<(), RelayStoreError> {
    let length: usize = remaining
        .try_into()
        .map_err(|_| RelayStoreError::SnapshotTooLarge)?;
    let mut prefix = vec![0_u8; length];
    journal.read_exact(&mut prefix)?;
    let magic_prefix_length = prefix.len().min(FRAME_MAGIC.len());
    if prefix[..magic_prefix_length] != FRAME_MAGIC[..magic_prefix_length] {
        return Err(RelayStoreError::CorruptJournal(
            "bytes after the final snapshot are not a torn frame header".into(),
        ));
    }
    if prefix.len() >= 16 {
        let payload_length = u64::from_le_bytes(prefix[8..16].try_into().expect("fixed length"));
        if payload_length > MAX_SNAPSHOT_BYTES {
            return Err(RelayStoreError::CorruptJournal(
                "torn frame declares an oversized snapshot".into(),
            ));
        }
        let complement = (!payload_length).to_le_bytes();
        let available = prefix.len() - 16;
        if prefix[16..] != complement[..available] {
            return Err(RelayStoreError::CorruptJournal(
                "torn frame length check is inconsistent".into(),
            ));
        }
    }
    Ok(())
}

struct AppendedSnapshot {
    payload: Vec<u8>,
    frame_length: u64,
}

fn append_snapshot(
    journal: &mut File,
    expected_length: u64,
    generation: u64,
    pool: &RelayPool,
) -> Result<AppendedSnapshot, RelayStoreError> {
    let payload = codec::encode(generation, pool)?;
    let payload_length: u64 = payload
        .len()
        .try_into()
        .map_err(|_| RelayStoreError::SnapshotTooLarge)?;
    if payload_length > MAX_SNAPSHOT_BYTES {
        return Err(RelayStoreError::SnapshotTooLarge);
    }
    let frame_length = HEADER_BYTES
        .checked_add(payload_length)
        .and_then(|length| length.checked_add(TRAILER_BYTES))
        .ok_or(RelayStoreError::SnapshotTooLarge)?;
    let original_length = journal.metadata()?.len();
    if original_length != expected_length {
        return Err(RelayStoreError::JournalLengthDrift {
            expected_bytes: expected_length,
            actual_bytes: original_length,
        });
    }
    ensure_journal_room(original_length, frame_length)?;
    let seeked_length = journal.seek(SeekFrom::End(0))?;
    if seeked_length != expected_length {
        return Err(RelayStoreError::JournalLengthDrift {
            expected_bytes: expected_length,
            actual_bytes: seeked_length,
        });
    }
    let write_result = (|| -> io::Result<()> {
        journal.write_all(FRAME_MAGIC)?;
        journal.write_all(&payload_length.to_le_bytes())?;
        journal.write_all(&(!payload_length).to_le_bytes())?;
        journal.write_all(&payload)?;
        journal.write_all(&checksum(&payload).to_le_bytes())?;
        journal.sync_all()
    })();
    if let Err(write_error) = write_result {
        if let Err(rollback_error) = journal
            .set_len(original_length)
            .and_then(|()| journal.sync_all())
        {
            return Err(RelayStoreError::IndeterminatePersistence {
                write_error,
                rollback_error,
            });
        }
        return Err(RelayStoreError::Io(write_error));
    }
    let required_length = original_length
        .checked_add(frame_length)
        .ok_or(RelayStoreError::SnapshotTooLarge)?;
    let actual_length = journal.metadata()?.len();
    if actual_length != required_length {
        return Err(RelayStoreError::JournalLengthDrift {
            expected_bytes: required_length,
            actual_bytes: actual_length,
        });
    }
    Ok(AppendedSnapshot {
        payload,
        frame_length,
    })
}

fn ensure_journal_room(current_bytes: u64, additional_bytes: u64) -> Result<(), RelayStoreError> {
    let required_bytes = current_bytes.saturating_add(additional_bytes);
    if required_bytes > MAX_RELAY_JOURNAL_BYTES {
        return Err(RelayStoreError::JournalQuotaExceeded {
            current_bytes,
            required_bytes,
            maximum_bytes: MAX_RELAY_JOURNAL_BYTES,
        });
    }
    Ok(())
}

fn read_u64(file: &mut File) -> Result<u64, RelayStoreError> {
    let mut bytes = [0_u8; 8];
    file.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn checksum(bytes: &[u8]) -> u64 {
    // FNV-1a detects torn writes and ordinary corruption. Authentication of
    // relay control/evidence remains at the verifier boundaries.
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0100_0000_01b3);
    }
    value
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> Result<(), RelayStoreError> {
    File::open(directory)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> Result<(), RelayStoreError> {
    Ok(())
}

#[cfg(unix)]
mod platform_lock {
    use std::fs::{File, OpenOptions};
    use std::path::Path;

    use nix::errno::Errno;
    use nix::fcntl::{Flock, FlockArg};

    use super::RelayStoreError;

    pub(super) struct RootLock {
        _file: Flock<File>,
    }

    impl RootLock {
        pub(super) fn acquire(path: &Path) -> Result<Self, RelayStoreError> {
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)?;
            match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(file) => Ok(Self { _file: file }),
                Err((_file, error)) if error == Errno::EWOULDBLOCK => {
                    Err(RelayStoreError::AlreadyOpen(path.to_path_buf()))
                }
                Err((_file, error)) => Err(RelayStoreError::Io(std::io::Error::from_raw_os_error(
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

    use super::RelayStoreError;

    pub(super) struct RootLock {
        _file: File,
    }

    impl RootLock {
        pub(super) fn acquire(path: &Path) -> Result<Self, RelayStoreError> {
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
                    Err(RelayStoreError::AlreadyOpen(path.to_path_buf()))
                }
                Err(error) => Err(RelayStoreError::Io(error)),
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform_lock {
    use std::path::Path;

    use super::RelayStoreError;

    pub(super) struct RootLock;

    impl RootLock {
        pub(super) fn acquire(_path: &Path) -> Result<Self, RelayStoreError> {
            Err(RelayStoreError::UnsupportedLockPlatform)
        }
    }
}
