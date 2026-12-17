//! Crash-safe, versioned recovery for [`crate::WorkCoordinator`].
//!
//! The append-only journal stores authenticated state-machine commands rather
//! than caller-supplied executable work. Recovery replays every complete frame
//! through the same deterministic coordinator checks. A permanent
//! genesis-created prepared-assignment slot closes the crash window between
//! independently durable funding/capacity consumption and the journal commit.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};

use serde::{Deserialize, Serialize};

use crate::{
    AssignmentParties, AuthenticatedWorkTime, CapacityFinality, CompatibilityClass, DataPolicy,
    EarnedWorkPermit, FundingAuthorization, OperatorId, ProviderCapacityAuthorization,
    ResourceKind, RunnerId, ValidationDecision, VerificationPolicy, WorkAssignmentRejection,
    WorkAssignmentVerifier, WorkCoordinator, WorkCoordinatorLimits, WorkError, WorkEvidence,
    WorkId, WorkOutcome, WorkTransitionVerifier, WorkUnitManifest, canonical_assignment_transition,
};
use platform_lock::RootLock;

const LOCK_FILE: &str = "work-coordinator.lock";
const JOURNAL_FILE: &str = "work-coordinator.journal";
const PENDING_FILE: &str = "work-coordinator.pending";
// Earlier implementations used this pathname while preparing an atomic
// rename. A current-v2 frame found there is promoted into the permanent slot.
// Genuine v1 frames remain unsupported and are retained while open fails
// closed; they require an explicit offline migration.
const PENDING_TEMP_FILE: &str = "work-coordinator.pending.tmp";
const JOURNAL_MAGIC: &[u8; 8] = b"WOBWRK02";
const PENDING_MAGIC: &[u8; 8] = b"WOBWPN02";
const FORMAT_VERSION: u16 = 2;
const MAGIC_BYTES: u64 = 8;
const LENGTH_BYTES: u64 = 8;
const HEADER_BYTES: u64 = MAGIC_BYTES + LENGTH_BYTES + LENGTH_BYTES;
const TRAILER_BYTES: u64 = 8;

/// Maximum serialized bytes in one recovery event or prepared assignment.
pub const MAX_WORK_RECOVERY_EVENT_BYTES: u64 = 1_048_576;
/// Hard append-only journal quota. Exhaustion fails closed and requires an
/// explicitly reviewed offline checkpoint/epoch rollover; records are never
/// silently discarded.
pub const MAX_WORK_RECOVERY_JOURNAL_BYTES: u64 = 8 * 1_024 * 1_024 * 1_024;
/// Process-wide ceiling for unique identifier bytes retained to satisfy the
/// state machine's static reviewed-identifier API during recovery. Reopening
/// the same values reuses one allocation and does not consume this budget.
pub const MAX_WORK_RECOVERY_INTERNED_STRING_BYTES: u64 = 256 * 1_024 * 1_024;

/// Persistent coordinator failure.
#[derive(Debug)]
pub enum WorkStoreError {
    /// Filesystem operation failed.
    Io(io::Error),
    /// An append failed and rolling it back was also ambiguous.
    IndeterminatePersistence {
        write_error: io::Error,
        rollback_error: io::Error,
    },
    /// The in-process view is unsafe after indeterminate persistence.
    StorePoisoned,
    /// Another process owns the lifetime-exclusive coordinator lock.
    AlreadyOpen(PathBuf),
    /// `create` found an existing authoritative journal.
    AlreadyInitialized(PathBuf),
    /// Initialization found recovery artifacts without a journal.
    OrphanedRecoveryArtifact(PathBuf),
    /// A fresh command was attempted while an assignment must be resolved.
    RecoveryPending(WorkId),
    /// No prepared assignment is available to resolve.
    NoPendingAssignment,
    /// A coordinator state-machine command was rejected.
    Work(WorkError),
    /// A serialized event exceeded its fixed bound.
    EventTooLarge,
    /// The append-only journal reached its fixed quota.
    JournalQuotaExceeded {
        current_bytes: u64,
        required_bytes: u64,
        maximum_bytes: u64,
    },
    /// Recovery cannot retain another process-global unique identifier.
    InternPoolExhausted {
        current_bytes: u64,
        required_bytes: u64,
        maximum_bytes: u64,
    },
    /// The event sequence cannot advance.
    SequenceExhausted,
    /// A journal frame or replayed command was malformed or inconsistent.
    CorruptJournal(String),
    /// The durable prepared-assignment record was malformed or inconsistent.
    CorruptPending(String),
    /// A record uses a format this build does not understand.
    UnsupportedVersion(u16),
    /// Serialization of a locally constructed event failed.
    Encoding(String),
    /// The target platform cannot hold a lifetime-exclusive file lock.
    UnsupportedLockPlatform,
}

impl Display for WorkStoreError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "work recovery I/O failed: {error}"),
            Self::IndeterminatePersistence {
                write_error,
                rollback_error,
            } => write!(
                formatter,
                "work journal append failed ({write_error}) and rollback was ambiguous ({rollback_error})"
            ),
            Self::StorePoisoned => formatter.write_str(
                "work recovery persistence is indeterminate; reopen before using coordinator state",
            ),
            Self::AlreadyOpen(path) => write!(
                formatter,
                "another work coordinator owns {}",
                path.display()
            ),
            Self::AlreadyInitialized(path) => {
                write!(
                    formatter,
                    "work coordinator already exists at {}",
                    path.display()
                )
            }
            Self::OrphanedRecoveryArtifact(path) => write!(
                formatter,
                "refusing genesis because an orphaned recovery artifact exists at {}",
                path.display()
            ),
            Self::RecoveryPending(assignment_id) => write!(
                formatter,
                "fresh work admission is closed until prepared assignment {} is resolved",
                assignment_id.get()
            ),
            Self::NoPendingAssignment => {
                formatter.write_str("no prepared work assignment requires recovery")
            }
            Self::Work(error) => write!(formatter, "work command failed: {error}"),
            Self::EventTooLarge => formatter.write_str("work recovery event is too large"),
            Self::JournalQuotaExceeded {
                current_bytes,
                required_bytes,
                maximum_bytes,
            } => write!(
                formatter,
                "work journal quota exceeded (current {current_bytes} bytes, required {required_bytes} bytes, maximum {maximum_bytes} bytes)"
            ),
            Self::InternPoolExhausted {
                current_bytes,
                required_bytes,
                maximum_bytes,
            } => write!(
                formatter,
                "work recovery identifier pool exhausted (current {current_bytes} bytes, required {required_bytes} bytes, maximum {maximum_bytes} bytes)"
            ),
            Self::SequenceExhausted => formatter.write_str("work journal sequence exhausted"),
            Self::CorruptJournal(reason) => {
                write!(formatter, "work recovery journal is corrupt: {reason}")
            }
            Self::CorruptPending(reason) => {
                write!(formatter, "prepared work assignment is corrupt: {reason}")
            }
            Self::UnsupportedVersion(version) => {
                write!(
                    formatter,
                    "unsupported work recovery format version {version}"
                )
            }
            Self::Encoding(reason) => write!(formatter, "work recovery encoding failed: {reason}"),
            Self::UnsupportedLockPlatform => {
                formatter.write_str("this platform has no supported exclusive work-store lock")
            }
        }
    }
}

impl Error for WorkStoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::IndeterminatePersistence { write_error, .. } => Some(write_error),
            Self::Work(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for WorkStoreError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

impl From<WorkError> for WorkStoreError {
    fn from(value: WorkError) -> Self {
        Self::Work(value)
    }
}

#[derive(Clone)]
struct PreparedAssignment<S = &'static str> {
    assignment_id: WorkId,
    manifest: WorkUnitManifest<S>,
    funding: FundingAuthorization<S>,
    capacity: ProviderCapacityAuthorization<S>,
    parties: AssignmentParties,
    time: AuthenticatedWorkTime,
}

impl<S> PreparedAssignment<S> {
    fn map_strings<T>(self, map: &mut impl FnMut(S) -> T) -> PreparedAssignment<T> {
        PreparedAssignment {
            assignment_id: self.assignment_id,
            manifest: self.manifest.map_strings(map),
            funding: self.funding.map_strings(map),
            capacity: self.capacity.map_strings(map),
            parties: self.parties,
            time: self.time,
        }
    }
}

/// Lifetime-exclusive crash-safe owner of one [`WorkCoordinator`].
///
/// `open` never substitutes empty state for missing/corrupt state. It first
/// verifies and semantically replays the complete journal. If a crash left an
/// independently funded assignment prepared, all fresh mutations return
/// [`WorkStoreError::RecoveryPending`] until
/// [`Self::resolve_prepared_assignment`] reaches a definite durable result.
pub struct WorkCoordinatorStore {
    directory: PathBuf,
    _lock: RootLock,
    journal: File,
    pending_slot: File,
    coordinator: WorkCoordinator,
    next_sequence: u64,
    previous_checksum: u64,
    pending: Option<PreparedAssignment>,
    poisoned: bool,
    repaired_torn_tail: bool,
}

impl WorkCoordinatorStore {
    /// Creates and durably commits a brand-new genesis coordinator.
    ///
    /// This method never opens an existing or partially initialized journal as
    /// genesis. Use [`Self::open`] for recovery.
    ///
    /// # Errors
    ///
    /// Fails for invalid limits, existing recovery state, lock contention, or
    /// any filesystem/serialization/persistence failure.
    pub fn create(
        directory: impl AsRef<Path>,
        limits: WorkCoordinatorLimits,
    ) -> Result<Self, WorkStoreError> {
        let coordinator = WorkCoordinator::with_limits(limits)?;
        let directory = directory.as_ref().to_path_buf();
        fs::create_dir_all(&directory)?;
        let lock_path = directory.join(LOCK_FILE);
        let lock = RootLock::acquire(&lock_path)?;
        for artifact in [PENDING_FILE, PENDING_TEMP_FILE] {
            let path = directory.join(artifact);
            if path.try_exists()? {
                return Err(WorkStoreError::OrphanedRecoveryArtifact(path));
            }
        }
        let journal_path = directory.join(JOURNAL_FILE);
        let journal = match OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&journal_path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                return Err(WorkStoreError::AlreadyInitialized(journal_path));
            }
            Err(error) => return Err(error.into()),
        };
        let pending_path = directory.join(PENDING_FILE);
        let pending_slot = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&pending_path)?;
        pending_slot.sync_all()?;
        sync_directory(&directory)?;
        let mut store = Self {
            directory,
            _lock: lock,
            journal,
            pending_slot,
            coordinator,
            next_sequence: 0,
            previous_checksum: 0,
            pending: None,
            poisoned: false,
            repaired_torn_tail: false,
        };
        store.append_event(&EventDto::Genesis {
            limits: LimitsDto::from(limits),
        })?;
        Ok(store)
    }

    /// Opens, verifies, and fully replays an existing coordinator journal.
    ///
    /// Exactly one incomplete final journal frame may be truncated after every
    /// preceding frame and the pending-intent state have validated. Bad magic,
    /// checksums, versions, sequence links, complete malformed frames, and
    /// semantically invalid replays are rejected without opening admission.
    ///
    /// # Errors
    ///
    /// Fails closed for missing/corrupt/unsupported state, lock contention,
    /// journal quota violations, or filesystem errors.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, WorkStoreError> {
        let pool = RECOVERY_STRING_POOL.get_or_init(|| Mutex::new(GlobalStringPool::default()));
        Self::open_with_string_pool(directory, pool)
    }

    fn open_with_string_pool(
        directory: impl AsRef<Path>,
        string_pool: &Mutex<GlobalStringPool>,
    ) -> Result<Self, WorkStoreError> {
        let directory = directory.as_ref().to_path_buf();
        let lock_path = directory.join(LOCK_FILE);
        let lock = RootLock::acquire(&lock_path)?;
        let journal_path = directory.join(JOURNAL_FILE);
        let mut journal = OpenOptions::new()
            .create(false)
            .read(true)
            .write(true)
            .open(journal_path)?;
        let actual_length = journal.metadata()?.len();
        ensure_journal_room(actual_length, 0)?;
        let pending_path = directory.join(PENDING_FILE);
        let mut pending_slot = OpenOptions::new()
            .create(false)
            .read(true)
            .write(true)
            .open(&pending_path)
            .map_err(|error| {
                if error.kind() == io::ErrorKind::NotFound {
                    WorkStoreError::CorruptPending(
                        "required permanent prepared-intent slot is missing".into(),
                    )
                } else {
                    error.into()
                }
            })?;
        let pending_envelope = read_pending_artifacts(&mut pending_slot, &directory)?;
        let retained_event_sequence = pending_envelope
            .as_ref()
            .map(|envelope| envelope.expected_sequence);
        let mut staged_strings = StagedRecoveryStrings::default();
        let mut staged_resolver = |value: &str| staged_strings.intern(value);
        let loaded = load_journal(&mut journal, retained_event_sequence, &mut staged_resolver)?;
        let (pending, stale_pending) =
            resolve_pending(pending_envelope.as_ref(), &loaded, &mut staged_resolver)?;

        let repaired_torn_tail = actual_length != loaded.valid_length;
        if repaired_torn_tail {
            journal.set_len(loaded.valid_length)?;
            journal.sync_all()?;
        }
        if stale_pending {
            clear_pending_slots(&mut pending_slot, &directory)?;
        }
        journal.seek(SeekFrom::End(0))?;

        // Every fallible structural, semantic, and repair operation completes
        // against owned identifiers first. Promotion preflights the complete
        // unique-byte delta under one lock, then the conversion is infallible;
        // a rejected open therefore cannot leak or charge global identifiers.
        let promoted = staged_strings.promote_into(string_pool)?;
        let mut promote = |value: Arc<str>| {
            *promoted
                .get(value.as_ref())
                .expect("every semantically replayed identifier was promoted")
        };
        let coordinator = loaded.coordinator.map_strings(&mut promote);
        let pending = pending.map(|prepared| prepared.map_strings(&mut promote));

        Ok(Self {
            directory,
            _lock: lock,
            journal,
            pending_slot,
            coordinator,
            next_sequence: loaded.next_sequence,
            previous_checksum: loaded.previous_checksum,
            pending,
            poisoned: false,
            repaired_torn_tail,
        })
    }

    /// Returns the directory containing the authoritative files.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Reports whether this open repaired one incomplete final journal frame.
    #[must_use]
    pub const fn repaired_torn_tail(&self) -> bool {
        self.repaired_torn_tail
    }

    /// Reports whether fresh coordinator mutations are currently allowed.
    #[must_use]
    pub const fn admission_is_open(&self) -> bool {
        !self.poisoned && self.pending.is_none()
    }

    /// Returns the assignment blocking admission, if a crash/indeterminate
    /// authorization left one prepared.
    #[must_use]
    pub fn pending_assignment_id(&self) -> Option<WorkId> {
        self.pending.as_ref().map(|pending| pending.assignment_id)
    }

    /// Returns recovered immutable coordinator state.
    ///
    /// Read access remains available during prepared-assignment recovery, but
    /// indeterminate persistence poisons even reads until a new `open` proves
    /// the durable prefix.
    ///
    /// # Errors
    ///
    /// Returns [`WorkStoreError::StorePoisoned`] after ambiguous persistence.
    pub fn coordinator(&self) -> Result<&WorkCoordinator, WorkStoreError> {
        self.ensure_usable()?;
        Ok(&self.coordinator)
    }

    /// Durably adds one externally reviewed fixed runner.
    ///
    /// # Errors
    ///
    /// Fails when recovery blocks admission, coordinator limits reject the
    /// runner, or the event cannot be durably appended.
    pub fn try_allow_runner(&mut self, runner: RunnerId) -> Result<(), WorkStoreError> {
        self.ensure_admission_open()?;
        let event = EventDto::AllowRunner {
            runner: runner.as_str().to_owned(),
        };
        self.commit(&event, |coordinator| coordinator.try_allow_runner(runner))
    }

    /// Prepares, independently authorizes, and durably commits one assignment.
    ///
    /// The exact assignment intent is synced before the stateful verifier may
    /// consume funding/capacity. It is cleared only after either a definite
    /// rejection or a synced assignment event.
    ///
    /// # Errors
    ///
    /// Fails when recovery blocks admission, deterministic preflight or the
    /// independent verifier rejects, or intent/journal persistence fails.
    #[allow(clippy::too_many_arguments)]
    pub fn assign<V: WorkAssignmentVerifier>(
        &mut self,
        assignment_id: WorkId,
        manifest: WorkUnitManifest,
        funding: FundingAuthorization,
        capacity: ProviderCapacityAuthorization,
        parties: AssignmentParties,
        time: AuthenticatedWorkTime,
        verifier: &mut V,
    ) -> Result<(), WorkStoreError> {
        self.ensure_admission_open()?;
        let prepared = PreparedAssignment {
            assignment_id,
            manifest,
            funding,
            capacity,
            parties,
            time,
        };
        let mut preflight = self.coordinator.clone();
        apply_assignment(&mut preflight, &prepared)?;
        if preflight == self.coordinator {
            return Ok(());
        }
        let assignment_event = EventDto::Assignment {
            assignment: Box::new(AssignmentDto::from(&prepared)),
        };
        // The verifier may irreversibly consume independently durable sources.
        // Prove that the exact resulting tombstone event fits first.
        self.ensure_event_appendable(&assignment_event)?;
        self.persist_pending(&prepared)?;
        self.pending = Some(prepared);
        self.resolve_prepared_assignment(verifier)
    }

    /// Resolves the exact durable assignment intent left by a crash or an
    /// indeterminate authorization result.
    ///
    /// A conforming verifier must return success for an exact retry it already
    /// consumed. `Indeterminate` keeps admission closed. A definite rejection
    /// durably clears the intent without changing coordinator state.
    ///
    /// # Errors
    ///
    /// Fails when no intent exists, authorization remains indeterminate or is
    /// rejected, or committing/clearing the durable intent fails.
    pub fn resolve_prepared_assignment<V: WorkAssignmentVerifier>(
        &mut self,
        verifier: &mut V,
    ) -> Result<(), WorkStoreError> {
        self.ensure_usable()?;
        let prepared = self
            .pending
            .clone()
            .ok_or(WorkStoreError::NoPendingAssignment)?;
        let assignment_event = EventDto::Assignment {
            assignment: Box::new(AssignmentDto::from(&prepared)),
        };
        self.ensure_event_appendable(&assignment_event)?;
        let canonical = canonical_assignment_transition(
            prepared.assignment_id,
            &prepared.manifest,
            prepared.funding,
            prepared.capacity,
            prepared.parties,
            prepared.time.unix_ms,
            prepared.time.authority_epoch,
        );
        match verifier.verify_and_consume_assignment(&canonical, &prepared.time) {
            Ok(()) => self.commit_prepared_assignment(&prepared),
            Err(WorkAssignmentRejection::Indeterminate) => {
                Err(WorkError::AssignmentAuthorizationIndeterminate.into())
            }
            Err(rejection) => {
                if let Err(error) = self.clear_pending_slots() {
                    self.poisoned = true;
                    return Err(error);
                }
                self.pending = None;
                Err(match rejection {
                    WorkAssignmentRejection::InvalidProofOrPolicy => {
                        WorkError::InvalidAssignmentAuthorization
                    }
                    WorkAssignmentRejection::FundingOrCapacityAlreadyConsumed => {
                        WorkError::AssignmentSourceAlreadyConsumed
                    }
                    WorkAssignmentRejection::Indeterminate => unreachable!(),
                }
                .into())
            }
        }
    }

    /// Durably records one authenticated provider output.
    ///
    /// # Errors
    ///
    /// Fails when admission is closed, the coordinator/verifier rejects the
    /// transition, or its journal event cannot be persisted.
    pub fn submit_evidence<V: WorkTransitionVerifier>(
        &mut self,
        assignment_id: WorkId,
        evidence: WorkEvidence,
        time: AuthenticatedWorkTime,
        verifier: &V,
    ) -> Result<(), WorkStoreError> {
        self.ensure_admission_open()?;
        let event = EventDto::Evidence {
            assignment_id: assignment_id.get(),
            evidence: EvidenceDto::from(evidence),
            time: TimeDto::from(&time),
        };
        self.commit(&event, |coordinator| {
            coordinator.submit_evidence(assignment_id, evidence, time, verifier)
        })
    }

    /// Durably records one authenticated, conflict-filtered validation vote.
    ///
    /// # Errors
    ///
    /// Fails when admission is closed, the coordinator/verifier rejects the
    /// vote, or its journal event cannot be persisted.
    pub fn validate<V: WorkTransitionVerifier>(
        &mut self,
        assignment_id: WorkId,
        verifier_operator: OperatorId,
        decision: ValidationDecision,
        time: AuthenticatedWorkTime,
        verifier: &V,
    ) -> Result<WorkOutcome, WorkStoreError> {
        self.ensure_admission_open()?;
        let event = EventDto::Vote {
            assignment_id: assignment_id.get(),
            verifier: *verifier_operator.as_bytes(),
            decision: DecisionDto::from(decision),
            time: TimeDto::from(&time),
        };
        self.commit(&event, |coordinator| {
            coordinator.validate(assignment_id, verifier_operator, decision, time, verifier)
        })
    }

    /// Durably creates one provisional earned-work permit.
    ///
    /// # Errors
    ///
    /// Fails when admission is closed, the coordinator/verifier rejects the
    /// handoff, or its journal event cannot be persisted.
    pub fn issue_earned_permit<V: WorkTransitionVerifier>(
        &mut self,
        assignment_id: WorkId,
        permit_id: WorkId,
        time: AuthenticatedWorkTime,
        verifier: &V,
    ) -> Result<EarnedWorkPermit, WorkStoreError> {
        self.ensure_admission_open()?;
        let event = EventDto::Permit {
            assignment_id: assignment_id.get(),
            permit_id: permit_id.get(),
            time: TimeDto::from(&time),
        };
        self.commit(&event, |coordinator| {
            coordinator.issue_earned_permit(assignment_id, permit_id, time, verifier)
        })
    }

    fn commit<T>(
        &mut self,
        event: &EventDto,
        mutate: impl FnOnce(&mut WorkCoordinator) -> Result<T, WorkError>,
    ) -> Result<T, WorkStoreError> {
        self.ensure_admission_open()?;
        let mut next = self.coordinator.clone();
        let result = mutate(&mut next)?;
        if next == self.coordinator {
            return Ok(result);
        }
        self.append_event(event)?;
        self.coordinator = next;
        Ok(result)
    }

    fn commit_prepared_assignment(
        &mut self,
        prepared: &PreparedAssignment,
    ) -> Result<(), WorkStoreError> {
        let mut next = self.coordinator.clone();
        apply_assignment(&mut next, prepared)?;
        let event = EventDto::Assignment {
            assignment: Box::new(AssignmentDto::from(prepared)),
        };
        self.append_event(&event)?;
        if let Err(error) = self.clear_pending_slots() {
            self.poisoned = true;
            return Err(error);
        }
        self.coordinator = next;
        self.pending = None;
        Ok(())
    }

    fn append_event(&mut self, event: &EventDto) -> Result<(), WorkStoreError> {
        let (next_sequence, payload) = self.encode_event(event)?;
        let checksum = match append_frame(&mut self.journal, *JOURNAL_MAGIC, &payload, true) {
            Ok(checksum) => checksum,
            Err(error @ WorkStoreError::IndeterminatePersistence { .. }) => {
                self.poisoned = true;
                return Err(error);
            }
            Err(error) => return Err(error),
        };
        self.previous_checksum = checksum;
        self.next_sequence = next_sequence;
        Ok(())
    }

    fn encode_event(&self, event: &EventDto) -> Result<(u64, Vec<u8>), WorkStoreError> {
        let next_sequence = self
            .next_sequence
            .checked_add(1)
            .ok_or(WorkStoreError::SequenceExhausted)?;
        let envelope = JournalEnvelope {
            version: FORMAT_VERSION,
            sequence: self.next_sequence,
            previous_checksum: self.previous_checksum,
            event: event.clone(),
        };
        let payload = serde_json::to_vec(&envelope)
            .map_err(|error| WorkStoreError::Encoding(error.to_string()))?;
        if payload.len() as u64 > MAX_WORK_RECOVERY_EVENT_BYTES {
            return Err(WorkStoreError::EventTooLarge);
        }
        Ok((next_sequence, payload))
    }

    fn ensure_event_appendable(&self, event: &EventDto) -> Result<(), WorkStoreError> {
        let (_, payload) = self.encode_event(event)?;
        let additional_bytes = frame_length(payload.len() as u64)?;
        ensure_journal_room(self.journal.metadata()?.len(), additional_bytes)
    }

    fn persist_pending(&mut self, prepared: &PreparedAssignment) -> Result<(), WorkStoreError> {
        let envelope = PendingEnvelope {
            version: FORMAT_VERSION,
            expected_sequence: self.next_sequence,
            previous_checksum: self.previous_checksum,
            assignment: AssignmentDto::from(prepared),
        };
        let payload = serde_json::to_vec(&envelope)
            .map_err(|error| WorkStoreError::Encoding(error.to_string()))?;
        if payload.len() as u64 > MAX_WORK_RECOVERY_EVENT_BYTES {
            return Err(WorkStoreError::EventTooLarge);
        }
        let temporary_path = self.directory.join(PENDING_TEMP_FILE);
        if self.pending_slot.metadata()?.len() != 0
            || (temporary_path.try_exists()? && temporary_path.metadata()?.len() != 0)
        {
            return Err(WorkStoreError::CorruptPending(
                "unexpected prepared-assignment artifact while admission was open".into(),
            ));
        }
        // The slot pathname is created at genesis and required by every open.
        // A missing entry can therefore never mean "no intent". Overwrite and
        // sync that existing inode before a verifier may consume a source.
        if let Err(error) = write_pending_slot(&mut self.pending_slot, &payload) {
            self.poisoned = true;
            return Err(error);
        }
        match read_pending_slot(&mut self.pending_slot) {
            Ok(Some(persisted)) if persisted == envelope => {}
            Ok(_) => {
                self.poisoned = true;
                return Err(WorkStoreError::CorruptPending(
                    "persisted prepared assignment changed after sync".into(),
                ));
            }
            Err(error) => {
                self.poisoned = true;
                return Err(error);
            }
        }
        Ok(())
    }

    fn clear_pending_slots(&mut self) -> Result<(), WorkStoreError> {
        clear_pending_slots(&mut self.pending_slot, &self.directory)
    }

    fn ensure_usable(&self) -> Result<(), WorkStoreError> {
        if self.poisoned {
            Err(WorkStoreError::StorePoisoned)
        } else {
            Ok(())
        }
    }

    fn ensure_admission_open(&self) -> Result<(), WorkStoreError> {
        self.ensure_usable()?;
        if let Some(pending) = &self.pending {
            Err(WorkStoreError::RecoveryPending(pending.assignment_id))
        } else {
            Ok(())
        }
    }
}

fn apply_assignment<S>(
    coordinator: &mut WorkCoordinator<S>,
    prepared: &PreparedAssignment<S>,
) -> Result<(), WorkError>
where
    S: AsRef<str> + Clone + Eq + Ord,
{
    let mut persisted = PersistedAuthorization;
    coordinator.assign(
        prepared.assignment_id,
        prepared.manifest.clone(),
        prepared.funding.clone(),
        prepared.capacity.clone(),
        prepared.parties,
        prepared.time.clone(),
        &mut persisted,
    )
}

struct PersistedAuthorization;

impl WorkAssignmentVerifier for PersistedAuthorization {
    fn verify_and_consume_assignment(
        &mut self,
        _canonical_assignment: &[u8],
        _time: &AuthenticatedWorkTime,
    ) -> Result<(), WorkAssignmentRejection> {
        Ok(())
    }
}

impl WorkTransitionVerifier for PersistedAuthorization {
    fn verify_authenticated_work_transition(
        &self,
        _canonical_transition: &[u8],
        _time: &AuthenticatedWorkTime,
    ) -> bool {
        true
    }
}

#[derive(Debug)]
struct LoadedJournal<S = &'static str> {
    coordinator: WorkCoordinator<S>,
    next_sequence: u64,
    previous_checksum: u64,
    valid_length: u64,
    retained_event_link: Option<EventLink>,
}

#[derive(Debug)]
struct EventLink {
    previous_checksum: u64,
    assignment: Option<AssignmentDto>,
}

fn resolve_pending<S, R>(
    envelope: Option<&PendingEnvelope>,
    loaded: &LoadedJournal<S>,
    resolver: &mut R,
) -> Result<(Option<PreparedAssignment<S>>, bool), WorkStoreError>
where
    S: AsRef<str> + Clone + Eq + Ord,
    R: FnMut(&str) -> Result<S, WorkStoreError>,
{
    let Some(envelope) = envelope else {
        return Ok((None, false));
    };
    if envelope.expected_sequence == loaded.next_sequence
        && envelope.previous_checksum == loaded.previous_checksum
    {
        let prepared = envelope
            .assignment
            .to_runtime(resolver)
            .map_err(|error| match error {
                WorkStoreError::Work(error) => WorkStoreError::CorruptPending(format!(
                    "prepared assignment is malformed: {error}"
                )),
                error => error,
            })?;
        let mut preflight = loaded.coordinator.clone();
        apply_assignment(&mut preflight, &prepared).map_err(|error| {
            WorkStoreError::CorruptPending(format!(
                "prepared assignment fails deterministic preflight: {error}"
            ))
        })?;
        if preflight == loaded.coordinator {
            return Err(WorkStoreError::CorruptPending(
                "prepared assignment is already present without its journal event".into(),
            ));
        }
        Ok((Some(prepared), false))
    } else if envelope.expected_sequence < loaded.next_sequence
        && envelope.previous_checksum
            == loaded
                .retained_event_link
                .as_ref()
                .map_or(u64::MAX, |link| link.previous_checksum)
        && loaded
            .retained_event_link
            .as_ref()
            .and_then(|link| link.assignment.as_ref())
            == Some(&envelope.assignment)
    {
        Ok((None, true))
    } else {
        Err(WorkStoreError::CorruptPending(
            "prepared assignment is not bound to the recovered journal head".into(),
        ))
    }
}

#[allow(clippy::too_many_lines)]
fn load_journal<S, R>(
    journal: &mut File,
    retained_event_sequence: Option<u64>,
    resolver: &mut R,
) -> Result<LoadedJournal<S>, WorkStoreError>
where
    S: AsRef<str> + Clone + Eq + Ord,
    R: FnMut(&str) -> Result<S, WorkStoreError>,
{
    let file_length = journal.metadata()?.len();
    journal.seek(SeekFrom::Start(0))?;
    let mut coordinator = None;
    let mut valid_length = 0_u64;
    let mut expected_sequence = 0_u64;
    let mut expected_previous_checksum = 0_u64;
    let mut retained_event_link = None;

    while valid_length < file_length {
        let frame_start = valid_length;
        let remaining = file_length - frame_start;
        if remaining < HEADER_BYTES {
            validate_incomplete_header(journal, *JOURNAL_MAGIC, frame_start, remaining)?;
            break;
        }
        let (payload, expected_checksum, complete_length) =
            match read_frame(journal, *JOURNAL_MAGIC, frame_start, remaining, "journal") {
                Ok(frame) => frame,
                Err(WorkStoreError::Io(error)) if error.kind() == io::ErrorKind::UnexpectedEof => {
                    break;
                }
                Err(error) => return Err(error),
            };
        let actual_checksum = checksum(&payload);
        if actual_checksum != expected_checksum {
            return Err(WorkStoreError::CorruptJournal(format!(
                "checksum mismatch at byte {frame_start}"
            )));
        }
        let version = decode_version(&payload, "journal")?;
        if version != FORMAT_VERSION {
            return Err(WorkStoreError::UnsupportedVersion(version));
        }
        let envelope: JournalEnvelope = serde_json::from_slice(&payload).map_err(|error| {
            WorkStoreError::CorruptJournal(format!("invalid event at byte {frame_start}: {error}"))
        })?;
        let canonical_payload = serde_json::to_vec(&envelope).map_err(|error| {
            WorkStoreError::CorruptJournal(format!(
                "event at byte {frame_start} cannot be canonically encoded: {error}"
            ))
        })?;
        if canonical_payload != payload {
            return Err(WorkStoreError::CorruptJournal(format!(
                "event at byte {frame_start} is not canonically encoded"
            )));
        }
        if envelope.sequence != expected_sequence {
            return Err(WorkStoreError::CorruptJournal(format!(
                "event sequence {} does not equal expected {expected_sequence}",
                envelope.sequence
            )));
        }
        if envelope.previous_checksum != expected_previous_checksum {
            return Err(WorkStoreError::CorruptJournal(format!(
                "event {} is not linked to its predecessor",
                envelope.sequence
            )));
        }
        if envelope.sequence == 0 {
            let EventDto::Genesis { limits } = &envelope.event else {
                return Err(WorkStoreError::CorruptJournal(
                    "first event is not genesis".into(),
                ));
            };
            let runtime_limits = limits.to_runtime().map_err(|error| {
                WorkStoreError::CorruptJournal(format!("invalid genesis limits: {error}"))
            })?;
            coordinator = Some(
                WorkCoordinator::<S>::with_limits_for_strings(runtime_limits).map_err(|error| {
                    WorkStoreError::CorruptJournal(format!("invalid genesis limits: {error}"))
                })?,
            );
        } else {
            if matches!(envelope.event, EventDto::Genesis { .. }) {
                return Err(WorkStoreError::CorruptJournal(
                    "genesis appeared after event zero".into(),
                ));
            }
            let state = coordinator.as_mut().ok_or_else(|| {
                WorkStoreError::CorruptJournal("journal has no genesis state".into())
            })?;
            replay_event(state, &envelope.event, resolver).map_err(|error| match error {
                WorkStoreError::Work(error) => WorkStoreError::CorruptJournal(format!(
                    "event {} failed deterministic replay: {error}",
                    envelope.sequence
                )),
                error => error,
            })?;
        }
        if retained_event_sequence == Some(envelope.sequence) {
            retained_event_link = Some(EventLink {
                previous_checksum: envelope.previous_checksum,
                assignment: match &envelope.event {
                    EventDto::Assignment { assignment } => Some((**assignment).clone()),
                    _ => None,
                },
            });
        }
        expected_sequence = expected_sequence
            .checked_add(1)
            .ok_or(WorkStoreError::SequenceExhausted)?;
        expected_previous_checksum = actual_checksum;
        valid_length = frame_start
            .checked_add(complete_length)
            .ok_or_else(|| WorkStoreError::CorruptJournal("journal offset overflow".into()))?;
    }

    let coordinator = coordinator.ok_or_else(|| {
        WorkStoreError::CorruptJournal("journal contains no complete genesis frame".into())
    })?;
    Ok(LoadedJournal {
        coordinator,
        next_sequence: expected_sequence,
        previous_checksum: expected_previous_checksum,
        valid_length,
        retained_event_link,
    })
}

fn replay_event<S, R>(
    coordinator: &mut WorkCoordinator<S>,
    event: &EventDto,
    resolver: &mut R,
) -> Result<(), WorkStoreError>
where
    S: AsRef<str> + Clone + Eq + Ord,
    R: FnMut(&str) -> Result<S, WorkStoreError>,
{
    let persisted = PersistedAuthorization;
    match event {
        EventDto::Genesis { .. } => Err(WorkError::InvalidCoordinatorLimits.into()),
        EventDto::AllowRunner { runner } => {
            let runner = recovery_runner(runner, resolver)?;
            Ok(coordinator.try_allow_runner(runner)?)
        }
        EventDto::Assignment { assignment } => {
            let prepared = assignment.to_runtime(resolver)?;
            Ok(apply_assignment(coordinator, &prepared)?)
        }
        EventDto::Evidence {
            assignment_id,
            evidence,
            time,
        } => Ok(coordinator.submit_evidence(
            WorkId::new(*assignment_id)?,
            evidence.to_runtime()?,
            time.to_runtime()?,
            &persisted,
        )?),
        EventDto::Vote {
            assignment_id,
            verifier,
            decision,
            time,
        } => {
            coordinator.validate(
                WorkId::new(*assignment_id)?,
                OperatorId::from_policy_digest(*verifier)?,
                decision.to_runtime(),
                time.to_runtime()?,
                &persisted,
            )?;
            Ok(())
        }
        EventDto::Permit {
            assignment_id,
            permit_id,
            time,
        } => {
            coordinator.issue_earned_permit(
                WorkId::new(*assignment_id)?,
                WorkId::new(*permit_id)?,
                time.to_runtime()?,
                &persisted,
            )?;
            Ok(())
        }
    }
}

fn append_frame(
    file: &mut File,
    magic: [u8; 8],
    payload: &[u8],
    enforce_journal_quota: bool,
) -> Result<u64, WorkStoreError> {
    if payload.len() as u64 > MAX_WORK_RECOVERY_EVENT_BYTES {
        return Err(WorkStoreError::EventTooLarge);
    }
    let frame_length = frame_length(payload.len() as u64)?;
    let original_length = file.metadata()?.len();
    if enforce_journal_quota {
        ensure_journal_room(original_length, frame_length)?;
    }
    file.seek(SeekFrom::End(0))?;
    let expected_checksum = checksum(payload);
    let write_result = (|| -> io::Result<()> {
        file.write_all(&magic)?;
        file.write_all(&(payload.len() as u64).to_le_bytes())?;
        file.write_all(&(!(payload.len() as u64)).to_le_bytes())?;
        file.write_all(payload)?;
        file.write_all(&expected_checksum.to_le_bytes())?;
        file.sync_all()
    })();
    if let Err(write_error) = write_result {
        if let Err(rollback_error) = file.set_len(original_length).and_then(|()| file.sync_all()) {
            return Err(WorkStoreError::IndeterminatePersistence {
                write_error,
                rollback_error,
            });
        }
        return Err(WorkStoreError::Io(write_error));
    }
    Ok(expected_checksum)
}

fn write_new_frame(file: &mut File, magic: [u8; 8], payload: &[u8]) -> Result<(), WorkStoreError> {
    if payload.len() as u64 > MAX_WORK_RECOVERY_EVENT_BYTES {
        return Err(WorkStoreError::EventTooLarge);
    }
    let expected_checksum = checksum(payload);
    file.write_all(&magic)?;
    file.write_all(&(payload.len() as u64).to_le_bytes())?;
    file.write_all(&(!(payload.len() as u64)).to_le_bytes())?;
    file.write_all(payload)?;
    file.write_all(&expected_checksum.to_le_bytes())?;
    file.sync_all()?;
    Ok(())
}

fn write_pending_slot(file: &mut File, payload: &[u8]) -> Result<(), WorkStoreError> {
    file.seek(SeekFrom::Start(0))?;
    file.set_len(0)?;
    write_new_frame(file, *PENDING_MAGIC, payload)
}

fn read_pending_artifacts(
    pending_slot: &mut File,
    directory: &Path,
) -> Result<Option<PendingEnvelope>, WorkStoreError> {
    let temporary_path = directory.join(PENDING_TEMP_FILE);
    let pending = read_pending_slot(pending_slot)?;
    let temporary = if temporary_path.try_exists()? {
        let mut temporary_file = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&temporary_path)?;
        read_pending_slot(&mut temporary_file)?
    } else {
        None
    };

    match (pending, temporary) {
        (None, None) => Ok(None),
        (Some(pending), None) => Ok(Some(pending)),
        (None, Some(temporary)) => {
            let payload = serde_json::to_vec(&temporary)
                .map_err(|error| WorkStoreError::Encoding(error.to_string()))?;
            write_pending_slot(pending_slot, &payload)?;
            Ok(Some(temporary))
        }
        (Some(pending), Some(temporary)) => {
            if pending != temporary {
                return Err(WorkStoreError::CorruptPending(
                    "prepared marker and retained temporary marker disagree".into(),
                ));
            }
            Ok(Some(pending))
        }
    }
}

#[cfg(test)]
fn read_pending(path: &Path) -> Result<PendingEnvelope, WorkStoreError> {
    let mut file = File::open(path)?;
    read_pending_slot(&mut file)?.ok_or_else(|| {
        WorkStoreError::CorruptPending("prepared-intent slot is unexpectedly empty".into())
    })
}

fn read_pending_slot(file: &mut File) -> Result<Option<PendingEnvelope>, WorkStoreError> {
    let length = file.metadata()?.len();
    if length == 0 {
        return Ok(None);
    }
    let maximum = frame_length(MAX_WORK_RECOVERY_EVENT_BYTES)?;
    if length > maximum || length < HEADER_BYTES + TRAILER_BYTES {
        return Err(WorkStoreError::CorruptPending(
            "prepared frame length is outside its fixed bound".into(),
        ));
    }
    file.seek(SeekFrom::Start(0))?;
    let (payload, expected_checksum, complete_length) =
        read_frame(file, *PENDING_MAGIC, 0, length, "pending")?;
    if complete_length != length {
        return Err(WorkStoreError::CorruptPending(
            "prepared file contains trailing bytes".into(),
        ));
    }
    if checksum(&payload) != expected_checksum {
        return Err(WorkStoreError::CorruptPending(
            "prepared frame checksum mismatch".into(),
        ));
    }
    let version = decode_version(&payload, "pending")?;
    if version != FORMAT_VERSION {
        return Err(WorkStoreError::UnsupportedVersion(version));
    }
    let envelope: PendingEnvelope = serde_json::from_slice(&payload).map_err(|error| {
        WorkStoreError::CorruptPending(format!("invalid prepared assignment: {error}"))
    })?;
    let canonical_payload = serde_json::to_vec(&envelope).map_err(|error| {
        WorkStoreError::CorruptPending(format!(
            "prepared assignment cannot be canonically encoded: {error}"
        ))
    })?;
    if canonical_payload != payload {
        return Err(WorkStoreError::CorruptPending(
            "prepared assignment is not canonically encoded".into(),
        ));
    }
    Ok(Some(envelope))
}

fn read_frame(
    file: &mut File,
    magic: [u8; 8],
    frame_start: u64,
    remaining: u64,
    label: &str,
) -> Result<(Vec<u8>, u64, u64), WorkStoreError> {
    let mut actual_magic = [0_u8; 8];
    file.read_exact(&mut actual_magic)?;
    if actual_magic != magic {
        return Err(corruption(
            label,
            format!("invalid frame magic at byte {frame_start}"),
        ));
    }
    let payload_length = read_u64(file)?;
    let payload_length_complement = read_u64(file)?;
    if payload_length_complement != !payload_length {
        return Err(corruption(
            label,
            format!("frame at byte {frame_start} has an invalid protected length"),
        ));
    }
    if payload_length > MAX_WORK_RECOVERY_EVENT_BYTES {
        return Err(corruption(
            label,
            format!("frame at byte {frame_start} exceeds the event size limit"),
        ));
    }
    let complete_length = frame_length(payload_length)?;
    if complete_length > remaining {
        if label == "journal" {
            return Err(WorkStoreError::Io(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "incomplete final journal frame",
            )));
        }
        return Err(WorkStoreError::CorruptPending(
            "prepared frame is incomplete".into(),
        ));
    }
    let payload_size: usize = payload_length
        .try_into()
        .map_err(|_| WorkStoreError::EventTooLarge)?;
    let mut payload = vec![0_u8; payload_size];
    file.read_exact(&mut payload)?;
    let expected_checksum = read_u64(file)?;
    Ok((payload, expected_checksum, complete_length))
}

fn validate_incomplete_header(
    file: &mut File,
    magic: [u8; 8],
    frame_start: u64,
    remaining: u64,
) -> Result<(), WorkStoreError> {
    debug_assert!(remaining < HEADER_BYTES);
    let partial_size: usize = remaining
        .try_into()
        .map_err(|_| WorkStoreError::CorruptJournal("journal offset overflow".into()))?;
    let mut partial = vec![0_u8; partial_size];
    file.seek(SeekFrom::Start(frame_start))?;
    file.read_exact(&mut partial)?;

    let magic_prefix_length = partial.len().min(magic.len());
    if partial[..magic_prefix_length] != magic[..magic_prefix_length] {
        return Err(WorkStoreError::CorruptJournal(format!(
            "invalid incomplete frame magic at byte {frame_start}"
        )));
    }

    let protected_length_offset = magic.len() + size_of::<u64>();
    if partial.len() >= protected_length_offset {
        let mut length_bytes = [0_u8; 8];
        length_bytes.copy_from_slice(&partial[magic.len()..protected_length_offset]);
        let payload_length = u64::from_le_bytes(length_bytes);
        if payload_length > MAX_WORK_RECOVERY_EVENT_BYTES {
            return Err(WorkStoreError::CorruptJournal(format!(
                "incomplete frame at byte {frame_start} exceeds the event size limit"
            )));
        }
        let expected_complement = (!payload_length).to_le_bytes();
        let present_complement = &partial[protected_length_offset..];
        if present_complement != &expected_complement[..present_complement.len()] {
            return Err(WorkStoreError::CorruptJournal(format!(
                "invalid incomplete protected length at byte {frame_start}"
            )));
        }
    }
    Ok(())
}

fn corruption(label: &str, reason: String) -> WorkStoreError {
    if label == "journal" {
        WorkStoreError::CorruptJournal(reason)
    } else {
        WorkStoreError::CorruptPending(reason)
    }
}

fn decode_version(payload: &[u8], label: &str) -> Result<u16, WorkStoreError> {
    #[derive(Deserialize)]
    struct VersionProbe {
        version: u16,
    }
    serde_json::from_slice::<VersionProbe>(payload)
        .map(|probe| probe.version)
        .map_err(|error| corruption(label, format!("record has no valid version: {error}")))
}

fn frame_length(payload_length: u64) -> Result<u64, WorkStoreError> {
    HEADER_BYTES
        .checked_add(payload_length)
        .and_then(|length| length.checked_add(TRAILER_BYTES))
        .ok_or(WorkStoreError::EventTooLarge)
}

fn ensure_journal_room(current_bytes: u64, additional_bytes: u64) -> Result<(), WorkStoreError> {
    let required_bytes = current_bytes.saturating_add(additional_bytes);
    if required_bytes > MAX_WORK_RECOVERY_JOURNAL_BYTES {
        Err(WorkStoreError::JournalQuotaExceeded {
            current_bytes,
            required_bytes,
            maximum_bytes: MAX_WORK_RECOVERY_JOURNAL_BYTES,
        })
    } else {
        Ok(())
    }
}

fn read_u64(file: &mut File) -> Result<u64, WorkStoreError> {
    let mut bytes = [0_u8; 8];
    file.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn checksum(bytes: &[u8]) -> u64 {
    // FNV-1a detects corruption/torn writes; this is not an authenticity claim.
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0100_0000_01b3);
    }
    value
}

fn clear_pending_slots(pending_slot: &mut File, directory: &Path) -> Result<(), WorkStoreError> {
    clear_pending_slot(pending_slot)?;
    let temporary_path = directory.join(PENDING_TEMP_FILE);
    if temporary_path.try_exists()? {
        let mut temporary = OpenOptions::new()
            .read(true)
            .write(true)
            .open(temporary_path)?;
        clear_pending_slot(&mut temporary)?;
    }
    Ok(())
}

fn clear_pending_slot(slot: &mut File) -> Result<(), WorkStoreError> {
    slot.set_len(0)?;
    slot.sync_all()?;
    slot.seek(SeekFrom::Start(0))?;
    Ok(())
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> Result<(), WorkStoreError> {
    File::open(directory)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> Result<(), WorkStoreError> {
    Ok(())
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct JournalEnvelope {
    version: u16,
    sequence: u64,
    previous_checksum: u64,
    event: EventDto,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PendingEnvelope {
    version: u16,
    expected_sequence: u64,
    previous_checksum: u64,
    assignment: AssignmentDto,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
enum EventDto {
    Genesis {
        limits: LimitsDto,
    },
    AllowRunner {
        runner: String,
    },
    Assignment {
        assignment: Box<AssignmentDto>,
    },
    Evidence {
        assignment_id: u128,
        evidence: EvidenceDto,
        time: TimeDto,
    },
    Vote {
        assignment_id: u128,
        verifier: [u8; 32],
        decision: DecisionDto,
        time: TimeDto,
    },
    Permit {
        assignment_id: u128,
        permit_id: u128,
        time: TimeDto,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(clippy::struct_field_names)]
struct LimitsDto {
    max_allowlisted_runners: u64,
    max_assignments: u64,
    max_tombstones: u64,
    max_retained_control_bytes: u64,
}

impl From<WorkCoordinatorLimits> for LimitsDto {
    fn from(value: WorkCoordinatorLimits) -> Self {
        Self {
            max_allowlisted_runners: value.max_allowlisted_runners as u64,
            max_assignments: value.max_assignments as u64,
            max_tombstones: value.max_tombstones as u64,
            max_retained_control_bytes: value.max_retained_control_bytes,
        }
    }
}

impl LimitsDto {
    fn to_runtime(self) -> Result<WorkCoordinatorLimits, WorkError> {
        Ok(WorkCoordinatorLimits {
            max_allowlisted_runners: self
                .max_allowlisted_runners
                .try_into()
                .map_err(|_| WorkError::ArithmeticOverflow)?,
            max_assignments: self
                .max_assignments
                .try_into()
                .map_err(|_| WorkError::ArithmeticOverflow)?,
            max_tombstones: self
                .max_tombstones
                .try_into()
                .map_err(|_| WorkError::ArithmeticOverflow)?,
            max_retained_control_bytes: self.max_retained_control_bytes,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AssignmentDto {
    assignment_id: u128,
    manifest: ManifestDto,
    funding: FundingDto,
    capacity: CapacityDto,
    parties: PartiesDto,
    time: TimeDto,
}

impl From<&PreparedAssignment> for AssignmentDto {
    fn from(value: &PreparedAssignment) -> Self {
        Self {
            assignment_id: value.assignment_id.get(),
            manifest: ManifestDto::from(&value.manifest),
            funding: FundingDto::from(value.funding),
            capacity: CapacityDto::from(value.capacity),
            parties: PartiesDto::from(value.parties),
            time: TimeDto::from(&value.time),
        }
    }
}

impl AssignmentDto {
    fn to_runtime<S, R>(&self, resolver: &mut R) -> Result<PreparedAssignment<S>, WorkStoreError>
    where
        S: AsRef<str> + Clone + Eq + Ord,
        R: FnMut(&str) -> Result<S, WorkStoreError>,
    {
        Ok(PreparedAssignment {
            assignment_id: WorkId::new(self.assignment_id)?,
            manifest: self.manifest.to_runtime(resolver)?,
            funding: self.funding.to_runtime(resolver)?,
            capacity: self.capacity.to_runtime(resolver)?,
            parties: self.parties.to_runtime()?,
            time: self.time.to_runtime()?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestDto {
    manifest_id: u128,
    requester: [u8; 32],
    runner: String,
    resource: ResourceDto,
    compatibility: String,
    issuance_ceiling: u128,
    deadline_ms: u64,
    max_copies: u16,
    input_commitment: [u8; 32],
    output_schema_commitment: [u8; 32],
    data_policy: DataPolicyDto,
    verification: VerificationDto,
}

impl From<&WorkUnitManifest> for ManifestDto {
    fn from(value: &WorkUnitManifest) -> Self {
        Self {
            manifest_id: value.manifest_id.get(),
            requester: *value.requester.as_bytes(),
            runner: value.runner.as_str().to_owned(),
            resource: ResourceDto::from(value.resource),
            compatibility: value.compatibility.as_str().to_owned(),
            issuance_ceiling: value.issuance_ceiling,
            deadline_ms: value.deadline_ms,
            max_copies: value.max_copies,
            input_commitment: value.input_commitment,
            output_schema_commitment: value.output_schema_commitment,
            data_policy: DataPolicyDto::from(value.data_policy),
            verification: VerificationDto::from(&value.verification),
        }
    }
}

impl ManifestDto {
    fn to_runtime<S, R>(&self, resolver: &mut R) -> Result<WorkUnitManifest<S>, WorkStoreError>
    where
        S: AsRef<str> + Clone + Eq + Ord,
        R: FnMut(&str) -> Result<S, WorkStoreError>,
    {
        Ok(WorkUnitManifest {
            manifest_id: WorkId::new(self.manifest_id)?,
            requester: OperatorId::from_policy_digest(self.requester)?,
            runner: recovery_runner(&self.runner, resolver)?,
            resource: self.resource.to_runtime(),
            compatibility: recovery_compatibility(&self.compatibility, resolver)?,
            issuance_ceiling: self.issuance_ceiling,
            deadline_ms: self.deadline_ms,
            max_copies: self.max_copies,
            input_commitment: self.input_commitment,
            output_schema_commitment: self.output_schema_commitment,
            data_policy: self.data_policy.to_runtime(),
            verification: self.verification.to_runtime(resolver)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct VerificationDto {
    roster: Vec<[u8; 32]>,
    quorum: u64,
    max_byzantine: u64,
    max_unavailable: u64,
    comparator: String,
}

impl From<&VerificationPolicy> for VerificationDto {
    fn from(value: &VerificationPolicy) -> Self {
        Self {
            roster: value
                .roster
                .iter()
                .map(|operator| *operator.as_bytes())
                .collect(),
            quorum: value.quorum as u64,
            max_byzantine: value.max_byzantine as u64,
            max_unavailable: value.max_unavailable as u64,
            comparator: value.comparator.to_owned(),
        }
    }
}

impl VerificationDto {
    fn to_runtime<S, R>(&self, resolver: &mut R) -> Result<VerificationPolicy<S>, WorkStoreError>
    where
        S: AsRef<str> + Clone + Eq + Ord,
        R: FnMut(&str) -> Result<S, WorkStoreError>,
    {
        let roster = self
            .roster
            .iter()
            .map(|bytes| OperatorId::from_policy_digest(*bytes))
            .collect::<Result<_, _>>()?;
        Ok(VerificationPolicy {
            roster,
            quorum: self
                .quorum
                .try_into()
                .map_err(|_| WorkError::ArithmeticOverflow)?,
            max_byzantine: self
                .max_byzantine
                .try_into()
                .map_err(|_| WorkError::ArithmeticOverflow)?,
            max_unavailable: self
                .max_unavailable
                .try_into()
                .map_err(|_| WorkError::ArithmeticOverflow)?,
            comparator: recovery_comparator(&self.comparator, resolver)?,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct FundingDto {
    budget_id: u128,
    requester: [u8; 32],
    resource: ResourceDto,
    compatibility: String,
    max_units: u128,
    terminal_horizon_ms: u64,
    anchor_final: bool,
}

impl From<FundingAuthorization> for FundingDto {
    fn from(value: FundingAuthorization) -> Self {
        Self {
            budget_id: value.budget_id.get(),
            requester: *value.requester.as_bytes(),
            resource: ResourceDto::from(value.resource),
            compatibility: value.compatibility.as_str().to_owned(),
            max_units: value.max_units,
            terminal_horizon_ms: value.terminal_horizon_ms,
            anchor_final: value.anchor_final,
        }
    }
}

impl FundingDto {
    fn to_runtime<S, R>(&self, resolver: &mut R) -> Result<FundingAuthorization<S>, WorkStoreError>
    where
        S: AsRef<str> + Clone + Eq + Ord,
        R: FnMut(&str) -> Result<S, WorkStoreError>,
    {
        Ok(FundingAuthorization {
            budget_id: WorkId::new(self.budget_id)?,
            requester: OperatorId::from_policy_digest(self.requester)?,
            resource: self.resource.to_runtime(),
            compatibility: recovery_compatibility(&self.compatibility, resolver)?,
            max_units: self.max_units,
            terminal_horizon_ms: self.terminal_horizon_ms,
            anchor_final: self.anchor_final,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CapacityDto {
    reservation_id: u128,
    provider: [u8; 32],
    resource: ResourceDto,
    compatibility: String,
    window_start_ms: u64,
    window_end_ms: u64,
    ledger_generation: u64,
    finality: CapacityFinalityDto,
}

impl From<ProviderCapacityAuthorization> for CapacityDto {
    fn from(value: ProviderCapacityAuthorization) -> Self {
        Self {
            reservation_id: value.reservation_id.get(),
            provider: *value.provider.as_bytes(),
            resource: ResourceDto::from(value.resource),
            compatibility: value.compatibility.as_str().to_owned(),
            window_start_ms: value.window_start_ms,
            window_end_ms: value.window_end_ms,
            ledger_generation: value.ledger_generation,
            finality: CapacityFinalityDto::from(value.finality),
        }
    }
}

impl CapacityDto {
    fn to_runtime<S, R>(
        &self,
        resolver: &mut R,
    ) -> Result<ProviderCapacityAuthorization<S>, WorkStoreError>
    where
        S: AsRef<str> + Clone + Eq + Ord,
        R: FnMut(&str) -> Result<S, WorkStoreError>,
    {
        Ok(ProviderCapacityAuthorization {
            reservation_id: WorkId::new(self.reservation_id)?,
            provider: OperatorId::from_policy_digest(self.provider)?,
            resource: self.resource.to_runtime(),
            compatibility: recovery_compatibility(&self.compatibility, resolver)?,
            window_start_ms: self.window_start_ms,
            window_end_ms: self.window_end_ms,
            ledger_generation: self.ledger_generation,
            finality: self.finality.to_runtime(),
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PartiesDto {
    scheduler: [u8; 32],
    provider: [u8; 32],
    beneficiary: [u8; 32],
}

impl From<AssignmentParties> for PartiesDto {
    fn from(value: AssignmentParties) -> Self {
        Self {
            scheduler: *value.scheduler.as_bytes(),
            provider: *value.provider.as_bytes(),
            beneficiary: *value.beneficiary.as_bytes(),
        }
    }
}

impl PartiesDto {
    fn to_runtime(self) -> Result<AssignmentParties, WorkError> {
        Ok(AssignmentParties {
            scheduler: OperatorId::from_policy_digest(self.scheduler)?,
            provider: OperatorId::from_policy_digest(self.provider)?,
            beneficiary: OperatorId::from_policy_digest(self.beneficiary)?,
        })
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EvidenceDto {
    provider: [u8; 32],
    output_commitment: [u8; 32],
    claimed_units: u128,
    submitted_at_ms: u64,
}

impl From<WorkEvidence> for EvidenceDto {
    fn from(value: WorkEvidence) -> Self {
        Self {
            provider: *value.provider.as_bytes(),
            output_commitment: value.output_commitment,
            claimed_units: value.claimed_units,
            submitted_at_ms: value.submitted_at_ms,
        }
    }
}

impl EvidenceDto {
    fn to_runtime(self) -> Result<WorkEvidence, WorkError> {
        Ok(WorkEvidence {
            provider: OperatorId::from_policy_digest(self.provider)?,
            output_commitment: self.output_commitment,
            claimed_units: self.claimed_units,
            submitted_at_ms: self.submitted_at_ms,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TimeDto {
    unix_ms: u64,
    authority_epoch: u64,
    evidence: Vec<u8>,
}

impl From<&AuthenticatedWorkTime> for TimeDto {
    fn from(value: &AuthenticatedWorkTime) -> Self {
        Self {
            unix_ms: value.unix_ms,
            authority_epoch: value.authority_epoch,
            evidence: value.evidence.clone(),
        }
    }
}

impl TimeDto {
    fn to_runtime(&self) -> Result<AuthenticatedWorkTime, WorkError> {
        AuthenticatedWorkTime::new(self.unix_ms, self.authority_epoch, self.evidence.clone())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ResourceDto {
    SharedStore,
    Bandwidth,
    Cpu,
    Gpu,
}

impl From<ResourceKind> for ResourceDto {
    fn from(value: ResourceKind) -> Self {
        match value {
            ResourceKind::SharedStore => Self::SharedStore,
            ResourceKind::Bandwidth => Self::Bandwidth,
            ResourceKind::Cpu => Self::Cpu,
            ResourceKind::Gpu => Self::Gpu,
        }
    }
}

impl ResourceDto {
    const fn to_runtime(self) -> ResourceKind {
        match self {
            Self::SharedStore => ResourceKind::SharedStore,
            Self::Bandwidth => ResourceKind::Bandwidth,
            Self::Cpu => ResourceKind::Cpu,
            Self::Gpu => ResourceKind::Gpu,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum DataPolicyDto {
    PublicNonSensitive,
    CiphertextOnly,
}

impl From<DataPolicy> for DataPolicyDto {
    fn from(value: DataPolicy) -> Self {
        match value {
            DataPolicy::PublicNonSensitive => Self::PublicNonSensitive,
            DataPolicy::CiphertextOnly => Self::CiphertextOnly,
        }
    }
}

impl DataPolicyDto {
    const fn to_runtime(self) -> DataPolicy {
        match self {
            Self::PublicNonSensitive => DataPolicy::PublicNonSensitive,
            Self::CiphertextOnly => DataPolicy::CiphertextOnly,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CapacityFinalityDto {
    Proposed,
    InstallationLedgerCommitted,
}

impl From<CapacityFinality> for CapacityFinalityDto {
    fn from(value: CapacityFinality) -> Self {
        match value {
            CapacityFinality::Proposed => Self::Proposed,
            CapacityFinality::InstallationLedgerCommitted => Self::InstallationLedgerCommitted,
        }
    }
}

impl CapacityFinalityDto {
    const fn to_runtime(self) -> CapacityFinality {
        match self {
            Self::Proposed => CapacityFinality::Proposed,
            Self::InstallationLedgerCommitted => CapacityFinality::InstallationLedgerCommitted,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
enum DecisionDto {
    Accept { accepted_units: u128 },
    Reject,
    Inconclusive,
}

impl From<ValidationDecision> for DecisionDto {
    fn from(value: ValidationDecision) -> Self {
        match value {
            ValidationDecision::Accept { accepted_units } => Self::Accept { accepted_units },
            ValidationDecision::Reject => Self::Reject,
            ValidationDecision::Inconclusive => Self::Inconclusive,
        }
    }
}

impl DecisionDto {
    const fn to_runtime(self) -> ValidationDecision {
        match self {
            Self::Accept { accepted_units } => ValidationDecision::Accept { accepted_units },
            Self::Reject => ValidationDecision::Reject,
            Self::Inconclusive => ValidationDecision::Inconclusive,
        }
    }
}

#[derive(Default)]
struct GlobalStringPool {
    values: BTreeSet<&'static str>,
    unique_bytes: u64,
}

#[derive(Default)]
struct StagedRecoveryStrings {
    values: BTreeMap<String, Arc<str>>,
    unique_bytes: u64,
}

static RECOVERY_STRING_POOL: OnceLock<Mutex<GlobalStringPool>> = OnceLock::new();

fn recovery_runner<S, R>(value: &str, resolver: &mut R) -> Result<RunnerId<S>, WorkStoreError>
where
    S: AsRef<str>,
    R: FnMut(&str) -> Result<S, WorkStoreError>,
{
    validate_identifier(value, 96, b"-_.:/", WorkError::InvalidRunnerId)?;
    Ok(RunnerId::new(resolver(value)?)?)
}

fn recovery_compatibility<S, R>(
    value: &str,
    resolver: &mut R,
) -> Result<CompatibilityClass<S>, WorkStoreError>
where
    S: AsRef<str>,
    R: FnMut(&str) -> Result<S, WorkStoreError>,
{
    validate_identifier(value, 128, b"-_.:/+", WorkError::InvalidCompatibilityClass)?;
    Ok(CompatibilityClass::new(resolver(value)?)?)
}

fn recovery_comparator<S, R>(value: &str, resolver: &mut R) -> Result<S, WorkStoreError>
where
    R: FnMut(&str) -> Result<S, WorkStoreError>,
{
    validate_identifier(value, 96, b"-_.:/", WorkError::InvalidVerifierPolicy)?;
    resolver(value)
}

impl StagedRecoveryStrings {
    fn intern(&mut self, value: &str) -> Result<Arc<str>, WorkStoreError> {
        if let Some(interned) = self.values.get(value) {
            return Ok(Arc::clone(interned));
        }
        let value_bytes: u64 =
            value
                .len()
                .try_into()
                .map_err(|_| WorkStoreError::InternPoolExhausted {
                    current_bytes: self.unique_bytes,
                    required_bytes: u64::MAX,
                    maximum_bytes: MAX_WORK_RECOVERY_INTERNED_STRING_BYTES,
                })?;
        let required_bytes = self.unique_bytes.saturating_add(value_bytes);
        if required_bytes > MAX_WORK_RECOVERY_INTERNED_STRING_BYTES {
            return Err(WorkStoreError::InternPoolExhausted {
                current_bytes: self.unique_bytes,
                required_bytes,
                maximum_bytes: MAX_WORK_RECOVERY_INTERNED_STRING_BYTES,
            });
        }
        let interned: Arc<str> = Arc::from(value);
        self.values.insert(value.to_owned(), Arc::clone(&interned));
        self.unique_bytes = required_bytes;
        Ok(interned)
    }

    fn promote_into(
        &self,
        pool: &Mutex<GlobalStringPool>,
    ) -> Result<BTreeMap<Arc<str>, &'static str>, WorkStoreError> {
        let mut pool = pool
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pool.promote(self)
    }
}

impl GlobalStringPool {
    fn promote(
        &mut self,
        staged: &StagedRecoveryStrings,
    ) -> Result<BTreeMap<Arc<str>, &'static str>, WorkStoreError> {
        self.promote_with_limit(staged, MAX_WORK_RECOVERY_INTERNED_STRING_BYTES)
    }

    fn promote_with_limit(
        &mut self,
        staged: &StagedRecoveryStrings,
        maximum_bytes: u64,
    ) -> Result<BTreeMap<Arc<str>, &'static str>, WorkStoreError> {
        let additional_bytes = staged
            .values
            .keys()
            .filter(|value| !self.values.contains(value.as_str()))
            .try_fold(0_u64, |total, value| {
                let bytes = u64::try_from(value.len()).map_err(|_| {
                    WorkStoreError::InternPoolExhausted {
                        current_bytes: self.unique_bytes,
                        required_bytes: u64::MAX,
                        maximum_bytes,
                    }
                })?;
                Ok::<_, WorkStoreError>(total.saturating_add(bytes))
            })?;
        let required_bytes = self.unique_bytes.saturating_add(additional_bytes);
        if required_bytes > maximum_bytes {
            return Err(WorkStoreError::InternPoolExhausted {
                current_bytes: self.unique_bytes,
                required_bytes,
                maximum_bytes,
            });
        }
        let mut promoted = BTreeMap::new();
        for (value, staged_value) in &staged.values {
            let interned = if let Some(interned) = self.values.get(value.as_str()) {
                *interned
            } else {
                let interned: &'static str = Box::leak(value.clone().into_boxed_str());
                self.values.insert(interned);
                interned
            };
            promoted.insert(Arc::clone(staged_value), interned);
        }
        self.unique_bytes = required_bytes;
        Ok(promoted)
    }

    #[cfg(test)]
    fn intern(&mut self, value: &str, maximum_bytes: u64) -> Result<&'static str, WorkStoreError> {
        if let Some(interned) = self.values.get(value) {
            return Ok(*interned);
        }
        let value_bytes: u64 =
            value
                .len()
                .try_into()
                .map_err(|_| WorkStoreError::InternPoolExhausted {
                    current_bytes: self.unique_bytes,
                    required_bytes: u64::MAX,
                    maximum_bytes,
                })?;
        let required_bytes = self.unique_bytes.saturating_add(value_bytes);
        if required_bytes > maximum_bytes {
            return Err(WorkStoreError::InternPoolExhausted {
                current_bytes: self.unique_bytes,
                required_bytes,
                maximum_bytes,
            });
        }
        let interned: &'static str = Box::leak(value.to_owned().into_boxed_str());
        self.values.insert(interned);
        self.unique_bytes = required_bytes;
        Ok(interned)
    }
}

fn validate_identifier(
    value: &str,
    maximum: usize,
    punctuation: &[u8],
    error: WorkError,
) -> Result<(), WorkError> {
    if value.is_empty()
        || value.len() > maximum
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || punctuation.contains(&byte))
    {
        Err(error)
    } else {
        Ok(())
    }
}

#[cfg(unix)]
mod platform_lock {
    use std::fs::{File, OpenOptions};
    use std::path::Path;

    use nix::errno::Errno;
    use nix::fcntl::{Flock, FlockArg};

    use super::WorkStoreError;

    pub(super) struct RootLock {
        _file: Flock<File>,
    }

    impl RootLock {
        pub(super) fn acquire(path: &Path) -> Result<Self, WorkStoreError> {
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)?;
            match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(file) => Ok(Self { _file: file }),
                Err((_file, error)) if error == Errno::EWOULDBLOCK => {
                    Err(WorkStoreError::AlreadyOpen(path.to_path_buf()))
                }
                Err((_file, error)) => Err(WorkStoreError::Io(std::io::Error::from_raw_os_error(
                    error as i32,
                ))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;
    use crate::{
        EarnedWorkReceipt, WorkTimeWatermark, canonical_earned_permit_transition,
        canonical_evidence_transition, canonical_validation_transition,
    };

    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(1);
    const AUTHORITY_EPOCH: u64 = 9;

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let sequence = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "wobbegong-work-recovery-{label}-{}-{sequence}",
                std::process::id()
            ));
            fs::create_dir(&path).expect("create isolated recovery fixture");
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[derive(Default)]
    struct ExactVerifier;

    impl WorkTransitionVerifier for ExactVerifier {
        fn verify_authenticated_work_transition(
            &self,
            canonical_transition: &[u8],
            time: &AuthenticatedWorkTime,
        ) -> bool {
            time.evidence == canonical_transition
        }
    }

    impl WorkAssignmentVerifier for ExactVerifier {
        fn verify_and_consume_assignment(
            &mut self,
            canonical_assignment: &[u8],
            time: &AuthenticatedWorkTime,
        ) -> Result<(), WorkAssignmentRejection> {
            if self.verify_authenticated_work_transition(canonical_assignment, time) {
                Ok(())
            } else {
                Err(WorkAssignmentRejection::InvalidProofOrPolicy)
            }
        }
    }

    struct IndeterminateVerifier;

    impl WorkAssignmentVerifier for IndeterminateVerifier {
        fn verify_and_consume_assignment(
            &mut self,
            _canonical_assignment: &[u8],
            _time: &AuthenticatedWorkTime,
        ) -> Result<(), WorkAssignmentRejection> {
            Err(WorkAssignmentRejection::Indeterminate)
        }
    }

    #[derive(Default)]
    struct ConsumeThenRetryVerifier {
        consumed_transition: Option<Vec<u8>>,
    }

    impl WorkAssignmentVerifier for ConsumeThenRetryVerifier {
        fn verify_and_consume_assignment(
            &mut self,
            canonical_assignment: &[u8],
            _time: &AuthenticatedWorkTime,
        ) -> Result<(), WorkAssignmentRejection> {
            if let Some(consumed) = &self.consumed_transition {
                assert_eq!(
                    consumed, canonical_assignment,
                    "recovery changed exact intent"
                );
                Ok(())
            } else {
                self.consumed_transition = Some(canonical_assignment.to_vec());
                Err(WorkAssignmentRejection::Indeterminate)
            }
        }
    }

    struct PanicAssignmentVerifier(Cell<bool>);

    impl WorkAssignmentVerifier for PanicAssignmentVerifier {
        fn verify_and_consume_assignment(
            &mut self,
            _canonical_assignment: &[u8],
            _time: &AuthenticatedWorkTime,
        ) -> Result<(), WorkAssignmentRejection> {
            self.0.set(true);
            panic!("rejected deterministic preflight reached external funding verifier")
        }
    }

    #[derive(Clone)]
    struct Fixture {
        assignment_id: WorkId,
        manifest: WorkUnitManifest,
        funding: FundingAuthorization,
        capacity: ProviderCapacityAuthorization,
        parties: AssignmentParties,
        verifiers: [OperatorId; 3],
    }

    fn work_id(value: u128) -> WorkId {
        WorkId::new(value).expect("nonzero test work ID")
    }

    fn operator(value: u8) -> OperatorId {
        OperatorId::from_policy_digest([value; 32]).expect("nonzero test operator")
    }

    fn fixture() -> Fixture {
        let requester = operator(1);
        let scheduler = operator(2);
        let provider = operator(3);
        let beneficiary = operator(4);
        let verifiers = [operator(5), operator(6), operator(7)];
        let compatibility = CompatibilityClass::new("cpu.test/v1").expect("valid class");
        let manifest = WorkUnitManifest {
            manifest_id: work_id(2),
            requester,
            runner: RunnerId::new("fixed.test/sha256:v1").expect("valid runner"),
            resource: ResourceKind::Cpu,
            compatibility,
            issuance_ceiling: 100,
            deadline_ms: 1_000,
            max_copies: 1,
            input_commitment: [31; 32],
            output_schema_commitment: [32; 32],
            data_policy: DataPolicy::CiphertextOnly,
            verification: VerificationPolicy {
                roster: verifiers.into_iter().collect(),
                quorum: 2,
                max_byzantine: 0,
                max_unavailable: 1,
                comparator: "exact-bytes/v1",
            },
        };
        Fixture {
            assignment_id: work_id(1),
            funding: FundingAuthorization {
                budget_id: work_id(3),
                requester,
                resource: ResourceKind::Cpu,
                compatibility,
                max_units: 100,
                terminal_horizon_ms: 1_100,
                anchor_final: true,
            },
            capacity: ProviderCapacityAuthorization {
                reservation_id: work_id(4),
                provider,
                resource: ResourceKind::Cpu,
                compatibility,
                window_start_ms: 50,
                window_end_ms: 1_200,
                ledger_generation: 3,
                finality: CapacityFinality::InstallationLedgerCommitted,
            },
            parties: AssignmentParties {
                scheduler,
                provider,
                beneficiary,
            },
            manifest,
            verifiers,
        }
    }

    fn signed(canonical: Vec<u8>, unix_ms: u64) -> AuthenticatedWorkTime {
        AuthenticatedWorkTime::new(unix_ms, AUTHORITY_EPOCH, canonical)
            .expect("valid signed test time")
    }

    fn assignment_time(fixture: &Fixture, unix_ms: u64) -> AuthenticatedWorkTime {
        signed(
            canonical_assignment_transition(
                fixture.assignment_id,
                &fixture.manifest,
                fixture.funding,
                fixture.capacity,
                fixture.parties,
                unix_ms,
                AUTHORITY_EPOCH,
            ),
            unix_ms,
        )
    }

    fn admit(
        store: &mut WorkCoordinatorStore,
        fixture: &Fixture,
        verifier: &mut impl WorkAssignmentVerifier,
    ) -> Result<(), WorkStoreError> {
        let time = assignment_time(fixture, 100);
        store.assign(
            fixture.assignment_id,
            fixture.manifest.clone(),
            fixture.funding,
            fixture.capacity,
            fixture.parties,
            time,
            verifier,
        )
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn clean_restart_reconstructs_terminal_state_replay_sets_and_receipt() {
        let directory = TestDirectory::new("roundtrip");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist fixed runner");
        let mut verifier = ExactVerifier;
        admit(&mut store, &fixture, &mut verifier).expect("persist assignment");

        let evidence = WorkEvidence {
            provider: fixture.parties.provider,
            output_commitment: [41; 32],
            claimed_units: 80,
            submitted_at_ms: 110,
        };
        let evidence_time = signed(
            canonical_evidence_transition(fixture.assignment_id, evidence, 110, AUTHORITY_EPOCH),
            110,
        );
        store
            .submit_evidence(fixture.assignment_id, evidence, evidence_time, &verifier)
            .expect("persist evidence");
        for (offset, vote_operator) in fixture.verifiers[..2].iter().enumerate() {
            let unix_ms = 120 + u64::try_from(offset).expect("small offset");
            let decision = ValidationDecision::Accept { accepted_units: 75 };
            let time = signed(
                canonical_validation_transition(
                    fixture.assignment_id,
                    *vote_operator,
                    decision,
                    evidence.output_commitment,
                    unix_ms,
                    AUTHORITY_EPOCH,
                ),
                unix_ms,
            );
            store
                .validate(
                    fixture.assignment_id,
                    *vote_operator,
                    decision,
                    time,
                    &verifier,
                )
                .expect("persist verifier vote");
        }
        let permit_id = work_id(5);
        let expected_permit = EarnedWorkPermit {
            permit_id,
            assignment_id: fixture.assignment_id,
            beneficiary: fixture.parties.beneficiary,
            resource: ResourceKind::Cpu,
            compatibility: fixture.manifest.compatibility,
            units: 75,
            terminal_horizon_ms: fixture.funding.terminal_horizon_ms,
        };
        let permit_time = signed(
            canonical_earned_permit_transition(
                expected_permit,
                evidence.output_commitment,
                130,
                AUTHORITY_EPOCH,
            ),
            130,
        );
        assert_eq!(
            store
                .issue_earned_permit(fixture.assignment_id, permit_id, permit_time, &verifier,)
                .expect("persist provisional permit"),
            expected_permit
        );
        let expected = store.coordinator().expect("usable store").clone();
        drop(store);

        let mut recovered = WorkCoordinatorStore::open(&directory.0).expect("recover full state");
        assert!(recovered.admission_is_open());
        assert_eq!(recovered.coordinator().expect("usable"), &expected);
        assert_eq!(
            recovered
                .coordinator()
                .expect("usable")
                .authenticated_time_watermark(),
            Some(WorkTimeWatermark {
                unix_ms: 130,
                authority_epoch: AUTHORITY_EPOCH,
            })
        );
        let receipt: EarnedWorkReceipt = recovered
            .coordinator()
            .expect("usable")
            .earned_work_receipt(fixture.assignment_id)
            .expect("recovered receipt coordinates");
        assert_eq!(receipt.permit, expected_permit);
        assert_eq!(receipt.output_commitment, evidence.output_commitment);
        assert_eq!(
            receipt.canonical_transition(),
            receipt.authenticated_time.evidence
        );

        let mut conflicting = fixture.clone();
        conflicting.assignment_id = work_id(20);
        conflicting.manifest.manifest_id = work_id(21);
        conflicting.capacity.reservation_id = work_id(22);
        let conflict_time = assignment_time(&conflicting, 140);
        let mut panic_verifier = PanicAssignmentVerifier(Cell::new(false));
        assert!(matches!(
            recovered.assign(
                conflicting.assignment_id,
                conflicting.manifest,
                conflicting.funding,
                conflicting.capacity,
                conflicting.parties,
                conflict_time,
                &mut panic_verifier,
            ),
            Err(WorkStoreError::Work(WorkError::FundingAlreadyUsed))
        ));
        assert!(!panic_verifier.0.get());
    }

    #[test]
    fn negative_votes_survive_restart_without_earned_receipts() {
        for decision in [ValidationDecision::Reject, ValidationDecision::Inconclusive] {
            let directory = TestDirectory::new("negative-vote-restart");
            let fixture = fixture();
            let mut store =
                WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                    .unwrap();
            store.try_allow_runner(fixture.manifest.runner).unwrap();
            admit(&mut store, &fixture, &mut ExactVerifier).unwrap();
            let evidence = WorkEvidence {
                provider: fixture.parties.provider,
                output_commitment: [41; 32],
                claimed_units: 80,
                submitted_at_ms: 110,
            };
            let time = signed(
                canonical_evidence_transition(
                    fixture.assignment_id,
                    evidence,
                    110,
                    AUTHORITY_EPOCH,
                ),
                110,
            );
            store
                .submit_evidence(fixture.assignment_id, evidence, time, &ExactVerifier)
                .unwrap();
            for (offset, operator) in fixture.verifiers[..2].iter().enumerate() {
                let unix_ms = 120 + u64::try_from(offset).unwrap();
                let time = signed(
                    canonical_validation_transition(
                        fixture.assignment_id,
                        *operator,
                        decision,
                        evidence.output_commitment,
                        unix_ms,
                        AUTHORITY_EPOCH,
                    ),
                    unix_ms,
                );
                store
                    .validate(
                        fixture.assignment_id,
                        *operator,
                        decision,
                        time,
                        &ExactVerifier,
                    )
                    .unwrap();
            }
            let expected = store.coordinator().unwrap().clone();
            let expected_outcome = if decision == ValidationDecision::Reject {
                crate::WorkOutcome::Rejected
            } else {
                crate::WorkOutcome::Pending
            };
            assert_eq!(
                expected.outcome(fixture.assignment_id),
                Some(expected_outcome)
            );
            drop(store);
            for _ in 0..2 {
                let recovered = WorkCoordinatorStore::open(&directory.0).unwrap();
                assert_eq!(recovered.coordinator().unwrap(), &expected);
                assert!(
                    recovered
                        .coordinator()
                        .unwrap()
                        .earned_work_receipt(fixture.assignment_id)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn definite_pending_rejection_is_durable_without_creating_an_assignment() {
        struct RejectVerifier(bool);
        impl WorkAssignmentVerifier for RejectVerifier {
            fn verify_and_consume_assignment(
                &mut self,
                _canonical: &[u8],
                _time: &AuthenticatedWorkTime,
            ) -> Result<(), WorkAssignmentRejection> {
                Err(if self.0 {
                    WorkAssignmentRejection::FundingOrCapacityAlreadyConsumed
                } else {
                    WorkAssignmentRejection::InvalidProofOrPolicy
                })
            }
        }
        for consumed in [false, true] {
            let directory = TestDirectory::new("rejected-pending-restart");
            let fixture = fixture();
            let mut store =
                WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                    .unwrap();
            store.try_allow_runner(fixture.manifest.runner).unwrap();
            let expected = store.coordinator().unwrap().clone();
            assert!(matches!(
                admit(&mut store, &fixture, &mut IndeterminateVerifier),
                Err(WorkStoreError::Work(
                    WorkError::AssignmentAuthorizationIndeterminate
                ))
            ));
            drop(store);
            let journal_before = fs::read(directory.0.join(JOURNAL_FILE)).unwrap();
            let mut recovered = WorkCoordinatorStore::open(&directory.0).unwrap();
            let error = recovered.resolve_prepared_assignment(&mut RejectVerifier(consumed));
            if consumed {
                assert!(matches!(
                    error,
                    Err(WorkStoreError::Work(
                        WorkError::AssignmentSourceAlreadyConsumed
                    ))
                ));
            } else {
                assert!(matches!(
                    error,
                    Err(WorkStoreError::Work(
                        WorkError::InvalidAssignmentAuthorization
                    ))
                ));
            }
            assert!(recovered.admission_is_open());
            assert_eq!(recovered.pending_assignment_id(), None);
            assert_eq!(
                fs::read(directory.0.join(JOURNAL_FILE)).unwrap(),
                journal_before
            );
            assert_eq!(
                fs::metadata(directory.0.join(PENDING_FILE)).unwrap().len(),
                0
            );
            drop(recovered);
            let reopened = WorkCoordinatorStore::open(&directory.0).unwrap();
            assert!(reopened.admission_is_open());
            assert_eq!(reopened.pending_assignment_id(), None);
            assert_eq!(reopened.coordinator().unwrap(), &expected);
        }
    }

    #[test]
    fn prepared_assignment_survives_restart_and_closes_admission_until_exact_resolution() {
        let directory = TestDirectory::new("pending");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist fixed runner");
        assert!(matches!(
            admit(&mut store, &fixture, &mut IndeterminateVerifier),
            Err(WorkStoreError::Work(
                WorkError::AssignmentAuthorizationIndeterminate
            ))
        ));
        assert_eq!(store.pending_assignment_id(), Some(fixture.assignment_id));
        assert!(!store.admission_is_open());
        assert!(directory.0.join(PENDING_FILE).is_file());
        assert!(!directory.0.join(PENDING_TEMP_FILE).try_exists().unwrap());
        assert!(matches!(
            store.try_allow_runner(RunnerId::new("another.fixed/v1").expect("valid runner")),
            Err(WorkStoreError::RecoveryPending(id)) if id == fixture.assignment_id
        ));
        drop(store);

        let mut recovered =
            WorkCoordinatorStore::open(&directory.0).expect("recover pending intent");
        assert_eq!(
            recovered.pending_assignment_id(),
            Some(fixture.assignment_id)
        );
        assert_eq!(
            recovered
                .coordinator()
                .expect("read-only prefix remains available")
                .assignment_count(),
            0
        );
        recovered
            .resolve_prepared_assignment(&mut ExactVerifier)
            .expect("exact verifier resolves consumed source");
        assert!(recovered.admission_is_open());
        assert_eq!(
            recovered.coordinator().expect("usable").assignment_count(),
            1
        );
        drop(recovered);
        let reopened = WorkCoordinatorStore::open(&directory.0).expect("committed restart");
        assert!(reopened.admission_is_open());
        assert_eq!(
            reopened.coordinator().expect("usable").assignment_count(),
            1
        );
    }

    #[test]
    fn consumed_source_crash_retries_only_the_exact_durable_intent() {
        let directory = TestDirectory::new("consumed-source-retry");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist fixed runner");
        let mut verifier = ConsumeThenRetryVerifier::default();
        assert!(matches!(
            admit(&mut store, &fixture, &mut verifier),
            Err(WorkStoreError::Work(
                WorkError::AssignmentAuthorizationIndeterminate
            ))
        ));
        assert!(verifier.consumed_transition.is_some());
        drop(store);

        let mut recovered = WorkCoordinatorStore::open(&directory.0).expect("recover exact intent");
        assert!(!recovered.admission_is_open());
        recovered
            .resolve_prepared_assignment(&mut verifier)
            .expect("idempotent consumed-source retry commits");
        assert!(recovered.admission_is_open());
        assert_eq!(
            recovered.coordinator().expect("usable").assignment_count(),
            1
        );
    }

    #[test]
    fn current_v2_marker_at_historical_temporary_path_is_promoted() {
        let directory = TestDirectory::new("retained-pending-temp");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist fixed runner");
        assert!(matches!(
            admit(&mut store, &fixture, &mut IndeterminateVerifier),
            Err(WorkStoreError::Work(
                WorkError::AssignmentAuthorizationIndeterminate
            ))
        ));
        drop(store);

        let pending_path = directory.0.join(PENDING_FILE);
        let temporary_path = directory.0.join(PENDING_TEMP_FILE);
        let marker = fs::read(&pending_path).expect("read prepared marker");
        let mut temporary = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary_path)
            .expect("create retained temporary marker");
        temporary.write_all(&marker).expect("copy prepared marker");
        temporary.sync_all().expect("sync retained marker");
        drop(temporary);
        let pending_slot = OpenOptions::new()
            .write(true)
            .open(&pending_path)
            .expect("open permanent slot");
        pending_slot.set_len(0).expect("empty permanent slot");
        pending_slot.sync_all().expect("sync empty permanent slot");

        let mut recovered = WorkCoordinatorStore::open(&directory.0)
            .expect("complete temporary marker remains recoverable");
        assert_eq!(
            recovered.pending_assignment_id(),
            Some(fixture.assignment_id)
        );
        assert!(!recovered.admission_is_open());
        assert!(temporary_path.is_file());
        recovered
            .resolve_prepared_assignment(&mut ExactVerifier)
            .expect("resolve retained marker");
        assert_eq!(
            temporary_path
                .metadata()
                .expect("legacy slot remains")
                .len(),
            0
        );
        assert!(recovered.admission_is_open());
    }

    #[test]
    fn genuine_v1_temporary_marker_is_retained_and_fails_closed() {
        const V1_PENDING_MAGIC: &[u8; 8] = b"WOBWPN01";

        let directory = TestDirectory::new("unsupported-v1-pending-temp");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist fixed runner");
        assert!(matches!(
            admit(&mut store, &fixture, &mut IndeterminateVerifier),
            Err(WorkStoreError::Work(
                WorkError::AssignmentAuthorizationIndeterminate
            ))
        ));
        drop(store);

        let pending_path = directory.0.join(PENDING_FILE);
        let mut envelope = read_pending(&pending_path).expect("read current prepared intent");
        envelope.version = 1;
        let payload = serde_json::to_vec(&envelope).expect("encode canonical v1 envelope");
        let mut v1_marker = Vec::new();
        v1_marker.extend_from_slice(V1_PENDING_MAGIC);
        v1_marker.extend_from_slice(&(payload.len() as u64).to_le_bytes());
        v1_marker.extend_from_slice(&payload);
        v1_marker.extend_from_slice(&checksum(&payload).to_le_bytes());

        let temporary_path = directory.0.join(PENDING_TEMP_FILE);
        let mut temporary = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&temporary_path)
            .expect("create genuine v1 marker");
        temporary
            .write_all(&v1_marker)
            .expect("write genuine v1 marker");
        temporary.sync_all().expect("sync genuine v1 marker");
        drop(temporary);
        let permanent = OpenOptions::new()
            .write(true)
            .open(&pending_path)
            .expect("open permanent slot");
        permanent.set_len(0).expect("empty permanent slot");
        permanent.sync_all().expect("sync permanent slot");

        assert!(matches!(
            WorkCoordinatorStore::open(&directory.0),
            Err(WorkStoreError::CorruptPending(reason))
                if reason.contains("invalid frame magic")
        ));
        assert_eq!(
            fs::read(&temporary_path).expect("unsupported marker is retained"),
            v1_marker
        );
        assert_eq!(
            pending_path
                .metadata()
                .expect("permanent slot remains")
                .len(),
            0
        );
    }

    #[test]
    fn partial_prepared_markers_fail_closed_and_are_never_deleted() {
        for artifact in [PENDING_FILE, PENDING_TEMP_FILE] {
            let directory = TestDirectory::new(artifact);
            let store =
                WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                    .expect("create store");
            drop(store);
            let marker_path = directory.0.join(artifact);
            let mut marker = if artifact == PENDING_FILE {
                OpenOptions::new()
                    .truncate(true)
                    .write(true)
                    .open(&marker_path)
                    .expect("open permanent marker slot")
            } else {
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .open(&marker_path)
                    .expect("create partial historical-path marker")
            };
            marker
                .write_all(&PENDING_MAGIC[..5])
                .expect("write partial marker");
            marker.sync_all().expect("sync partial marker");
            drop(marker);

            assert!(matches!(
                WorkCoordinatorStore::open(&directory.0),
                Err(WorkStoreError::CorruptPending(_))
            ));
            assert_eq!(
                fs::read(&marker_path).expect("ambiguous marker retained"),
                PENDING_MAGIC[..5]
            );
        }
    }

    #[test]
    fn stale_prepared_marker_is_cleared_only_after_matching_committed_assignment() {
        let directory = TestDirectory::new("stale-pending");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist fixed runner");
        assert!(matches!(
            admit(&mut store, &fixture, &mut IndeterminateVerifier),
            Err(WorkStoreError::Work(
                WorkError::AssignmentAuthorizationIndeterminate
            ))
        ));
        let pending_path = directory.0.join(PENDING_FILE);
        let marker = fs::read(&pending_path).expect("save prepared marker");
        store
            .resolve_prepared_assignment(&mut ExactVerifier)
            .expect("commit exact assignment");
        drop(store);
        let mut recreated = OpenOptions::new()
            .truncate(true)
            .write(true)
            .open(&pending_path)
            .expect("simulate crash before marker deletion became durable");
        recreated.write_all(&marker).expect("restore stale marker");
        recreated.sync_all().expect("sync stale marker");
        drop(recreated);

        let recovered = WorkCoordinatorStore::open(&directory.0)
            .expect("matching journal event proves marker stale");
        assert!(recovered.admission_is_open());
        assert_eq!(
            recovered.coordinator().expect("usable").assignment_count(),
            1
        );
        assert_eq!(
            pending_path
                .metadata()
                .expect("permanent slot remains")
                .len(),
            0
        );
    }

    #[test]
    fn assignment_journal_quota_is_preflighted_before_source_consumption() {
        let directory = TestDirectory::new("assignment-quota-preflight");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist runner");
        let valid_length = store.journal.metadata().expect("metadata").len();
        store
            .journal
            .set_len(MAX_WORK_RECOVERY_JOURNAL_BYTES)
            .expect("extend sparse journal to quota");

        let mut verifier = PanicAssignmentVerifier(Cell::new(false));
        assert!(matches!(
            admit(&mut store, &fixture, &mut verifier),
            Err(WorkStoreError::JournalQuotaExceeded { .. })
        ));
        assert!(!verifier.0.get());
        assert_eq!(
            directory
                .0
                .join(PENDING_FILE)
                .metadata()
                .expect("permanent slot remains")
                .len(),
            0
        );
        assert!(store.admission_is_open());

        store
            .journal
            .set_len(valid_length)
            .expect("restore valid journal length");
        store.journal.sync_all().expect("sync restored journal");
    }

    #[test]
    fn lifetime_lock_rejects_a_second_store_owner() {
        let directory = TestDirectory::new("exclusive-lock");
        let store = WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
            .expect("create store");
        assert!(matches!(
            WorkCoordinatorStore::open(&directory.0),
            Err(WorkStoreError::AlreadyOpen(path))
                if path == directory.0.join(LOCK_FILE)
        ));
        drop(store);
        WorkCoordinatorStore::open(&directory.0).expect("lock releases with owner");
    }

    #[test]
    fn missing_permanent_pending_slot_never_means_open_admission() {
        let directory = TestDirectory::new("missing-permanent-slot");
        let store = WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
            .expect("create store");
        drop(store);
        fs::remove_file(directory.0.join(PENDING_FILE)).expect("simulate lost directory entry");

        assert!(matches!(
            WorkCoordinatorStore::open(&directory.0),
            Err(WorkStoreError::CorruptPending(reason))
                if reason.contains("permanent prepared-intent slot is missing")
        ));
    }

    #[test]
    fn only_an_incomplete_final_frame_is_repaired() {
        let directory = TestDirectory::new("torn-tail");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist runner");
        drop(store);
        let journal_path = directory.0.join(JOURNAL_FILE);
        let valid_length = fs::metadata(&journal_path).expect("journal metadata").len();
        let mut journal = OpenOptions::new()
            .append(true)
            .open(&journal_path)
            .expect("open journal tail");
        journal
            .write_all(&JOURNAL_MAGIC[..5])
            .expect("write torn header");
        journal.sync_all().expect("sync torn header");
        drop(journal);

        let recovered = WorkCoordinatorStore::open(&directory.0).expect("repair torn final frame");
        assert!(recovered.repaired_torn_tail());
        assert!(
            recovered
                .coordinator()
                .expect("usable")
                .retained_control_bytes()
                > 0
        );
        drop(recovered);
        assert_eq!(
            fs::metadata(&journal_path)
                .expect("repaired metadata")
                .len(),
            valid_length
        );

        let mut journal = OpenOptions::new()
            .append(true)
            .open(&journal_path)
            .expect("open journal for torn payload");
        let payload_length = 4_u64;
        journal
            .write_all(JOURNAL_MAGIC)
            .expect("write complete magic");
        journal
            .write_all(&payload_length.to_le_bytes())
            .expect("write length");
        journal
            .write_all(&(!payload_length).to_le_bytes())
            .expect("write protected length");
        journal.write_all(&[1, 2]).expect("write partial payload");
        journal.sync_all().expect("sync partial payload");
        drop(journal);

        let recovered = WorkCoordinatorStore::open(&directory.0)
            .expect("repair a frame with a complete protected header");
        assert!(recovered.repaired_torn_tail());
        drop(recovered);
        assert_eq!(
            fs::metadata(&journal_path)
                .expect("twice-repaired metadata")
                .len(),
            valid_length
        );
    }

    #[test]
    fn corrupted_complete_frame_length_fails_closed_without_truncation() {
        let directory = TestDirectory::new("protected-length");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist runner");
        let assignment_start = store.journal.metadata().expect("metadata").len();
        admit(&mut store, &fixture, &mut ExactVerifier).expect("persist assignment");
        assert_eq!(
            directory
                .0
                .join(PENDING_FILE)
                .metadata()
                .expect("permanent slot remains")
                .len(),
            0
        );
        drop(store);

        let journal_path = directory.0.join(JOURNAL_FILE);
        let committed_length = fs::metadata(&journal_path).expect("metadata").len();
        let mut journal = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&journal_path)
            .expect("open length corruption target");
        let length_offset = assignment_start + MAGIC_BYTES;
        journal
            .seek(SeekFrom::Start(length_offset))
            .expect("seek payload length");
        let payload_length = read_u64(&mut journal).expect("read payload length");
        journal
            .seek(SeekFrom::Start(length_offset))
            .expect("rewind payload length");
        journal
            .write_all(&payload_length.saturating_add(1).to_le_bytes())
            .expect("corrupt only payload length");
        journal.sync_all().expect("sync length corruption");
        drop(journal);

        assert!(matches!(
            WorkCoordinatorStore::open(&directory.0),
            Err(WorkStoreError::CorruptJournal(reason))
                if reason.contains("invalid protected length")
        ));
        assert_eq!(
            fs::metadata(&journal_path)
                .expect("corrupt journal retained for review")
                .len(),
            committed_length
        );
    }

    #[test]
    fn partial_header_oversized_lengths_refuse_without_truncation() {
        for complement_bytes in 0..8 {
            for payload_length in [
                MAX_WORK_RECOVERY_EVENT_BYTES,
                MAX_WORK_RECOVERY_EVENT_BYTES + 1,
            ] {
                let directory = TestDirectory::new("partial-header-size");
                let store =
                    WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                        .expect("create store");
                drop(store);
                let path = directory.0.join(JOURNAL_FILE);
                let original = fs::read(&path).expect("read valid prefix");
                let mut candidate = original.clone();
                candidate.extend_from_slice(JOURNAL_MAGIC);
                candidate.extend_from_slice(&payload_length.to_le_bytes());
                candidate.extend_from_slice(&(!payload_length).to_le_bytes()[..complement_bytes]);
                fs::write(&path, &candidate).expect("write partial header");
                let recovered = WorkCoordinatorStore::open(&directory.0);
                if payload_length > MAX_WORK_RECOVERY_EVENT_BYTES {
                    assert!(
                        matches!(recovered, Err(WorkStoreError::CorruptJournal(_))),
                        "oversized length with {complement_bytes} complement bytes must refuse"
                    );
                    assert_eq!(fs::read(&path).unwrap(), candidate);
                } else {
                    let recovered = recovered.expect("bounded torn header must recover");
                    assert!(recovered.repaired_torn_tail());
                    assert_eq!(fs::read(&path).unwrap(), original);
                }
            }
        }
    }

    #[test]
    fn arbitrary_short_tail_is_corruption_and_is_not_truncated() {
        let directory = TestDirectory::new("invalid-short-tail");
        let store = WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
            .expect("create store");
        drop(store);
        let journal_path = directory.0.join(JOURNAL_FILE);
        let mut journal = OpenOptions::new()
            .append(true)
            .open(&journal_path)
            .expect("open journal tail");
        journal.write_all(b"BAD").expect("write invalid short tail");
        journal.sync_all().expect("sync invalid short tail");
        drop(journal);
        let corrupt_length = fs::metadata(&journal_path).expect("metadata").len();

        assert!(matches!(
            WorkCoordinatorStore::open(&directory.0),
            Err(WorkStoreError::CorruptJournal(_))
        ));
        assert_eq!(
            fs::metadata(&journal_path)
                .expect("invalid tail retained")
                .len(),
            corrupt_length
        );
    }

    #[test]
    fn semantically_equivalent_noncanonical_json_is_rejected() {
        let journal_directory = TestDirectory::new("noncanonical-journal");
        let store =
            WorkCoordinatorStore::create(&journal_directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        drop(store);
        let envelope = JournalEnvelope {
            version: FORMAT_VERSION,
            sequence: 0,
            previous_checksum: 0,
            event: EventDto::Genesis {
                limits: LimitsDto::from(WorkCoordinatorLimits::default()),
            },
        };
        let pretty_payload = serde_json::to_vec_pretty(&envelope).expect("encode pretty event");
        let journal_path = journal_directory.0.join(JOURNAL_FILE);
        let mut journal = OpenOptions::new()
            .truncate(true)
            .write(true)
            .open(&journal_path)
            .expect("replace journal");
        write_new_frame(&mut journal, *JOURNAL_MAGIC, &pretty_payload)
            .expect("write checksummed noncanonical event");
        drop(journal);
        assert!(matches!(
            WorkCoordinatorStore::open(&journal_directory.0),
            Err(WorkStoreError::CorruptJournal(reason))
                if reason.contains("not canonically encoded")
        ));

        let pending_directory = TestDirectory::new("noncanonical-pending");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&pending_directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist runner");
        assert!(matches!(
            admit(&mut store, &fixture, &mut IndeterminateVerifier),
            Err(WorkStoreError::Work(
                WorkError::AssignmentAuthorizationIndeterminate
            ))
        ));
        drop(store);
        let pending_path = pending_directory.0.join(PENDING_FILE);
        let pending = read_pending(&pending_path).expect("read canonical pending envelope");
        let pretty_payload = serde_json::to_vec_pretty(&pending).expect("encode pretty pending");
        let mut marker = OpenOptions::new()
            .truncate(true)
            .write(true)
            .open(&pending_path)
            .expect("replace pending marker");
        write_new_frame(&mut marker, *PENDING_MAGIC, &pretty_payload)
            .expect("write checksummed noncanonical pending marker");
        drop(marker);
        assert!(matches!(
            WorkCoordinatorStore::open(&pending_directory.0),
            Err(WorkStoreError::CorruptPending(reason))
                if reason.contains("not canonically encoded")
        ));
        assert!(pending_path.is_file());
    }

    #[test]
    fn semantically_rejected_recovery_does_not_charge_shared_string_pool() {
        let directory = TestDirectory::new("rejected-stage-does-not-charge");
        let fixture = fixture();
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(fixture.manifest.runner)
            .expect("persist runner");
        let time = assignment_time(&fixture, 100);
        let prepared = PreparedAssignment {
            assignment_id: fixture.assignment_id,
            manifest: fixture.manifest.clone(),
            funding: fixture.funding,
            capacity: fixture.capacity,
            parties: fixture.parties,
            time,
        };
        let mut assignment = AssignmentDto::from(&prepared);
        assignment.funding.compatibility = "semantic-mismatch.unique/v1".into();
        let event = EventDto::Assignment {
            assignment: Box::new(assignment),
        };
        let (_, payload) = store.encode_event(&event).expect("encode corrupt event");
        append_frame(&mut store.journal, *JOURNAL_MAGIC, &payload, true)
            .expect("append checksummed semantically invalid event");
        drop(store);

        let isolated_pool = Mutex::new(GlobalStringPool::default());
        assert!(matches!(
            WorkCoordinatorStore::open_with_string_pool(&directory.0, &isolated_pool),
            Err(WorkStoreError::CorruptJournal(reason))
                if reason.contains("funding does not match")
        ));
        let pool = isolated_pool.lock().expect("inspect isolated pool");
        assert_eq!(pool.unique_bytes, 0);
        assert!(pool.values.is_empty());
    }

    #[test]
    fn invalid_recovered_runner_is_rejected_before_shared_pool_charge() {
        let directory = TestDirectory::new("invalid-runner-does-not-charge");
        let mut store =
            WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        let event = EventDto::AllowRunner {
            runner: "x".repeat(97),
        };
        let (_, payload) = store
            .encode_event(&event)
            .expect("encode invalid runner event");
        append_frame(&mut store.journal, *JOURNAL_MAGIC, &payload, true)
            .expect("append checksummed invalid runner event");
        drop(store);

        let isolated_pool = Mutex::new(GlobalStringPool::default());
        assert!(matches!(
            WorkCoordinatorStore::open_with_string_pool(&directory.0, &isolated_pool),
            Err(WorkStoreError::CorruptJournal(reason))
                if reason.contains("runner identifier is invalid")
        ));
        let pool = isolated_pool.lock().expect("inspect isolated pool");
        assert_eq!(pool.unique_bytes, 0);
        assert!(pool.values.is_empty());
    }

    #[test]
    fn recovery_string_pool_deduplicates_and_enforces_its_byte_cap() {
        let mut staged = StagedRecoveryStrings::default();
        let first = staged
            .intern("recovery.local-dedupe/v1")
            .expect("stage first value");
        let second = staged
            .intern("recovery.local-dedupe/v1")
            .expect("reuse staged value");
        assert!(Arc::ptr_eq(&first, &second));

        let mut promoted_pool = GlobalStringPool::default();
        let first_promotion = promoted_pool
            .promote(&staged)
            .expect("promote valid staged value");
        let first_static = first_promotion
            .get(first.as_ref())
            .expect("first value was promoted");
        let promoted_bytes = promoted_pool.unique_bytes;
        let second_promotion = promoted_pool
            .promote(&staged)
            .expect("repeat promotion deduplicates");
        assert!(std::ptr::eq(
            *first_static,
            *second_promotion
                .get(first.as_ref())
                .expect("repeated value was promoted")
        ));
        assert_eq!(promoted_pool.unique_bytes, promoted_bytes);

        let mut pool = GlobalStringPool::default();
        let first = pool
            .intern("dedupe.test", 11)
            .expect("intern within local byte cap");
        let duplicate = pool
            .intern("dedupe.test", 11)
            .expect("duplicate consumes no additional bytes");
        assert!(std::ptr::eq(first, duplicate));
        assert_eq!(pool.unique_bytes, 11);
        assert!(matches!(
            pool.intern("x", 11),
            Err(WorkStoreError::InternPoolExhausted {
                current_bytes: 11,
                required_bytes: 12,
                maximum_bytes: 11,
            })
        ));
        assert_eq!(pool.unique_bytes, 11);

        let mut oversized_stage = StagedRecoveryStrings::default();
        oversized_stage
            .intern("atomic.one")
            .expect("stage first candidate");
        oversized_stage
            .intern("atomic.two")
            .expect("stage second candidate");
        let mut atomic_pool = GlobalStringPool::default();
        assert!(matches!(
            atomic_pool.promote_with_limit(&oversized_stage, 9),
            Err(WorkStoreError::InternPoolExhausted {
                current_bytes: 0,
                maximum_bytes: 9,
                ..
            })
        ));
        assert_eq!(atomic_pool.unique_bytes, 0);
        assert!(atomic_pool.values.is_empty());
    }

    #[test]
    fn complete_checksum_corruption_and_unknown_versions_fail_closed() {
        let corrupt_directory = TestDirectory::new("checksum");
        let mut store =
            WorkCoordinatorStore::create(&corrupt_directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        store
            .try_allow_runner(RunnerId::new("fixed.test/v1").expect("valid runner"))
            .expect("persist runner");
        drop(store);
        let journal_path = corrupt_directory.0.join(JOURNAL_FILE);
        let mut journal = OpenOptions::new()
            .read(true)
            .write(true)
            .open(&journal_path)
            .expect("open corrupt target");
        let last = journal.metadata().expect("metadata").len() - 1;
        journal.seek(SeekFrom::Start(last)).expect("seek checksum");
        let mut byte = [0_u8; 1];
        journal.read_exact(&mut byte).expect("read checksum byte");
        byte[0] ^= 0x80;
        journal.seek(SeekFrom::Start(last)).expect("seek checksum");
        journal.write_all(&byte).expect("corrupt checksum");
        journal.sync_all().expect("sync corruption");
        drop(journal);
        assert!(matches!(
            WorkCoordinatorStore::open(&corrupt_directory.0),
            Err(WorkStoreError::CorruptJournal(_))
        ));

        let version_directory = TestDirectory::new("version");
        let store =
            WorkCoordinatorStore::create(&version_directory.0, WorkCoordinatorLimits::default())
                .expect("create store");
        drop(store);
        let journal_path = version_directory.0.join(JOURNAL_FILE);
        let mut journal = OpenOptions::new()
            .truncate(true)
            .write(true)
            .open(journal_path)
            .expect("replace version fixture");
        let unsupported = JournalEnvelope {
            version: FORMAT_VERSION + 1,
            sequence: 0,
            previous_checksum: 0,
            event: EventDto::Genesis {
                limits: LimitsDto::from(WorkCoordinatorLimits::default()),
            },
        };
        let payload = serde_json::to_vec(&unsupported).expect("encode unsupported version");
        write_new_frame(&mut journal, *JOURNAL_MAGIC, &payload).expect("write complete frame");
        drop(journal);
        assert!(matches!(
            WorkCoordinatorStore::open(&version_directory.0),
            Err(WorkStoreError::UnsupportedVersion(version))
                if version == FORMAT_VERSION + 1
        ));
    }

    #[test]
    fn checksummed_semantically_invalid_event_is_rejected() {
        let directory = TestDirectory::new("semantic-corruption");
        let store = WorkCoordinatorStore::create(&directory.0, WorkCoordinatorLimits::default())
            .expect("create store");
        let previous_checksum = store.previous_checksum;
        drop(store);
        let envelope = JournalEnvelope {
            version: FORMAT_VERSION,
            sequence: 1,
            previous_checksum,
            event: EventDto::AllowRunner {
                runner: "../../not a reviewed runner".into(),
            },
        };
        let payload = serde_json::to_vec(&envelope).expect("encode malformed event");
        let journal_path = directory.0.join(JOURNAL_FILE);
        let mut journal = OpenOptions::new()
            .append(true)
            .read(true)
            .open(journal_path)
            .expect("append malformed event");
        append_frame(&mut journal, *JOURNAL_MAGIC, &payload, true)
            .expect("write checksummed malformed event");
        drop(journal);
        assert!(matches!(
            WorkCoordinatorStore::open(&directory.0),
            Err(WorkStoreError::CorruptJournal(_))
        ));
    }
}

#[cfg(windows)]
mod platform_lock {
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    use super::WorkStoreError;

    pub(super) struct RootLock {
        _file: File,
    }

    impl RootLock {
        pub(super) fn acquire(path: &Path) -> Result<Self, WorkStoreError> {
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
                    Err(WorkStoreError::AlreadyOpen(path.to_path_buf()))
                }
                Err(error) => Err(WorkStoreError::Io(error)),
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform_lock {
    use std::path::Path;

    use super::WorkStoreError;

    pub(super) struct RootLock;

    impl RootLock {
        pub(super) fn acquire(_path: &Path) -> Result<Self, WorkStoreError> {
            Err(WorkStoreError::UnsupportedLockPlatform)
        }
    }
}
