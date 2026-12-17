//! Durable, local-only persistence for the contributor control-plane model.
//!
//! This crate owns a bounded consent/resource-policy journal and a one-process
//! filesystem lock. It deliberately owns no jobs, workload bytes, runner,
//! scheduler, sandbox, process, listener, network endpoint, or economic state.
//! A durable `Active` mode remains a simulated local preference only.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
// Keep fail-closed compile-time policy assertions under Rust 1.91 Clippy.
#![allow(clippy::assertions_on_constants)]

use std::env;
use std::error::Error;
use std::ffi::OsString;
use std::fmt::{self, Display, Formatter};
use std::fs::{self, File};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use wobbegong_contributor_control::{
    CRYPTO_ECONOMIC_MORATORIUM_ACTIVE, ConsentAcknowledgements, ContributionMode,
    ContributionPolicy, ContributorController, ContributorSnapshot, ControlError,
    ECONOMIC_VALUE_AVAILABLE, EXTERNAL_JOB_INTAKE_AVAILABLE, ExplicitConsent, NETWORK_IO_AVAILABLE,
    ResourceLimits, WORKLOAD_EXECUTION_AVAILABLE, WORKLOAD_SAFETY_MORATORIUM_ACTIVE,
};

use platform_lock::RootLock;

/// This service never executes a workload.
pub const WORKLOAD_RUNNER_AVAILABLE: bool = false;
/// This service never exposes a job or workload payload API.
pub const JOB_PAYLOAD_API_AVAILABLE: bool = false;
/// This service never starts a daemon or network listener.
pub const NETWORK_LISTENER_AVAILABLE: bool = false;
/// This service never creates a reward, credit, token, or other value.
pub const VALUE_PATH_AVAILABLE: bool = false;

const _: () = assert!(WORKLOAD_SAFETY_MORATORIUM_ACTIVE);
const _: () = assert!(CRYPTO_ECONOMIC_MORATORIUM_ACTIVE);
const _: () = assert!(!WORKLOAD_EXECUTION_AVAILABLE);
const _: () = assert!(!EXTERNAL_JOB_INTAKE_AVAILABLE);
const _: () = assert!(!NETWORK_IO_AVAILABLE);
const _: () = assert!(!ECONOMIC_VALUE_AVAILABLE);
const _: () = assert!(!WORKLOAD_RUNNER_AVAILABLE);
const _: () = assert!(!JOB_PAYLOAD_API_AVAILABLE);
const _: () = assert!(!NETWORK_LISTENER_AVAILABLE);
const _: () = assert!(!VALUE_PATH_AVAILABLE);

const LOCK_FILE: &str = "contributor-control.lock";
const JOURNAL_FILE: &str = "contributor-control.journal";
const GENESIS_STAGING_FILE: &str = "contributor-control.genesis.tmp";
const FRAME_MAGIC: &[u8; 8] = b"WOBCON01";
const FRAME_HEADER_BYTES: u64 = 8 + 8 + 8;
const FRAME_TRAILER_BYTES: u64 = 8;
const MAX_FRAME_PAYLOAD_BYTES: u64 = 256;
const FORMAT_VERSION: u16 = 1;
const ACKNOWLEDGEMENT_BITS: u8 = 0b1111;

/// Maximum number of persisted state transitions, excluding the initializer.
///
/// Ordinary transitions may consume at most one less than this bound. The last
/// record remains reserved for an emergency `stop` transition.
pub const MAX_EVENT_RECORDS: usize = 4_096;

/// Hard upper bound for the complete local contributor journal.
pub const MAX_JOURNAL_BYTES: u64 = 1024 * 1024;

/// Environment variable for an explicit absolute state-directory override.
pub const STATE_DIRECTORY_ENVIRONMENT_VARIABLE: &str = "WOBBEGONG_CONTRIBUTOR_STATE_DIR";

/// Durability status of a physically incomplete final journal frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TornTailStatus {
    /// The journal ended at its last complete frame.
    None,
    /// Read-only inspection found a torn tail and left it untouched.
    PresentUnmodified,
    /// A mutation-capable open truncated and synced a torn tail.
    RepairedOnOpen,
}

/// Read-only projection of durable local contributor state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ServiceStatus {
    snapshot: ContributorSnapshot,
    event_records: usize,
    journal_bytes: u64,
    torn_tail: TornTailStatus,
}

impl ServiceStatus {
    /// Returns the replayed contributor-control snapshot.
    #[must_use]
    pub const fn snapshot(self) -> ContributorSnapshot {
        self.snapshot
    }

    /// Returns the number of durable state transitions after initialization.
    #[must_use]
    pub const fn event_records(self) -> usize {
        self.event_records
    }

    /// Returns the currently observed journal length in bytes.
    #[must_use]
    pub const fn journal_bytes(self) -> u64 {
        self.journal_bytes
    }

    /// Reports whether a torn final frame was observed or repaired.
    #[must_use]
    pub const fn torn_tail(self) -> TornTailStatus {
        self.torn_tail
    }

    /// Always identifies this state as locally checksummed but unanchored.
    #[must_use]
    pub const fn durability(self) -> &'static str {
        let _ = self;
        "local-unanchored"
    }

    /// Always reports that valid-prefix rollback is not prevented.
    #[must_use]
    pub const fn rollback_protected(self) -> bool {
        let _ = self;
        false
    }

    /// Always reports the workload-safety moratorium as active.
    #[must_use]
    pub const fn workload_safety_moratorium_active(self) -> bool {
        let _ = self;
        WORKLOAD_SAFETY_MORATORIUM_ACTIVE
    }

    /// Always reports the crypto-economic moratorium as active.
    #[must_use]
    pub const fn crypto_economic_moratorium_active(self) -> bool {
        let _ = self;
        CRYPTO_ECONOMIC_MORATORIUM_ACTIVE
    }

    /// Always reports workload execution as unavailable.
    #[must_use]
    pub const fn workload_execution_available(self) -> bool {
        let _ = self;
        WORKLOAD_EXECUTION_AVAILABLE
    }

    /// Always reports external job intake as unavailable.
    #[must_use]
    pub const fn external_job_intake_available(self) -> bool {
        let _ = self;
        EXTERNAL_JOB_INTAKE_AVAILABLE
    }

    /// Always reports network I/O as unavailable.
    #[must_use]
    pub const fn network_io_available(self) -> bool {
        let _ = self;
        NETWORK_IO_AVAILABLE
    }

    /// Always reports economic value as unavailable.
    #[must_use]
    pub const fn economic_value_available(self) -> bool {
        let _ = self;
        ECONOMIC_VALUE_AVAILABLE
    }
}

/// Filesystem, journal, or controller failure from the local service.
#[derive(Debug)]
pub enum ServiceError {
    /// A filesystem operation failed.
    Io(io::Error),
    /// The state directory was not a real directory.
    InvalidStateDirectory(PathBuf),
    /// A fixed state artifact was a symbolic link or wrong file type.
    InvalidStateArtifact(PathBuf),
    /// Creation found an existing journal and never replaced it.
    AlreadyInitialized(PathBuf),
    /// Existing-state open found no journal.
    MissingJournal(PathBuf),
    /// Existing-state open found no lifetime-lock file.
    MissingLock(PathBuf),
    /// Another process or service handle owns the lifetime lock.
    AlreadyOpen(PathBuf),
    /// This target has no reviewed safe lifetime-lock implementation.
    UnsupportedLockPlatform,
    /// The journal exceeded its hard total byte bound.
    JournalQuotaExceeded,
    /// Ordinary transitions exhausted their bound; one stop record is reserved.
    EventRecordLimitReached,
    /// A previous failed write left persistence indeterminate.
    StorePoisoned,
    /// The journal is structurally malformed or violates controller invariants.
    CorruptJournal(String),
    /// A command was based on an older or future controller generation.
    StaleGeneration {
        /// Controller generation named by the caller.
        expected: u64,
        /// Durable controller generation currently observed.
        actual: u64,
    },
    /// An environment path was present but not absolute.
    RelativeEnvironmentPath(&'static str),
    /// No platform home/state directory was available.
    MissingEnvironmentPath(&'static str),
    /// The underlying contributor-control model rejected a policy or action.
    Control(ControlError),
    /// A write failed and truncating back to the previous durable length failed.
    IndeterminatePersistence {
        /// Original append or sync failure.
        write_error: io::Error,
        /// Failure while restoring the previous journal length.
        rollback_error: io::Error,
    },
    /// The journal length changed outside the held service handle.
    JournalLengthDrift {
        /// Length retained by the service.
        expected: u64,
        /// Length currently reported by the filesystem.
        actual: u64,
    },
}

impl Display for ServiceError {
    fn fmt(&self, formatter: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "filesystem error: {error}"),
            Self::InvalidStateDirectory(path) => {
                write!(
                    formatter,
                    "state path is not a real directory: {}",
                    path.display()
                )
            }
            Self::InvalidStateArtifact(path) => write!(
                formatter,
                "state artifact is a symbolic link or wrong file type: {}",
                path.display()
            ),
            Self::AlreadyInitialized(path) => {
                write!(
                    formatter,
                    "contributor state already exists: {}",
                    path.display()
                )
            }
            Self::MissingJournal(path) => {
                write!(
                    formatter,
                    "contributor journal is missing: {}",
                    path.display()
                )
            }
            Self::MissingLock(path) => {
                write!(
                    formatter,
                    "contributor lock file is missing: {}",
                    path.display()
                )
            }
            Self::AlreadyOpen(path) => {
                write!(
                    formatter,
                    "contributor state is already open: {}",
                    path.display()
                )
            }
            Self::UnsupportedLockPlatform => {
                formatter.write_str("this platform has no supported contributor-state lock")
            }
            Self::JournalQuotaExceeded => formatter.write_str("journal byte quota reached"),
            Self::EventRecordLimitReached => formatter.write_str(
                "ordinary event limit reached; remaining journal capacity is reserved for stop",
            ),
            Self::StorePoisoned => formatter
                .write_str("contributor state handle is poisoned after indeterminate persistence"),
            Self::CorruptJournal(reason) => write!(formatter, "corrupt journal: {reason}"),
            Self::StaleGeneration { expected, actual } => write!(
                formatter,
                "stale controller generation: expected {expected}, current {actual}"
            ),
            Self::RelativeEnvironmentPath(variable) => {
                write!(formatter, "{variable} must contain an absolute path")
            }
            Self::MissingEnvironmentPath(variable) => {
                write!(
                    formatter,
                    "required state-path environment is missing: {variable}"
                )
            }
            Self::Control(error) => write!(formatter, "control transition rejected: {error}"),
            Self::IndeterminatePersistence {
                write_error,
                rollback_error,
            } => write!(
                formatter,
                "journal append failed ({write_error}) and rollback failed ({rollback_error})"
            ),
            Self::JournalLengthDrift { expected, actual } => write!(
                formatter,
                "journal length changed outside this handle: expected {expected}, found {actual}"
            ),
        }
    }
}

impl Error for ServiceError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Control(error) => Some(error),
            Self::IndeterminatePersistence { write_error, .. } => Some(write_error),
            _ => None,
        }
    }
}

impl From<io::Error> for ServiceError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<ControlError> for ServiceError {
    fn from(error: ControlError) -> Self {
        Self::Control(error)
    }
}

/// Lifetime-exclusive handle for durable local contributor-control state.
///
/// The handle is intentionally neither cloneable nor network-addressable. Each
/// mutation replays the retained commands into a fresh controller, validates a
/// staged successor, durably appends it, and only then installs it in memory.
pub struct ContributorService {
    directory: PathBuf,
    lock: RootLock,
    journal_path: PathBuf,
    journal: File,
    controller: ContributorController,
    events: Vec<StoredEvent>,
    journal_length: u64,
    torn_tail: TornTailStatus,
    poisoned: bool,
}

impl ContributorService {
    /// Creates a new off-by-default journal without replacing existing state.
    ///
    /// Parent directories are created as needed. An existing journal is always
    /// rejected and is never truncated or treated as fresh initialization.
    ///
    /// # Errors
    ///
    /// Returns an error for unsafe state artifacts, lock contention, existing
    /// state, unsupported locking, or filesystem persistence failure.
    pub fn create(directory: impl AsRef<Path>) -> Result<Self, ServiceError> {
        let directory = absolute_path(directory.as_ref())?;
        create_private_state_directory(&directory)?;
        validate_real_directory(&directory)?;

        let lock_path = directory.join(LOCK_FILE);
        let lock = RootLock::acquire(&lock_path, true, true)?;

        let journal_path = directory.join(JOURNAL_FILE);
        let mut journal = install_genesis(&directory, &journal_path)?;
        lock.validate()?;
        platform_fs::validate_open_file(&journal, &journal_path)?;
        let loaded = load_journal(&mut journal)?;
        if !loaded.events.is_empty()
            || loaded.controller.snapshot().mode() != ContributionMode::Off
            || loaded.valid_length != loaded.observed_length
        {
            return Err(ServiceError::CorruptJournal(
                "newly installed initializer is not canonical genesis".into(),
            ));
        }
        journal.seek(SeekFrom::End(0))?;
        let journal_length = loaded.valid_length;

        Ok(Self {
            directory,
            lock,
            journal_path,
            journal,
            controller: loaded.controller,
            events: loaded.events,
            journal_length,
            torn_tail: TornTailStatus::None,
            poisoned: false,
        })
    }

    /// Opens existing state for mutation and repairs only a torn final frame.
    ///
    /// After complete structural validation and replay, an incomplete physical
    /// suffix is truncated and synced. Complete malformed frames are rejected.
    /// Use [`Self::inspect`] when no filesystem mutation is acceptable.
    ///
    /// # Errors
    ///
    /// Returns an error for missing/unsafe state, lock contention, corruption,
    /// invalid replay, unsupported locking, or repair failure.
    pub fn open(directory: impl AsRef<Path>) -> Result<Self, ServiceError> {
        let directory = absolute_path(directory.as_ref())?;
        validate_real_directory(&directory)?;
        let lock_path = existing_lock_path(&directory)?;
        let lock = RootLock::acquire(&lock_path, false, true)?;
        let journal_path = existing_journal_path(&directory)?;
        let mut journal = platform_fs::open_existing_file(&journal_path, true)?;
        lock.validate()?;
        platform_fs::validate_open_file(&journal, &journal_path)?;
        let loaded = load_journal(&mut journal)?;
        let torn_tail = if loaded.valid_length < loaded.observed_length {
            journal.set_len(loaded.valid_length)?;
            journal.sync_all()?;
            TornTailStatus::RepairedOnOpen
        } else {
            TornTailStatus::None
        };
        journal.seek(SeekFrom::End(0))?;

        Ok(Self {
            directory,
            lock,
            journal_path,
            journal,
            controller: loaded.controller,
            events: loaded.events,
            journal_length: loaded.valid_length,
            torn_tail,
            poisoned: false,
        })
    }

    /// Inspects existing state without writing, truncating, or repairing it.
    ///
    /// This takes the same lifetime-exclusive filesystem lock while reading so
    /// the returned snapshot and length describe one stable journal image.
    ///
    /// # Errors
    ///
    /// Returns an error for missing/unsafe state, lock contention, corruption,
    /// invalid replay, unsupported locking, or filesystem failure.
    pub fn inspect(directory: impl AsRef<Path>) -> Result<ServiceStatus, ServiceError> {
        let directory = absolute_path(directory.as_ref())?;
        validate_real_directory(&directory)?;
        let lock_path = existing_lock_path(&directory)?;
        let lock = RootLock::acquire(&lock_path, false, false)?;
        let journal_path = existing_journal_path(&directory)?;
        let mut journal = platform_fs::open_existing_file(&journal_path, false)?;
        lock.validate()?;
        platform_fs::validate_open_file(&journal, &journal_path)?;
        let loaded = load_journal(&mut journal)?;
        let torn_tail = if loaded.valid_length < loaded.observed_length {
            TornTailStatus::PresentUnmodified
        } else {
            TornTailStatus::None
        };
        Ok(ServiceStatus {
            snapshot: loaded.controller.snapshot(),
            event_records: loaded.events.len(),
            journal_bytes: loaded.observed_length,
            torn_tail,
        })
    }

    /// Returns the absolute directory containing this handle's local state.
    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    /// Returns the current status after checking for out-of-band length drift.
    ///
    /// # Errors
    ///
    /// Returns [`ServiceError::StorePoisoned`] or a journal-length drift/error.
    pub fn status(&self) -> Result<ServiceStatus, ServiceError> {
        self.ensure_consistent_filesystem()?;
        Ok(ServiceStatus {
            snapshot: self.controller.snapshot(),
            event_records: self.events.len(),
            journal_bytes: self.journal_length,
            torn_tail: self.torn_tail,
        })
    }

    /// Durably activates a fresh policy-bound explicit consent record.
    ///
    /// `expected_generation` is compare-and-swap protection against a stale
    /// operator view. An exact already-applied retry is idempotent.
    ///
    /// # Errors
    ///
    /// Returns an error for stale generation, invalid consent/policy/lifecycle,
    /// a hard journal bound, or persistence failure.
    pub fn activate(
        &mut self,
        expected_generation: u64,
        policy: ContributionPolicy,
        consent: ExplicitConsent,
    ) -> Result<ContributorSnapshot, ServiceError> {
        let event = StoredEvent::Activate {
            policy,
            consent_sequence: consent.sequence(),
        };
        self.mutate(Some(expected_generation), event, false)
    }

    /// Durably pauses an active modeled contributor preference.
    ///
    /// # Errors
    ///
    /// Returns an error for stale generation, invalid lifecycle, bounds, or
    /// persistence failure.
    pub fn pause(&mut self, expected_generation: u64) -> Result<ContributorSnapshot, ServiceError> {
        self.mutate(Some(expected_generation), StoredEvent::Pause, false)
    }

    /// Durably resumes a paused modeled contributor preference.
    ///
    /// # Errors
    ///
    /// Returns an error for stale generation, invalid lifecycle, bounds, or
    /// persistence failure.
    pub fn resume(
        &mut self,
        expected_generation: u64,
    ) -> Result<ContributorSnapshot, ServiceError> {
        self.mutate(Some(expected_generation), StoredEvent::Resume, false)
    }

    /// Durably begins an irreversible modeled drain.
    ///
    /// This owns and drains no real work. It only closes the modeled intent
    /// state and retains consent until [`Self::complete_drain`].
    ///
    /// # Errors
    ///
    /// Returns an error for stale generation, invalid lifecycle, bounds, or
    /// persistence failure.
    pub fn begin_drain(
        &mut self,
        expected_generation: u64,
    ) -> Result<ContributorSnapshot, ServiceError> {
        self.mutate(Some(expected_generation), StoredEvent::BeginDrain, false)
    }

    /// Durably completes a modeled drain and revokes active consent.
    ///
    /// This certifies no external cleanup because this service owns no job,
    /// process, reservation, socket, or scratch data.
    ///
    /// # Errors
    ///
    /// Returns an error for stale generation, invalid lifecycle, bounds, or
    /// persistence failure.
    pub fn complete_drain(
        &mut self,
        expected_generation: u64,
    ) -> Result<ContributorSnapshot, ServiceError> {
        self.mutate(Some(expected_generation), StoredEvent::CompleteDrain, false)
    }

    /// Durably stops the modeled contributor state without a generation gate.
    ///
    /// One journal record is reserved for this emergency transition. An exact
    /// retry from off/stopped state is idempotent and performs no write.
    ///
    /// # Errors
    ///
    /// Returns an error only for exhausted terminal capacity, poisoned state,
    /// out-of-band journal drift, or persistence failure.
    pub fn stop(&mut self) -> Result<ContributorSnapshot, ServiceError> {
        self.mutate(None, StoredEvent::Stop, true)
    }

    fn mutate(
        &mut self,
        expected_generation: Option<u64>,
        command: StoredEvent,
        terminal: bool,
    ) -> Result<ContributorSnapshot, ServiceError> {
        // Validate the lock, descriptor/path identity, privacy, link count, and
        // retained journal length before any idempotent/no-op early return.
        self.ensure_consistent_filesystem()?;
        let current = self.controller.snapshot();
        if let Some(expected) = expected_generation
            && expected != current.generation()
        {
            if command_is_exact_retry(command, current, expected, &self.events) {
                return Ok(current);
            }
            return Err(ServiceError::StaleGeneration {
                expected,
                actual: current.generation(),
            });
        }

        let mut staged = replay_events(&self.events)?;
        let successor = apply_command(&mut staged, command)?;
        if successor == current {
            return Ok(current);
        }
        staged.validate()?;

        let record = StoredRecord {
            pre_generation: current.generation(),
            post_generation: successor.generation(),
            command,
        };
        self.append_record(record, terminal)?;
        self.events.push(command);
        self.controller = staged;
        Ok(successor)
    }

    fn append_record(&mut self, record: StoredRecord, terminal: bool) -> Result<(), ServiceError> {
        let event_count = self.events.len();
        let limit = if terminal {
            MAX_EVENT_RECORDS
        } else {
            MAX_EVENT_RECORDS - 1
        };
        if event_count >= limit {
            return Err(ServiceError::EventRecordLimitReached);
        }

        self.ensure_consistent_filesystem()?;

        let index = u64::try_from(event_count)
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or(ServiceError::EventRecordLimitReached)?;
        let payload = encode_record(index, &record);
        let frame_length = encoded_frame_length(payload.len())?;
        let required = self
            .journal_length
            .checked_add(frame_length)
            .ok_or(ServiceError::JournalQuotaExceeded)?;
        if required > MAX_JOURNAL_BYTES {
            return Err(ServiceError::JournalQuotaExceeded);
        }

        self.journal.seek(SeekFrom::End(0))?;
        let write_result = append_frame_unchecked(&mut self.journal, &payload);
        if let Err(write_error) = write_result {
            if let Err(rollback_error) = self
                .journal
                .set_len(self.journal_length)
                .and_then(|()| self.journal.sync_all())
            {
                self.poisoned = true;
                return Err(ServiceError::IndeterminatePersistence {
                    write_error: io_error_from_service(write_error),
                    rollback_error,
                });
            }
            return Err(write_error);
        }
        self.journal_length = required;
        Ok(())
    }

    fn ensure_usable(&self) -> Result<(), ServiceError> {
        if self.poisoned {
            Err(ServiceError::StorePoisoned)
        } else {
            Ok(())
        }
    }

    fn ensure_consistent_filesystem(&self) -> Result<(), ServiceError> {
        self.ensure_usable()?;
        self.lock.validate()?;
        platform_fs::validate_open_file(&self.journal, &self.journal_path)?;
        let actual = self.journal.metadata()?.len();
        if actual != self.journal_length {
            return Err(ServiceError::JournalLengthDrift {
                expected: self.journal_length,
                actual,
            });
        }
        Ok(())
    }
}

/// Resolves the platform-native contributor state directory.
///
/// `WOBBEGONG_CONTRIBUTOR_STATE_DIR` takes precedence and must be absolute.
/// Platform fallback variables must also contain absolute paths.
///
/// # Errors
///
/// Returns an error for a relative override/fallback or when the native base
/// directory cannot be determined.
pub fn default_state_directory() -> Result<PathBuf, ServiceError> {
    resolve_state_directory(native_platform(), |name| env::var_os(name))
}

fn absolute_path(path: &Path) -> Result<PathBuf, ServiceError> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(env::current_dir()?.join(path))
    }
}

fn create_private_state_directory(directory: &Path) -> Result<(), ServiceError> {
    match fs::symlink_metadata(directory) {
        Ok(_) => return validate_real_directory(directory),
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let parent = directory
        .parent()
        .ok_or_else(|| ServiceError::InvalidStateDirectory(directory.to_path_buf()))?;
    fs::create_dir_all(parent)?;
    match platform_fs::create_private_directory(directory) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            validate_real_directory(directory)
        }
        Err(error) => Err(error.into()),
    }
}

fn validate_real_directory(directory: &Path) -> Result<(), ServiceError> {
    platform_fs::validate_directory(directory)
}

fn existing_lock_path(directory: &Path) -> Result<PathBuf, ServiceError> {
    let path = directory.join(LOCK_FILE);
    match platform_fs::validate_existing_file_path(&path) {
        Ok(()) => Ok(path),
        Err(ServiceError::Io(error)) if error.kind() == ErrorKind::NotFound => {
            Err(ServiceError::MissingLock(path))
        }
        Err(ServiceError::InvalidStateArtifact(_)) => Err(ServiceError::InvalidStateArtifact(path)),
        Err(error) => Err(error),
    }
}

fn existing_journal_path(directory: &Path) -> Result<PathBuf, ServiceError> {
    let path = directory.join(JOURNAL_FILE);
    match platform_fs::validate_existing_file_path(&path) {
        Ok(()) => Ok(path),
        Err(ServiceError::Io(error)) if error.kind() == ErrorKind::NotFound => {
            Err(ServiceError::MissingJournal(path))
        }
        Err(ServiceError::InvalidStateArtifact(_)) => Err(ServiceError::InvalidStateArtifact(path)),
        Err(error) => Err(error),
    }
}

fn install_genesis(directory: &Path, journal_path: &Path) -> Result<File, ServiceError> {
    let staging_path = directory.join(GENESIS_STAGING_FILE);

    match fs::symlink_metadata(journal_path) {
        Ok(_) => {
            cleanup_linked_genesis_staging(&staging_path, journal_path)?;
            platform_fs::validate_existing_file_path(journal_path)?;
            return Err(ServiceError::AlreadyInitialized(journal_path.to_path_buf()));
        }
        Err(error) if error.kind() == ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }

    let genesis_payload = encode_event(0, &StoredEvent::Genesis);
    let genesis_frame = encode_frame(&genesis_payload)?;
    prepare_genesis_staging(&staging_path, &genesis_frame)?;

    match fs::hard_link(&staging_path, journal_path) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            cleanup_linked_genesis_staging(&staging_path, journal_path)?;
            return Err(ServiceError::AlreadyInitialized(journal_path.to_path_buf()));
        }
        Err(error) => return Err(error.into()),
    }
    // The complete, synced staging inode is now installed create-if-absent.
    // Removing its temporary name restores the required single-link invariant.
    fs::remove_file(&staging_path)?;
    sync_directory(directory)?;
    platform_fs::open_existing_file(journal_path, true)
}

fn prepare_genesis_staging(path: &Path, expected: &[u8]) -> Result<(), ServiceError> {
    let mut file = match platform_fs::create_new_private_file(path) {
        Ok(file) => file,
        Err(ServiceError::Io(error)) if error.kind() == ErrorKind::AlreadyExists => {
            let mut file = platform_fs::open_existing_file(path, true)?;
            let length = usize::try_from(file.metadata()?.len())
                .map_err(|_| ServiceError::InvalidStateArtifact(path.to_path_buf()))?;
            if length > expected.len() {
                return Err(ServiceError::InvalidStateArtifact(path.to_path_buf()));
            }
            let mut existing = vec![0_u8; length];
            file.seek(SeekFrom::Start(0))?;
            file.read_exact(&mut existing)?;
            if existing != expected[..length] {
                return Err(ServiceError::InvalidStateArtifact(path.to_path_buf()));
            }
            if existing == expected {
                file.sync_all()?;
                return Ok(());
            }
            file.set_len(0)?;
            file.seek(SeekFrom::Start(0))?;
            file
        }
        Err(error) => return Err(error),
    };
    file.write_all(expected)?;
    file.sync_all()?;
    Ok(())
}

fn cleanup_linked_genesis_staging(
    staging_path: &Path,
    journal_path: &Path,
) -> Result<(), ServiceError> {
    match platform_fs::same_file(staging_path, journal_path) {
        Ok(true) => {
            fs::remove_file(staging_path)?;
            sync_directory(
                journal_path.parent().ok_or_else(|| {
                    ServiceError::InvalidStateArtifact(journal_path.to_path_buf())
                })?,
            )?;
            Ok(())
        }
        Ok(false) => Err(ServiceError::InvalidStateArtifact(
            staging_path.to_path_buf(),
        )),
        Err(ServiceError::Io(error)) if error.kind() == ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StoredEvent {
    Genesis,
    Activate {
        policy: ContributionPolicy,
        consent_sequence: u64,
    },
    Pause,
    Resume,
    BeginDrain,
    CompleteDrain,
    Stop,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct StoredRecord {
    pre_generation: u64,
    post_generation: u64,
    command: StoredEvent,
}

fn command_is_idempotent(command: StoredEvent, snapshot: ContributorSnapshot) -> bool {
    match command {
        StoredEvent::Genesis => false,
        StoredEvent::Activate {
            policy,
            consent_sequence,
        } => {
            snapshot.mode() == ContributionMode::Active
                && snapshot.policy() == Some(policy)
                && snapshot.consent_sequence() == Some(consent_sequence)
        }
        StoredEvent::Pause => snapshot.mode() == ContributionMode::Paused,
        StoredEvent::Resume => snapshot.mode() == ContributionMode::Active,
        StoredEvent::BeginDrain => snapshot.mode() == ContributionMode::Draining,
        StoredEvent::CompleteDrain => snapshot.mode() == ContributionMode::Stopped,
        StoredEvent::Stop => matches!(
            snapshot.mode(),
            ContributionMode::Off | ContributionMode::Stopped
        ),
    }
}

fn command_is_exact_retry(
    command: StoredEvent,
    snapshot: ContributorSnapshot,
    expected_generation: u64,
    events: &[StoredEvent],
) -> bool {
    expected_generation.checked_add(1) == Some(snapshot.generation())
        && events.last() == Some(&command)
        && command_is_idempotent(command, snapshot)
}

fn apply_command(
    controller: &mut ContributorController,
    command: StoredEvent,
) -> Result<ContributorSnapshot, ControlError> {
    match command {
        StoredEvent::Genesis => Err(ControlError::InvariantViolation(
            "initializer appeared as a state transition",
        )),
        StoredEvent::Activate {
            policy,
            consent_sequence,
        } => {
            let consent = ExplicitConsent::new(
                consent_sequence,
                policy.generation(),
                ConsentAcknowledgements::ALL,
            )?;
            controller.activate(policy, consent)
        }
        StoredEvent::Pause => controller.pause(),
        StoredEvent::Resume => controller.resume(),
        StoredEvent::BeginDrain => controller.begin_drain(),
        StoredEvent::CompleteDrain => controller.complete_drain(),
        StoredEvent::Stop => Ok(controller.stop()),
    }
}

fn replay_events(events: &[StoredEvent]) -> Result<ContributorController, ServiceError> {
    let mut controller = ContributorController::new();
    for (offset, event) in events.iter().copied().enumerate() {
        apply_command(&mut controller, event).map_err(|error| {
            ServiceError::CorruptJournal(format!(
                "event {} failed controller replay: {error}",
                offset + 1
            ))
        })?;
    }
    controller.validate().map_err(|error| {
        ServiceError::CorruptJournal(format!("replayed controller is invalid: {error}"))
    })?;
    Ok(controller)
}

struct LoadedJournal {
    controller: ContributorController,
    events: Vec<StoredEvent>,
    valid_length: u64,
    observed_length: u64,
}

fn load_journal(journal: &mut File) -> Result<LoadedJournal, ServiceError> {
    let observed_length = journal.metadata()?.len();
    if observed_length > MAX_JOURNAL_BYTES {
        return Err(ServiceError::JournalQuotaExceeded);
    }
    journal.seek(SeekFrom::Start(0))?;

    let mut valid_length = 0_u64;
    let mut controller = ContributorController::new();
    let mut events = Vec::new();
    let mut initialized = false;

    while valid_length < observed_length {
        let frame_start = valid_length;
        let remaining = observed_length - frame_start;
        let Some((payload, complete_length)) =
            read_complete_frame(journal, frame_start, remaining)?
        else {
            break;
        };

        let (index, decoded) = decode_record(&payload).map_err(|reason| {
            ServiceError::CorruptJournal(format!("frame at byte {frame_start}: {reason}"))
        })?;
        let expected_index = u64::try_from(events.len())
            .ok()
            .and_then(|count| count.checked_add(u64::from(initialized)))
            .ok_or(ServiceError::EventRecordLimitReached)?;
        if index != expected_index {
            return Err(ServiceError::CorruptJournal(format!(
                "event index {index} is not expected successor {expected_index}"
            )));
        }

        match decoded {
            DecodedRecord::Genesis => {
                if initialized || index != 0 || frame_start != 0 {
                    return Err(ServiceError::CorruptJournal(
                        "initializer is not the sole first record".into(),
                    ));
                }
                initialized = true;
            }
            DecodedRecord::Transition(record) => {
                if !initialized {
                    return Err(ServiceError::CorruptJournal(
                        "state transition precedes initializer".into(),
                    ));
                }
                if events.len() >= MAX_EVENT_RECORDS {
                    return Err(ServiceError::EventRecordLimitReached);
                }
                let before = controller.snapshot().generation();
                if record.pre_generation != before {
                    return Err(ServiceError::CorruptJournal(format!(
                        "event {index} pre-generation {} differs from {before}",
                        record.pre_generation
                    )));
                }
                let after = apply_command(&mut controller, record.command).map_err(|error| {
                    ServiceError::CorruptJournal(format!(
                        "event {index} failed controller replay: {error}"
                    ))
                })?;
                if after.generation() != record.post_generation
                    || after.generation() == record.pre_generation
                {
                    return Err(ServiceError::CorruptJournal(format!(
                        "event {index} has inconsistent successor generation"
                    )));
                }
                events.push(record.command);
            }
        }
        valid_length = frame_start + complete_length;
    }

    if !initialized {
        return Err(ServiceError::CorruptJournal(
            "journal has no complete initializer".into(),
        ));
    }
    controller.validate().map_err(|error| {
        ServiceError::CorruptJournal(format!("replayed controller is invalid: {error}"))
    })?;
    Ok(LoadedJournal {
        controller,
        events,
        valid_length,
        observed_length,
    })
}

fn read_complete_frame(
    journal: &mut File,
    frame_start: u64,
    remaining: u64,
) -> Result<Option<(Vec<u8>, u64)>, ServiceError> {
    if remaining < FRAME_HEADER_BYTES {
        validate_incomplete_header(journal, remaining)?;
        return Ok(None);
    }
    let mut magic = [0_u8; 8];
    journal.read_exact(&mut magic)?;
    if &magic != FRAME_MAGIC {
        return Err(ServiceError::CorruptJournal(format!(
            "invalid frame magic at byte {frame_start}"
        )));
    }
    let payload_length = read_u64(journal)?;
    let protected_length = read_u64(journal)?;
    if protected_length != !payload_length {
        return Err(ServiceError::CorruptJournal(format!(
            "invalid protected frame length at byte {frame_start}"
        )));
    }
    if payload_length > MAX_FRAME_PAYLOAD_BYTES {
        return Err(ServiceError::CorruptJournal(format!(
            "frame at byte {frame_start} exceeds the payload bound"
        )));
    }
    let complete_length = FRAME_HEADER_BYTES
        .checked_add(payload_length)
        .and_then(|value| value.checked_add(FRAME_TRAILER_BYTES))
        .ok_or(ServiceError::JournalQuotaExceeded)?;
    if complete_length > remaining {
        return Ok(None);
    }

    let payload_size = usize::try_from(payload_length)
        .map_err(|_| ServiceError::CorruptJournal("payload length does not fit".into()))?;
    let mut payload = vec![0_u8; payload_size];
    journal.read_exact(&mut payload)?;
    let expected_checksum = read_u64(journal)?;
    if checksum(&payload) != expected_checksum {
        return Err(ServiceError::CorruptJournal(format!(
            "checksum mismatch at byte {frame_start}"
        )));
    }
    Ok(Some((payload, complete_length)))
}

enum DecodedRecord {
    Genesis,
    Transition(StoredRecord),
}

fn encode_event(index: u64, event: &StoredEvent) -> Vec<u8> {
    match event {
        StoredEvent::Genesis => {
            let mut bytes = Vec::with_capacity(11);
            bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
            bytes.extend_from_slice(&index.to_le_bytes());
            bytes.push(0);
            bytes
        }
        _ => unreachable!("transitions must use encode_record"),
    }
}

fn encode_record(index: u64, record: &StoredRecord) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(160);
    bytes.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    bytes.extend_from_slice(&index.to_le_bytes());
    let tag = match record.command {
        StoredEvent::Genesis => unreachable!("initializer is not a transition"),
        StoredEvent::Activate { .. } => 1,
        StoredEvent::Pause => 2,
        StoredEvent::Resume => 3,
        StoredEvent::BeginDrain => 4,
        StoredEvent::CompleteDrain => 5,
        StoredEvent::Stop => 6,
    };
    bytes.push(tag);
    bytes.extend_from_slice(&record.pre_generation.to_le_bytes());
    bytes.extend_from_slice(&record.post_generation.to_le_bytes());
    if let StoredEvent::Activate {
        policy,
        consent_sequence,
    } = record.command
    {
        bytes.extend_from_slice(&policy.generation().to_le_bytes());
        encode_limits(&mut bytes, policy.observed_capacity());
        encode_limits(&mut bytes, policy.protected_foreground());
        encode_limits(&mut bytes, policy.contribution_caps());
        bytes.extend_from_slice(&consent_sequence.to_le_bytes());
        bytes.push(ACKNOWLEDGEMENT_BITS);
    }
    bytes
}

fn decode_record(bytes: &[u8]) -> Result<(u64, DecodedRecord), String> {
    let mut cursor = Cursor::new(bytes);
    let version = cursor.read_u16()?;
    if version != FORMAT_VERSION {
        return Err(format!("unsupported record version {version}"));
    }
    let index = cursor.read_u64()?;
    let tag = cursor.read_u8()?;
    if tag == 0 {
        cursor.finish()?;
        return Ok((index, DecodedRecord::Genesis));
    }

    let pre_generation = cursor.read_u64()?;
    let post_generation = cursor.read_u64()?;
    let command = match tag {
        1 => {
            let policy_generation = cursor.read_u64()?;
            let observed = decode_limits(&mut cursor)?;
            let foreground = decode_limits(&mut cursor)?;
            let caps = decode_limits(&mut cursor)?;
            let consent_sequence = cursor.read_u64()?;
            let acknowledgements = cursor.read_u8()?;
            if acknowledgements != ACKNOWLEDGEMENT_BITS {
                return Err("activation lacks the exact acknowledgement set".into());
            }
            let policy = ContributionPolicy::new(policy_generation, observed, foreground, caps)
                .map_err(|error| format!("invalid persisted policy: {error}"))?;
            StoredEvent::Activate {
                policy,
                consent_sequence,
            }
        }
        2 => StoredEvent::Pause,
        3 => StoredEvent::Resume,
        4 => StoredEvent::BeginDrain,
        5 => StoredEvent::CompleteDrain,
        6 => StoredEvent::Stop,
        _ => return Err(format!("unknown event tag {tag}")),
    };
    cursor.finish()?;
    Ok((
        index,
        DecodedRecord::Transition(StoredRecord {
            pre_generation,
            post_generation,
            command,
        }),
    ))
}

fn encode_limits(bytes: &mut Vec<u8>, limits: ResourceLimits) {
    for value in [
        limits.cpu_millicores(),
        limits.memory_bytes(),
        limits.disk_bytes(),
        limits.egress_bytes_per_second(),
    ] {
        bytes.extend_from_slice(&value.to_le_bytes());
    }
}

fn decode_limits(cursor: &mut Cursor<'_>) -> Result<ResourceLimits, String> {
    Ok(ResourceLimits::new(
        cursor.read_u64()?,
        cursor.read_u64()?,
        cursor.read_u64()?,
        cursor.read_u64()?,
    ))
}

struct Cursor<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Cursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        let value = *self
            .bytes
            .get(self.position)
            .ok_or_else(|| "record is truncated".to_owned())?;
        self.position += 1;
        Ok(value)
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        let end = self
            .position
            .checked_add(2)
            .ok_or_else(|| "record position overflow".to_owned())?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| "record is truncated".to_owned())?;
        self.position = end;
        Ok(u16::from_le_bytes(
            value.try_into().map_err(|_| "invalid u16".to_owned())?,
        ))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        let end = self
            .position
            .checked_add(8)
            .ok_or_else(|| "record position overflow".to_owned())?;
        let value = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| "record is truncated".to_owned())?;
        self.position = end;
        Ok(u64::from_le_bytes(
            value.try_into().map_err(|_| "invalid u64".to_owned())?,
        ))
    }

    fn finish(self) -> Result<(), String> {
        if self.position == self.bytes.len() {
            Ok(())
        } else {
            Err("record has noncanonical trailing bytes".into())
        }
    }
}

fn append_frame_unchecked(journal: &mut File, payload: &[u8]) -> Result<(), ServiceError> {
    let frame = encode_frame(payload)?;
    journal.seek(SeekFrom::End(0))?;
    journal.write_all(&frame)?;
    journal.sync_all()?;
    Ok(())
}

fn encode_frame(payload: &[u8]) -> Result<Vec<u8>, ServiceError> {
    let payload_length =
        u64::try_from(payload.len()).map_err(|_| ServiceError::JournalQuotaExceeded)?;
    if payload_length > MAX_FRAME_PAYLOAD_BYTES {
        return Err(ServiceError::JournalQuotaExceeded);
    }
    let capacity = usize::try_from(encoded_frame_length(payload.len())?)
        .map_err(|_| ServiceError::JournalQuotaExceeded)?;
    let mut frame = Vec::with_capacity(capacity);
    frame.extend_from_slice(FRAME_MAGIC);
    frame.extend_from_slice(&payload_length.to_le_bytes());
    frame.extend_from_slice(&(!payload_length).to_le_bytes());
    frame.extend_from_slice(payload);
    frame.extend_from_slice(&checksum(payload).to_le_bytes());
    Ok(frame)
}

fn encoded_frame_length(payload_length: usize) -> Result<u64, ServiceError> {
    let payload_length =
        u64::try_from(payload_length).map_err(|_| ServiceError::JournalQuotaExceeded)?;
    FRAME_HEADER_BYTES
        .checked_add(payload_length)
        .and_then(|value| value.checked_add(FRAME_TRAILER_BYTES))
        .ok_or(ServiceError::JournalQuotaExceeded)
}

fn read_u64(file: &mut File) -> Result<u64, ServiceError> {
    let mut bytes = [0_u8; 8];
    file.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn checksum(bytes: &[u8]) -> u64 {
    // FNV-1a detects corruption/torn writes; it is explicitly not authenticity.
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0100_0000_01b3);
    }
    value
}

fn validate_incomplete_header(journal: &mut File, remaining: u64) -> Result<(), ServiceError> {
    let remaining = usize::try_from(remaining)
        .map_err(|_| ServiceError::CorruptJournal("tail length does not fit".into()))?;
    let mut bytes = vec![0_u8; remaining];
    journal.read_exact(&mut bytes)?;
    let magic_prefix = bytes.len().min(FRAME_MAGIC.len());
    if bytes[..magic_prefix] != FRAME_MAGIC[..magic_prefix] {
        return Err(ServiceError::CorruptJournal(
            "trailing bytes are not a partial frame".into(),
        ));
    }
    Ok(())
}

fn io_error_from_service(error: ServiceError) -> io::Error {
    match error {
        ServiceError::Io(error) => error,
        other => io::Error::other(other.to_string()),
    }
}

fn sync_directory(directory: &Path) -> Result<(), ServiceError> {
    sync_directory_platform(directory).map_err(ServiceError::Io)
}

#[cfg(unix)]
fn sync_directory_platform(directory: &Path) -> io::Result<()> {
    File::open(directory)?.sync_all()
}

#[cfg(not(unix))]
fn sync_directory_platform(_directory: &Path) -> io::Result<()> {
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlatformFamily {
    Windows,
    MacOs,
    Unix,
}

const fn native_platform() -> PlatformFamily {
    if cfg!(windows) {
        PlatformFamily::Windows
    } else if cfg!(target_os = "macos") {
        PlatformFamily::MacOs
    } else {
        PlatformFamily::Unix
    }
}

fn resolve_state_directory(
    platform: PlatformFamily,
    lookup: impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, ServiceError> {
    if let Some(path) =
        absolute_environment_path(platform, STATE_DIRECTORY_ENVIRONMENT_VARIABLE, &lookup)?
    {
        return Ok(path);
    }

    match platform {
        PlatformFamily::Windows => {
            if let Some(base) = absolute_environment_path(platform, "LOCALAPPDATA", &lookup)? {
                return Ok(base.join("Wobbegong Contributor"));
            }
            let profile = required_absolute_environment_path(platform, "USERPROFILE", &lookup)?;
            Ok(profile
                .join("AppData")
                .join("Local")
                .join("Wobbegong Contributor"))
        }
        PlatformFamily::MacOs => {
            let home = required_absolute_environment_path(platform, "HOME", &lookup)?;
            Ok(home
                .join("Library")
                .join("Application Support")
                .join("Wobbegong Contributor"))
        }
        PlatformFamily::Unix => {
            if let Some(base) = absolute_environment_path(platform, "XDG_STATE_HOME", &lookup)? {
                return Ok(base.join("wobbegong-contributor"));
            }
            let home = required_absolute_environment_path(platform, "HOME", &lookup)?;
            Ok(home
                .join(".local")
                .join("state")
                .join("wobbegong-contributor"))
        }
    }
}

fn absolute_environment_path(
    platform: PlatformFamily,
    name: &'static str,
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<Option<PathBuf>, ServiceError> {
    let Some(value) = lookup(name) else {
        return Ok(None);
    };
    let path = PathBuf::from(value);
    if !is_absolute_for_platform(platform, &path) {
        return Err(ServiceError::RelativeEnvironmentPath(name));
    }
    Ok(Some(path))
}

fn required_absolute_environment_path(
    platform: PlatformFamily,
    name: &'static str,
    lookup: &impl Fn(&str) -> Option<OsString>,
) -> Result<PathBuf, ServiceError> {
    absolute_environment_path(platform, name, lookup)?
        .ok_or(ServiceError::MissingEnvironmentPath(name))
}

fn is_absolute_for_platform(platform: PlatformFamily, path: &Path) -> bool {
    match platform {
        PlatformFamily::Windows => is_windows_absolute_path(path),
        PlatformFamily::MacOs | PlatformFamily::Unix => is_posix_absolute_path(path),
    }
}

#[cfg(windows)]
fn is_windows_absolute_path(path: &Path) -> bool {
    path.is_absolute()
}

#[cfg(not(windows))]
fn is_windows_absolute_path(path: &Path) -> bool {
    let Some(value) = path.to_str() else {
        return false;
    };
    let bytes = value.as_bytes();
    if bytes.len() >= 3
        && bytes[0].is_ascii_alphabetic()
        && bytes[1] == b':'
        && matches!(bytes[2], b'/' | b'\\')
    {
        return true;
    }

    let Some(remainder) = value
        .strip_prefix("\\\\")
        .or_else(|| value.strip_prefix("//"))
    else {
        return false;
    };
    let mut components = remainder.split(['/', '\\']);
    matches!(
        (components.next(), components.next()),
        (Some(server), Some(share)) if !server.is_empty() && !share.is_empty()
    )
}

#[cfg(windows)]
fn is_posix_absolute_path(path: &Path) -> bool {
    path.as_os_str().to_string_lossy().starts_with('/')
}

#[cfg(not(windows))]
fn is_posix_absolute_path(path: &Path) -> bool {
    path.is_absolute()
}

#[cfg(unix)]
mod platform_fs {
    use std::fs::{self, DirBuilder, File, OpenOptions};
    use std::io;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
    use std::path::Path;

    use nix::libc;

    use super::ServiceError;

    pub(super) fn create_private_directory(path: &Path) -> io::Result<()> {
        let mut builder = DirBuilder::new();
        builder.mode(0o700).create(path)?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))
    }

    pub(super) fn validate_directory(path: &Path) -> Result<(), ServiceError> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink()
            || !metadata.file_type().is_dir()
            || metadata.mode() & 0o077 != 0
        {
            return Err(ServiceError::InvalidStateDirectory(path.to_path_buf()));
        }
        Ok(())
    }

    pub(super) fn validate_existing_file_path(path: &Path) -> Result<(), ServiceError> {
        let metadata = fs::symlink_metadata(path)?;
        validate_file_metadata(&metadata, path, true)
    }

    pub(super) fn create_new_private_file(path: &Path) -> Result<File, ServiceError> {
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        validate_open_file(&file, path)?;
        Ok(file)
    }

    pub(super) fn open_existing_file(path: &Path, writable: bool) -> Result<File, ServiceError> {
        validate_existing_file_path(path)?;
        let file = OpenOptions::new()
            .create(false)
            .read(true)
            .write(writable)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)?;
        validate_open_file(&file, path)?;
        Ok(file)
    }

    pub(super) fn open_lock_file(
        path: &Path,
        create: bool,
        writable: bool,
    ) -> Result<File, ServiceError> {
        let file = if create {
            match OpenOptions::new()
                .create_new(true)
                .read(true)
                .write(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
            {
                Ok(file) => {
                    file.set_permissions(fs::Permissions::from_mode(0o600))?;
                    file
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    validate_existing_file_path(path)?;
                    OpenOptions::new()
                        .read(true)
                        .write(writable)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(path)?
                }
                Err(error) => return Err(error.into()),
            }
        } else {
            validate_existing_file_path(path)?;
            OpenOptions::new()
                .read(true)
                .write(writable)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)?
        };
        validate_open_file(&file, path)?;
        Ok(file)
    }

    pub(super) fn validate_open_file(file: &File, path: &Path) -> Result<(), ServiceError> {
        let descriptor = file.metadata()?;
        let current = fs::symlink_metadata(path)?;
        validate_file_metadata(&descriptor, path, true)?;
        validate_file_metadata(&current, path, true)?;
        if descriptor.dev() != current.dev() || descriptor.ino() != current.ino() {
            return Err(ServiceError::InvalidStateArtifact(path.to_path_buf()));
        }
        Ok(())
    }

    pub(super) fn same_file(first_path: &Path, second_path: &Path) -> Result<bool, ServiceError> {
        let first = fs::symlink_metadata(first_path)?;
        let second = fs::symlink_metadata(second_path)?;
        if first.file_type().is_symlink()
            || second.file_type().is_symlink()
            || !first.file_type().is_file()
            || !second.file_type().is_file()
        {
            return Err(ServiceError::InvalidStateArtifact(first_path.to_path_buf()));
        }
        Ok(first.dev() == second.dev() && first.ino() == second.ino())
    }

    fn validate_file_metadata(
        metadata: &fs::Metadata,
        path: &Path,
        require_single_link: bool,
    ) -> Result<(), ServiceError> {
        if metadata.file_type().is_symlink()
            || !metadata.file_type().is_file()
            || metadata.mode() & 0o077 != 0
            || (require_single_link && metadata.nlink() != 1)
        {
            return Err(ServiceError::InvalidStateArtifact(path.to_path_buf()));
        }
        Ok(())
    }
}

#[cfg(windows)]
mod platform_fs {
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::path::Path;

    use super::ServiceError;

    const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;
    const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

    pub(super) fn create_private_directory(path: &Path) -> io::Result<()> {
        fs::create_dir(path)
    }

    pub(super) fn validate_directory(path: &Path) -> Result<(), ServiceError> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_dir()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(ServiceError::InvalidStateDirectory(path.to_path_buf()));
        }
        Ok(())
    }

    pub(super) fn validate_existing_file_path(path: &Path) -> Result<(), ServiceError> {
        let metadata = fs::symlink_metadata(path)?;
        validate_file_metadata(&metadata, path)
    }

    pub(super) fn create_new_private_file(path: &Path) -> Result<File, ServiceError> {
        let file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        validate_open_file(&file, path)?;
        Ok(file)
    }

    pub(super) fn open_existing_file(path: &Path, writable: bool) -> Result<File, ServiceError> {
        validate_existing_file_path(path)?;
        let file = OpenOptions::new()
            .create(false)
            .read(true)
            .write(writable)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        validate_open_file(&file, path)?;
        Ok(file)
    }

    pub(super) fn open_lock_file(
        path: &Path,
        create: bool,
        writable: bool,
    ) -> Result<File, ServiceError> {
        if !create {
            validate_existing_file_path(path)?;
        }
        let file = OpenOptions::new()
            .create(create)
            .truncate(false)
            .read(true)
            .write(writable)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        validate_open_file(&file, path)?;
        Ok(file)
    }

    pub(super) fn validate_open_file(file: &File, path: &Path) -> Result<(), ServiceError> {
        let descriptor = file.metadata()?;
        let current = fs::symlink_metadata(path)?;
        validate_file_metadata(&descriptor, path)?;
        validate_file_metadata(&current, path)?;
        // Stable safe std metadata does not expose a portable Windows file ID
        // at this MSRV. Compare immutable/observed fields after the no-reparse
        // descriptor open; the deny-sharing lock closes ordinary replacement.
        if descriptor.creation_time() != current.creation_time()
            || descriptor.file_size() != current.file_size()
            || descriptor.file_attributes() != current.file_attributes()
        {
            return Err(ServiceError::InvalidStateArtifact(path.to_path_buf()));
        }
        Ok(())
    }

    pub(super) fn same_file(first: &Path, second: &Path) -> Result<bool, ServiceError> {
        // The fixed staging name contains no secrets or caller data. Exact
        // content equality is enough to clean a post-install genesis staging
        // artifact on Windows, where std at this MSRV has no portable file ID.
        let first_metadata = fs::symlink_metadata(first)?;
        let second_metadata = fs::symlink_metadata(second)?;
        validate_file_metadata(&first_metadata, first)?;
        validate_file_metadata(&second_metadata, second)?;
        Ok(fs::read(first)? == fs::read(second)?)
    }

    fn validate_file_metadata(metadata: &fs::Metadata, path: &Path) -> Result<(), ServiceError> {
        if !metadata.file_type().is_file()
            || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        {
            return Err(ServiceError::InvalidStateArtifact(path.to_path_buf()));
        }
        Ok(())
    }
}

#[cfg(not(any(unix, windows)))]
mod platform_fs {
    use std::fs::{self, File, OpenOptions};
    use std::io;
    use std::path::Path;

    use super::ServiceError;

    pub(super) fn create_private_directory(path: &Path) -> io::Result<()> {
        fs::create_dir(path)
    }

    pub(super) fn validate_directory(path: &Path) -> Result<(), ServiceError> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_dir() {
            return Err(ServiceError::InvalidStateDirectory(path.to_path_buf()));
        }
        Ok(())
    }

    pub(super) fn validate_existing_file_path(path: &Path) -> Result<(), ServiceError> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
            return Err(ServiceError::InvalidStateArtifact(path.to_path_buf()));
        }
        Ok(())
    }

    pub(super) fn create_new_private_file(path: &Path) -> Result<File, ServiceError> {
        Ok(OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(path)?)
    }

    pub(super) fn open_existing_file(path: &Path, writable: bool) -> Result<File, ServiceError> {
        validate_existing_file_path(path)?;
        Ok(OpenOptions::new().read(true).write(writable).open(path)?)
    }

    pub(super) fn validate_open_file(_file: &File, path: &Path) -> Result<(), ServiceError> {
        validate_existing_file_path(path)
    }

    pub(super) fn same_file(first: &Path, second: &Path) -> Result<bool, ServiceError> {
        validate_existing_file_path(first)?;
        validate_existing_file_path(second)?;
        Ok(fs::read(first)? == fs::read(second)?)
    }
}

#[cfg(unix)]
mod platform_lock {
    use std::fs::File;
    use std::path::Path;

    use nix::errno::Errno;
    use nix::fcntl::{Flock, FlockArg};

    use super::{ServiceError, platform_fs};

    pub(super) struct RootLock {
        file: Flock<File>,
        path: std::path::PathBuf,
    }

    impl RootLock {
        pub(super) fn acquire(
            path: &Path,
            create: bool,
            writable: bool,
        ) -> Result<Self, ServiceError> {
            let file = platform_fs::open_lock_file(path, create, writable)?;
            match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(file) => Ok(Self {
                    file,
                    path: path.to_path_buf(),
                }),
                Err((_file, error)) if error == Errno::EWOULDBLOCK => {
                    Err(ServiceError::AlreadyOpen(path.to_path_buf()))
                }
                Err((_file, error)) => {
                    Err(ServiceError::Io(io::Error::from_raw_os_error(error as i32)))
                }
            }
        }

        pub(super) fn validate(&self) -> Result<(), ServiceError> {
            platform_fs::validate_open_file(&self.file, &self.path)
        }
    }

    use std::io;
}

#[cfg(windows)]
mod platform_lock {
    use std::fs::File;
    use std::path::Path;

    use super::{ServiceError, platform_fs};

    pub(super) struct RootLock {
        file: File,
        path: std::path::PathBuf,
    }

    impl RootLock {
        pub(super) fn acquire(
            path: &Path,
            create: bool,
            writable: bool,
        ) -> Result<Self, ServiceError> {
            match platform_fs::open_lock_file(path, create, writable) {
                Ok(file) => Ok(Self {
                    file,
                    path: path.to_path_buf(),
                }),
                Err(ServiceError::Io(error)) if matches!(error.raw_os_error(), Some(32 | 33)) => {
                    Err(ServiceError::AlreadyOpen(path.to_path_buf()))
                }
                Err(error) => Err(error),
            }
        }

        pub(super) fn validate(&self) -> Result<(), ServiceError> {
            platform_fs::validate_open_file(&self.file, &self.path)
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform_lock {
    use std::path::Path;

    use super::ServiceError;

    pub(super) struct RootLock;

    impl RootLock {
        pub(super) fn acquire(
            _path: &Path,
            _create: bool,
            _writable: bool,
        ) -> Result<Self, ServiceError> {
            Err(ServiceError::UnsupportedLockPlatform)
        }

        pub(super) fn validate(&self) -> Result<(), ServiceError> {
            Err(ServiceError::UnsupportedLockPlatform)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::fs::OpenOptions;
    use std::sync::atomic::{AtomicU64, Ordering};

    use super::*;

    const GIB: u64 = 1_073_741_824;
    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(1);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let nonce = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            Self(env::temp_dir().join(format!(
                "wobbegong-contributor-service-{label}-{}-{nonce}",
                std::process::id()
            )))
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            if self.0.starts_with(env::temp_dir()) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    fn policy(generation: u64) -> ContributionPolicy {
        ContributionPolicy::new(
            generation,
            ResourceLimits::new(8_000, 32 * GIB, 1_000 * GIB, 100_000_000),
            ResourceLimits::new(2_000, 8 * GIB, 100 * GIB, 20_000_000),
            ResourceLimits::new(4_000, 16 * GIB, 400 * GIB, 40_000_000),
        )
        .expect("valid policy")
    }

    fn consent(sequence: u64, generation: u64) -> ExplicitConsent {
        ExplicitConsent::new(sequence, generation, ConsentAcknowledgements::ALL)
            .expect("valid consent")
    }

    #[test]
    fn create_is_off_and_capabilities_stay_closed() {
        let directory = TestDirectory::new("off");
        let service = ContributorService::create(&directory.0).expect("create state");
        let status = service.status().expect("status");
        assert_eq!(status.snapshot().mode(), ContributionMode::Off);
        assert_eq!(status.event_records(), 0);
        assert_eq!(status.durability(), "local-unanchored");
        assert!(!status.rollback_protected());
        assert!(status.workload_safety_moratorium_active());
        assert!(status.crypto_economic_moratorium_active());
        assert!(!status.workload_execution_available());
        assert!(!status.external_job_intake_available());
        assert!(!status.network_io_available());
        assert!(!status.economic_value_available());
    }

    #[test]
    fn lifecycle_and_watermarks_survive_restarts() {
        let directory = TestDirectory::new("lifecycle");
        let mut service = ContributorService::create(&directory.0).unwrap();
        assert_eq!(
            service
                .activate(0, policy(7), consent(1, 7))
                .unwrap()
                .mode(),
            ContributionMode::Active
        );
        assert_eq!(service.pause(1).unwrap().mode(), ContributionMode::Paused);
        drop(service);

        let mut service = ContributorService::open(&directory.0).unwrap();
        let paused = service.status().unwrap().snapshot();
        assert_eq!(paused.generation(), 2);
        assert_eq!(paused.last_accepted_consent_sequence(), 1);
        assert_eq!(paused.last_accepted_policy_generation(), 7);
        assert_eq!(service.resume(2).unwrap().mode(), ContributionMode::Active);
        assert_eq!(
            service.begin_drain(3).unwrap().mode(),
            ContributionMode::Draining
        );
        drop(service);

        let mut service = ContributorService::open(&directory.0).unwrap();
        let stopped = service.complete_drain(4).unwrap();
        assert_eq!(stopped.mode(), ContributionMode::Stopped);
        assert_eq!(stopped.last_accepted_consent_sequence(), 1);
        assert_eq!(stopped.last_accepted_policy_generation(), 7);
        drop(service);

        let mut service = ContributorService::open(&directory.0).unwrap();
        assert!(matches!(
            service.activate(5, policy(7), consent(1, 7)),
            Err(ServiceError::Control(
                ControlError::StaleConsent { .. } | ControlError::StalePolicyGeneration { .. }
            ))
        ));
        let active = service.activate(5, policy(8), consent(2, 8)).unwrap();
        assert_eq!(active.mode(), ContributionMode::Active);
        assert_eq!(active.last_accepted_consent_sequence(), 2);
    }

    #[test]
    fn stale_commands_cannot_undo_newer_operator_intent() {
        let directory = TestDirectory::new("cas");
        let mut service = ContributorService::create(&directory.0).unwrap();
        service.activate(0, policy(1), consent(1, 1)).unwrap();
        service.pause(1).unwrap();
        service.resume(2).unwrap();
        assert!(matches!(
            service.pause(1),
            Err(ServiceError::StaleGeneration {
                expected: 1,
                actual: 3
            })
        ));
        assert_eq!(
            service.status().unwrap().snapshot().mode(),
            ContributionMode::Active
        );
    }

    #[test]
    fn only_the_immediately_preceding_exact_command_is_a_retry() {
        let directory = TestDirectory::new("exact-retry");
        let mut service = ContributorService::create(&directory.0).unwrap();
        service.activate(0, policy(1), consent(1, 1)).unwrap();
        service.pause(1).unwrap();
        assert!(matches!(
            service.pause(999),
            Err(ServiceError::StaleGeneration {
                expected: 999,
                actual: 2
            })
        ));
        service.resume(2).unwrap();
        assert!(matches!(
            service.activate(0, policy(1), consent(1, 1)),
            Err(ServiceError::StaleGeneration {
                expected: 0,
                actual: 3
            })
        ));
    }

    #[test]
    fn exact_retries_are_idempotent_across_restart() {
        let directory = TestDirectory::new("retry");
        let mut service = ContributorService::create(&directory.0).unwrap();
        let active = service.activate(0, policy(1), consent(1, 1)).unwrap();
        assert_eq!(
            service.activate(0, policy(1), consent(1, 1)).unwrap(),
            active
        );
        assert_eq!(service.status().unwrap().event_records(), 1);
        let paused = service.pause(1).unwrap();
        drop(service);

        let mut service = ContributorService::open(&directory.0).unwrap();
        assert_eq!(service.pause(1).unwrap(), paused);
        assert_eq!(service.status().unwrap().event_records(), 2);
    }

    #[test]
    fn stop_is_ungated_and_durably_revokes_consent() {
        let directory = TestDirectory::new("stop");
        let mut service = ContributorService::create(&directory.0).unwrap();
        service.activate(0, policy(1), consent(1, 1)).unwrap();
        let stopped = service.stop().unwrap();
        assert_eq!(stopped.mode(), ContributionMode::Stopped);
        assert_eq!(stopped.policy(), None);
        assert_eq!(service.stop().unwrap(), stopped);
        drop(service);
        assert_eq!(
            ContributorService::inspect(&directory.0)
                .unwrap()
                .snapshot()
                .mode(),
            ContributionMode::Stopped
        );
    }

    #[test]
    fn read_only_inspection_reports_but_does_not_repair_torn_tail() {
        let directory = TestDirectory::new("torn");
        let service = ContributorService::create(&directory.0).unwrap();
        let original_length = service.status().unwrap().journal_bytes();
        drop(service);

        let journal_path = directory.0.join(JOURNAL_FILE);
        let mut journal = OpenOptions::new().append(true).open(&journal_path).unwrap();
        journal.write_all(&FRAME_MAGIC[..5]).unwrap();
        journal.sync_all().unwrap();
        drop(journal);
        let torn_length = fs::metadata(&journal_path).unwrap().len();

        let inspected = ContributorService::inspect(&directory.0).unwrap();
        assert_eq!(inspected.torn_tail(), TornTailStatus::PresentUnmodified);
        assert_eq!(inspected.journal_bytes(), torn_length);
        assert_eq!(fs::metadata(&journal_path).unwrap().len(), torn_length);

        let repaired = ContributorService::open(&directory.0).unwrap();
        assert_eq!(
            repaired.status().unwrap().torn_tail(),
            TornTailStatus::RepairedOnOpen
        );
        assert_eq!(fs::metadata(&journal_path).unwrap().len(), original_length);
    }

    #[test]
    fn repaired_tail_remains_visible_after_a_successful_mutation() {
        let directory = TestDirectory::new("repair-visible");
        let mut service = ContributorService::create(&directory.0).unwrap();
        service.activate(0, policy(1), consent(1, 1)).unwrap();
        drop(service);

        let journal_path = directory.0.join(JOURNAL_FILE);
        let mut journal = OpenOptions::new().append(true).open(&journal_path).unwrap();
        journal.write_all(&FRAME_MAGIC[..3]).unwrap();
        journal.sync_all().unwrap();
        drop(journal);

        let mut service = ContributorService::open(&directory.0).unwrap();
        assert_eq!(
            service.status().unwrap().torn_tail(),
            TornTailStatus::RepairedOnOpen
        );
        service.pause(1).unwrap();
        assert_eq!(
            service.status().unwrap().torn_tail(),
            TornTailStatus::RepairedOnOpen
        );
    }

    #[cfg(unix)]
    #[test]
    fn idempotent_and_no_op_mutations_detect_journal_drift() {
        let active_directory = TestDirectory::new("drift-active");
        let mut active = ContributorService::create(&active_directory.0).unwrap();
        active.activate(0, policy(1), consent(1, 1)).unwrap();
        let mut journal = OpenOptions::new()
            .append(true)
            .open(active_directory.0.join(JOURNAL_FILE))
            .unwrap();
        journal.write_all(&FRAME_MAGIC[..1]).unwrap();
        journal.sync_all().unwrap();
        drop(journal);
        assert!(matches!(
            active.activate(0, policy(1), consent(1, 1)),
            Err(ServiceError::JournalLengthDrift { .. })
        ));

        let off_directory = TestDirectory::new("drift-off");
        let mut off = ContributorService::create(&off_directory.0).unwrap();
        let mut journal = OpenOptions::new()
            .append(true)
            .open(off_directory.0.join(JOURNAL_FILE))
            .unwrap();
        journal.write_all(&FRAME_MAGIC[..1]).unwrap();
        journal.sync_all().unwrap();
        drop(journal);
        assert!(matches!(
            off.stop(),
            Err(ServiceError::JournalLengthDrift { .. })
        ));
    }

    #[cfg(windows)]
    #[test]
    fn exclusive_journal_handle_prevents_external_drift() {
        let directory = TestDirectory::new("exclusive-journal");
        let mut service = ContributorService::create(&directory.0).unwrap();
        service.activate(0, policy(1), consent(1, 1)).unwrap();
        let before_retry = service.status().unwrap();
        let journal_path = directory.0.join(JOURNAL_FILE);

        for attempt in [
            OpenOptions::new().read(true).open(&journal_path),
            OpenOptions::new().write(true).open(&journal_path),
            OpenOptions::new().append(true).open(&journal_path),
        ] {
            let error = attempt.expect_err("live journal must deny a second open");
            assert!(
                matches!(error.raw_os_error(), Some(32 | 33)),
                "unexpected sharing error: {error}"
            );
        }

        assert_eq!(
            service.activate(0, policy(1), consent(1, 1)).unwrap(),
            before_retry.snapshot()
        );
        assert_eq!(service.status().unwrap(), before_retry);

        let stopped = service.stop().unwrap();
        let after_stop = service.status().unwrap();
        assert_eq!(service.stop().unwrap(), stopped);
        assert_eq!(service.status().unwrap(), after_stop);
    }

    #[test]
    fn complete_corruption_fails_closed() {
        let directory = TestDirectory::new("corrupt");
        let service = ContributorService::create(&directory.0).unwrap();
        drop(service);
        let journal_path = directory.0.join(JOURNAL_FILE);
        let mut bytes = fs::read(&journal_path).unwrap();
        let payload_offset = usize::try_from(FRAME_HEADER_BYTES).unwrap();
        bytes[payload_offset] ^= 1;
        fs::write(&journal_path, bytes).unwrap();
        assert!(matches!(
            ContributorService::inspect(&directory.0),
            Err(ServiceError::CorruptJournal(_))
        ));
    }

    #[test]
    fn lock_is_lifetime_exclusive() {
        let directory = TestDirectory::new("lock");
        let service = ContributorService::create(&directory.0).unwrap();
        assert!(matches!(
            ContributorService::inspect(&directory.0),
            Err(ServiceError::AlreadyOpen(_))
        ));
        drop(service);
        assert!(ContributorService::inspect(&directory.0).is_ok());
    }

    #[test]
    fn encoding_is_deterministic_and_rejects_trailing_data() {
        let record = StoredRecord {
            pre_generation: 0,
            post_generation: 1,
            command: StoredEvent::Activate {
                policy: policy(9),
                consent_sequence: 3,
            },
        };
        let first = encode_record(1, &record);
        let second = encode_record(1, &record);
        assert_eq!(first, second);
        assert_eq!(&first[..2], &FORMAT_VERSION.to_le_bytes());
        assert_eq!(&first[2..10], &1_u64.to_le_bytes());
        assert_eq!(first[10], 1);
        assert!(first.len() <= usize::try_from(MAX_FRAME_PAYLOAD_BYTES).unwrap());
        assert!(decode_record(&first).is_ok());

        let mut noncanonical = first;
        noncanonical.push(0);
        assert!(decode_record(&noncanonical).is_err());
    }

    #[test]
    fn invalid_policy_does_not_append() {
        let directory = TestDirectory::new("invalid");
        let service = ContributorService::create(&directory.0).unwrap();
        let before = service.status().unwrap();
        let invalid = ContributionPolicy::new(
            1,
            ResourceLimits::new(1_000, GIB, GIB, 1),
            ResourceLimits::new(0, 1, 1, 1),
            ResourceLimits::new(1, 1, 1, 0),
        );
        assert!(invalid.is_err());
        assert_eq!(service.status().unwrap(), before);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_fixed_artifacts_are_rejected() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::fs::symlink;

        let directory = TestDirectory::new("symlink");
        fs::create_dir_all(&directory.0).unwrap();
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o700)).unwrap();
        let target = directory.0.join("target");
        fs::write(&target, b"not state").unwrap();
        symlink(&target, directory.0.join(JOURNAL_FILE)).unwrap();
        assert!(matches!(
            ContributorService::create(&directory.0),
            Err(ServiceError::InvalidStateArtifact(_))
        ));
    }

    #[cfg(unix)]
    #[test]
    fn created_artifacts_are_private_and_permissive_state_fails_closed() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let directory = TestDirectory::new("permissions");
        let service = ContributorService::create(&directory.0).unwrap();
        drop(service);
        let lock_path = directory.0.join(LOCK_FILE);
        let journal_path = directory.0.join(JOURNAL_FILE);
        assert_eq!(fs::metadata(&directory.0).unwrap().mode() & 0o777, 0o700);
        assert_eq!(fs::metadata(&lock_path).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(&journal_path).unwrap().mode() & 0o777, 0o600);

        fs::set_permissions(&journal_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(matches!(
            ContributorService::inspect(&directory.0),
            Err(ServiceError::InvalidStateArtifact(_))
        ));
        fs::set_permissions(&journal_path, fs::Permissions::from_mode(0o600)).unwrap();

        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            ContributorService::inspect(&directory.0),
            Err(ServiceError::InvalidStateDirectory(_))
        ));
        fs::set_permissions(&directory.0, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn hard_linked_fixed_artifacts_are_rejected() {
        let directory = TestDirectory::new("hard-link");
        let service = ContributorService::create(&directory.0).unwrap();
        drop(service);
        let journal_path = directory.0.join(JOURNAL_FILE);
        let second_link = directory.0.join("second-journal-link");
        fs::hard_link(&journal_path, &second_link).unwrap();
        assert!(matches!(
            ContributorService::inspect(&directory.0),
            Err(ServiceError::InvalidStateArtifact(_))
        ));
        fs::remove_file(second_link).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn read_only_inspection_accepts_owner_read_only_artifacts() {
        use std::os::unix::fs::PermissionsExt;

        let directory = TestDirectory::new("read-only-inspect");
        let service = ContributorService::create(&directory.0).unwrap();
        drop(service);
        let lock_path = directory.0.join(LOCK_FILE);
        let journal_path = directory.0.join(JOURNAL_FILE);
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(&journal_path, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            ContributorService::inspect(&directory.0)
                .unwrap()
                .snapshot()
                .mode(),
            ContributionMode::Off
        );
        fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();
        fs::set_permissions(&journal_path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    #[test]
    fn every_torn_genesis_staging_prefix_completes_initialization() {
        let genesis = encode_frame(&encode_event(0, &StoredEvent::Genesis)).unwrap();
        let root = TestDirectory::new("genesis-cuts");
        fs::create_dir_all(&root.0).unwrap();
        for cut in 0..genesis.len() {
            let directory = root.0.join(format!("cut-{cut}"));
            platform_fs::create_private_directory(&directory).unwrap();
            let staging = directory.join(GENESIS_STAGING_FILE);
            let mut file = platform_fs::create_new_private_file(&staging).unwrap();
            file.write_all(&genesis[..cut]).unwrap();
            file.sync_all().unwrap();
            drop(file);

            let service = ContributorService::create(&directory).unwrap();
            assert_eq!(
                service.status().unwrap().snapshot().mode(),
                ContributionMode::Off,
                "cut {cut}"
            );
            assert!(!staging.exists(), "cut {cut}");
        }
    }

    #[test]
    fn unix_and_macos_default_paths_are_distinct_from_messaging_state() {
        let values = HashMap::from([
            ("HOME", OsString::from("/home/example")),
            ("XDG_STATE_HOME", OsString::from("/var/state/example")),
        ]);
        let unix = resolve_state_directory(PlatformFamily::Unix, |name| values.get(name).cloned())
            .unwrap();
        assert_eq!(
            unix,
            PathBuf::from("/var/state/example/wobbegong-contributor")
        );

        let mac = resolve_state_directory(PlatformFamily::MacOs, |name| values.get(name).cloned())
            .unwrap();
        assert_eq!(
            mac,
            PathBuf::from("/home/example/Library/Application Support/Wobbegong Contributor")
        );
    }

    #[test]
    fn platform_path_validation_is_host_independent() {
        assert!(is_absolute_for_platform(
            PlatformFamily::Unix,
            Path::new("/var/state/example")
        ));
        assert!(is_absolute_for_platform(
            PlatformFamily::MacOs,
            Path::new("/Users/example")
        ));
        assert!(!is_absolute_for_platform(
            PlatformFamily::Unix,
            Path::new("var/state/example")
        ));

        for absolute in [
            Path::new(r"C:\Users\example\state"),
            Path::new("C:/Users/example/state"),
            Path::new(r"\\server\share\state"),
        ] {
            assert!(is_absolute_for_platform(PlatformFamily::Windows, absolute));
        }
        for relative in [
            Path::new(r"C:relative"),
            Path::new(r"\rooted-without-drive"),
            Path::new(r"\\server"),
            Path::new("relative/path"),
        ] {
            assert!(!is_absolute_for_platform(PlatformFamily::Windows, relative));
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_default_path_uses_local_app_data() {
        let values = HashMap::from([(
            "LOCALAPPDATA",
            OsString::from(r"C:\Users\example\AppData\Local"),
        )]);
        let path =
            resolve_state_directory(PlatformFamily::Windows, |name| values.get(name).cloned())
                .unwrap();
        assert_eq!(
            path,
            PathBuf::from(r"C:\Users\example\AppData\Local\Wobbegong Contributor")
        );
    }

    #[cfg(unix)]
    #[test]
    fn relative_environment_override_fails_closed() {
        let error = resolve_state_directory(PlatformFamily::Unix, |name| {
            (name == STATE_DIRECTORY_ENVIRONMENT_VARIABLE).then(|| OsString::from("relative/path"))
        })
        .unwrap_err();
        assert!(matches!(
            error,
            ServiceError::RelativeEnvironmentPath(STATE_DIRECTORY_ENVIRONMENT_VARIABLE)
        ));
    }

    #[test]
    fn ordinary_event_limit_preserves_terminal_slot() {
        let directory = TestDirectory::new("limit");
        let mut service = ContributorService::create(&directory.0).unwrap();
        service.events = vec![StoredEvent::Pause; MAX_EVENT_RECORDS - 1];
        assert!(matches!(
            service.append_record(
                StoredRecord {
                    pre_generation: 0,
                    post_generation: 1,
                    command: StoredEvent::Pause,
                },
                false,
            ),
            Err(ServiceError::EventRecordLimitReached)
        ));
    }
}
