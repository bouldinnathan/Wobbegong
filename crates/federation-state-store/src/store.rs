use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::codec::{self, Record};
use crate::model::{
    ApplyOutcome, CommandKey, CommandStatus, HARD_MAX_COMMAND_BYTES, HARD_MAX_COMMANDS,
    HARD_MAX_TOTAL_COMMAND_BYTES, LocalApplyReceipt, ReplayReport, StoreLimits, StoreSnapshot,
    StoredCommand, TransitionDisposition,
};

use platform_lock::RootLock;

const LOCK_FILE: &str = "federation-state-store.lock";
const JOURNAL_FILE: &str = "federation-state-store.journal";
const FRAME_MAGIC: &[u8; 8] = b"WOBFST02";
const HEADER_BYTES: u64 = 24;
const TRAILER_BYTES: u64 = 8;
const MAX_RECORD_BYTES: u64 = HARD_MAX_COMMAND_BYTES as u64 + 128;

#[derive(Debug)]
pub enum StoreError {
    Io(io::Error),
    /// An existing-only open found no journal and did not initialize one.
    MissingJournal(PathBuf),
    /// A create-only operation found an existing journal.
    AlreadyInitialized(PathBuf),
    AlreadyOpen(PathBuf),
    InvalidLimits(&'static str),
    LimitsMismatch,
    ReplayRequired,
    StorePoisoned,
    CommandTooLarge {
        length: usize,
        maximum: u32,
    },
    CommandCountExhausted {
        maximum: u32,
    },
    TotalCommandBytesExceeded {
        maximum: u64,
    },
    ConflictingCommand(CommandKey),
    CommandRejected(CommandKey),
    GenerationExhausted,
    RecordTooLarge,
    UnsupportedRecordVersion(u16),
    CorruptJournal(String),
    UnsupportedLockPlatform,
}

impl fmt::Display for StoreError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "federation state-store I/O failed: {error}"),
            Self::MissingJournal(path) => write!(
                formatter,
                "federation state-store journal {} is missing; existing-only open never creates genesis",
                path.display()
            ),
            Self::AlreadyInitialized(path) => write!(
                formatter,
                "federation state-store journal {} already exists; create is genesis-only",
                path.display()
            ),
            Self::AlreadyOpen(path) => write!(
                formatter,
                "another federation state-store owns {}",
                path.display()
            ),
            Self::InvalidLimits(reason) => {
                write!(formatter, "invalid federation state-store limits: {reason}")
            }
            Self::LimitsMismatch => {
                formatter.write_str("persisted state-store limits differ from requested limits")
            }
            Self::ReplayRequired => formatter.write_str(
                "all retained commands must be replayed before accepting another transition",
            ),
            Self::StorePoisoned => formatter.write_str(
                "state-store persistence became uncertain; discard local state and reopen",
            ),
            Self::CommandTooLarge { length, maximum } => write!(
                formatter,
                "canonical command length {length} exceeds maximum {maximum}"
            ),
            Self::CommandCountExhausted { maximum } => {
                write!(
                    formatter,
                    "retained command count reached maximum {maximum}"
                )
            }
            Self::TotalCommandBytesExceeded { maximum } => write!(
                formatter,
                "retained canonical command bytes would exceed maximum {maximum}"
            ),
            Self::ConflictingCommand(key) => {
                write!(formatter, "command key {key:?} is bound to different bytes")
            }
            Self::CommandRejected(key) => {
                write!(formatter, "command key {key:?} was durably rejected")
            }
            Self::GenerationExhausted => formatter.write_str("state-store generation exhausted"),
            Self::RecordTooLarge => formatter.write_str("journal record is too large"),
            Self::UnsupportedRecordVersion(version) => {
                write!(formatter, "unsupported journal record version {version}")
            }
            Self::CorruptJournal(reason) => {
                write!(
                    formatter,
                    "federation state-store journal is corrupt: {reason}"
                )
            }
            Self::UnsupportedLockPlatform => {
                formatter.write_str("this platform has no supported exclusive state-store lock")
            }
        }
    }
}

impl Error for StoreError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<io::Error> for StoreError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

/// Error from the deterministic application callback or its durable journal.
#[derive(Debug)]
pub enum ApplyError<E> {
    Store(StoreError),
    Transition(E),
}

impl<E: fmt::Display> fmt::Display for ApplyError<E> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Store(error) => write!(formatter, "{error}"),
            Self::Transition(error) => {
                write!(formatter, "deterministic transition failed: {error}")
            }
        }
    }
}

impl<E: Error + 'static> Error for ApplyError<E> {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Store(error) => Some(error),
            Self::Transition(error) => Some(error),
        }
    }
}

impl<E> From<StoreError> for ApplyError<E> {
    fn from(value: StoreError) -> Self {
        Self::Store(value)
    }
}

#[derive(Debug)]
struct JournalState {
    limits: StoreLimits,
    generation: u64,
    total_command_bytes: u64,
    commands: BTreeMap<CommandKey, StoredCommand>,
}

impl JournalState {
    fn new(limits: StoreLimits) -> Self {
        Self {
            limits,
            generation: 0,
            total_command_bytes: 0,
            commands: BTreeMap::new(),
        }
    }

    fn cloned_commands_in_intent_order_for_snapshot(&self) -> Vec<StoredCommand> {
        let mut commands: Vec<_> = self.commands.values().cloned().collect();
        commands.sort_unstable_by_key(StoredCommand::intent_generation);
        commands
    }

    fn command_keys_in_intent_order(&self) -> Vec<(u64, CommandKey)> {
        let mut commands: Vec<_> = self
            .commands
            .values()
            .map(|command| (command.intent_generation(), command.key()))
            .collect();
        commands.sort_unstable_by_key(|(intent_generation, _)| *intent_generation);
        commands
    }

    fn has_pending(&self) -> bool {
        self.commands
            .values()
            .any(|command| command.status() == CommandStatus::PendingApplication)
    }
}

/// Lifetime-exclusive two-phase journal for composite federation commands.
///
/// On every restart with retained commands, [`Self::replay_all`] must rebuild
/// the deterministic composite state before [`Self::apply`] accepts new work.
/// Replay includes commands already marked applied as well as pending intents.
pub struct FederationStateStore {
    directory: PathBuf,
    _lock: RootLock,
    journal: File,
    state: JournalState,
    replay_required: bool,
    poisoned: bool,
}

impl FederationStateStore {
    /// Creates a new state-store and durably writes its sole initialization
    /// record using create-new filesystem semantics.
    ///
    /// This method never opens, truncates, repairs, or resets an existing
    /// journal.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid limits, a held root lock, an already
    /// existing journal, filesystem failure, or initializer persistence error.
    pub fn create(directory: impl AsRef<Path>, limits: StoreLimits) -> Result<Self, StoreError> {
        validate_limits(limits)?;
        let directory = directory.as_ref().to_path_buf();
        fs::create_dir_all(&directory)?;
        let lock_path = directory.join(LOCK_FILE);
        let lock = RootLock::acquire(&lock_path)?;
        let journal_path = directory.join(JOURNAL_FILE);
        let mut journal = match OpenOptions::new()
            .create_new(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&journal_path)
        {
            Ok(journal) => journal,
            Err(error) if error.kind() == ErrorKind::AlreadyExists => {
                return Err(StoreError::AlreadyInitialized(journal_path));
            }
            Err(error) => return Err(error.into()),
        };
        let state = JournalState::new(limits);
        append_record(&mut journal, &Record::Initialize { limits })?;
        sync_directory(&directory)?;

        Ok(Self {
            directory,
            _lock: lock,
            journal,
            state,
            replay_required: false,
            poisoned: false,
        })
    }

    /// Opens an existing state-store with exactly pinned resource limits.
    ///
    /// The directory and journal must already exist. Missing, zero-length, or
    /// incomplete initialization is corrupt and is never repaired by creating
    /// a replacement initializer. A torn final frame is repaired only after a
    /// complete initialization and all complete records validate.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid or mismatched limits, a missing journal, a
    /// held root lock, filesystem failure, or corrupt journal state.
    pub fn open_existing(
        directory: impl AsRef<Path>,
        limits: StoreLimits,
    ) -> Result<Self, StoreError> {
        validate_limits(limits)?;
        let directory = directory.as_ref().to_path_buf();
        let journal_path = directory.join(JOURNAL_FILE);
        if !journal_path.is_file() {
            return Err(StoreError::MissingJournal(journal_path));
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
        if actual_length == 0 {
            return Err(StoreError::CorruptJournal(
                "existing journal is empty; initialization did not complete".into(),
            ));
        }
        let (state, valid_length) = load_journal(&mut journal)?;
        if state.limits != limits {
            return Err(StoreError::LimitsMismatch);
        }
        if actual_length != valid_length {
            journal.set_len(valid_length)?;
            journal.sync_all()?;
        }
        let replay_required = !state.commands.is_empty();

        Ok(Self {
            directory,
            _lock: lock,
            journal,
            state,
            replay_required,
            poisoned: false,
        })
    }

    #[must_use]
    pub fn directory(&self) -> &Path {
        &self.directory
    }

    #[must_use]
    pub const fn generation(&self) -> u64 {
        self.state.generation
    }

    #[must_use]
    pub const fn replay_required(&self) -> bool {
        self.replay_required
    }

    #[must_use]
    pub fn command(&self, key: CommandKey) -> Option<&StoredCommand> {
        self.state.commands.get(&key)
    }

    /// Checks replay/conflict status and fresh-command journal bounds without
    /// writing an Intent or invoking application policy.
    ///
    /// `Ok(None)` means a fresh command currently fits. `Ok(Some(receipt))`
    /// means the exact command is already locally applied and policy work may be
    /// skipped. This is an advisory optimization: a later apply method still
    /// rechecks every condition. Callers should perform no intervening store
    /// mutation when using it to put cheap admission checks before expensive
    /// cryptographic or reconstruction work.
    ///
    /// # Errors
    ///
    /// Returns an error when replay is required, the key conflicts or is
    /// rejected, or a fresh command exceeds pinned journal bounds.
    pub fn preflight_command(
        &self,
        key: CommandKey,
        canonical_bytes: &[u8],
    ) -> Result<Option<LocalApplyReceipt>, StoreError> {
        self.ensure_ready()?;
        if let Some(existing) = self.state.commands.get(&key) {
            if existing.canonical_bytes() != canonical_bytes {
                return Err(StoreError::ConflictingCommand(key));
            }
            return match existing.status() {
                CommandStatus::AppliedNotAnchorFinal { .. } => {
                    Ok(Some(LocalApplyReceipt::from_command(existing)))
                }
                CommandStatus::Rejected { .. } => Err(StoreError::CommandRejected(key)),
                CommandStatus::PendingApplication => Err(StoreError::ReplayRequired),
            };
        }
        self.validate_new_intent_bounds(canonical_bytes)?;
        Ok(None)
    }

    #[must_use]
    /// Returns an owned diagnostic view of all retained commands.
    ///
    /// This explicitly clones every canonical command payload and may allocate
    /// up to the store's pinned `max_total_command_bytes`. Do not call it on an
    /// attacker-controlled schedule. Mandatory restart replay does not use this
    /// copying path.
    pub fn snapshot(&self) -> StoreSnapshot {
        StoreSnapshot {
            generation: self.state.generation,
            limits: self.state.limits,
            replay_required: self.replay_required,
            commands: self.state.cloned_commands_in_intent_order_for_snapshot(),
        }
    }

    /// Validates a fresh command before durably recording its intent, then runs
    /// an infallible staged transition. Prefer this entry point for
    /// attacker-controlled commands so deterministic rejection cannot consume
    /// permanent command quota.
    ///
    /// `prevalidate` must be pure: it may inspect only the supplied canonical
    /// bytes and immutable policy/state snapshots. `transition` must stage its
    /// result so a panic or marker-write failure cannot expose partial state.
    /// Exact applied replays return their receipt without invoking either
    /// callback; changed bytes and durably rejected legacy keys fail closed.
    ///
    /// # Errors
    ///
    /// Returns [`ApplyError::Transition`] without writing an intent when
    /// `prevalidate` rejects, or [`ApplyError::Store`] for bounds, replay,
    /// conflict, generation, lock-state, or persistence failures.
    pub fn apply_checked<T, E>(
        &mut self,
        key: CommandKey,
        canonical_bytes: &[u8],
        prevalidate: impl FnOnce(&[u8]) -> Result<(), E>,
        transition: impl FnOnce(&StoredCommand) -> T,
    ) -> Result<ApplyOutcome<T>, ApplyError<E>> {
        self.ensure_ready()?;
        if let Some(existing) = self.state.commands.get(&key) {
            if existing.canonical_bytes() != canonical_bytes {
                return Err(StoreError::ConflictingCommand(key).into());
            }
            return match existing.status() {
                CommandStatus::AppliedNotAnchorFinal { .. } => Ok(ApplyOutcome::ExactReplay {
                    receipt: LocalApplyReceipt::from_command(existing),
                }),
                CommandStatus::Rejected { .. } => Err(StoreError::CommandRejected(key).into()),
                CommandStatus::PendingApplication => Err(StoreError::ReplayRequired.into()),
            };
        }

        self.validate_new_intent_bounds(canonical_bytes)?;
        prevalidate(canonical_bytes).map_err(ApplyError::Transition)?;
        let command = self.ensure_intent(key, canonical_bytes)?;
        self.replay_required = true;
        let value = transition(&command);
        let receipt = self.mark_applied(key)?;
        self.replay_required = self.state.has_pending();
        Ok(ApplyOutcome::LocallyApplied { value, receipt })
    }

    /// Durably records `canonical_bytes`, executes `transition`, then durably
    /// records local application in that order.
    ///
    /// An exact retry of an applied command returns [`ApplyOutcome::ExactReplay`]
    /// without invoking `transition`; an exact retry of a durably rejected
    /// command returns [`StoreError::CommandRejected`]. A reused key with any
    /// different byte is rejected. A definite callback error is durably
    /// tombstoned, while a panic or uncertain marker write remains pending.
    ///
    /// The callback must stage its work and leave externally visible/live state
    /// unchanged on `Err`. After any callback error or panic, callers must
    /// discard partially reconstructed state and invoke [`Self::replay_all`].
    ///
    /// A successful return is local durability only. The returned value must not
    /// be externally released until upstream full-state anchor finality.
    ///
    /// # Errors
    ///
    /// Returns [`ApplyError::Store`] for bounds, replay, conflict, generation,
    /// lock-state, or persistence failures, and [`ApplyError::Transition`] when
    /// the deterministic transition rejects the durable intent.
    pub fn apply<T, E>(
        &mut self,
        key: CommandKey,
        canonical_bytes: &[u8],
        transition: impl FnOnce(&StoredCommand) -> Result<T, E>,
    ) -> Result<ApplyOutcome<T>, ApplyError<E>> {
        match self.apply_classified(key, canonical_bytes, |command| {
            transition(command).map_or_else(
                TransitionDisposition::Rejected,
                TransitionDisposition::Applied,
            )
        })? {
            TransitionDisposition::Applied(outcome) => Ok(outcome),
            TransitionDisposition::Rejected(error) => Err(ApplyError::Transition(error)),
            TransitionDisposition::Indeterminate(_) => {
                unreachable!("the compatibility callback never classifies indeterminate")
            }
        }
    }

    /// Durably records an Intent and lets the transition classify its exact
    /// result as applied, definitely rejected, or indeterminate.
    ///
    /// `Applied` receives a synced applied marker. `Rejected` receives a synced
    /// permanent rejection tombstone. `Indeterminate` writes no terminal
    /// marker: the Intent remains [`CommandStatus::PendingApplication`] and
    /// [`Self::replay_required`] remains true. Callers must discard staged
    /// state after either non-applied disposition.
    ///
    /// An exact applied retry returns `Applied(ExactReplay)` without invoking
    /// `transition`. Existing rejected keys and pending stores fail through
    /// [`StoreError`] because no fresh caller error value exists to return.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] for bounds, replay, conflict, generation,
    /// lock-state, or persistence failures. Transition classifications are
    /// returned as [`TransitionDisposition`], not converted to store errors.
    pub fn apply_classified<T, E>(
        &mut self,
        key: CommandKey,
        canonical_bytes: &[u8],
        transition: impl FnOnce(&StoredCommand) -> TransitionDisposition<T, E>,
    ) -> Result<TransitionDisposition<ApplyOutcome<T>, E>, StoreError> {
        self.ensure_ready()?;
        let command = self.ensure_intent(key, canonical_bytes)?;
        match command.status() {
            CommandStatus::AppliedNotAnchorFinal { .. } => {
                return Ok(TransitionDisposition::Applied(ApplyOutcome::ExactReplay {
                    receipt: LocalApplyReceipt::from_command(&command),
                }));
            }
            CommandStatus::Rejected { .. } => {
                return Err(StoreError::CommandRejected(key));
            }
            CommandStatus::PendingApplication => {}
        }

        // This is set before application so a caught panic cannot allow another
        // command to proceed against uncertain in-memory composite state.
        self.replay_required = true;
        match transition(&command) {
            TransitionDisposition::Applied(value) => {
                let receipt = self.mark_applied(key)?;
                self.replay_required = self.state.has_pending();
                Ok(TransitionDisposition::Applied(
                    ApplyOutcome::LocallyApplied { value, receipt },
                ))
            }
            TransitionDisposition::Rejected(error) => {
                self.mark_rejected(key)?;
                Ok(TransitionDisposition::Rejected(error))
            }
            TransitionDisposition::Indeterminate(error) => {
                Ok(TransitionDisposition::Indeterminate(error))
            }
        }
    }

    /// Replays every retained command in intent-generation order.
    ///
    /// The callback is invoked for applied commands and pending intents, but
    /// never for durable rejected tombstones. Each pending intent receives a
    /// synced applied marker only after success, or a synced rejected marker
    /// after a definite error. Integrators must replay into a fresh staged
    /// deterministic state and discard that state if this method fails.
    ///
    /// Replaying and marking a command locally applied never authorizes external
    /// value release; full-state anchor finality remains an upstream operation.
    ///
    /// # Errors
    ///
    /// Returns [`ApplyError::Transition`] when reconstruction rejects a command,
    /// or [`ApplyError::Store`] when a pending marker cannot be persisted or the
    /// journal has already entered an uncertain state.
    pub fn replay_all<E>(
        &mut self,
        mut transition: impl FnMut(&StoredCommand) -> Result<(), E>,
    ) -> Result<ReplayReport, ApplyError<E>> {
        match self.replay_all_classified(|command| {
            transition(command).map_or_else(
                TransitionDisposition::Rejected,
                TransitionDisposition::Applied,
            )
        })? {
            TransitionDisposition::Applied(report) => Ok(report),
            TransitionDisposition::Rejected(error) => Err(ApplyError::Transition(error)),
            TransitionDisposition::Indeterminate(_) => {
                unreachable!("the compatibility callback never classifies indeterminate")
            }
        }
    }

    /// Replays retained commands while preserving an explicitly indeterminate
    /// outcome for exact later recovery.
    ///
    /// For a pending Intent, `Applied` appends its applied marker, `Rejected`
    /// appends its permanent rejected tombstone, and `Indeterminate` appends
    /// nothing. An indeterminate command therefore remains pending across
    /// restart. For an already-applied command, either failure disposition
    /// returns immediately without changing that command's durable marker.
    /// Rejected tombstones are never passed to the callback.
    ///
    /// `replay_required` becomes false only after every retained applied or
    /// pending command has rebuilt successfully. Callers must reconstruct into
    /// fresh staged state and discard it for either failure disposition.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when replay metadata is corrupt, a pending marker
    /// cannot be persisted, or the journal is poisoned. Transition outcomes
    /// are returned as [`TransitionDisposition`].
    pub fn replay_all_classified<E>(
        &mut self,
        mut transition: impl FnMut(&StoredCommand) -> TransitionDisposition<(), E>,
    ) -> Result<TransitionDisposition<ReplayReport, E>, StoreError> {
        self.ensure_not_poisoned()?;
        if !self.replay_required {
            return Ok(TransitionDisposition::Applied(ReplayReport {
                previously_applied_replayed: 0,
                pending_recovered: 0,
                final_generation: self.state.generation,
            }));
        }

        // Retain only fixed-width ordering metadata for the whole replay. One
        // command is cloned immediately before its callback so marker mutation
        // never requires a second copy of the retained payload corpus.
        let commands = self.state.command_keys_in_intent_order();
        let mut previously_applied_replayed = 0_u32;
        let mut pending_recovered = 0_u32;
        for (intent_generation, key) in commands {
            let command = self.state.commands.get(&key).cloned().ok_or_else(|| {
                StoreError::CorruptJournal("replay order references a missing command".into())
            })?;
            if command.intent_generation() != intent_generation {
                return Err(StoreError::CorruptJournal(
                    "replay order references the wrong intent generation".into(),
                ));
            }
            match command.status() {
                CommandStatus::PendingApplication => match transition(&command) {
                    TransitionDisposition::Applied(()) => {
                        self.mark_applied(command.key())?;
                        pending_recovered = pending_recovered.checked_add(1).ok_or_else(|| {
                            StoreError::CorruptJournal("pending replay count overflow".into())
                        })?;
                    }
                    TransitionDisposition::Rejected(error) => {
                        self.mark_rejected(command.key())?;
                        return Ok(TransitionDisposition::Rejected(error));
                    }
                    TransitionDisposition::Indeterminate(error) => {
                        return Ok(TransitionDisposition::Indeterminate(error));
                    }
                },
                CommandStatus::AppliedNotAnchorFinal { .. } => match transition(&command) {
                    TransitionDisposition::Applied(()) => {
                        previously_applied_replayed =
                            previously_applied_replayed.checked_add(1).ok_or_else(|| {
                                StoreError::CorruptJournal("applied replay count overflow".into())
                            })?;
                    }
                    TransitionDisposition::Rejected(error) => {
                        return Ok(TransitionDisposition::Rejected(error));
                    }
                    TransitionDisposition::Indeterminate(error) => {
                        return Ok(TransitionDisposition::Indeterminate(error));
                    }
                },
                CommandStatus::Rejected { .. } => {}
            }
        }
        self.replay_required = false;
        Ok(TransitionDisposition::Applied(ReplayReport {
            previously_applied_replayed,
            pending_recovered,
            final_generation: self.state.generation,
        }))
    }

    fn ensure_ready(&self) -> Result<(), StoreError> {
        self.ensure_not_poisoned()?;
        if self.replay_required {
            Err(StoreError::ReplayRequired)
        } else {
            Ok(())
        }
    }

    fn ensure_not_poisoned(&self) -> Result<(), StoreError> {
        if self.poisoned {
            Err(StoreError::StorePoisoned)
        } else {
            Ok(())
        }
    }

    fn validate_new_intent_bounds(&self, canonical_bytes: &[u8]) -> Result<(u64, u64), StoreError> {
        let length = canonical_bytes.len();
        if length > self.state.limits.max_command_bytes as usize {
            return Err(StoreError::CommandTooLarge {
                length,
                maximum: self.state.limits.max_command_bytes,
            });
        }
        if self.state.commands.len() >= self.state.limits.max_commands as usize {
            return Err(StoreError::CommandCountExhausted {
                maximum: self.state.limits.max_commands,
            });
        }
        let length_u64 = u64::try_from(length).map_err(|_| StoreError::RecordTooLarge)?;
        let next_total = self
            .state
            .total_command_bytes
            .checked_add(length_u64)
            .ok_or(StoreError::TotalCommandBytesExceeded {
                maximum: self.state.limits.max_total_command_bytes,
            })?;
        if next_total > self.state.limits.max_total_command_bytes {
            return Err(StoreError::TotalCommandBytesExceeded {
                maximum: self.state.limits.max_total_command_bytes,
            });
        }
        let generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(StoreError::GenerationExhausted)?;
        Ok((next_total, generation))
    }

    fn ensure_intent(
        &mut self,
        key: CommandKey,
        canonical_bytes: &[u8],
    ) -> Result<StoredCommand, StoreError> {
        if let Some(existing) = self.state.commands.get(&key) {
            if existing.canonical_bytes() == canonical_bytes {
                return Ok(existing.clone());
            }
            return Err(StoreError::ConflictingCommand(key));
        }

        let (next_total, generation) = self.validate_new_intent_bounds(canonical_bytes)?;
        let record = Record::Intent {
            generation,
            key,
            canonical_bytes: canonical_bytes.to_vec(),
        };
        if let Err(error) = append_record(&mut self.journal, &record) {
            self.poisoned = true;
            return Err(error);
        }

        let command = StoredCommand::new(key, canonical_bytes.to_vec(), generation);
        self.state.commands.insert(key, command.clone());
        self.state.total_command_bytes = next_total;
        self.state.generation = generation;
        Ok(command)
    }

    fn mark_applied(&mut self, key: CommandKey) -> Result<LocalApplyReceipt, StoreError> {
        self.ensure_not_poisoned()?;
        let command = self.state.commands.get(&key).ok_or_else(|| {
            StoreError::CorruptJournal("application marker has no command intent".into())
        })?;
        if command.status() != CommandStatus::PendingApplication {
            return Ok(LocalApplyReceipt::from_command(command));
        }
        let intent_generation = command.intent_generation();
        let generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(StoreError::GenerationExhausted)?;
        let record = Record::Applied {
            generation,
            key,
            intent_generation,
        };
        if let Err(error) = append_record(&mut self.journal, &record) {
            self.poisoned = true;
            return Err(error);
        }

        let command = self
            .state
            .commands
            .get_mut(&key)
            .expect("command checked before durable marker");
        command.mark_applied(generation);
        self.state.generation = generation;
        Ok(LocalApplyReceipt::from_command(command))
    }

    fn mark_rejected(&mut self, key: CommandKey) -> Result<(), StoreError> {
        self.ensure_not_poisoned()?;
        let command = self.state.commands.get(&key).ok_or_else(|| {
            StoreError::CorruptJournal("rejection marker has no command intent".into())
        })?;
        if command.status() != CommandStatus::PendingApplication {
            return Err(StoreError::CorruptJournal(
                "only a pending command can be rejected".into(),
            ));
        }
        let intent_generation = command.intent_generation();
        let generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(StoreError::GenerationExhausted)?;
        let record = Record::Rejected {
            generation,
            key,
            intent_generation,
        };
        if let Err(error) = append_record(&mut self.journal, &record) {
            self.poisoned = true;
            return Err(error);
        }

        let command = self
            .state
            .commands
            .get_mut(&key)
            .expect("command checked before durable marker");
        command.mark_rejected(generation);
        self.state.generation = generation;
        Ok(())
    }
}

fn validate_limits(limits: StoreLimits) -> Result<(), StoreError> {
    if limits.max_command_bytes == 0 || limits.max_command_bytes > HARD_MAX_COMMAND_BYTES {
        return Err(StoreError::InvalidLimits(
            "max_command_bytes is outside the hard decoder bounds",
        ));
    }
    if limits.max_commands == 0 || limits.max_commands > HARD_MAX_COMMANDS {
        return Err(StoreError::InvalidLimits(
            "max_commands is outside the hard decoder bounds",
        ));
    }
    if limits.max_total_command_bytes == 0
        || limits.max_total_command_bytes > HARD_MAX_TOTAL_COMMAND_BYTES
    {
        return Err(StoreError::InvalidLimits(
            "max_total_command_bytes is outside the hard decoder bounds",
        ));
    }
    Ok(())
}

fn load_journal(journal: &mut File) -> Result<(JournalState, u64), StoreError> {
    let file_length = journal.metadata()?.len();
    journal.seek(SeekFrom::Start(0))?;
    let mut state = None;
    let mut valid_length = 0_u64;

    while valid_length < file_length {
        let frame_start = valid_length;
        let remaining = file_length - frame_start;
        if remaining < HEADER_BYTES {
            validate_torn_header_prefix(journal, remaining)?;
            if state.is_none() {
                return Err(StoreError::CorruptJournal(
                    "initialization frame is incomplete".into(),
                ));
            }
            break;
        }

        let mut magic = [0_u8; 8];
        journal.read_exact(&mut magic)?;
        if &magic != FRAME_MAGIC {
            return Err(StoreError::CorruptJournal(format!(
                "invalid frame magic at byte {frame_start}"
            )));
        }
        let payload_length = read_u64(journal)?;
        let complement = read_u64(journal)?;
        if complement != !payload_length {
            return Err(StoreError::CorruptJournal(format!(
                "frame length check failed at byte {frame_start}"
            )));
        }
        if payload_length > MAX_RECORD_BYTES {
            return Err(StoreError::CorruptJournal(format!(
                "frame at byte {frame_start} exceeds the record size limit"
            )));
        }
        let complete_length = HEADER_BYTES
            .checked_add(payload_length)
            .and_then(|length| length.checked_add(TRAILER_BYTES))
            .ok_or_else(|| StoreError::CorruptJournal("frame length overflow".into()))?;
        if complete_length > remaining {
            if state.is_none() {
                return Err(StoreError::CorruptJournal(
                    "initialization frame is incomplete".into(),
                ));
            }
            break;
        }

        let payload_size: usize = payload_length
            .try_into()
            .map_err(|_| StoreError::RecordTooLarge)?;
        let mut payload = vec![0_u8; payload_size];
        journal.read_exact(&mut payload)?;
        let expected_checksum = read_u64(journal)?;
        if checksum(&payload) != expected_checksum {
            return Err(StoreError::CorruptJournal(format!(
                "checksum mismatch at byte {frame_start}"
            )));
        }
        apply_loaded_record(&mut state, codec::decode(&payload)?)?;
        valid_length = frame_start + complete_length;
    }

    let state = state.ok_or_else(|| {
        StoreError::CorruptJournal("journal contains no complete initialization record".into())
    })?;
    Ok((state, valid_length))
}

fn validate_torn_header_prefix(journal: &mut File, remaining: u64) -> Result<(), StoreError> {
    let length: usize = remaining
        .try_into()
        .map_err(|_| StoreError::RecordTooLarge)?;
    let mut prefix = vec![0_u8; length];
    journal.read_exact(&mut prefix)?;
    let magic_prefix_length = prefix.len().min(FRAME_MAGIC.len());
    if prefix[..magic_prefix_length] != FRAME_MAGIC[..magic_prefix_length] {
        return Err(StoreError::CorruptJournal(
            "bytes after the final record are not a torn frame header".into(),
        ));
    }
    if prefix.len() >= 16 {
        let payload_length = u64::from_le_bytes(prefix[8..16].try_into().expect("fixed length"));
        if payload_length > MAX_RECORD_BYTES {
            return Err(StoreError::CorruptJournal(
                "torn frame declares an oversized record".into(),
            ));
        }
        let complement = (!payload_length).to_le_bytes();
        let available = prefix.len() - 16;
        if prefix[16..] != complement[..available] {
            return Err(StoreError::CorruptJournal(
                "torn frame length check is inconsistent".into(),
            ));
        }
    }
    Ok(())
}

fn apply_loaded_record(state: &mut Option<JournalState>, record: Record) -> Result<(), StoreError> {
    match record {
        Record::Initialize { limits } => {
            if state.is_some() {
                return Err(StoreError::CorruptJournal(
                    "duplicate initialization record".into(),
                ));
            }
            validate_limits(limits).map_err(|error| {
                StoreError::CorruptJournal(format!("invalid persisted limits: {error}"))
            })?;
            *state = Some(JournalState::new(limits));
        }
        Record::Intent {
            generation,
            key,
            canonical_bytes,
        } => {
            let state = state.as_mut().ok_or_else(|| {
                StoreError::CorruptJournal("intent precedes initialization".into())
            })?;
            require_successor(state.generation, generation)?;
            if canonical_bytes.len() > state.limits.max_command_bytes as usize {
                return Err(StoreError::CorruptJournal(
                    "persisted command exceeds its pinned byte limit".into(),
                ));
            }
            if state.commands.len() >= state.limits.max_commands as usize {
                return Err(StoreError::CorruptJournal(
                    "persisted command count exceeds its pinned limit".into(),
                ));
            }
            if state.commands.contains_key(&key) {
                return Err(StoreError::CorruptJournal(
                    "duplicate command intent key".into(),
                ));
            }
            let command_length =
                u64::try_from(canonical_bytes.len()).map_err(|_| StoreError::RecordTooLarge)?;
            let next_total = state
                .total_command_bytes
                .checked_add(command_length)
                .ok_or_else(|| {
                    StoreError::CorruptJournal("persisted command-byte total overflow".into())
                })?;
            if next_total > state.limits.max_total_command_bytes {
                return Err(StoreError::CorruptJournal(
                    "persisted commands exceed their total-byte limit".into(),
                ));
            }
            state
                .commands
                .insert(key, StoredCommand::new(key, canonical_bytes, generation));
            state.total_command_bytes = next_total;
            state.generation = generation;
        }
        Record::Applied {
            generation,
            key,
            intent_generation,
        } => {
            let state = state.as_mut().ok_or_else(|| {
                StoreError::CorruptJournal("application marker precedes initialization".into())
            })?;
            require_successor(state.generation, generation)?;
            let command = state.commands.get_mut(&key).ok_or_else(|| {
                StoreError::CorruptJournal("application marker lacks an intent".into())
            })?;
            if command.intent_generation() != intent_generation {
                return Err(StoreError::CorruptJournal(
                    "application marker references the wrong intent generation".into(),
                ));
            }
            if command.status() != CommandStatus::PendingApplication {
                return Err(StoreError::CorruptJournal(
                    "command has more than one application marker".into(),
                ));
            }
            command.mark_applied(generation);
            state.generation = generation;
        }
        Record::Rejected {
            generation,
            key,
            intent_generation,
        } => apply_loaded_rejection(state, generation, key, intent_generation)?,
    }
    Ok(())
}

fn apply_loaded_rejection(
    state: &mut Option<JournalState>,
    generation: u64,
    key: CommandKey,
    intent_generation: u64,
) -> Result<(), StoreError> {
    let state = state.as_mut().ok_or_else(|| {
        StoreError::CorruptJournal("rejection marker precedes initialization".into())
    })?;
    require_successor(state.generation, generation)?;
    let command = state
        .commands
        .get_mut(&key)
        .ok_or_else(|| StoreError::CorruptJournal("rejection marker lacks an intent".into()))?;
    if command.intent_generation() != intent_generation {
        return Err(StoreError::CorruptJournal(
            "rejection marker references the wrong intent generation".into(),
        ));
    }
    if command.status() != CommandStatus::PendingApplication {
        return Err(StoreError::CorruptJournal(
            "command has more than one terminal marker".into(),
        ));
    }
    command.mark_rejected(generation);
    state.generation = generation;
    Ok(())
}

fn require_successor(previous: u64, candidate: u64) -> Result<(), StoreError> {
    if previous.checked_add(1) == Some(candidate) {
        Ok(())
    } else {
        Err(StoreError::CorruptJournal(format!(
            "journal generation {candidate} does not directly follow {previous}"
        )))
    }
}

fn append_record(journal: &mut File, record: &Record) -> Result<(), StoreError> {
    let payload = codec::encode(record)?;
    if payload.len() as u64 > MAX_RECORD_BYTES {
        return Err(StoreError::RecordTooLarge);
    }
    let original_length = journal.metadata()?.len();
    journal.seek(SeekFrom::End(0))?;
    let write_result = (|| -> io::Result<()> {
        journal.write_all(FRAME_MAGIC)?;
        journal.write_all(&(payload.len() as u64).to_le_bytes())?;
        journal.write_all(&(!(payload.len() as u64)).to_le_bytes())?;
        journal.write_all(&payload)?;
        journal.write_all(&checksum(&payload).to_le_bytes())?;
        journal.sync_all()
    })();
    if let Err(error) = write_result {
        let _ = journal.set_len(original_length);
        let _ = journal.sync_all();
        return Err(StoreError::Io(error));
    }
    Ok(())
}

fn read_u64(file: &mut File) -> Result<u64, StoreError> {
    let mut bytes = [0_u8; 8];
    file.read_exact(&mut bytes)?;
    Ok(u64::from_le_bytes(bytes))
}

fn checksum(bytes: &[u8]) -> u64 {
    // Corruption/torn-write detection only; authenticity remains upstream.
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for byte in bytes {
        value ^= u64::from(*byte);
        value = value.wrapping_mul(0x0100_0000_01b3);
    }
    value
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> Result<(), StoreError> {
    File::open(directory)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> Result<(), StoreError> {
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::mem::{size_of, size_of_val};

    use super::{JournalState, validate_limits};
    use crate::model::{CommandKey, HARD_MAX_TOTAL_COMMAND_BYTES, StoreLimits, StoredCommand};

    #[test]
    fn replay_order_is_fixed_width_and_contains_no_command_payloads() {
        let mut state = JournalState::new(StoreLimits {
            max_command_bytes: 1024,
            max_commands: 2,
            max_total_command_bytes: 2048,
        });
        let later_key = CommandKey::new([2; 32]);
        let earlier_key = CommandKey::new([1; 32]);
        state.commands.insert(
            later_key,
            StoredCommand::new(later_key, vec![0x5a; 1024], 2),
        );
        state.commands.insert(
            earlier_key,
            StoredCommand::new(earlier_key, vec![0xa5; 1024], 1),
        );

        let replay_order = state.command_keys_in_intent_order();
        assert_eq!(
            replay_order,
            vec![(1, earlier_key), (2, later_key)],
            "replay order is derived only from intent generations and full keys"
        );
        assert_eq!(size_of::<(u64, CommandKey)>(), 40);
        assert_eq!(size_of_val(replay_order.as_slice()), 80);
    }

    #[test]
    fn total_command_byte_hard_ceiling_is_friends_scale() {
        assert_eq!(
            StoreLimits::default().max_total_command_bytes,
            64 * 1024 * 1024
        );
        let at_hard_limit = StoreLimits {
            max_total_command_bytes: HARD_MAX_TOTAL_COMMAND_BYTES,
            ..StoreLimits::default()
        };
        validate_limits(at_hard_limit).expect("the exact hard ceiling is valid");
        assert!(
            validate_limits(StoreLimits {
                max_total_command_bytes: HARD_MAX_TOTAL_COMMAND_BYTES + 1,
                ..StoreLimits::default()
            })
            .is_err()
        );
        assert_eq!(HARD_MAX_TOTAL_COMMAND_BYTES, 256 * 1024 * 1024);
    }
}

#[cfg(unix)]
mod platform_lock {
    use std::fs::{File, OpenOptions};
    use std::path::Path;

    use nix::errno::Errno;
    use nix::fcntl::{Flock, FlockArg};

    use super::StoreError;

    pub(super) struct RootLock {
        _file: Flock<File>,
    }

    impl RootLock {
        pub(super) fn acquire(path: &Path) -> Result<Self, StoreError> {
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)?;
            match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(file) => Ok(Self { _file: file }),
                Err((_file, error)) if error == Errno::EWOULDBLOCK => {
                    Err(StoreError::AlreadyOpen(path.to_path_buf()))
                }
                Err((_file, error)) => Err(StoreError::Io(std::io::Error::from_raw_os_error(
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

    use super::StoreError;

    pub(super) struct RootLock {
        _file: File,
    }

    impl RootLock {
        pub(super) fn acquire(path: &Path) -> Result<Self, StoreError> {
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
                    Err(StoreError::AlreadyOpen(path.to_path_buf()))
                }
                Err(error) => Err(StoreError::Io(error)),
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform_lock {
    use std::path::Path;

    use super::StoreError;

    pub(super) struct RootLock;

    impl RootLock {
        pub(super) fn acquire(_path: &Path) -> Result<Self, StoreError> {
            Err(StoreError::UnsupportedLockPlatform)
        }
    }
}
