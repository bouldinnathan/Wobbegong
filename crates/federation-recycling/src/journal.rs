use std::error::Error;
use std::ffi::OsString;
use std::fmt;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::RecyclingLedger;
use crate::codec::{CommandCodecError, HARD_MAX_COMMAND_BYTES, RecyclingCommand, RecyclingReceipt};
use crate::model::{
    ClassGenesis, HARD_MAX_RESOURCE_CLASSES, LedgerConfig, Limits, RecyclingError, ResourceClassId,
    StatePoint, StateRoot, VerificationHooks,
};

use platform_lock::RootLock;

const JOURNAL_MAGIC: &[u8; 8] = b"WOBREC01";
const JOURNAL_VERSION: u16 = 2;
const RECORD_MAGIC: &[u8; 8] = b"WOBRCD01";
const HEADER_PREFIX_BYTES: usize = 14;
// magic + sequence + payload length + one's-complement length. The protected
// duplicate keeps a complete length-field corruption from masquerading as a
// physically incomplete final record.
const RECORD_PREFIX_BYTES: usize = 24;
const CHECKSUM_BYTES: usize = 8;
const HARD_MAX_HEADER_BYTES: usize = 128 * 1024;

/// Hard append-only journal ceiling. Reaching it freezes new transitions until
/// a future authenticated offline compaction/epoch rollover is implemented.
pub const HARD_MAX_JOURNAL_BYTES: u64 = 512 * 1024 * 1024;

/// Result of opening and rebuilding an existing recycling journal.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct JournalRecovery {
    pub records_replayed: u64,
    pub recovered_torn_final_record: bool,
    pub valid_journal_bytes: u64,
    pub committed_state: StatePoint,
}

/// Durable, lifetime-exclusive wrapper around [`RecyclingLedger`].
///
/// A fresh transition is first verified and fully applied to a cloned ledger.
/// Its canonical command frame is then appended and synced before the live
/// ledger is replaced. Thus a returned success is reconstructible after a
/// restart. Any uncertain append poisons this handle; callers must discard it
/// and reopen before inspecting or applying more work.
pub struct RecyclingJournal {
    path: PathBuf,
    _lock: RootLock,
    file: File,
    ledger: RecyclingLedger,
    record_count: u64,
    journal_bytes: u64,
    poisoned: bool,
}

impl RecyclingJournal {
    /// Creates a new journal and durably stores its exact configuration and
    /// genesis root before returning.
    ///
    /// # Errors
    ///
    /// Returns an error for invalid genesis policy, an existing path, a held
    /// lifetime lock, unsupported locking, or any filesystem failure.
    pub fn create(
        path: impl AsRef<Path>,
        config: &LedgerConfig,
        genesis_root: StateRoot,
    ) -> Result<Self, JournalError> {
        let ledger = RecyclingLedger::new(config.clone(), genesis_root)
            .map_err(JournalError::LedgerInitialization)?;
        let path = path.as_ref().to_path_buf();
        let directory = parent_directory(&path);
        fs::create_dir_all(directory)?;
        let lock = RootLock::acquire(&lock_path(&path))?;
        let payload = encode_header_payload(config, genesis_root)?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&path)?;
        write_header(&mut file, &payload)?;
        file.sync_all()?;
        sync_directory(directory)?;
        let journal_bytes = file.metadata()?.len();
        Ok(Self {
            path,
            _lock: lock,
            file,
            ledger,
            record_count: 0,
            journal_bytes,
            poisoned: false,
        })
    }

    /// Opens a journal, validates its pinned genesis configuration, and replays
    /// every complete canonical command through all normal verification gates.
    ///
    /// Every command's embedded `expected_state` must exactly equal the rebuilt
    /// predecessor. `expected_tip` adds an external full-state checkpoint check;
    /// pass `None` only when no authenticated tip is available. A physically
    /// incomplete final record is truncated and reported. Any complete corrupt,
    /// unknown-version, non-canonical, or semantically invalid record is fatal.
    ///
    /// # Errors
    ///
    /// Returns an error for a held lock, mismatched policy/genesis/tip, invalid
    /// header or command, failed replay verification, corruption, or I/O.
    pub fn open<V: VerificationHooks>(
        path: impl AsRef<Path>,
        expected_config: &LedgerConfig,
        expected_genesis_root: StateRoot,
        expected_tip: Option<StatePoint>,
        verifier: &V,
    ) -> Result<(Self, JournalRecovery), JournalError> {
        let ledger = RecyclingLedger::new(expected_config.clone(), expected_genesis_root)
            .map_err(JournalError::LedgerInitialization)?;
        let path = path.as_ref().to_path_buf();
        let directory = parent_directory(&path);
        let lock = RootLock::acquire(&lock_path(&path))?;
        let mut file = OpenOptions::new().read(true).write(true).open(&path)?;
        let actual_length = file.metadata()?.len();
        if actual_length > HARD_MAX_JOURNAL_BYTES {
            return Err(JournalError::JournalQuotaExceeded {
                current_bytes: actual_length,
                required_bytes: actual_length,
                maximum_bytes: HARD_MAX_JOURNAL_BYTES,
            });
        }

        let header = read_header(&mut file)?;
        let (persisted_config, persisted_genesis_root) = decode_header_payload(&header.payload)?;
        if persisted_genesis_root != expected_genesis_root {
            return Err(JournalError::GenesisMismatch);
        }
        let expected_header = encode_header_payload(expected_config, expected_genesis_root)?;
        if expected_header != header.payload {
            return Err(JournalError::ConfigurationMismatch);
        }
        // Decoding is still validated independently so a malformed header never
        // becomes trusted merely because a future caller built matching bytes.
        RecyclingLedger::new(persisted_config, persisted_genesis_root)
            .map_err(JournalError::LedgerInitialization)?;

        let replay = replay_records(&mut file, header.end_offset, ledger, verifier)?;
        let ledger = replay.ledger;
        let record_count = replay.record_count;
        let valid_length = replay.valid_length;
        if let Some(expected) = expected_tip {
            let actual = ledger.state_point();
            if expected != actual {
                return Err(JournalError::ExpectedStateMismatch { expected, actual });
            }
        }
        // Do not mutate recovery evidence until an independently authenticated
        // expected tip, when supplied, has accepted the complete prefix.
        if replay.recovered_torn_final_record {
            file.set_len(valid_length)?;
            file.sync_all()?;
            sync_directory(directory)?;
        }
        file.seek(SeekFrom::Start(valid_length))?;
        let recovery = JournalRecovery {
            records_replayed: record_count,
            recovered_torn_final_record: replay.recovered_torn_final_record,
            valid_journal_bytes: valid_length,
            committed_state: ledger.state_point(),
        };
        Ok((
            Self {
                path,
                _lock: lock,
                file,
                ledger,
                record_count,
                journal_bytes: valid_length,
                poisoned: false,
            },
            recovery,
        ))
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub const fn ledger(&self) -> &RecyclingLedger {
        &self.ledger
    }

    #[must_use]
    pub const fn state_point(&self) -> StatePoint {
        self.ledger.state_point()
    }

    #[must_use]
    pub const fn record_count(&self) -> u64 {
        self.record_count
    }

    #[must_use]
    pub const fn journal_bytes(&self) -> u64 {
        self.journal_bytes
    }

    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// Verifies and stages a command, durably appends its canonical frame, then
    /// atomically replaces the live in-memory ledger.
    ///
    /// Exact retries return their retained receipt without appending a duplicate
    /// frame. A transition rejection leaves the journal and ledger unchanged.
    /// An append failure poisons this handle even when best-effort truncation
    /// succeeds, because persistence may be ambiguous until reopen.
    ///
    /// # Errors
    ///
    /// Returns an error for a poisoned store, non-canonical/oversized command,
    /// rejected state transition, quota exhaustion, or uncertain persistence.
    pub fn apply<V: VerificationHooks>(
        &mut self,
        command: RecyclingCommand,
        verifier: &V,
    ) -> Result<RecyclingReceipt, JournalError> {
        if self.poisoned {
            return Err(JournalError::StorePoisoned);
        }
        let canonical = command
            .encode_canonical()
            .map_err(JournalError::CommandCodec)?;
        let prior_state = self.ledger.state_point();
        let mut staged = self.ledger.clone();
        let receipt = command
            .apply(&mut staged, verifier)
            .map_err(JournalError::Transition)?;
        let committed_state = staged.state_point();

        if committed_state == prior_state {
            // The engine returns without mutation only for an exact retained
            // retry. Its original receipt may name a historical state point.
            return Ok(receipt);
        }
        let expected_revision = prior_state
            .revision
            .checked_add(1)
            .ok_or(JournalError::SequenceExhausted)?;
        if committed_state.revision != expected_revision
            || receipt.committed_state() != committed_state
        {
            return Err(JournalError::CorruptJournal(
                "staged command produced an invalid state revision".into(),
            ));
        }

        let frame_bytes = frame_size(canonical.len())?;
        let required_bytes = self.journal_bytes.checked_add(frame_bytes).ok_or(
            JournalError::JournalQuotaExceeded {
                current_bytes: self.journal_bytes,
                required_bytes: u64::MAX,
                maximum_bytes: HARD_MAX_JOURNAL_BYTES,
            },
        )?;
        if required_bytes > HARD_MAX_JOURNAL_BYTES {
            return Err(JournalError::JournalQuotaExceeded {
                current_bytes: self.journal_bytes,
                required_bytes,
                maximum_bytes: HARD_MAX_JOURNAL_BYTES,
            });
        }

        if let Err(error) = append_record(
            &mut self.file,
            self.journal_bytes,
            committed_state.revision,
            &canonical,
        ) {
            self.poisoned = true;
            return Err(error);
        }
        self.ledger = staged;
        self.record_count = self
            .record_count
            .checked_add(1)
            .ok_or(JournalError::SequenceExhausted)?;
        self.journal_bytes = required_bytes;
        Ok(receipt)
    }
}

#[derive(Debug)]
#[non_exhaustive]
pub enum JournalError {
    Io(io::Error),
    AlreadyOpen(PathBuf),
    UnsupportedLockPlatform,
    LedgerInitialization(RecyclingError),
    Transition(RecyclingError),
    ReplayTransition {
        sequence: u64,
        source: RecyclingError,
    },
    CommandCodec(CommandCodecError),
    InvalidCommand {
        sequence: u64,
        source: CommandCodecError,
    },
    UnsupportedJournalVersion(u16),
    ConfigurationMismatch,
    GenesisMismatch,
    ExpectedStateMismatch {
        expected: StatePoint,
        actual: StatePoint,
    },
    CorruptJournal(String),
    JournalQuotaExceeded {
        current_bytes: u64,
        required_bytes: u64,
        maximum_bytes: u64,
    },
    SequenceExhausted,
    StorePoisoned,
    PersistenceIndeterminate {
        write_error: io::Error,
        rollback_error: Option<io::Error>,
    },
}

impl fmt::Display for JournalError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(formatter, "recycling journal I/O failed: {error}"),
            Self::AlreadyOpen(path) => write!(
                formatter,
                "another recycling journal owns {}",
                path.display()
            ),
            Self::UnsupportedLockPlatform => formatter
                .write_str("this platform has no supported exclusive recycling-journal lock"),
            Self::LedgerInitialization(error) => {
                write!(formatter, "invalid recycling journal genesis: {error}")
            }
            Self::Transition(error) => write!(formatter, "recycling transition failed: {error}"),
            Self::ReplayTransition { sequence, source } => {
                write!(
                    formatter,
                    "recycling journal record {sequence} failed replay: {source}"
                )
            }
            Self::CommandCodec(error) => write!(formatter, "cannot encode command: {error}"),
            Self::InvalidCommand { sequence, source } => {
                write!(
                    formatter,
                    "recycling journal record {sequence} is invalid: {source}"
                )
            }
            Self::UnsupportedJournalVersion(version) => {
                write!(formatter, "unsupported recycling journal version {version}")
            }
            Self::ConfigurationMismatch => {
                formatter.write_str("persisted recycling configuration differs from expected")
            }
            Self::GenesisMismatch => {
                formatter.write_str("persisted recycling genesis root differs from expected")
            }
            Self::ExpectedStateMismatch { expected, actual } => write!(
                formatter,
                "rebuilt recycling state {actual:?} differs from expected {expected:?}"
            ),
            Self::CorruptJournal(reason) => {
                write!(formatter, "recycling journal is corrupt: {reason}")
            }
            Self::JournalQuotaExceeded {
                current_bytes,
                required_bytes,
                maximum_bytes,
            } => write!(
                formatter,
                "recycling journal quota exceeded (current {current_bytes}, required {required_bytes}, maximum {maximum_bytes} bytes)"
            ),
            Self::SequenceExhausted => formatter.write_str("recycling journal sequence exhausted"),
            Self::StorePoisoned => formatter.write_str(
                "recycling journal persistence is uncertain; discard this handle and reopen",
            ),
            Self::PersistenceIndeterminate {
                write_error,
                rollback_error: None,
            } => write!(
                formatter,
                "recycling journal append was indeterminate ({write_error}); rollback completed but reopen is required"
            ),
            Self::PersistenceIndeterminate {
                write_error,
                rollback_error: Some(rollback_error),
            } => write!(
                formatter,
                "recycling journal append failed ({write_error}) and rollback also failed ({rollback_error})"
            ),
        }
    }
}

impl Error for JournalError {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::LedgerInitialization(error)
            | Self::Transition(error)
            | Self::ReplayTransition { source: error, .. } => Some(error),
            Self::CommandCodec(error) | Self::InvalidCommand { source: error, .. } => Some(error),
            Self::PersistenceIndeterminate { write_error, .. } => Some(write_error),
            _ => None,
        }
    }
}

impl From<io::Error> for JournalError {
    fn from(value: io::Error) -> Self {
        Self::Io(value)
    }
}

struct HeaderRead {
    payload: Vec<u8>,
    end_offset: u64,
}

enum RecordRead {
    End,
    TornFinal,
    Complete {
        sequence: u64,
        payload: Vec<u8>,
        end_offset: u64,
    },
}

struct ReplayLoad {
    ledger: RecyclingLedger,
    record_count: u64,
    valid_length: u64,
    recovered_torn_final_record: bool,
}

fn replay_records<V: VerificationHooks>(
    file: &mut File,
    first_record: u64,
    mut ledger: RecyclingLedger,
    verifier: &V,
) -> Result<ReplayLoad, JournalError> {
    let mut record_count = 0_u64;
    let mut valid_length = first_record;
    loop {
        match read_record(file, valid_length)? {
            RecordRead::End => {
                return Ok(ReplayLoad {
                    ledger,
                    record_count,
                    valid_length,
                    recovered_torn_final_record: false,
                });
            }
            RecordRead::TornFinal => {
                return Ok(ReplayLoad {
                    ledger,
                    record_count,
                    valid_length,
                    recovered_torn_final_record: true,
                });
            }
            RecordRead::Complete {
                sequence,
                payload,
                end_offset,
            } => {
                replay_record(&mut ledger, sequence, &payload, verifier)?;
                record_count = record_count
                    .checked_add(1)
                    .ok_or(JournalError::SequenceExhausted)?;
                valid_length = end_offset;
            }
        }
    }
}

fn replay_record<V: VerificationHooks>(
    ledger: &mut RecyclingLedger,
    sequence: u64,
    payload: &[u8],
    verifier: &V,
) -> Result<(), JournalError> {
    let expected_sequence = ledger
        .state_point()
        .revision
        .checked_add(1)
        .ok_or(JournalError::SequenceExhausted)?;
    if sequence != expected_sequence {
        return Err(JournalError::CorruptJournal(format!(
            "record sequence {sequence} does not follow rebuilt revision {}",
            ledger.state_point().revision
        )));
    }
    let command = RecyclingCommand::decode_canonical(payload)
        .map_err(|source| JournalError::InvalidCommand { sequence, source })?;
    if command.expected_state() != ledger.state_point() {
        return Err(JournalError::CorruptJournal(format!(
            "record {sequence} embeds the wrong expected state"
        )));
    }
    let receipt = command
        .apply(ledger, verifier)
        .map_err(|source| JournalError::ReplayTransition { sequence, source })?;
    if ledger.state_point().revision != sequence
        || receipt.committed_state() != ledger.state_point()
    {
        return Err(JournalError::CorruptJournal(format!(
            "record {sequence} did not produce its declared successor"
        )));
    }
    Ok(())
}

fn write_header(file: &mut File, payload: &[u8]) -> Result<(), JournalError> {
    if payload.len() > HARD_MAX_HEADER_BYTES {
        return Err(JournalError::CorruptJournal(
            "canonical genesis header exceeds its hard ceiling".into(),
        ));
    }
    let payload_length = u32::try_from(payload.len())
        .map_err(|_| JournalError::CorruptJournal("header length overflow".into()))?;
    file.write_all(JOURNAL_MAGIC)?;
    file.write_all(&JOURNAL_VERSION.to_be_bytes())?;
    file.write_all(&payload_length.to_be_bytes())?;
    file.write_all(payload)?;
    file.write_all(&header_checksum(payload).to_be_bytes())?;
    Ok(())
}

fn read_header(file: &mut File) -> Result<HeaderRead, JournalError> {
    file.seek(SeekFrom::Start(0))?;
    let mut prefix = [0_u8; HEADER_PREFIX_BYTES];
    if read_partial(file, &mut prefix)? != prefix.len() {
        return Err(JournalError::CorruptJournal(
            "truncated genesis header".into(),
        ));
    }
    if &prefix[..8] != JOURNAL_MAGIC {
        return Err(JournalError::CorruptJournal(
            "invalid genesis header magic".into(),
        ));
    }
    let version = u16::from_be_bytes(prefix[8..10].try_into().expect("fixed length"));
    if version != JOURNAL_VERSION {
        return Err(JournalError::UnsupportedJournalVersion(version));
    }
    let payload_length =
        u32::from_be_bytes(prefix[10..14].try_into().expect("fixed length")) as usize;
    if payload_length > HARD_MAX_HEADER_BYTES {
        return Err(JournalError::CorruptJournal(
            "genesis header length exceeds its hard ceiling".into(),
        ));
    }
    let mut payload = vec![0_u8; payload_length];
    if read_partial(file, &mut payload)? != payload.len() {
        return Err(JournalError::CorruptJournal(
            "truncated genesis payload".into(),
        ));
    }
    let mut trailer = [0_u8; CHECKSUM_BYTES];
    if read_partial(file, &mut trailer)? != trailer.len() {
        return Err(JournalError::CorruptJournal(
            "truncated genesis checksum".into(),
        ));
    }
    let persisted_checksum = u64::from_be_bytes(trailer);
    if persisted_checksum != header_checksum(&payload) {
        return Err(JournalError::CorruptJournal(
            "genesis header checksum mismatch".into(),
        ));
    }
    let end_offset = u64::try_from(HEADER_PREFIX_BYTES + payload_length + CHECKSUM_BYTES)
        .map_err(|_| JournalError::CorruptJournal("header offset overflow".into()))?;
    Ok(HeaderRead {
        payload,
        end_offset,
    })
}

fn read_record(file: &mut File, start: u64) -> Result<RecordRead, JournalError> {
    file.seek(SeekFrom::Start(start))?;
    let mut prefix = [0_u8; RECORD_PREFIX_BYTES];
    let prefix_bytes = read_partial(file, &mut prefix)?;
    if prefix_bytes == 0 {
        return Ok(RecordRead::End);
    }
    if prefix_bytes != prefix.len() {
        let magic_bytes = prefix_bytes.min(RECORD_MAGIC.len());
        if prefix[..magic_bytes] != RECORD_MAGIC[..magic_bytes] {
            return Err(JournalError::CorruptJournal(format!(
                "invalid partial record magic at byte {start}"
            )));
        }
        if prefix_bytes >= 20 {
            let payload_length =
                u32::from_be_bytes(prefix[16..20].try_into().expect("fixed length"));
            if payload_length as usize > HARD_MAX_COMMAND_BYTES {
                return Err(JournalError::CorruptJournal(format!(
                    "partial record at byte {start} exceeds the command hard ceiling"
                )));
            }
            let complement = (!payload_length).to_be_bytes();
            let available = prefix_bytes - 20;
            if prefix[20..prefix_bytes] != complement[..available] {
                return Err(JournalError::CorruptJournal(format!(
                    "partial record length check failed at byte {start}"
                )));
            }
        }
        return Ok(RecordRead::TornFinal);
    }
    if &prefix[..8] != RECORD_MAGIC {
        return Err(JournalError::CorruptJournal(format!(
            "invalid record magic at byte {start}"
        )));
    }
    let sequence = u64::from_be_bytes(prefix[8..16].try_into().expect("fixed length"));
    let encoded_payload_length =
        u32::from_be_bytes(prefix[16..20].try_into().expect("fixed length"));
    let encoded_complement = u32::from_be_bytes(prefix[20..24].try_into().expect("fixed length"));
    if encoded_complement != !encoded_payload_length {
        return Err(JournalError::CorruptJournal(format!(
            "record length check failed at byte {start}"
        )));
    }
    let payload_length = encoded_payload_length as usize;
    if payload_length > HARD_MAX_COMMAND_BYTES {
        return Err(JournalError::CorruptJournal(format!(
            "record {sequence} exceeds the command hard ceiling"
        )));
    }
    let mut payload_and_checksum = vec![0_u8; payload_length + CHECKSUM_BYTES];
    if read_partial(file, &mut payload_and_checksum)? != payload_and_checksum.len() {
        return Ok(RecordRead::TornFinal);
    }
    let (payload, checksum_bytes) = payload_and_checksum.split_at(payload_length);
    let persisted_checksum =
        u64::from_be_bytes(checksum_bytes.try_into().expect("fixed checksum length"));
    if persisted_checksum != record_checksum(sequence, payload) {
        return Err(JournalError::CorruptJournal(format!(
            "record {sequence} checksum mismatch"
        )));
    }
    let frame_bytes = frame_size(payload_length)?;
    let end_offset = start
        .checked_add(frame_bytes)
        .ok_or_else(|| JournalError::CorruptJournal("record offset overflow".into()))?;
    Ok(RecordRead::Complete {
        sequence,
        payload: payload.to_vec(),
        end_offset,
    })
}

fn append_record(
    file: &mut File,
    expected_length: u64,
    sequence: u64,
    payload: &[u8],
) -> Result<(), JournalError> {
    let actual_length = file.metadata()?.len();
    if actual_length != expected_length {
        return Err(JournalError::CorruptJournal(format!(
            "journal length changed externally from {expected_length} to {actual_length}"
        )));
    }
    let payload_length = u32::try_from(payload.len())
        .map_err(|_| JournalError::CorruptJournal("record length overflow".into()))?;
    file.seek(SeekFrom::Start(expected_length))?;
    let write_result = (|| -> io::Result<()> {
        file.write_all(RECORD_MAGIC)?;
        file.write_all(&sequence.to_be_bytes())?;
        file.write_all(&payload_length.to_be_bytes())?;
        file.write_all(&(!payload_length).to_be_bytes())?;
        file.write_all(payload)?;
        file.write_all(&record_checksum(sequence, payload).to_be_bytes())?;
        file.sync_all()
    })();
    if let Err(write_error) = write_result {
        let rollback_error = file
            .set_len(expected_length)
            .and_then(|()| file.sync_all())
            .err();
        return Err(JournalError::PersistenceIndeterminate {
            write_error,
            rollback_error,
        });
    }
    Ok(())
}

fn frame_size(payload_length: usize) -> Result<u64, JournalError> {
    u64::try_from(RECORD_PREFIX_BYTES + payload_length + CHECKSUM_BYTES)
        .map_err(|_| JournalError::CorruptJournal("record size overflow".into()))
}

fn encode_header_payload(
    config: &LedgerConfig,
    genesis_root: StateRoot,
) -> Result<Vec<u8>, JournalError> {
    let mut output = Vec::new();
    output.extend_from_slice(genesis_root.as_bytes());
    put_usize_as_u64(&mut output, config.limits.max_resource_classes)?;
    put_u64(&mut output, config.limits.max_positions);
    put_u64(&mut output, config.limits.max_retained_records);
    put_u64(&mut output, config.limits.max_retained_variable_bytes);
    put_usize_as_u64(&mut output, config.limits.max_evidence_bytes)?;
    put_usize_as_u64(&mut output, config.limits.max_random_words)?;
    put_u64(&mut output, config.limits.max_reclaimed_units_per_reward);
    let mut classes = config.classes.clone();
    classes.sort_unstable_by_key(|class| class.resource_class);
    let class_count = u32::try_from(classes.len())
        .map_err(|_| JournalError::CorruptJournal("class count overflow".into()))?;
    put_u32(&mut output, class_count);
    for class in classes {
        output.extend_from_slice(class.resource_class.as_bytes());
        put_u64(&mut output, class.fixed_supply);
        put_u16(&mut output, class.transfer_tax_bps);
        put_u64(&mut output, class.max_reclaimed_units_per_epoch);
    }
    if output.len() > HARD_MAX_HEADER_BYTES {
        return Err(JournalError::CorruptJournal(
            "canonical genesis header exceeds its hard ceiling".into(),
        ));
    }
    Ok(output)
}

fn decode_header_payload(bytes: &[u8]) -> Result<(LedgerConfig, StateRoot), JournalError> {
    let mut decoder = HeaderDecoder::new(bytes);
    let genesis_root = StateRoot::new(decoder.array_32()?);
    let limits = Limits {
        max_resource_classes: decoder.usize()?,
        max_positions: decoder.u64()?,
        max_retained_records: decoder.u64()?,
        max_retained_variable_bytes: decoder.u64()?,
        max_evidence_bytes: decoder.usize()?,
        max_random_words: decoder.usize()?,
        max_reclaimed_units_per_reward: decoder.u64()?,
    };
    let class_count = usize::try_from(decoder.u32()?)
        .map_err(|_| JournalError::CorruptJournal("class count overflow".into()))?;
    if class_count > HARD_MAX_RESOURCE_CLASSES {
        return Err(JournalError::CorruptJournal(
            "class count exceeds its hard ceiling".into(),
        ));
    }
    let mut classes = Vec::with_capacity(class_count);
    for _ in 0..class_count {
        classes.push(ClassGenesis {
            resource_class: ResourceClassId::new(decoder.array_32()?),
            fixed_supply: decoder.u64()?,
            transfer_tax_bps: decoder.u16()?,
            max_reclaimed_units_per_epoch: decoder.u64()?,
        });
    }
    if !decoder.is_finished() {
        return Err(JournalError::CorruptJournal(
            "genesis header contains trailing bytes".into(),
        ));
    }
    Ok((LedgerConfig { classes, limits }, genesis_root))
}

fn put_u16(output: &mut Vec<u8>, value: u16) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn put_u32(output: &mut Vec<u8>, value: u32) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn put_u64(output: &mut Vec<u8>, value: u64) {
    output.extend_from_slice(&value.to_be_bytes());
}

fn put_usize_as_u64(output: &mut Vec<u8>, value: usize) -> Result<(), JournalError> {
    let value = u64::try_from(value)
        .map_err(|_| JournalError::CorruptJournal("configuration width overflow".into()))?;
    put_u64(output, value);
    Ok(())
}

struct HeaderDecoder<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> HeaderDecoder<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    const fn is_finished(&self) -> bool {
        self.position == self.bytes.len()
    }

    fn take(&mut self, length: usize) -> Result<&'a [u8], JournalError> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| JournalError::CorruptJournal("header offset overflow".into()))?;
        if end > self.bytes.len() {
            return Err(JournalError::CorruptJournal(
                "truncated genesis header payload".into(),
            ));
        }
        let result = &self.bytes[self.position..end];
        self.position = end;
        Ok(result)
    }

    fn u16(&mut self) -> Result<u16, JournalError> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("fixed length"),
        ))
    }

    fn u32(&mut self) -> Result<u32, JournalError> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("fixed length"),
        ))
    }

    fn u64(&mut self) -> Result<u64, JournalError> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().expect("fixed length"),
        ))
    }

    fn usize(&mut self) -> Result<usize, JournalError> {
        usize::try_from(self.u64()?)
            .map_err(|_| JournalError::CorruptJournal("configuration width overflow".into()))
    }

    fn array_32(&mut self) -> Result<[u8; 32], JournalError> {
        Ok(self.take(32)?.try_into().expect("fixed length"))
    }
}

fn read_partial(file: &mut File, output: &mut [u8]) -> io::Result<usize> {
    let mut read = 0_usize;
    while read < output.len() {
        match file.read(&mut output[read..]) {
            Ok(0) => break,
            Ok(count) => read += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(read)
}

fn header_checksum(payload: &[u8]) -> u64 {
    checksum(&[b"header-v1", &JOURNAL_VERSION.to_be_bytes(), payload])
}

fn record_checksum(sequence: u64, payload: &[u8]) -> u64 {
    checksum(&[b"record-v1", &sequence.to_be_bytes(), payload])
}

fn checksum(parts: &[&[u8]]) -> u64 {
    // Torn-write/corruption detection only. Authenticity comes from the pinned
    // genesis plus mandatory successor-root and evidence verification hooks.
    let mut value = 0xcbf2_9ce4_8422_2325_u64;
    for part in parts {
        for byte in *part {
            value ^= u64::from(*byte);
            value = value.wrapping_mul(0x0100_0000_01b3);
        }
    }
    value
}

fn lock_path(path: &Path) -> PathBuf {
    let mut name: OsString = path.as_os_str().to_owned();
    name.push(".lock");
    PathBuf::from(name)
}

fn parent_directory(path: &Path) -> &Path {
    path.parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

#[cfg(unix)]
fn sync_directory(directory: &Path) -> Result<(), JournalError> {
    File::open(directory)?.sync_all()?;
    Ok(())
}

#[cfg(not(unix))]
fn sync_directory(_directory: &Path) -> Result<(), JournalError> {
    Ok(())
}

#[cfg(unix)]
mod platform_lock {
    use std::fs::{File, OpenOptions};
    use std::path::Path;

    use nix::errno::Errno;
    use nix::fcntl::{Flock, FlockArg};

    use super::JournalError;

    pub(super) struct RootLock {
        _file: Flock<File>,
    }

    impl RootLock {
        pub(super) fn acquire(path: &Path) -> Result<Self, JournalError> {
            let file = OpenOptions::new()
                .create(true)
                .truncate(false)
                .read(true)
                .write(true)
                .open(path)?;
            match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
                Ok(file) => Ok(Self { _file: file }),
                Err((_file, error)) if error == Errno::EWOULDBLOCK => {
                    Err(JournalError::AlreadyOpen(path.to_path_buf()))
                }
                Err((_file, error)) => {
                    Err(JournalError::Io(io::Error::from_raw_os_error(error as i32)))
                }
            }
        }
    }

    use std::io;
}

#[cfg(windows)]
mod platform_lock {
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::OpenOptionsExt;
    use std::path::Path;

    use super::JournalError;

    pub(super) struct RootLock {
        _file: File,
    }

    impl RootLock {
        pub(super) fn acquire(path: &Path) -> Result<Self, JournalError> {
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
                    Err(JournalError::AlreadyOpen(path.to_path_buf()))
                }
                Err(error) => Err(JournalError::Io(error)),
            }
        }
    }
}

#[cfg(not(any(unix, windows)))]
mod platform_lock {
    use std::path::Path;

    use super::JournalError;

    pub(super) struct RootLock;

    impl RootLock {
        pub(super) fn acquire(_path: &Path) -> Result<Self, JournalError> {
            Err(JournalError::UnsupportedLockPlatform)
        }
    }
}
