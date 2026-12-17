use std::fmt;

/// Hard decoder ceiling for one canonical command.
pub const HARD_MAX_COMMAND_BYTES: u32 = 16 * 1024 * 1024;
/// Hard decoder ceiling for permanently retained idempotency keys.
pub const HARD_MAX_COMMANDS: u32 = 1_000_000;
/// Hard decoder ceiling for the sum of retained canonical command bytes.
pub const HARD_MAX_TOTAL_COMMAND_BYTES: u64 = 256 * 1024 * 1024;

/// Complete authorization/idempotency key for one semantic transition.
///
/// The store compares all 256 bits and never truncates or hashes this value.
#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct CommandKey([u8; 32]);

impl CommandKey {
    #[must_use]
    pub const fn new(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Debug for CommandKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("CommandKey(")?;
        for byte in self.0 {
            write!(formatter, "{byte:02x}")?;
        }
        formatter.write_str(")")
    }
}

/// Persisted resource bounds, pinned exactly when a journal is reopened.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StoreLimits {
    pub max_command_bytes: u32,
    pub max_commands: u32,
    pub max_total_command_bytes: u64,
}

impl Default for StoreLimits {
    fn default() -> Self {
        Self {
            max_command_bytes: 1024 * 1024,
            max_commands: 100_000,
            max_total_command_bytes: 64 * 1024 * 1024,
        }
    }
}

/// Local journal state of one command.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommandStatus {
    /// The intent is durable, but no durable application marker exists.
    PendingApplication,
    /// The deterministic transition returned success and its marker is durable.
    /// This explicitly does not mean that federation state is anchor-final.
    AppliedNotAnchorFinal { applied_generation: u64 },
    /// The deterministic transition definitively rejected the command and its
    /// tombstone is durable. Replays skip this command and can never apply it.
    Rejected { rejected_generation: u64 },
}

/// One durably recorded opaque canonical transition command.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoredCommand {
    key: CommandKey,
    canonical_bytes: Vec<u8>,
    intent_generation: u64,
    status: CommandStatus,
}

impl StoredCommand {
    #[must_use]
    pub const fn key(&self) -> CommandKey {
        self.key
    }

    #[must_use]
    pub fn canonical_bytes(&self) -> &[u8] {
        &self.canonical_bytes
    }

    #[must_use]
    pub const fn intent_generation(&self) -> u64 {
        self.intent_generation
    }

    #[must_use]
    pub const fn status(&self) -> CommandStatus {
        self.status
    }

    pub(crate) fn new(key: CommandKey, canonical_bytes: Vec<u8>, intent_generation: u64) -> Self {
        Self {
            key,
            canonical_bytes,
            intent_generation,
            status: CommandStatus::PendingApplication,
        }
    }

    pub(crate) fn mark_applied(&mut self, generation: u64) {
        self.status = CommandStatus::AppliedNotAnchorFinal {
            applied_generation: generation,
        };
    }

    pub(crate) fn mark_rejected(&mut self, generation: u64) {
        self.status = CommandStatus::Rejected {
            rejected_generation: generation,
        };
    }
}

/// The only finality represented by this crate.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExternalFinality {
    /// Upstream full-state quorum checkpoint and anchor finality are still needed.
    RequiresFullStateAnchorFinality,
}

/// Durable receipt for a successful local application.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LocalApplyReceipt {
    pub key: CommandKey,
    pub intent_generation: u64,
    pub applied_generation: u64,
    pub external_finality: ExternalFinality,
}

impl LocalApplyReceipt {
    pub(crate) fn from_command(command: &StoredCommand) -> Self {
        let CommandStatus::AppliedNotAnchorFinal { applied_generation } = command.status else {
            unreachable!("a local receipt is created only for an applied command");
        };
        Self {
            key: command.key,
            intent_generation: command.intent_generation,
            applied_generation,
            external_finality: ExternalFinality::RequiresFullStateAnchorFinality,
        }
    }
}

/// Result of submitting one canonical command.
///
/// Neither variant conveys external federation finality. `value` is a local
/// deterministic transition result and must remain unpublished until upstream
/// full-state anchor finality authorizes release.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyOutcome<T> {
    LocallyApplied {
        value: T,
        receipt: LocalApplyReceipt,
    },
    ExactReplay {
        receipt: LocalApplyReceipt,
    },
}

/// Caller-classified result of one staged deterministic transition.
///
/// The same type is returned by classified store methods, wrapping their
/// durable local outcome or preserving the caller's exact failure value.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum TransitionDisposition<T, E> {
    /// The staged transition completed and may receive an applied marker.
    Applied(T),
    /// The transition definitively rejected the exact command. A pending
    /// command receives a permanent rejected tombstone.
    Rejected(E),
    /// The transition outcome is uncertain. The durable Intent must remain
    /// pending so exact restart replay can determine its outcome later.
    Indeterminate(E),
}

/// Ordered, immutable view of the journal's current command state.
///
/// This owned view contains a full copy of every retained canonical command.
/// Its memory cost is therefore proportional to `max_total_command_bytes`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StoreSnapshot {
    pub generation: u64,
    pub limits: StoreLimits,
    pub replay_required: bool,
    pub commands: Vec<StoredCommand>,
}

/// Result of reconstructing deterministic state from all retained commands.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReplayReport {
    pub previously_applied_replayed: u32,
    pub pending_recovered: u32,
    pub final_generation: u64,
}
