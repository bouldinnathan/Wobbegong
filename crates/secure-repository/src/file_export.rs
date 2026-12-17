//! Immutable exact single-original package intent, inside encrypted storage.
//! No path, raw key, external-effect receipt, live-writer or delivery authority.

use super::{
    AttemptState, CarrierCallPhase, CarrierEvidence, ContractCommit, Debug, DurableOperationId,
    Formatter, MAX_OUTBOX_OPERATIONS, MAX_WHOLE_WIRE_BYTES_V1, OpaqueStateHandle,
    RepositoryContractModel, RepositoryError, RepositoryMutation, SealedState,
};

/// One intent per bounded original outbox operation; no eviction or replacement.
pub const MAX_FILE_EXPORT_INTENTS: usize = MAX_OUTBOX_OPERATIONS;
/// One original envelope plus conservative schema14/30/31 and HPKE overhead.
/// This is not the limit for the separate multi-envelope package wire format.
pub const MAX_FILE_EXPORT_PACKAGE_BYTES: usize = MAX_WHOLE_WIRE_BYTES_V1 + 1024;
/// Independent total retained-package budget, in addition to snapshot limits.
pub const MAX_FILE_EXPORT_TOTAL_BYTES: usize = 16 * 1024 * 1024;

/// Original authenticated endpoint source; shape alone is not authorization.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum FileExportSourceV1 {
    /// One retained outbound event claim containing the original operation.
    Dm(OpaqueStateHandle),
    /// One retained incoming claim whose queued ACK owns the operation.
    IncomingAck(OpaqueStateHandle),
}

/// Exact immutable candidate. Only a trusted endpoint may authenticate/seal it.
#[derive(Clone, Eq, PartialEq)]
pub struct FileExportIntentV1 {
    pub(super) operation: DurableOperationId,
    pub(super) source: FileExportSourceV1,
    pub(super) context: OpaqueStateHandle,
    pub(super) package: SealedState,
    pub(super) authorization: [u8; 64],
}
impl FileExportIntentV1 {
    /// Groups one exact package and endpoint-authenticated source/route binding.
    /// # Errors
    /// Refuses an oversized single-original package; does not authenticate bytes.
    pub fn new(
        operation: DurableOperationId,
        source: FileExportSourceV1,
        context: OpaqueStateHandle,
        package: SealedState,
        authorization: [u8; 64],
    ) -> Result<Self, RepositoryError> {
        if package.as_bytes().len() > MAX_FILE_EXPORT_PACKAGE_BYTES || authorization == [0; 64] {
            return Err(invalid());
        }
        Ok(Self {
            operation,
            source,
            context,
            package,
            authorization,
        })
    }
    /// Exact original operation; never a carrier capability.
    #[must_use]
    pub const fn operation(&self) -> DurableOperationId {
        self.operation
    }
    /// Original source classification and claim, not caller authorization.
    #[must_use]
    pub const fn source(&self) -> FileExportSourceV1 {
        self.source
    }
    /// Endpoint binding of the complete route, owner and exact submission.
    #[must_use]
    pub const fn context(&self) -> OpaqueStateHandle {
        self.context
    }
    /// Exact encrypted package, never a plaintext message or native key.
    #[must_use]
    pub fn package(&self) -> &SealedState {
        &self.package
    }
    /// Opaque endpoint signature; repository parsing does not verify authority.
    #[must_use]
    pub const fn authorization(&self) -> &[u8; 64] {
        &self.authorization
    }
}

/// A committed immutable intent; its anchor is not current custody or file proof.
#[derive(Clone, Eq, PartialEq)]
pub struct FileExportRecordV1 {
    pub(super) intent: FileExportIntentV1,
    pub(super) commit: ContractCommit,
}
impl FileExportRecordV1 {
    /// Original exact intent retained without ciphertext regeneration.
    #[must_use]
    pub const fn intent(&self) -> &FileExportIntentV1 {
        &self.intent
    }
    /// Commit that installed the intent, not evidence of external publication.
    #[must_use]
    pub const fn commit(&self) -> ContractCommit {
        self.commit
    }
}
macro_rules! redacted {
    ($($name:ident),+ $(,)?) => {$(
        impl Debug for $name {
            fn fmt(&self, formatter: &mut Formatter<'_>) -> std::fmt::Result {
                formatter.write_str(concat!(stringify!($name), "([REDACTED])"))
            }
        }
    )+};
}
redacted!(FileExportSourceV1, FileExportIntentV1, FileExportRecordV1);

const fn invalid() -> RepositoryError {
    RepositoryError::InvalidFileExportIntent
}

impl RepositoryContractModel {
    /// Borrows exact retained bytes after the caller authenticates native custody.
    /// This model alone is nondurable and grants no new export/send authority.
    #[must_use]
    pub fn file_export_intent(&self, operation: DurableOperationId) -> Option<&FileExportRecordV1> {
        self.file_export_intents.get(&operation)
    }
    pub(super) fn record_file_export_intent(
        &mut self,
        intent: FileExportIntentV1,
        commit: ContractCommit,
    ) -> Result<(), RepositoryError> {
        source_commit(self, &intent)?;
        if self.file_export_intents.contains_key(&intent.operation) {
            return Err(RepositoryError::OperationCollision);
        }
        // Mutable admission rules apply only at creation. Later cancellation,
        // expiry or delivery cannot alter bytes needed for local reconciliation.
        if self.exact_attempt(intent.operation, 2).is_some()
            || self
                .carrier_call(intent.operation, 1)
                .map(super::CarrierCallRecord::phase)
                != Some(CarrierCallPhase::Resolved)
        {
            return Err(invalid());
        }
        let receipt = match self.attempt_state(intent.operation, 1) {
            Some(AttemptState::CarrierAccepted(value))
                if value.evidence() == CarrierEvidence::Accepted =>
            {
                value
            }
            Some(AttemptState::CarrierStored(value))
                if value.evidence() == CarrierEvidence::Stored =>
            {
                value
            }
            _ => return Err(invalid()),
        };
        if receipt.operation_id() != intent.operation {
            return Err(invalid());
        }
        let total = self
            .file_export_intents
            .values()
            .try_fold(intent.package.as_bytes().len(), |total, record| {
                total.checked_add(record.intent.package.as_bytes().len())
            })
            .ok_or(RepositoryError::CapacityExceeded)?;
        if self.file_export_intents.len() >= MAX_FILE_EXPORT_INTENTS
            || total > MAX_FILE_EXPORT_TOTAL_BYTES
        {
            return Err(RepositoryError::CapacityExceeded);
        }
        self.file_export_intents
            .insert(intent.operation, FileExportRecordV1 { intent, commit });
        Ok(())
    }
}

fn source_commit(
    model: &RepositoryContractModel,
    intent: &FileExportIntentV1,
) -> Result<ContractCommit, RepositoryError> {
    if intent.package.as_bytes().is_empty()
        || intent.package.as_bytes().len() > MAX_FILE_EXPORT_PACKAGE_BYTES
        || intent.authorization == [0; 64]
    {
        return Err(invalid());
    }
    let original = model.outbox.get(&intent.operation).ok_or(invalid())?;
    if model.exact_attempt(intent.operation, 1) != Some(original.submission())
        || model.carrier_call(intent.operation, 1).is_none()
    {
        return Err(invalid());
    }
    match intent.source {
        FileExportSourceV1::Dm(claim) => {
            let source = model.event_commits.get(&claim).ok_or(invalid())?;
            if model.event_operation_claims.get(&intent.operation) != Some(&claim)
                || !source.intent.operation_ids.contains(&intent.operation)
            {
                return Err(invalid());
            }
            Ok(source.commit)
        }
        FileExportSourceV1::IncomingAck(claim) => {
            let source = model.queued_incoming_acks.get(&claim).ok_or(invalid())?;
            if source.operation != intent.operation {
                return Err(invalid());
            }
            Ok(source.commit)
        }
    }
}

pub(super) fn validate_model(model: &RepositoryContractModel) -> Result<(), RepositoryError> {
    if model.file_export_intents.len() > MAX_FILE_EXPORT_INTENTS {
        return Err(invalid());
    }
    let mut total = 0usize;
    for (operation, record) in &model.file_export_intents {
        let source = source_commit(model, &record.intent)?;
        if *operation != record.intent.operation
            || record.commit.anchor().writer_epoch() != model.writer_epoch
            || record.commit.generation() <= source.generation()
            || record.commit.generation() > model.generation
            || (record.commit.generation() == model.generation
                && record.commit.anchor() != model.anchor())
        {
            return Err(invalid());
        }
        total = total
            .checked_add(record.intent.package.as_bytes().len())
            .ok_or(invalid())?;
        if total > MAX_FILE_EXPORT_TOTAL_BYTES {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(super) fn validate_coupling(mutations: &[RepositoryMutation]) -> Result<(), RepositoryError> {
    if mutations.len() != 1
        && mutations
            .iter()
            .any(|value| matches!(value, RepositoryMutation::RecordFileExportIntent(_)))
    {
        return Err(invalid());
    }
    Ok(())
}
