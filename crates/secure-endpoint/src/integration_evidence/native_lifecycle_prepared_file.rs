//! Native retained-intent resolution composed with existing keyless file work.
use super::{
    Binding, Command, FirstDeviceUnlockStateV1, NativeLifecycleControllerV1,
    NativeLifecycleErrorV1, NativeRecoveredLifecycleControllerV1, QueuedFileIoRequest, Response,
    Session,
};
use crate::integration_evidence::{
    ContractCommit, FilePackageIoError, FilePackageIoOutcomeV1, FilePackageIoRequestV1,
    MAX_FILE_PACKAGE_BYTES_V1, ManagedFilePackageIoV1,
};
use wobbegong_carrier_api::DurableOperationId;
use zeroize::Zeroizing;

/// Fixed local-file actions; none authorize a network send or writer takeover.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativePreparedFileActionV1 {
    /// Exclusively publish the exact retained package; never overwrite a file.
    Publish,
    /// Observe exact staged/final bytes and synchronize an exact final file.
    Reconcile,
    /// Publish an already complete, exact stage without replacing a final file.
    Resume,
    /// Preserve an exact stage prefix under a reserved quarantine name.
    Quarantine,
}

/// One operation and leaf name in the explicitly attached directory, no bytes/keys.
pub struct NativePreparedFileRequestV1<'a> {
    operation: DurableOperationId,
    name: &'a str,
    action: NativePreparedFileActionV1,
}
impl<'a> NativePreparedFileRequestV1<'a> {
    /// Validates a bounded leaf name, without looking up or authorizing an intent.
    /// # Errors
    /// Refuses unsafe, reserved, empty or overlong names.
    pub fn new(
        operation: DurableOperationId,
        name: &'a str,
        action: NativePreparedFileActionV1,
    ) -> Result<Self, FilePackageIoError> {
        let _ = FilePackageIoRequestV1::read(name, MAX_FILE_PACKAGE_BYTES_V1)?;
        Ok(Self {
            operation,
            name,
            action,
        })
    }
}
impl std::fmt::Debug for NativePreparedFileRequestV1<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativePreparedFileRequestV1([redacted])")
    }
}

/// Original intent identity and local file observation, not delivery/durability.
/// Contains no package byte buffer. A quarantine receipt may contain a sensitive
/// local leaf name; never log it or put it into a discovery record.
pub struct NativePreparedFileOutcomeV1 {
    operation: DurableOperationId,
    commit: ContractCommit,
    outcome: FilePackageIoOutcomeV1,
}
impl NativePreparedFileOutcomeV1 {
    /// The original retained operation, unchanged by file work.
    #[must_use]
    pub const fn operation(&self) -> DurableOperationId {
        self.operation
    }
    /// The original preparation commit, not a new file or message commit.
    #[must_use]
    pub const fn commit(&self) -> ContractCommit {
        self.commit
    }
    /// Exact typed file observation. These fixed actions never return package bytes.
    #[must_use]
    pub const fn file_result(&self) -> &FilePackageIoOutcomeV1 {
        &self.outcome
    }
}
impl std::fmt::Debug for NativePreparedFileOutcomeV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativePreparedFileOutcomeV1([redacted])")
    }
}

pub(in crate::integration_evidence) struct QueuedPreparedFile {
    operation: DurableOperationId,
    name: Zeroizing<String>,
    action: NativePreparedFileActionV1,
}
impl QueuedPreparedFile {
    fn copy_request(request: &NativePreparedFileRequestV1<'_>) -> Self {
        Self {
            operation: request.operation,
            name: Zeroizing::new(request.name.to_owned()),
            action: request.action,
        }
    }
}

impl Binding {
    pub(in crate::integration_evidence) async fn prepared(
        &mut self,
        session: &mut Session,
        request: QueuedPreparedFile,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        if session.state() != FirstDeviceUnlockStateV1::Unlocked
            || self
                .owner
                .as_ref()
                .is_none_or(ManagedFilePackageIoV1::is_terminal)
        {
            return Err(NativeLifecycleErrorV1::NotReady);
        }
        // Fresh scoped native custody verifies the original intent signature.
        // No worker, caller-supplied bytes, new encryption or repository commit.
        let Response::PreparedFileExport(prepared) =
            super::super::package::inspect(session, request.operation).await?
        else {
            return Err(NativeLifecycleErrorV1::Stopped);
        };
        let work = match request.action {
            NativePreparedFileActionV1::Publish => {
                FilePackageIoRequestV1::export(&request.name, prepared.package())
            }
            NativePreparedFileActionV1::Reconcile => {
                FilePackageIoRequestV1::reconcile(&request.name, prepared.package())
            }
            NativePreparedFileActionV1::Resume => {
                FilePackageIoRequestV1::resume(&request.name, prepared.package())
            }
            NativePreparedFileActionV1::Quarantine => {
                FilePackageIoRequestV1::quarantine(&request.name, prepared.package())
            }
        }
        .map_err(NativeLifecycleErrorV1::FileIo)?;
        let Response::FileIo(outcome) = self
            .call(session, QueuedFileIoRequest::copy_request(&work))
            .await?
        else {
            return Err(NativeLifecycleErrorV1::Stopped);
        };
        Ok(Response::PreparedFileIo(Box::new(
            NativePreparedFileOutcomeV1 {
                operation: prepared.operation(),
                commit: prepared.commit(),
                outcome: *outcome,
            },
        )))
    }
}

impl NativeLifecycleControllerV1 {
    /// Resolves a signed retained package under fresh native custody, then applies
    /// one explicit local-file action. The GUI supplies only operation/name/action.
    /// Existing lifecycle cancellation, late-reply and custody fences apply;
    /// cancellation cannot undo a file effect or interrupt an in-flight syscall.
    ///
    /// No worker is required, and expired retained bytes remain available for
    /// local recovery. This is not fresh transport authorization. Before retrying
    /// uncertain work, separately establish old file-job/process quiescence and
    /// reconcile; this call neither establishes it nor takes over another writer.
    /// No implicit unlock, idle renewal, overwrite, message effect or key export.
    /// # Errors
    /// Refuses missing/revoked file ownership, absent/invalid intent, failed fresh
    /// custody, unsafe/different files and cancelled or stale result publication.
    pub async fn prepared_file_io_v1(
        &self,
        request: &NativePreparedFileRequestV1<'_>,
    ) -> Result<NativePreparedFileOutcomeV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::PreparedFileIo(QueuedPreparedFile::copy_request(
                request,
            )))
            .await?
        {
            Response::PreparedFileIo(outcome) => Ok(*outcome),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
}
impl NativeRecoveredLifecycleControllerV1 {
    /// Ordinary-device retained-package file work with identical custody and
    /// uncertain-effect rules; no account/recovery or new transport authority.
    /// # Errors
    /// Same missing ownership, invalid intent, custody and lifecycle refusals.
    pub async fn prepared_file_io_v1(
        &self,
        request: &NativePreparedFileRequestV1<'_>,
    ) -> Result<NativePreparedFileOutcomeV1, NativeLifecycleErrorV1> {
        self.inner.prepared_file_io_v1(request).await
    }
}
