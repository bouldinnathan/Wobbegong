//! Bounded package queue and lifecycle publication, no caller key or filesystem.
use super::{
    Command, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeRecoveredLifecycleControllerV1, Response, Session,
};
use crate::integration_evidence::native_file_package::QueuedFilePackageOpen;
use crate::integration_evidence::{NativeFilePackageOpenRequestV1, OpenedEncryptedFilePackageV1};

pub(super) async fn open(
    session: &mut Session,
    request: QueuedFilePackageOpen,
) -> Result<Response, NativeLifecycleErrorV1> {
    let request = request.borrow();
    let opened = match session {
        Session::First(owner) => Box::pin(owner.open_file_package_v1(&request))
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Session::Recovered(owner) => Box::pin(owner.open_file_package_v1(&request))
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }?;
    Ok(Response::FilePackageOpened(Box::new(opened)))
}

impl NativeLifecycleControllerV1 {
    /// Reads exact already committed package bytes using fresh native custody,
    /// without a worker, new encryption, commit, file I/O or expiry-based erasure.
    /// Expired bytes may be needed to reconcile local staging. This does not
    /// authorize resending, external publication or takeover of a previous writer.
    /// Keep normal file-owner drain/process-exit proof and explicit directory/name
    /// selection separate. No implicit unlock or idle renewal is provided.
    /// # Errors
    /// Refuses absent/invalid intent, stale/locked custody and late publication.
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    pub async fn inspect_prepared_file_package_v1(
        &self,
        operation: wobbegong_carrier_api::DurableOperationId,
    ) -> Result<crate::integration_evidence::PreparedFileExportV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::InspectPreparedFilePackage(operation))
            .await?
        {
            Response::PreparedFileExport(prepared) => Ok(*prepared),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
    /// Opens a bounded encrypted package with this device's freshly custodied
    /// route key; no caller key or private-key serialization/IPC is accepted.
    /// Owns a zeroizing encrypted copy in the existing bounded lifecycle queue.
    /// Returns only sealed candidates: HPKE Base does not authenticate senders,
    /// prevent replay, apply messages or grant acknowledgement/delivery credit.
    ///
    /// No file I/O, worker staging, implicit unlock or idle renewal. Normal
    /// authenticated atomic receive must validate every candidate separately.
    /// Lock/cancellation and late-reply checks use the existing lifecycle owner;
    /// already returned copies cannot be recalled and must be cleared by callers
    /// on invalidation. Synchronous cryptography remains cooperatively bounded,
    /// not preemptible secret erasure or a power/suspend timing guarantee.
    /// # Errors
    /// Refuses unavailable/stale/locked custody, another device/key/context,
    /// tampered or invalid packages, and cancelled/late work without key fallback.
    pub async fn open_file_package_v1(
        &self,
        request: &NativeFilePackageOpenRequestV1<'_>,
    ) -> Result<OpenedEncryptedFilePackageV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::OpenFilePackage(
                QueuedFilePackageOpen::copy_request(request),
            ))
            .await?
        {
            Response::FilePackageOpened(opened) => Ok(*opened),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
}

impl NativeRecoveredLifecycleControllerV1 {
    /// Inspects this ordinary device's exact retained intent with native custody.
    /// No worker, key export, send authority, implicit unlock or idle renewal.
    /// # Errors
    /// Refuses missing/corrupt intent, stale/locked custody and late publication.
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    pub async fn inspect_prepared_file_package_v1(
        &self,
        operation: wobbegong_carrier_api::DurableOperationId,
    ) -> Result<crate::integration_evidence::PreparedFileExportV1, NativeLifecycleErrorV1> {
        self.inner.inspect_prepared_file_package_v1(operation).await
    }
    /// Opens candidates with this ordinary device's scoped native route key and
    /// identical cancellation/publication checks. No account/recovery authority,
    /// implicit unlock, receive effect or private-key return is provided.
    /// # Errors
    /// Refuses stale/locked custody, wrong device/context and invalid packages.
    pub async fn open_file_package_v1(
        &self,
        request: &NativeFilePackageOpenRequestV1<'_>,
    ) -> Result<OpenedEncryptedFilePackageV1, NativeLifecycleErrorV1> {
        self.inner.open_file_package_v1(request).await
    }
}

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
pub(super) async fn inspect(
    session: &mut Session,
    operation: wobbegong_carrier_api::DurableOperationId,
) -> Result<Response, NativeLifecycleErrorV1> {
    let prepared = match session {
        Session::First(owner) => Box::pin(owner.inspect_prepared_file_package_v1(operation))
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Session::Recovered(owner) => Box::pin(owner.inspect_prepared_file_package_v1(operation))
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }?;
    Ok(Response::PreparedFileExport(Box::new(prepared)))
}
