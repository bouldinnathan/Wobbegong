//! One-use keyless file-work ownership, kept outside cancellable lifecycle calls.
use super::{
    Command, FirstDeviceUnlockStateV1, NativeLifecycleControllerV1, NativeLifecycleErrorV1,
    NativeRecoveredLifecycleControllerV1, Response, Session,
};
use crate::integration_evidence::file_io_linux::asynchronous::QueuedFileIoRequest;
use crate::integration_evidence::{
    ExpiryBucket, FilePackageIoError, FilePackageIoOutcomeV1, FilePackageIoRequestV1,
    ManagedFilePackageIoV1, NativeFilePackageOpenRequestV1, OpenedEncryptedFilePackageV1,
    RecipientRoute, RouteDirection, native_file_package::QueuedFilePackageOpen,
};
use zeroize::Zeroizing;

#[cfg(feature = "native-linux-supervised-carrier-evidence")]
#[path = "native_lifecycle_prepared_file.rs"]
pub(super) mod prepared;

/// Expected public route/time and one bounded leaf name, never a directory path/key.
pub struct NativeFilePackagePathRequestV1<'a> {
    read: FilePackageIoRequestV1<'a>,
    route: &'a RecipientRoute,
    current: ExpiryBucket,
    max_bytes: usize,
}
impl<'a> NativeFilePackagePathRequestV1<'a> {
    /// Selects a file inside the already attached directory and trusted route context.
    /// # Errors
    /// Refuses unsafe names/limits and expired or incorrectly directed context.
    pub fn new(
        name: &'a str,
        route: &'a RecipientRoute,
        current: ExpiryBucket,
        max_bytes: usize,
    ) -> Result<Self, FilePackageIoError> {
        let read = FilePackageIoRequestV1::read(name, max_bytes)?;
        if current.get() == 0
            || current >= route.expiry
            || route.direction != RouteDirection::Outbound
        {
            return Err(FilePackageIoError::InvalidPackage);
        }
        Ok(Self {
            read,
            route,
            current,
            max_bytes,
        })
    }
}
pub(super) struct QueuedFileOpen {
    read: QueuedFileIoRequest,
    route: RecipientRoute,
    current: ExpiryBucket,
    max_bytes: usize,
}
impl QueuedFileOpen {
    fn copy_request(request: &NativeFilePackagePathRequestV1<'_>) -> Self {
        Self {
            read: QueuedFileIoRequest::copy_request(&request.read),
            route: request.route.clone(),
            current: request.current,
            max_bytes: request.max_bytes,
        }
    }
}

pub(super) struct Binding {
    owner: Option<ManagedFilePackageIoV1>,
    attempted: bool,
}
impl Binding {
    pub(super) const fn new() -> Self {
        Self {
            owner: None,
            attempted: false,
        }
    }
    pub(super) async fn attach(
        &mut self,
        session: &mut Session,
        owner: ManagedFilePackageIoV1,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        if self.attempted || session.state() != FirstDeviceUnlockStateV1::Unlocked {
            return Err(NativeLifecycleErrorV1::NotReady);
        }
        self.attempted = true;
        authenticate(session).await?;
        // Retained before readiness await; owner/controller Drop signals its
        // separately retained file-task owner, never drops the blocking handle.
        self.owner = Some(owner);
        #[cfg(all(test, feature = "native-linux-supervised-carrier-evidence"))]
        crate::integration_evidence::recovery_faults::checkpoint(
            crate::integration_evidence::recovery_faults::Point::FileAttachmentRetained,
        )
        .await;
        self.owner
            .as_mut()
            .ok_or(NativeLifecycleErrorV1::Stopped)?
            .start()
            .await
            .map_err(NativeLifecycleErrorV1::FileIo)?;
        authenticate(session).await?;
        Ok(Response::Done)
    }
    pub(super) fn revoke(&mut self) {
        drop(self.owner.take());
    }
    pub(super) async fn call(
        &mut self,
        session: &mut Session,
        request: QueuedFileIoRequest,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        let owner = self
            .owner
            .as_mut()
            .ok_or(NativeLifecycleErrorV1::NotReady)?;
        if owner.is_terminal() {
            return Err(NativeLifecycleErrorV1::NotReady);
        }
        authenticate(session).await?;
        let result = owner
            .execute_owned(request)
            .await
            .map_err(NativeLifecycleErrorV1::FileIo)?;
        // File work is keyless and may have effects even if this later custody
        // check fails. Never translate a late failure into filesystem rollback.
        authenticate(session).await?;
        Ok(Response::FileIo(Box::new(result)))
    }
    pub(super) async fn open(
        &mut self,
        session: &mut Session,
        request: QueuedFileOpen,
    ) -> Result<Response, NativeLifecycleErrorV1> {
        let Response::FileIo(result) = self.call(session, request.read).await? else {
            return Err(NativeLifecycleErrorV1::Stopped);
        };
        let bytes = Zeroizing::new(
            result
                .into_package()
                .map_err(NativeLifecycleErrorV1::FileIo)?
                .0,
        );
        let opening = NativeFilePackageOpenRequestV1::new(
            &bytes,
            &request.route,
            request.current,
            request.max_bytes,
        )
        .map_err(|_| NativeLifecycleErrorV1::FileIo(FilePackageIoError::InvalidPackage))?;
        // Reuses typed native route-key custody and the normal owner publication
        // fence. Successful framing/file reads themselves confer no authority.
        super::package::open(session, QueuedFilePackageOpen::copy_request(&opening)).await
    }
}

async fn authenticate(session: &mut Session) -> Result<(), NativeLifecycleErrorV1> {
    if session.state() != FirstDeviceUnlockStateV1::Unlocked {
        return Err(NativeLifecycleErrorV1::NotReady);
    }
    match session.manifest().await? {
        Response::Manifest(_) => Ok(()),
        _ => Err(NativeLifecycleErrorV1::Stopped),
    }
}

impl NativeLifecycleControllerV1 {
    /// Attaches one explicitly selected file owner with fresh native custody
    /// before and after readiness. No unlock, idle renewal or replacement.
    /// Keep the independent cleanup observer and its LocalSet/runtime driven
    /// after cancellation, lock and controller loss. Login1 custody acknowledgments
    /// do not certify file-job completion or filesystem quiescence.
    /// # Errors
    /// Refuses stale/locked/busy/lost work, failed custody/readiness or reuse.
    pub async fn attach_file_io_v1(
        &self,
        owner: ManagedFilePackageIoV1,
    ) -> Result<(), NativeLifecycleErrorV1> {
        match self.request(Command::AttachFileIo(owner)).await? {
            Response::Done => Ok(()),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
    /// Executes a fixed operation on opaque encrypted packages only. File-job
    /// completion is separate from native custody and late-response consumption.
    /// No implicit unlock/idle renewal, message effect, deletion or key export.
    ///
    /// Retain the exact original package independently before any publication.
    /// Cancellation, timeout, lost owner or late refusal can leave staged/final/
    /// quarantined bytes. Observe cleanup and reconcile, never retry blindly.
    /// This byte-supplying operation provides neither persistent package intent
    /// nor hard syscall cancellation. With the supervised evidence feature,
    /// `prepared_file_io_v1` instead resolves an already committed intent.
    /// # Errors
    /// Refuses missing/revoked ownership, failed native custody/file work and
    /// stale/locked/cancelled publication. An error is not rollback proof.
    pub async fn file_io_v1(
        &self,
        request: &FilePackageIoRequestV1<'_>,
    ) -> Result<FilePackageIoOutcomeV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::FileIo(QueuedFileIoRequest::copy_request(request)))
            .await?
        {
            Response::FileIo(result) => Ok(*result),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
    /// Reads one bounded physical package and opens it with scoped native route
    /// custody. File work receives only filenames/ciphertext, never native keys.
    /// Returns sealed candidates, not sender-authenticated messages; normal
    /// authenticated atomic receive remains mandatory for every candidate.
    /// No file-worker staging, new ACK, auto-unlock or idle renewal occurs.
    /// # Errors
    /// Refuses stale/locked/lost ownership, unsafe files, wrong route/key/context,
    /// malformed/tampered packages and late or cancelled publication.
    pub async fn open_file_package_from_file_v1(
        &self,
        request: &NativeFilePackagePathRequestV1<'_>,
    ) -> Result<OpenedEncryptedFilePackageV1, NativeLifecycleErrorV1> {
        match self
            .request(Command::OpenFileOnDisk(QueuedFileOpen::copy_request(
                request,
            )))
            .await?
        {
            Response::FilePackageOpened(value) => Ok(*value),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
}
impl NativeRecoveredLifecycleControllerV1 {
    /// Ordinary-device facade with the same one-use attachment and cleanup contract.
    /// # Errors
    /// Refuses stale/locked/lost ownership, custody/readiness failure or reuse.
    pub async fn attach_file_io_v1(
        &self,
        owner: ManagedFilePackageIoV1,
    ) -> Result<(), NativeLifecycleErrorV1> {
        self.inner.attach_file_io_v1(owner).await
    }
    /// Ordinary-device file work, without account authority or new message effects.
    /// # Errors
    /// Same uncertainty, custody and lifecycle refusals as the first-device facade.
    pub async fn file_io_v1(
        &self,
        request: &FilePackageIoRequestV1<'_>,
    ) -> Result<FilePackageIoOutcomeV1, NativeLifecycleErrorV1> {
        self.inner.file_io_v1(request).await
    }
    /// Reads a physical package and opens only with this device's native route key.
    /// # Errors
    /// Refuses unsafe files, wrong context/custody and stale/cancelled publication.
    pub async fn open_file_package_from_file_v1(
        &self,
        request: &NativeFilePackagePathRequestV1<'_>,
    ) -> Result<OpenedEncryptedFilePackageV1, NativeLifecycleErrorV1> {
        self.inner.open_file_package_from_file_v1(request).await
    }
}
