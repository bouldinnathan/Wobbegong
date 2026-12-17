//! Bounded blocking-file task ownership; never cancellation-as-rollback.
use super::{
    EncodedEncryptedFilePackageV1, FilePackageIoError, FilePackagePublicationV1,
    FilePackageQuarantineV1, FilePackageReconciliationV1, IoResult, LinuxFilePackageDirectoryV1,
    MAX_FILE_PACKAGE_BYTES_V1, leaf, limit, package, selected_path,
};
use std::fmt::{Debug, Formatter};
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::{JoinHandle, LocalSet};
use zeroize::{Zeroize, Zeroizing};

/// Neither this owner nor a completed filesystem task enables product transport.
pub const PRODUCTION_MANAGED_FILE_IO_ENABLED: bool = false;

#[derive(Clone, Copy)]
enum Kind {
    Read,
    Export,
    Reconcile,
    Resume,
    Quarantine,
}

/// Fixed bounded file intent. No key, arbitrary path, callback or unlink command.
/// The directory authority is supplied separately, once, at owner construction.
pub struct FilePackageIoRequestV1<'a> {
    kind: Kind,
    name: &'a str,
    expected: Option<&'a EncodedEncryptedFilePackageV1>,
    max_bytes: usize,
}
impl<'a> FilePackageIoRequestV1<'a> {
    /// Reads canonical encrypted bytes only; does not authenticate their sender.
    /// # Errors
    /// Refuses unsafe leaf names or an invalid allocation ceiling before copying.
    pub fn read(name: &'a str, max_bytes: usize) -> IoResult<Self> {
        leaf(name)?;
        limit(max_bytes)?;
        Ok(Self {
            kind: Kind::Read,
            name,
            expected: None,
            max_bytes,
        })
    }
    fn expected(
        kind: Kind,
        name: &'a str,
        expected: &'a EncodedEncryptedFilePackageV1,
    ) -> IoResult<Self> {
        leaf(name)?;
        package(expected.as_bytes(), MAX_FILE_PACKAGE_BYTES_V1)?;
        Ok(Self {
            kind,
            name,
            expected: Some(expected),
            max_bytes: MAX_FILE_PACKAGE_BYTES_V1,
        })
    }
    /// Publishes these exact caller-retained encrypted bytes without overwriting.
    /// # Errors
    /// Refuses invalid leaf names or noncanonical/out-of-bound package bytes.
    pub fn export(name: &'a str, expected: &'a EncodedEncryptedFilePackageV1) -> IoResult<Self> {
        Self::expected(Kind::Export, name, expected)
    }
    /// Observes and synchronizes exact existing publication, not rollback proof.
    /// # Errors
    /// Refuses invalid names or packages before allocating an owned queue copy.
    pub fn reconcile(name: &'a str, expected: &'a EncodedEncryptedFilePackageV1) -> IoResult<Self> {
        Self::expected(Kind::Reconcile, name, expected)
    }
    /// Explicitly resumes exact complete staging; never generates encryption.
    /// # Errors
    /// Refuses invalid names or packages before allocating an owned queue copy.
    pub fn resume(name: &'a str, expected: &'a EncodedEncryptedFilePackageV1) -> IoResult<Self> {
        Self::expected(Kind::Resume, name, expected)
    }
    /// Explicitly preserves matching interrupted staging under a reserved name.
    /// # Errors
    /// Refuses invalid names or packages before allocating an owned queue copy.
    pub fn quarantine(
        name: &'a str,
        expected: &'a EncodedEncryptedFilePackageV1,
    ) -> IoResult<Self> {
        Self::expected(Kind::Quarantine, name, expected)
    }
}

pub(in crate::integration_evidence) struct QueuedFileIoRequest {
    kind: Kind,
    name: Zeroizing<String>,
    expected: Option<EncodedEncryptedFilePackageV1>,
    max_bytes: usize,
}
impl Drop for QueuedFileIoRequest {
    fn drop(&mut self) {
        if let Some(expected) = &mut self.expected {
            expected.0.zeroize();
        }
    }
}
impl QueuedFileIoRequest {
    pub(in crate::integration_evidence) fn copy_request(
        request: &FilePackageIoRequestV1<'_>,
    ) -> Self {
        Self {
            kind: request.kind,
            name: Zeroizing::new(request.name.to_owned()),
            expected: request
                .expected
                .map(|bytes| EncodedEncryptedFilePackageV1(bytes.as_bytes().to_vec())),
            max_bytes: request.max_bytes,
        }
    }
    fn uncertain(&self) -> FilePackageIoError {
        if matches!(self.kind, Kind::Read) {
            FilePackageIoError::Unavailable
        } else {
            FilePackageIoError::PublicationUncertain
        }
    }
    fn run(self, directory: &LinuxFilePackageDirectoryV1) -> IoResult<FilePackageIoOutcomeV1> {
        let value = match self.kind {
            Kind::Read => Value::Read(directory.read_package(&self.name, self.max_bytes)?),
            kind => {
                let expected = self
                    .expected
                    .as_ref()
                    .ok_or(FilePackageIoError::InvalidPackage)?;
                match kind {
                    Kind::Export => Value::Published(directory.export_new(&self.name, expected)?),
                    Kind::Reconcile => {
                        Value::Reconciled(directory.reconcile_export(&self.name, expected)?)
                    }
                    Kind::Resume => {
                        Value::Published(directory.resume_staged_export(&self.name, expected)?)
                    }
                    Kind::Quarantine => {
                        Value::Quarantined(directory.quarantine_staging(&self.name, expected)?)
                    }
                    Kind::Read => unreachable!(),
                }
            }
        };
        Ok(FilePackageIoOutcomeV1(Some(value)))
    }
}

enum Value {
    Read(EncodedEncryptedFilePackageV1),
    Published(FilePackagePublicationV1),
    Reconciled(FilePackageReconciliationV1),
    Quarantined(FilePackageQuarantineV1),
}
/// Bounded result, never message/delivery or rollback authority.
/// Dropping a withheld result scrubs its owned ciphertext/name copy, not files.
pub struct FilePackageIoOutcomeV1(Option<Value>);
impl Debug for FilePackageIoOutcomeV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("FilePackageIoOutcomeV1([redacted])")
    }
}
impl Drop for FilePackageIoOutcomeV1 {
    fn drop(&mut self) {
        match &mut self.0 {
            Some(Value::Read(bytes)) => bytes.0.zeroize(),
            Some(Value::Quarantined(receipt)) => receipt.name.zeroize(),
            _ => (),
        }
    }
}
impl FilePackageIoOutcomeV1 {
    /// Borrowed encrypted bytes, available only for a successful read.
    #[must_use]
    pub fn package(&self) -> Option<&EncodedEncryptedFilePackageV1> {
        if let Some(Value::Read(value)) = &self.0 {
            Some(value)
        } else {
            None
        }
    }
    /// Transfers the read result to its caller, who then owns copy lifetime.
    /// # Errors
    /// Refuses a result belonging to another operation without revealing it.
    pub fn into_package(mut self) -> IoResult<EncodedEncryptedFilePackageV1> {
        if !matches!(self.0, Some(Value::Read(_))) {
            return Err(FilePackageIoError::Unavailable);
        }
        match self.0.take() {
            Some(Value::Read(value)) => Ok(value),
            _ => unreachable!(),
        }
    }
    /// Successful syscall observation, not certified crash durability.
    #[must_use]
    pub fn publication(&self) -> Option<FilePackagePublicationV1> {
        if let Some(Value::Published(value)) = self.0 {
            Some(value)
        } else {
            None
        }
    }
    /// Exact-byte reconciliation observation, not attribution or retry authority.
    #[must_use]
    pub fn reconciliation(&self) -> Option<FilePackageReconciliationV1> {
        if let Some(Value::Reconciled(value)) = self.0 {
            Some(value)
        } else {
            None
        }
    }
    /// Local inspection receipt only; never log/discover its basename.
    #[must_use]
    pub fn quarantine(&self) -> Option<&FilePackageQuarantineV1> {
        if let Some(Value::Quarantined(value)) = &self.0 {
            Some(value)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Starting,
    Ready,
    Stopping,
    Drained,
}

/// Observations of owned file-work tasks, never reusable pool-thread termination.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FilePackageIoCleanupStateV1 {
    /// The owner is opening its directory or available for bounded work.
    Running,
    /// Revoked; a started syscall/job may still be running. Never retry blindly.
    CleanupPending,
    /// Every started job was joined and the owner's directory handle was dropped.
    /// Does not establish rollback, power-loss durability or OS-thread exit.
    OperationsDrained,
    /// The async cleanup owner disappeared without recording a drain.
    /// An already-started blocking task may still run and change files.
    OwnerLost,
}
/// Independent bounded observer; retain and drive its LocalSet/runtime after cancellation.
#[derive(Clone)]
pub struct FilePackageIoCleanupV1 {
    state: watch::Receiver<State>,
}
impl Debug for FilePackageIoCleanupV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("FilePackageIoCleanupV1([redacted])")
    }
}
impl FilePackageIoCleanupV1 {
    /// Channel loss is not proof that outstanding file work stopped.
    #[must_use]
    pub fn state(&self) -> FilePackageIoCleanupStateV1 {
        let value = self.state.borrow();
        match *value {
            State::Drained => FilePackageIoCleanupStateV1::OperationsDrained,
            _ if self.state.has_changed().is_err() => FilePackageIoCleanupStateV1::OwnerLost,
            State::Stopping => FilePackageIoCleanupStateV1::CleanupPending,
            _ => FilePackageIoCleanupStateV1::Running,
        }
    }
    /// Observation timeout/drop does not cancel work or manufacture completion.
    /// # Errors
    /// Rejects zero or greater-than-60-second observation budgets.
    pub async fn wait(&mut self, budget: Duration) -> IoResult<FilePackageIoCleanupStateV1> {
        if budget.is_zero() || budget > Duration::from_secs(60) {
            return Err(FilePackageIoError::InvalidLimits);
        }
        let _ = tokio::time::timeout(budget, async {
            while !matches!(
                self.state(),
                FilePackageIoCleanupStateV1::OperationsDrained
                    | FilePackageIoCleanupStateV1::OwnerLost
            ) {
                if self.state.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
        Ok(self.state())
    }
}

struct Call {
    request: QueuedFileIoRequest,
    reply: oneshot::Sender<IoResult<FilePackageIoOutcomeV1>>,
}

/// Keyless fixed file operations with at most one queued request and one blocking
/// task per owner. No arbitrary callbacks or native repository/key are accepted.
///
/// A separately retained local task owns each blocking `JoinHandle` until completion.
/// Drop/cancellation poisons this handle but cannot abort an in-flight syscall.
/// Keep the `LocalSet`/runtime alive and driven; destroying it yields `OwnerLost`,
/// not cleanup. A stuck filesystem can keep `CleanupPending` indefinitely, and
/// normal Tokio runtime destruction may wait for blocking work. This is bounded
/// admission/response suppression, not hard process containment or bounded shutdown.
pub struct ManagedFilePackageIoV1 {
    calls: mpsc::Sender<Call>,
    stop: watch::Sender<bool>,
    state: watch::Receiver<State>,
    started: bool,
    terminal: bool,
}
impl Debug for ManagedFilePackageIoV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManagedFilePackageIoV1([redacted])")
    }
}
impl Drop for ManagedFilePackageIoV1 {
    fn drop(&mut self) {
        self.abort();
    }
}
impl ManagedFilePackageIoV1 {
    /// Selects one bounded absolute private-directory path with no ambient cwd use.
    /// Opening and fixed file operations run on the blocking pool. Descriptor
    /// destruction may occur on the async owner; close latency is not bounded.
    /// Requires a Tokio runtime with a blocking pool and a driven `LocalSet`.
    /// # Errors
    /// Refuses invalid path syntax/bounds before copying or scheduling it.
    pub fn spawn_in(local: &LocalSet, path: &Path) -> IoResult<(Self, FilePackageIoCleanupV1)> {
        Self::spawn_with_hooks(local, path, Hooks::default())
    }
    fn spawn_with_hooks(
        local: &LocalSet,
        path: &Path,
        hooks: Hooks,
    ) -> IoResult<(Self, FilePackageIoCleanupV1)> {
        selected_path(path)?;
        let (calls, receive) = mpsc::channel(1);
        let (stop, stopped) = watch::channel(false);
        let (publish, state) = watch::channel(State::Starting);
        drop(local.spawn_local(run(path.to_owned(), receive, stopped, publish, hooks)));
        Ok((
            Self {
                calls,
                stop,
                state: state.clone(),
                started: false,
                terminal: false,
            },
            FilePackageIoCleanupV1 { state },
        ))
    }
    /// Waits for one-time directory readiness. No custody or message authority.
    /// # Errors
    /// Refuses repeated/revoked/failed/lost readiness without replacing the owner.
    pub async fn start(&mut self) -> IoResult<()> {
        if self.started || self.is_terminal() {
            self.abort();
            return Err(FilePackageIoError::Unavailable);
        }
        let mut lease = Lease {
            owner: self,
            completed: false,
        };
        loop {
            let state = *lease.owner.state.borrow_and_update();
            if state == State::Ready && !lease.owner.is_terminal() {
                lease.owner.started = true;
                lease.completed = true;
                return Ok(());
            }
            if state != State::Starting {
                return Err(FilePackageIoError::Unavailable);
            }
            lease
                .owner
                .state
                .changed()
                .await
                .map_err(|_| FilePackageIoError::Unavailable)?;
        }
    }
    /// Signals terminal cancellation. Does not interrupt, roll back or delete files.
    pub fn abort(&mut self) {
        self.terminal = true;
        self.stop.send_replace(true);
    }
    /// Terminal authority observation, never completed file work.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.terminal
            || *self.stop.borrow()
            || self.state.has_changed().is_err()
            || matches!(*self.state.borrow(), State::Stopping | State::Drained)
    }
    /// Runs one bounded fixed operation. Copies are owned and cleared on Drop.
    /// Caller-owned copies and on-disk bytes remain the caller's responsibility.
    /// # Errors
    /// Refuses prestart/revoked/busy/lost work and filesystem failures. Once
    /// queued, lost observation of a non-read reports `PublicationUncertain`.
    /// Dropping this future can still leave staged/final/quarantined bytes.
    pub async fn execute(
        &mut self,
        request: &FilePackageIoRequestV1<'_>,
    ) -> IoResult<FilePackageIoOutcomeV1> {
        self.execute_owned(QueuedFileIoRequest::copy_request(request))
            .await
    }
    pub(in crate::integration_evidence) async fn execute_owned(
        &mut self,
        request: QueuedFileIoRequest,
    ) -> IoResult<FilePackageIoOutcomeV1> {
        if !self.started || self.is_terminal() {
            self.abort();
            return Err(FilePackageIoError::Unavailable);
        }
        let uncertain = request.uncertain();
        let (send, receive) = oneshot::channel();
        let mut lease = Lease {
            owner: self,
            completed: false,
        };
        lease
            .owner
            .calls
            .try_send(Call {
                request,
                reply: send,
            })
            .map_err(|_| FilePackageIoError::Unavailable)?;
        let result = receive.await.map_err(|_| uncertain)?;
        let state = *lease.owner.state.borrow();
        if *lease.owner.stop.borrow()
            || (lease.owner.state.has_changed().is_err() && state != State::Drained)
            || (result.is_ok() && state != State::Ready)
        {
            return Err(uncertain);
        }
        lease.completed = true;
        if result.is_err() {
            lease.owner.abort();
        }
        result
    }
}
struct Lease<'a> {
    owner: &'a mut ManagedFilePackageIoV1,
    completed: bool,
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.owner.abort();
        }
    }
}

#[derive(Clone, Default)]
struct Hooks {
    #[cfg(test)]
    callback: Option<Arc<dyn Fn(WorkPoint) + Send + Sync>>,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::integration_evidence) enum WorkPoint {
    BeforeOpen,
    AfterOpen,
    BeforeCall,
    AfterCall,
}
impl Hooks {
    fn hit(&self, point: WorkPoint) {
        #[cfg(test)]
        if let Some(callback) = &self.callback {
            callback(point);
        }
        #[cfg(not(test))]
        let _ = (self, point);
    }
}

// Native test-binary-only rendezvous, not a feature/runtime callback or custody
// permit. One bounded gate proves a real blocking closure reached this point.
#[cfg(all(test, feature = "native-linux-supervised-carrier-evidence"))]
pub(in crate::integration_evidence) fn paused_fixture_in(
    local: &LocalSet,
    path: &Path,
    selected: WorkPoint,
    reached: oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) -> IoResult<(ManagedFilePackageIoV1, FilePackageIoCleanupV1)> {
    paused_fixture_bounded(
        local,
        path,
        selected,
        reached,
        release,
        Duration::from_secs(15),
    )
}

/// Separate fixed native-test rendezvous for the unchanged 30-second deadline.
/// It holds the actual completed blocking call, not simulated Tokio time or a
/// native-crypto pause. No runtime/feature caller can select a timeout or hook.
#[cfg(all(test, feature = "native-linux-supervised-carrier-evidence"))]
pub(in crate::integration_evidence) fn deadline_fixture_in(
    local: &LocalSet,
    path: &Path,
    reached: oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
) -> IoResult<(ManagedFilePackageIoV1, FilePackageIoCleanupV1)> {
    paused_fixture_bounded(
        local,
        path,
        WorkPoint::AfterCall,
        reached,
        release,
        Duration::from_secs(45),
    )
}

#[cfg(all(test, feature = "native-linux-supervised-carrier-evidence"))]
fn paused_fixture_bounded(
    local: &LocalSet,
    path: &Path,
    selected: WorkPoint,
    reached: oneshot::Sender<()>,
    release: std::sync::mpsc::Receiver<()>,
    limit: Duration,
) -> IoResult<(ManagedFilePackageIoV1, FilePackageIoCleanupV1)> {
    let gate = std::sync::Mutex::new(Some((reached, release)));
    ManagedFilePackageIoV1::spawn_with_hooks(
        local,
        path,
        Hooks {
            callback: Some(Arc::new(move |point| {
                if point == selected
                    && let Some((reached, release)) = gate.lock().unwrap().take()
                {
                    let _ = reached.send(());
                    release
                        .recv_timeout(limit)
                        .expect("fixed file-work gate was not released");
                }
            })),
        },
    )
}

async fn joined<T>(
    mut job: JoinHandle<T>,
    stop: &mut watch::Receiver<bool>,
    publish: &watch::Sender<State>,
) -> Option<Result<T, tokio::task::JoinError>> {
    if *stop.borrow() || stop.has_changed().is_err() {
        publish.send_replace(State::Stopping);
        drop(job.await);
        return None;
    }
    tokio::select! {
        biased;
        _ = stop.changed() => {
            publish.send_replace(State::Stopping);
            // Never abort/drop this handle in response to requester cancellation.
            // Waiting yields the async scheduler while the blocking job finishes.
            drop(job.await);
            None
        }
        value = &mut job => Some(value),
    }
}

async fn run(
    path: PathBuf,
    mut calls: mpsc::Receiver<Call>,
    mut stop: watch::Receiver<bool>,
    publish: watch::Sender<State>,
    hooks: Hooks,
) {
    if *stop.borrow() || stop.has_changed().is_err() {
        publish.send_replace(State::Drained);
        return;
    }
    let open_hooks = hooks.clone();
    let open = tokio::task::spawn_blocking(move || {
        open_hooks.hit(WorkPoint::BeforeOpen);
        let result = LinuxFilePackageDirectoryV1::open(&path);
        open_hooks.hit(WorkPoint::AfterOpen);
        result
    });
    let Some(Ok(Ok(directory))) = joined(open, &mut stop, &publish).await else {
        publish.send_replace(State::Drained);
        return;
    };
    let directory = Arc::new(directory);
    publish.send_replace(State::Ready);
    loop {
        if *stop.borrow() || stop.has_changed().is_err() {
            break;
        }
        let call = tokio::select! {
            biased;
            _ = stop.changed() => break,
            call = calls.recv() => { let Some(call) = call else { break; }; call }
        };
        if call.reply.is_closed() {
            break;
        }
        let uncertain = call.request.uncertain();
        let working = Arc::clone(&directory);
        let work_hooks = hooks.clone();
        let work = tokio::task::spawn_blocking(move || {
            work_hooks.hit(WorkPoint::BeforeCall);
            let result = call.request.run(&working);
            work_hooks.hit(WorkPoint::AfterCall);
            result
        });
        let Some(result) = joined(work, &mut stop, &publish).await else {
            break;
        };
        let result = result.unwrap_or(Err(uncertain));
        if *stop.borrow() || call.reply.is_closed() || stop.has_changed().is_err() {
            break;
        }
        let failed = result.is_err();
        if call.reply.send(result).is_err() || failed {
            break;
        }
    }
    publish.send_replace(State::Stopping);
    drop(calls);
    drop(directory);
    publish.send_replace(State::Drained);
}

#[cfg(test)]
#[path = "file_io_linux_async_tests.rs"]
mod tests;
