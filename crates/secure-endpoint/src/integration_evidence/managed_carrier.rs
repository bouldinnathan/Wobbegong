//! Separate process-cleanup ownership; no native custody or journal capability.

use super::{SupervisedCarrierProxyV1, TrustedCarrierCallV1, TrustedCarrierProxyV1};
use std::fmt::{Debug, Formatter};
use std::future::Future;
use std::time::Duration;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::LocalSet;
use wobbegong_carrier_api::{
    CancelOutcome, CarrierReceipt, DurableOperationId, Reconciliation, SealedSubmission,
};
use wobbegong_carrier_host::{
    WorkerDeadlinesV1, WorkerRuntimeV1, WorkerStopObservationV1, WorkerSupervisorError,
};

#[derive(Clone, Copy, Eq, PartialEq)]
enum State {
    Starting,
    Ready,
    Stopping,
    Reaped,
}

/// Content-free observations, never descendant quiescence or journal authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ManagedCarrierCleanupStateV1 {
    /// The cleanup task still owns an active/starting worker.
    Running,
    /// Termination/reaping is still being observed; no replacement permit.
    CleanupPending,
    /// The task explicitly observed and reaped its direct child only.
    DirectChildReaped,
    /// The task vanished without a recorded reap, including `LocalSet` destruction.
    OwnerLost,
}

/// A bounded status observer that can outlive the request/controller handle.
/// Keep driving the same `LocalSet` and runtime until cleanup is observed.
/// Cloning/dropping observers never stops the task or authorizes another call.
#[derive(Clone)]
pub struct ManagedCarrierCleanupV1 {
    state: watch::Receiver<State>,
}

impl Debug for ManagedCarrierCleanupV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManagedCarrierCleanupV1([REDACTED])")
    }
}
impl ManagedCarrierCleanupV1 {
    /// Returns the latest bounded observation; channel closure is not a reap.
    #[must_use]
    pub fn state(&self) -> ManagedCarrierCleanupStateV1 {
        // Keep this synchronous read guard through the closure check: otherwise
        // another thread could publish Reaped and close between the two reads.
        let state = self.state.borrow();
        match *state {
            State::Reaped => ManagedCarrierCleanupStateV1::DirectChildReaped,
            _ if self.state.has_changed().is_err() => ManagedCarrierCleanupStateV1::OwnerLost,
            State::Starting | State::Ready => ManagedCarrierCleanupStateV1::Running,
            State::Stopping => ManagedCarrierCleanupStateV1::CleanupPending,
        }
    }

    /// Waits up to the supplied observation budget, without cancelling cleanup.
    /// A timeout returns the latest status; it does not imply a stopped worker.
    /// Dropping this future leaves the separate cleanup owner untouched.
    /// # Errors
    /// Budgets must be nonzero and no greater than 60 seconds.
    pub async fn wait(
        &mut self,
        budget: Duration,
    ) -> Result<ManagedCarrierCleanupStateV1, WorkerSupervisorError> {
        if budget.is_zero() || budget > Duration::from_secs(60) {
            return Err(WorkerSupervisorError);
        }
        let _ = tokio::time::timeout(budget, async {
            loop {
                if matches!(
                    self.state(),
                    ManagedCarrierCleanupStateV1::DirectChildReaped
                        | ManagedCarrierCleanupStateV1::OwnerLost
                ) {
                    break;
                }
                if self.state.changed().await.is_err() {
                    break;
                }
            }
        })
        .await;
        Ok(self.state())
    }
}

enum Operation {
    Submit(SealedSubmission, u64),
    Cancel(DurableOperationId),
    Reconcile(DurableOperationId, u64),
    FileExport(SealedSubmission, u64),
    FileImport(SealedSubmission, u64),
    Close,
}
enum Reply {
    Submitted(TrustedCarrierCallV1<CarrierReceipt>),
    Cancelled(TrustedCarrierCallV1<CancelOutcome>),
    Reconciled(TrustedCarrierCallV1<Reconciliation>),
    FileExported(TrustedCarrierCallV1<()>),
    FileImported(TrustedCarrierCallV1<()>),
    Closed(Result<(), WorkerSupervisorError>),
}
impl Reply {
    fn terminal(&self) -> bool {
        matches!(
            self,
            Self::Submitted(TrustedCarrierCallV1::Unresolved)
                | Self::Cancelled(TrustedCarrierCallV1::Unresolved)
                | Self::Reconciled(TrustedCarrierCallV1::Unresolved)
                | Self::FileExported(TrustedCarrierCallV1::Unresolved)
                | Self::FileImported(TrustedCarrierCallV1::Unresolved)
                | Self::Closed(_)
        )
    }
}
struct Call {
    operation: Operation,
    reply: oneshot::Sender<Reply>,
}

/// Private testable ownership mechanism. Only the admitted fixed worker is
/// constructible through the public API; tests cannot supply runtime permits.
trait ManagedWorker {
    fn start(&mut self) -> impl Future<Output = Result<(), WorkerSupervisorError>>;
    fn call(&mut self, operation: Operation) -> impl Future<Output = Reply>;
    fn shutdown(&mut self) -> impl Future<Output = WorkerStopObservationV1>;
    fn is_terminal(&self) -> bool;
}
impl ManagedWorker for SupervisedCarrierProxyV1 {
    async fn start(&mut self) -> Result<(), WorkerSupervisorError> {
        self.start().await
    }
    async fn call(&mut self, operation: Operation) -> Reply {
        match operation {
            Operation::Submit(value, now) => Reply::Submitted(self.submit(&value, now).await),
            Operation::Cancel(value) => Reply::Cancelled(self.cancel(value).await),
            Operation::Reconcile(value, now) => Reply::Reconciled(self.reconcile(value, now).await),
            Operation::FileExport(value, now) => {
                Reply::FileExported(self.export_file_exact_v1(&value, now).await)
            }
            Operation::FileImport(value, now) => {
                Reply::FileImported(self.import_file_exact_v1(&value, now).await)
            }
            Operation::Close => Reply::Closed(self.close().await),
        }
    }
    async fn shutdown(&mut self) -> WorkerStopObservationV1 {
        self.shutdown().await
    }
    fn is_terminal(&self) -> bool {
        self.is_terminal()
    }
}

/// Bounded core-side proxy whose process owner outlives dropped caller futures.
///
/// The worker lives in a separately retained local task with no public abort
/// handle. Dropping this handle or a polled call signals terminal cancellation;
/// that task retains and observes cleanup even if all observers are dropped.
/// At most one request is queued, and `&mut self` prevents overlapping calls.
/// No endpoint key, source text, repository or journal is accepted here.
///
/// Continued ownership requires the caller to keep the `LocalSet` and runtime
/// alive and driven. `LocalSet` destruction cancels cleanup, giving `OwnerLost`,
/// not a reap. Loss of polling/runtime progress alone can leave a last running
/// or pending status; the observer is not a runtime-liveness detector.
/// Neither a successful close nor observed direct-child exit proves
/// arbitrary descendants quiescent or authorizes abandoned-claim recovery.
pub struct ManagedCarrierProxyV1 {
    calls: mpsc::Sender<Call>,
    stop: watch::Sender<bool>,
    state: watch::Receiver<State>,
    started: bool,
    terminal: bool,
    #[cfg(all(test, feature = "native-linux-supervised-carrier-test-fixture"))]
    startup_waiting: Option<oneshot::Sender<()>>,
}
impl Debug for ManagedCarrierProxyV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("ManagedCarrierProxyV1([REDACTED])")
    }
}
impl Drop for ManagedCarrierProxyV1 {
    fn drop(&mut self) {
        self.abort();
    }
}

impl ManagedCarrierProxyV1 {
    /// Creates one independently admitted worker and its retained local task.
    /// Artifact staging/authorization must already be complete. Requires a Tokio
    /// I/O/time driver, continued `LocalSet` polling and exclusive child reaping.
    /// Keep the returned observer outside lifecycle requests/controller ownership.
    /// # Errors
    /// Entropy, descriptors or process creation refuse before a handle is returned.
    pub fn spawn_in(
        local: &LocalSet,
        runtime: WorkerRuntimeV1,
        deadlines: WorkerDeadlinesV1,
    ) -> Result<(Self, ManagedCarrierCleanupV1), WorkerSupervisorError> {
        let worker = SupervisedCarrierProxyV1::spawn(runtime, deadlines)?;
        Ok(Self::spawn_worker_in(local, worker))
    }

    fn spawn_worker_in(
        local: &LocalSet,
        worker: impl ManagedWorker + 'static,
    ) -> (Self, ManagedCarrierCleanupV1) {
        let (calls, receive) = mpsc::channel(1);
        let (stop, stopped) = watch::channel(false);
        let (publish, state) = watch::channel(State::Starting);
        // Dropping a JoinHandle detaches, not cancels. LocalSet retains the owned
        // worker future; no lifecycle task gets an abort handle to its cleanup.
        drop(local.spawn_local(run(worker, receive, stopped, publish)));
        let observer = ManagedCarrierCleanupV1 {
            state: state.clone(),
        };
        (
            Self {
                calls,
                stop,
                state,
                started: false,
                terminal: false,
                #[cfg(all(test, feature = "native-linux-supervised-carrier-test-fixture"))]
                startup_waiting: None,
            },
            observer,
        )
    }

    /// Waits for authenticated readiness. Cancellation/drop poisons this handle
    /// but leaves cleanup owned by the separate local task.
    /// # Errors
    /// Duplicate, lost, failed or revoked startup refuses terminally.
    pub async fn start(&mut self) -> Result<(), WorkerSupervisorError> {
        if self.started || self.is_terminal() {
            self.abort();
            return Err(WorkerSupervisorError);
        }
        let mut lease = Lease::new(self);
        loop {
            let state = *lease.owner.state.borrow_and_update();
            match state {
                State::Ready
                    if !*lease.owner.stop.borrow() && lease.owner.state.has_changed().is_ok() =>
                {
                    lease.owner.started = true;
                    lease.completed = true;
                    return Ok(());
                }
                State::Starting => {
                    // Test-only observation, never a pause or readiness permit.
                    // For native attachment this is after its first Manifest.
                    #[cfg(all(test, feature = "native-linux-supervised-carrier-test-fixture"))]
                    if let Some(waiting) = lease.owner.startup_waiting.take() {
                        let _ = waiting.send(());
                    }
                }
                _ => return Err(WorkerSupervisorError),
            }
            lease
                .owner
                .state
                .changed()
                .await
                .map_err(|_| WorkerSupervisorError)?;
        }
    }

    /// Requests terminal cleanup, never semantic carrier cancellation.
    pub fn abort(&mut self) {
        self.terminal = true;
        self.stop.send_replace(true);
    }

    /// Terminal/revoked/lost channel observation, never process quiescence.
    #[must_use]
    pub fn is_terminal(&self) -> bool {
        self.terminal
            || *self.stop.borrow()
            || self.state.has_changed().is_err()
            || matches!(*self.state.borrow(), State::Stopping | State::Reaped)
    }

    /// Closes the fixed worker adapter; cleanup remains separately observable.
    /// # Errors
    /// Lost/revoked/unresolved completion refuses without a journal permit.
    pub async fn close(&mut self) -> Result<(), WorkerSupervisorError> {
        if let Some(Reply::Closed(result)) = self.call(Operation::Close).await {
            result
        } else {
            self.abort();
            Err(WorkerSupervisorError)
        }
    }

    pub(super) async fn export_file_exact_v1(
        &mut self,
        expected: &SealedSubmission,
        now_ms: u64,
    ) -> TrustedCarrierCallV1<()> {
        if let Some(Reply::FileExported(result)) = self
            .call(Operation::FileExport(expected.clone(), now_ms))
            .await
        {
            result
        } else {
            self.abort();
            TrustedCarrierCallV1::Unresolved
        }
    }

    pub(super) async fn import_file_exact_v1(
        &mut self,
        expected: &SealedSubmission,
        now_ms: u64,
    ) -> TrustedCarrierCallV1<()> {
        if let Some(Reply::FileImported(result)) = self
            .call(Operation::FileImport(expected.clone(), now_ms))
            .await
        {
            result
        } else {
            self.abort();
            TrustedCarrierCallV1::Unresolved
        }
    }

    async fn call(&mut self, operation: Operation) -> Option<Reply> {
        if !self.started || self.is_terminal() {
            self.abort();
            return None;
        }
        let mut lease = Lease::new(self);
        let (reply, receive) = oneshot::channel();
        lease.owner.calls.try_send(Call { operation, reply }).ok()?;
        let response = receive.await.ok()?;
        if *lease.owner.stop.borrow() {
            return None;
        }
        lease.completed = true;
        Some(response)
    }
}

struct Lease<'a> {
    owner: &'a mut ManagedCarrierProxyV1,
    completed: bool,
}
impl<'a> Lease<'a> {
    fn new(owner: &'a mut ManagedCarrierProxyV1) -> Self {
        Self {
            owner,
            completed: false,
        }
    }
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        if !self.completed {
            self.owner.abort();
        }
    }
}

impl TrustedCarrierProxyV1 for ManagedCarrierProxyV1 {
    async fn submit(
        &mut self,
        submission: &SealedSubmission,
        now_ms: u64,
    ) -> TrustedCarrierCallV1<CarrierReceipt> {
        if let Some(Reply::Submitted(value)) = self
            .call(Operation::Submit(submission.clone(), now_ms))
            .await
        {
            value
        } else {
            self.abort();
            TrustedCarrierCallV1::Unresolved
        }
    }
    async fn cancel(
        &mut self,
        operation: DurableOperationId,
    ) -> TrustedCarrierCallV1<CancelOutcome> {
        if let Some(Reply::Cancelled(value)) = self.call(Operation::Cancel(operation)).await {
            value
        } else {
            self.abort();
            TrustedCarrierCallV1::Unresolved
        }
    }
    async fn reconcile(
        &mut self,
        operation: DurableOperationId,
        now_ms: u64,
    ) -> TrustedCarrierCallV1<Reconciliation> {
        if let Some(Reply::Reconciled(value)) =
            self.call(Operation::Reconcile(operation, now_ms)).await
        {
            value
        } else {
            self.abort();
            TrustedCarrierCallV1::Unresolved
        }
    }
}

async fn revoked(stop: &mut watch::Receiver<bool>) {
    loop {
        let requested = *stop.borrow_and_update();
        if requested || stop.changed().await.is_err() {
            return;
        }
    }
}

async fn run(
    mut worker: impl ManagedWorker,
    mut calls: mpsc::Receiver<Call>,
    mut stop: watch::Receiver<bool>,
    state: watch::Sender<State>,
) {
    let started = tokio::select! {
        biased;
        () = revoked(&mut stop) => false,
        result = worker.start() => result.is_ok(),
    };
    if started && !*stop.borrow() && stop.has_changed().is_ok() {
        state.send_replace(State::Ready);
        exchange(&mut worker, &mut calls, &mut stop, &state).await;
    }
    calls.close();
    // Drop any queued sealed requests/response senders before cleanup waits.
    while calls.try_recv().is_ok() {}
    state.send_replace(State::Stopping);
    loop {
        if worker.shutdown().await == WorkerStopObservationV1::DirectChildReaped {
            state.send_replace(State::Reaped);
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

async fn exchange(
    worker: &mut impl ManagedWorker,
    calls: &mut mpsc::Receiver<Call>,
    stop: &mut watch::Receiver<bool>,
    state: &watch::Sender<State>,
) {
    loop {
        let next =
            tokio::select! { biased; () = revoked(stop) => None, value = calls.recv() => value };
        let Some(mut call) = next else {
            return;
        };
        if call.reply.is_closed() {
            return;
        }
        let response = tokio::select! {
            biased;
            () = revoked(stop) => None,
            () = call.reply.closed() => None,
            value = worker.call(call.operation) => Some(value),
        };
        let Some(response) = response else {
            return;
        };
        if *stop.borrow() || stop.has_changed().is_err() || call.reply.is_closed() {
            return;
        }
        let terminal = response.terminal() || worker.is_terminal();
        if terminal {
            state.send_replace(State::Stopping);
        }
        if call.reply.send(response).is_err() || terminal {
            return;
        }
    }
}

#[cfg(test)]
pub(super) fn lifecycle_fixture_in(
    local: &LocalSet,
    pending_start: bool,
) -> (
    ManagedCarrierProxyV1,
    ManagedCarrierCleanupV1,
    std::rc::Rc<std::cell::Cell<bool>>,
) {
    tests::fixture_in(local, pending_start)
}

#[cfg(test)]
#[path = "managed_carrier_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "managed_file_export_tests.rs"]
mod file_export_tests;

#[cfg(test)]
#[path = "managed_file_import_tests.rs"]
mod file_import_tests;

#[cfg(all(test, feature = "native-linux-supervised-carrier-test-fixture"))]
#[path = "managed_carrier_pending_tests.rs"]
pub(super) mod pending_tests;

#[cfg(all(test, feature = "native-linux-supervised-carrier-test-fixture"))]
#[path = "managed_carrier_readiness_tests.rs"]
pub(super) mod readiness_tests;
