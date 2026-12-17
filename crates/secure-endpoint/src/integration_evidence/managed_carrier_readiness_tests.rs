//! Test-only rendezvous for native custody replacement during real startup.
//! No extra descriptor, key, path or control frame enters the worker.

use super::*;
use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

async fn hold_readiness(
    work: impl Future<Output = Result<(), WorkerSupervisorError>>,
    waiting: impl Fn() -> bool,
    reached: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
) -> Result<(), WorkerSupervisorError> {
    let mut work = pin!(work);
    let result = poll_fn(|context| match work.as_mut().poll(context) {
        Poll::Ready(value) => Poll::Ready(Poll::Ready(value)),
        Poll::Pending if waiting() => Poll::Ready(Poll::Pending),
        Poll::Pending => Poll::Pending,
    })
    .await;
    if let Poll::Ready(value) = result {
        return value; // No manufactured Pending observation on immediate completion.
    }
    let _ = reached.send(());
    // Losing the release handle refuses, never silently resumes startup. Retain
    // the exact polled future so Drop still runs its real supervisor lease.
    release.await.map_err(|_| WorkerSupervisorError)?;
    work.await
}

struct StartupGate {
    reached: oneshot::Sender<()>,
    release: oneshot::Receiver<()>,
    authenticated: oneshot::Sender<bool>,
}

struct ReadinessWorker {
    worker: SupervisedCarrierProxyV1,
    gate: Option<StartupGate>,
}

impl ManagedWorker for ReadinessWorker {
    async fn start(&mut self) -> Result<(), WorkerSupervisorError> {
        let gate = self.gate.take().ok_or(WorkerSupervisorError)?;
        let observation = self.worker.test_ready_wait_observer();
        let result = hold_readiness(
            self.worker.start(),
            || observation.is_waiting(),
            gate.reached,
            gate.release,
        )
        .await;
        let _ = gate.authenticated.send(result.is_ok());
        result
    }

    async fn call(&mut self, operation: Operation) -> Reply {
        ManagedWorker::call(&mut self.worker, operation).await
    }

    async fn shutdown(&mut self) -> WorkerStopObservationV1 {
        self.worker.shutdown().await
    }

    fn is_terminal(&self) -> bool {
        self.worker.is_terminal()
    }
}

pub(crate) struct Controls {
    /// The real supervisor is awaiting the authenticated startup frame.
    pub(crate) pending: oneshot::Receiver<()>,
    /// The native attachment is awaiting readiness, after its first Manifest.
    pub(crate) attached: oneshot::Receiver<()>,
    /// Continue the same startup future; no fake successful result can be supplied.
    pub(crate) release: oneshot::Sender<()>,
    /// Actual startup result, independent of subsequent native custody refusal.
    pub(crate) authenticated: oneshot::Receiver<bool>,
}

pub(crate) fn spawn_in(
    local: &LocalSet,
    runtime: WorkerRuntimeV1,
    deadlines: WorkerDeadlinesV1,
) -> Result<(ManagedCarrierProxyV1, ManagedCarrierCleanupV1, Controls), WorkerSupervisorError> {
    let worker = SupervisedCarrierProxyV1::spawn(runtime, deadlines)?;
    let (reached, pending) = oneshot::channel();
    let (resumed, release) = oneshot::channel();
    let (authenticated, observed) = oneshot::channel();
    let (waiting, attached) = oneshot::channel();
    let (mut proxy, cleanup) = ManagedCarrierProxyV1::spawn_worker_in(
        local,
        ReadinessWorker {
            worker,
            gate: Some(StartupGate {
                reached,
                release,
                authenticated,
            }),
        },
    );
    proxy.startup_waiting = Some(waiting);
    Ok((
        proxy,
        cleanup,
        Controls {
            pending,
            attached,
            release: resumed,
            authenticated: observed,
        },
    ))
}

#[path = "managed_carrier_readiness_unit_tests.rs"]
mod tests;
