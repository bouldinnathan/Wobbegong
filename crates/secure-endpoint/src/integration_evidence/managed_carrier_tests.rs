use super::*;
use std::cell::Cell;
use std::rc::Rc;
use tokio::sync::Notify;

#[derive(Clone)]
struct FakeControl {
    start: Rc<Notify>,
    call: Rc<Notify>,
    released: Rc<Cell<bool>>,
    calls: Rc<Cell<usize>>,
    shutdowns: Rc<Cell<usize>>,
}

struct FakeWorker {
    control: FakeControl,
    wait_for_start: bool,
    wait_for_call: bool,
    terminal: bool,
}

impl FakeWorker {
    fn new(wait_for_start: bool, wait_for_call: bool) -> (Self, FakeControl) {
        let control = FakeControl {
            start: Rc::new(Notify::new()),
            call: Rc::new(Notify::new()),
            released: Rc::new(Cell::new(false)),
            calls: Rc::new(Cell::new(0)),
            shutdowns: Rc::new(Cell::new(0)),
        };
        (
            Self {
                control: control.clone(),
                wait_for_start,
                wait_for_call,
                terminal: false,
            },
            control,
        )
    }
}

pub(super) fn fixture_in(
    local: &LocalSet,
    pending_start: bool,
) -> (
    ManagedCarrierProxyV1,
    ManagedCarrierCleanupV1,
    Rc<Cell<bool>>,
) {
    let (worker, control) = FakeWorker::new(pending_start, false);
    let (proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(local, worker);
    (proxy, observer, control.released)
}

impl ManagedWorker for FakeWorker {
    async fn start(&mut self) -> Result<(), WorkerSupervisorError> {
        if self.wait_for_start {
            self.control.start.notified().await;
        }
        Ok(())
    }

    async fn call(&mut self, operation: Operation) -> Reply {
        self.control.calls.set(self.control.calls.get() + 1);
        if self.wait_for_call {
            self.control.call.notified().await;
        }
        match operation {
            Operation::Cancel(_) => Reply::Cancelled(TrustedCarrierCallV1::Completed(Ok(
                wobbegong_carrier_api::CancelOutcome::Cancelled,
            ))),
            Operation::Close => Reply::Closed(Ok(())),
            Operation::Submit(_, _) => Reply::Submitted(TrustedCarrierCallV1::Unresolved),
            Operation::Reconcile(_, _) => Reply::Reconciled(TrustedCarrierCallV1::Unresolved),
            Operation::FileExport(_, _) => Reply::FileExported(TrustedCarrierCallV1::Unresolved),
            Operation::FileImport(_, _) => Reply::FileImported(TrustedCarrierCallV1::Unresolved),
        }
    }

    fn shutdown(&mut self) -> impl Future<Output = WorkerStopObservationV1> {
        self.control.shutdowns.set(self.control.shutdowns.get() + 1);
        std::future::ready(if self.control.released.get() {
            self.terminal = true;
            WorkerStopObservationV1::DirectChildReaped
        } else {
            WorkerStopObservationV1::CleanupPending
        })
    }

    fn is_terminal(&self) -> bool {
        self.terminal
    }
}

fn operation() -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([0x42; 32]).expect("fixture operation")
}

async fn release_and_reap(mut observer: ManagedCarrierCleanupV1, control: &FakeControl) {
    assert_eq!(
        observer.state(),
        ManagedCarrierCleanupStateV1::CleanupPending
    );
    control.released.set(true);
    assert_eq!(
        observer.wait(Duration::from_secs(1)).await.unwrap(),
        ManagedCarrierCleanupStateV1::DirectChildReaped
    );
    assert!(control.shutdowns.get() >= 2);
}

async fn wait_for_shutdowns(control: &FakeControl, count: usize) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while control.shutdowns.get() < count {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await
    .expect("bounded fake cleanup observation");
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}

#[test]
fn dropped_start_keeps_cleanup_owner_until_reaped() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(true, false);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        assert!(
            tokio::time::timeout(Duration::from_millis(5), proxy.start())
                .await
                .is_err()
        );
        drop(proxy);
        tokio::task::yield_now().await;
        release_and_reap(observer, &control).await;
    });
}

#[test]
fn aborted_request_poison_keeps_worker_owned() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(false, true);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        let task = tokio::task::spawn_local(async move {
            let _ = TrustedCarrierProxyV1::cancel(&mut proxy, operation()).await;
            proxy
        });
        tokio::time::timeout(Duration::from_secs(1), async {
            while control.calls.get() == 0 {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("bounded fake call entry");
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        tokio::task::yield_now().await;
        release_and_reap(observer, &control).await;
    });
}

#[test]
fn dropped_call_future_poisoned_retained_proxy_and_refuses_again() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(false, true);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        assert!(
            tokio::time::timeout(
                Duration::from_millis(5),
                TrustedCarrierProxyV1::cancel(&mut proxy, operation()),
            )
            .await
            .is_err()
        );
        assert!(proxy.is_terminal());
        assert!(matches!(
            TrustedCarrierProxyV1::cancel(&mut proxy, operation()).await,
            TrustedCarrierCallV1::Unresolved
        ));
        assert_eq!(control.calls.get(), 1);
        tokio::task::yield_now().await;
        release_and_reap(observer, &control).await;
    });
}

#[test]
fn dropping_observer_wait_does_not_cancel_cleanup() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(false, false);
        let (mut proxy, mut observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.abort();
        tokio::task::yield_now().await;
        let started = tokio::time::Instant::now();
        let result = tokio::time::timeout(
            Duration::from_millis(1),
            observer.wait(Duration::from_secs(1)),
        )
        .await;
        assert!(started.elapsed() >= Duration::from_millis(1));
        assert!(result.is_err());
        assert_eq!(
            observer.state(),
            ManagedCarrierCleanupStateV1::CleanupPending
        );
        control.released.set(true);
        assert_eq!(
            observer.wait(Duration::from_secs(1)).await.unwrap(),
            ManagedCarrierCleanupStateV1::DirectChildReaped
        );
    });
}

#[test]
fn localset_loss_is_owner_lost_not_reaped() {
    let (proxy, observer) = {
        let local = LocalSet::new();
        let runtime = runtime();
        local.block_on(&runtime, async {
            let (worker, _) = FakeWorker::new(false, false);
            ManagedCarrierProxyV1::spawn_worker_in(&local, worker)
        })
    };
    drop(proxy);
    assert_eq!(observer.state(), ManagedCarrierCleanupStateV1::OwnerLost);
}

#[test]
fn dropping_all_observers_leaves_cleanup_owned_until_released() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(false, false);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        let observer_copy = observer.clone();
        proxy.abort();
        drop(observer);
        drop(observer_copy);
        drop(proxy);
        wait_for_shutdowns(&control, 1).await;
        control.released.set(true);
        wait_for_shutdowns(&control, 2).await;
    });
}

#[test]
fn wait_budget_and_prestart_boundaries_are_rejected() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(false, false);
        let (mut proxy, mut observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        assert!(observer.wait(Duration::ZERO).await.is_err());
        assert!(observer.wait(Duration::from_secs(61)).await.is_err());
        assert!(matches!(
            TrustedCarrierProxyV1::cancel(&mut proxy, operation()).await,
            TrustedCarrierCallV1::Unresolved
        ));
        assert!(proxy.start().await.is_err());
        control.released.set(true);
        assert_eq!(
            observer.wait(Duration::from_secs(1)).await.unwrap(),
            ManagedCarrierCleanupStateV1::DirectChildReaped
        );
    });
}

#[test]
fn typed_call_then_close_and_duplicate_start_are_bounded() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(false, false);
        let (mut proxy, mut observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        assert!(proxy.start().await.is_err());
        assert!(proxy.is_terminal());
        control.released.set(true);
        assert_eq!(
            observer.wait(Duration::from_secs(1)).await.unwrap(),
            ManagedCarrierCleanupStateV1::DirectChildReaped
        );

        let (worker, control) = FakeWorker::new(false, false);
        let (mut proxy, mut observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        assert!(matches!(
            TrustedCarrierProxyV1::cancel(&mut proxy, operation()).await,
            TrustedCarrierCallV1::Completed(Ok(wobbegong_carrier_api::CancelOutcome::Cancelled))
        ));
        assert!(proxy.close().await.is_ok());
        control.released.set(true);
        assert_eq!(
            observer.wait(Duration::from_secs(1)).await.unwrap(),
            ManagedCarrierCleanupStateV1::DirectChildReaped
        );
    });
}
