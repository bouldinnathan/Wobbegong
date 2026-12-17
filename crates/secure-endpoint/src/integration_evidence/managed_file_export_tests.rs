//! Memory-only managed file-export ownership controls. No process or custody permit.

use super::*;
use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::task::Poll;
use wobbegong_carrier_api::{CarrierError, ExactCiphertext, Expiry, Lane, OpaqueRouteHandle};
use wobbegong_secure_wire::{CarrierEnvelopeV1, WireProfileId, encode_v1};

#[derive(Clone, Copy)]
enum Mode {
    Success,
    Error(CarrierError),
    Unresolved,
    WrongReply,
    Pending,
}

#[derive(Clone, Default)]
struct Control {
    exports: Rc<RefCell<Vec<(SealedSubmission, u64)>>>,
    starts: Rc<Cell<usize>>,
    shutdowns: Rc<Cell<usize>>,
    release: Rc<Cell<bool>>,
    reaps: Rc<Cell<usize>>,
    drops: Rc<Cell<usize>>,
    cancelled_calls: Rc<Cell<usize>>,
}

struct FakeWorker {
    control: Control,
    mode: Mode,
    terminal: bool,
}

impl FakeWorker {
    fn new(mode: Mode) -> (Self, Control) {
        let control = Control::default();
        (
            Self {
                control: control.clone(),
                mode,
                terminal: false,
            },
            control,
        )
    }
}

impl Drop for FakeWorker {
    fn drop(&mut self) {
        self.control.drops.set(self.control.drops.get() + 1);
    }
}

struct PendingCall(Rc<Cell<usize>>);

impl Drop for PendingCall {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}

impl ManagedWorker for FakeWorker {
    fn start(&mut self) -> impl Future<Output = Result<(), WorkerSupervisorError>> {
        std::future::poll_fn(|_| {
            self.control.starts.set(self.control.starts.get() + 1);
            Poll::Ready(Ok(()))
        })
    }

    async fn call(&mut self, operation: Operation) -> Reply {
        let Operation::FileExport(submission, now) = operation else {
            panic!("file-export fixture received a different operation");
        };
        self.control.exports.borrow_mut().push((submission, now));
        match self.mode {
            Mode::Success => Reply::FileExported(TrustedCarrierCallV1::Completed(Ok(()))),
            Mode::Error(error) => Reply::FileExported(TrustedCarrierCallV1::Completed(Err(error))),
            Mode::Unresolved => Reply::FileExported(TrustedCarrierCallV1::Unresolved),
            Mode::WrongReply => Reply::Cancelled(TrustedCarrierCallV1::Completed(Ok(
                CancelOutcome::Cancelled,
            ))),
            Mode::Pending => {
                let _pending = PendingCall(self.control.cancelled_calls.clone());
                std::future::pending().await
            }
        }
    }

    fn shutdown(&mut self) -> impl Future<Output = WorkerStopObservationV1> {
        std::future::poll_fn(|_| {
            self.control.shutdowns.set(self.control.shutdowns.get() + 1);
            Poll::Ready(if self.control.release.get() {
                self.control.reaps.set(self.control.reaps.get() + 1);
                self.terminal = true;
                WorkerStopObservationV1::DirectChildReaped
            } else {
                WorkerStopObservationV1::CleanupPending
            })
        })
    }

    fn is_terminal(&self) -> bool {
        self.terminal
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()
        .unwrap()
}

fn submission() -> SealedSubmission {
    let bytes = encode_v1(
        &CarrierEnvelopeV1::new(
            WireProfileId::PATH_HPKE_BASE_X25519_HKDF_SHA256_AES128GCM,
            Lane::Standard,
            900,
            [0x62; 32],
            vec![0x63; 16],
        )
        .unwrap(),
    )
    .unwrap();
    SealedSubmission::new(
        DurableOperationId::from_opaque_bytes([0x61; 32]).unwrap(),
        OpaqueRouteHandle::from_opaque_bytes([0x62; 32]).unwrap(),
        Lane::Standard,
        Expiry::from_unix_ms_bucket(900).unwrap(),
        ExactCiphertext::from_canonical_bytes(bytes.as_bytes()).unwrap(),
    )
    .unwrap()
}

fn assert_forwarded(control: &Control, expected: &SealedSubmission, times: &[u64]) {
    let exports = control.exports.borrow();
    assert_eq!(exports.len(), times.len());
    for ((actual, now), expected_now) in exports.iter().zip(times) {
        assert!(actual == expected, "sealed file-export input changed");
        assert_eq!(now, expected_now);
    }
    assert_eq!(control.starts.get(), 1);
}

async fn observe(predicate: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while !predicate() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bounded synthetic owner observation");
}

async fn pending_cleanup(observer: &ManagedCarrierCleanupV1, control: &Control) {
    observe(|| control.shutdowns.get() > 0).await;
    assert_eq!(
        observer.state(),
        ManagedCarrierCleanupStateV1::CleanupPending
    );
    assert_eq!(control.reaps.get(), 0);
    assert_eq!(control.drops.get(), 0);
}

async fn release_and_reap(mut observer: ManagedCarrierCleanupV1, control: &Control) {
    pending_cleanup(&observer, control).await;
    control.release.set(true);
    assert_eq!(
        observer.wait(Duration::from_secs(1)).await.unwrap(),
        ManagedCarrierCleanupStateV1::DirectChildReaped
    );
    assert_eq!(control.reaps.get(), 1);
    assert_eq!(control.drops.get(), 1);
}

#[test]
fn exact_file_export_and_time_are_forwarded_and_success_keeps_worker_ready() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(Mode::Success);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        let expected = submission();
        for now in [500, 501] {
            assert!(matches!(
                proxy.export_file_exact_v1(&expected, now).await,
                TrustedCarrierCallV1::Completed(Ok(()))
            ));
            assert!(!proxy.is_terminal());
            assert!(*proxy.state.borrow() == State::Ready);
            assert_eq!(observer.state(), ManagedCarrierCleanupStateV1::Running);
            assert_eq!(control.shutdowns.get(), 0);
        }
        assert_forwarded(&control, &expected, &[500, 501]);
        proxy.abort();
        release_and_reap(observer, &control).await;
    });
}

#[test]
fn completed_file_export_error_is_preserved_without_fabricated_success() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        for error in [
            CarrierError::Expired,
            CarrierError::Malformed,
            CarrierError::Ambiguous,
        ] {
            let (worker, control) = FakeWorker::new(Mode::Error(error));
            let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
            proxy.start().await.unwrap();
            let expected = submission();
            let TrustedCarrierCallV1::Completed(Err(actual)) =
                proxy.export_file_exact_v1(&expected, 500).await
            else {
                panic!("completed file-export error was not preserved");
            };
            assert_eq!(actual, error);
            assert!(!proxy.is_terminal());
            assert_eq!(control.shutdowns.get(), 0);
            assert_forwarded(&control, &expected, &[500]);
            proxy.abort();
            release_and_reap(observer, &control).await;
        }
    });
}

fn terminal_reply(mode: Mode) {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(mode);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        let expected = submission();
        assert!(matches!(
            proxy.export_file_exact_v1(&expected, 500).await,
            TrustedCarrierCallV1::Unresolved
        ));
        assert!(proxy.is_terminal());
        pending_cleanup(&observer, &control).await;
        assert!(matches!(
            proxy.export_file_exact_v1(&expected, 501).await,
            TrustedCarrierCallV1::Unresolved
        ));
        assert!(proxy.start().await.is_err());
        assert_forwarded(&control, &expected, &[500]);
        release_and_reap(observer, &control).await;
    });
}

#[test]
fn unresolved_file_export_is_terminal_and_keeps_cleanup_owned() {
    terminal_reply(Mode::Unresolved);
}

#[test]
fn wrong_reply_kind_cannot_publish_file_export_success_or_restart() {
    terminal_reply(Mode::WrongReply);
}

fn cancelled_export(drop_proxy: bool) {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(Mode::Pending);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        let expected = submission();
        let mut call = Box::pin(proxy.export_file_exact_v1(&expected, 500));
        std::future::poll_fn(|context| {
            assert!(call.as_mut().poll(context).is_pending());
            Poll::Ready(())
        })
        .await;
        observe(|| control.exports.borrow().len() == 1).await;
        assert_eq!(control.cancelled_calls.get(), 0);
        assert_eq!(control.shutdowns.get(), 0);
        assert_eq!(observer.state(), ManagedCarrierCleanupStateV1::Running);
        drop(call);
        assert!(proxy.is_terminal());
        if drop_proxy {
            drop(proxy);
        } else {
            assert!(matches!(
                proxy.export_file_exact_v1(&expected, 501).await,
                TrustedCarrierCallV1::Unresolved
            ));
            assert!(proxy.start().await.is_err());
        }
        pending_cleanup(&observer, &control).await;
        assert_eq!(control.cancelled_calls.get(), 1);
        assert_forwarded(&control, &expected, &[500]);
        release_and_reap(observer, &control).await;
    });
}

#[test]
fn dropped_polled_export_fences_retained_proxy_until_fixture_cleanup() {
    cancelled_export(false);
}

#[test]
fn dropped_export_and_proxy_do_not_drop_the_separate_cleanup_owner() {
    cancelled_export(true);
}

#[test]
fn prestart_file_export_is_refused_without_call_or_implicit_start() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(Mode::Success);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        assert!(matches!(
            proxy.export_file_exact_v1(&submission(), 500).await,
            TrustedCarrierCallV1::Unresolved
        ));
        assert!(proxy.is_terminal());
        assert!(proxy.start().await.is_err());
        assert!(control.exports.borrow().is_empty());
        assert_eq!(control.starts.get(), 0);
        release_and_reap(observer, &control).await;
    });
}

#[test]
fn runtime_then_local_owner_loss_cannot_be_reported_as_a_reap() {
    let local = LocalSet::new();
    let runtime = runtime();
    let (observer, control, requester) = local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(Mode::Pending);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        let requester =
            local.spawn_local(async move { proxy.export_file_exact_v1(&submission(), 500).await });
        observe(|| control.exports.borrow().len() == 1).await;
        assert!(!requester.is_finished());
        assert_eq!(control.cancelled_calls.get(), 0);
        (observer, control, requester)
    });
    // Neither executor is being driven here. Runtime loss alone is not a reap
    // or an observer liveness signal while LocalSet still retains both tasks.
    drop(runtime);
    assert_eq!(observer.state(), ManagedCarrierCleanupStateV1::Running);
    assert_eq!(control.drops.get(), 0);
    assert_eq!(control.reaps.get(), 0);
    drop(local);
    assert_eq!(observer.state(), ManagedCarrierCleanupStateV1::OwnerLost);
    assert_eq!(control.cancelled_calls.get(), 1);
    assert_eq!(control.drops.get(), 1);
    assert_eq!(control.reaps.get(), 0);
    assert_eq!(control.shutdowns.get(), 0);
    drop(requester);
    assert_eq!(observer.state(), ManagedCarrierCleanupStateV1::OwnerLost);
}
