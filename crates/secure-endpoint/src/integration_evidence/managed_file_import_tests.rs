//! Memory-only managed file-import ownership controls. No process or custody permit.

use super::*;
use std::cell::{Cell, RefCell};
use std::future::Future;
use std::rc::Rc;
use std::task::Poll;
use std::time::Duration;
use wobbegong_carrier_api::{
    CarrierError, DurableOperationId, ExactCiphertext, Expiry, Lane, OpaqueRouteHandle,
    SealedSubmission,
};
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
    imports: Rc<RefCell<Vec<(SealedSubmission, u64)>>>,
    starts: Rc<Cell<usize>>,
    shutdowns: Rc<Cell<usize>>,
    release: Rc<Cell<bool>>,
    reaps: Rc<Cell<usize>>,
    drops: Rc<Cell<usize>>,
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

impl ManagedWorker for FakeWorker {
    fn start(&mut self) -> impl Future<Output = Result<(), WorkerSupervisorError>> {
        std::future::poll_fn(|_| {
            self.control.starts.set(self.control.starts.get() + 1);
            Poll::Ready(Ok(()))
        })
    }

    async fn call(&mut self, operation: Operation) -> Reply {
        let Operation::FileImport(submission, now) = operation else {
            panic!("file-import fixture received a different operation");
        };
        self.control.imports.borrow_mut().push((submission, now));
        match self.mode {
            Mode::Success => Reply::FileImported(TrustedCarrierCallV1::Completed(Ok(()))),
            Mode::Error(error) => Reply::FileImported(TrustedCarrierCallV1::Completed(Err(error))),
            Mode::Unresolved => Reply::FileImported(TrustedCarrierCallV1::Unresolved),
            Mode::WrongReply => Reply::Cancelled(TrustedCarrierCallV1::Completed(Ok(
                wobbegong_carrier_api::CancelOutcome::Cancelled,
            ))),
            Mode::Pending => std::future::pending::<Reply>().await,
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

async fn observe(predicate: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(1), async {
        while !predicate() {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("bounded synthetic owner observation");
}

async fn release_and_reap(mut observer: ManagedCarrierCleanupV1, control: &Control) {
    observe(|| control.shutdowns.get() > 0).await;
    assert_eq!(
        observer.state(),
        ManagedCarrierCleanupStateV1::CleanupPending
    );
    control.release.set(true);
    assert_eq!(
        observer.wait(Duration::from_secs(1)).await.unwrap(),
        ManagedCarrierCleanupStateV1::DirectChildReaped
    );
    assert_eq!(control.reaps.get(), 1);
    assert_eq!(control.drops.get(), 1);
}

#[test]
fn exact_file_import_and_time_are_forwarded_and_success_keeps_worker_ready() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(Mode::Success);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        let expected = submission();
        for now in [500, 501] {
            assert!(matches!(
                proxy.import_file_exact_v1(&expected, now).await,
                TrustedCarrierCallV1::Completed(Ok(()))
            ));
            assert!(!proxy.is_terminal());
        }
        {
            let imports = control.imports.borrow();
            assert_eq!(imports.len(), 2);
            assert!(imports.iter().all(|(actual, _)| actual == &expected));
            assert_eq!(
                imports.iter().map(|(_, now)| *now).collect::<Vec<_>>(),
                [500, 501]
            );
        }
        proxy.abort();
        release_and_reap(observer, &control).await;
    });
}

#[test]
fn completed_error_is_preserved_and_unresolved_or_wrong_reply_is_terminal() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        for mode in [Mode::Error(CarrierError::Expired), Mode::Unresolved, Mode::WrongReply] {
            let (worker, control) = FakeWorker::new(mode);
            let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
            proxy.start().await.unwrap();
            let result = proxy.import_file_exact_v1(&submission(), 500).await;
            match mode {
                Mode::Error(error) => assert!(matches!(result, TrustedCarrierCallV1::Completed(Err(actual)) if actual == error)),
                _ => assert!(matches!(result, TrustedCarrierCallV1::Unresolved)),
            }
            if matches!(mode, Mode::Error(_)) {
                assert!(!proxy.is_terminal());
            } else {
                assert!(proxy.is_terminal());
            }
            proxy.abort();
            release_and_reap(observer, &control).await;
        }
    });
}

#[test]
fn prestart_and_dropped_polled_import_fence_proxy_but_retain_cleanup_owner() {
    let local = LocalSet::new();
    let runtime = runtime();
    local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(Mode::Success);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        assert!(matches!(
            proxy.import_file_exact_v1(&submission(), 500).await,
            TrustedCarrierCallV1::Unresolved
        ));
        assert!(proxy.start().await.is_err());
        assert!(control.imports.borrow().is_empty());
        release_and_reap(observer, &control).await;

        let (worker, control) = FakeWorker::new(Mode::Pending);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        let expected = submission();
        let mut call = Box::pin(proxy.import_file_exact_v1(&expected, 500));
        std::future::poll_fn(|cx| {
            assert!(call.as_mut().poll(cx).is_pending());
            Poll::Ready(())
        })
        .await;
        observe(|| control.imports.borrow().len() == 1).await;
        drop(call);
        assert!(proxy.is_terminal());
        assert!(matches!(
            proxy.import_file_exact_v1(&expected, 501).await,
            TrustedCarrierCallV1::Unresolved
        ));
        release_and_reap(observer, &control).await;
    });
}

#[test]
fn localset_owner_loss_is_not_reported_as_direct_reap() {
    let local = LocalSet::new();
    let runtime = runtime();
    let (observer, control, requester) = local.block_on(&runtime, async {
        let (worker, control) = FakeWorker::new(Mode::Pending);
        let (mut proxy, observer) = ManagedCarrierProxyV1::spawn_worker_in(&local, worker);
        proxy.start().await.unwrap();
        let requester =
            local.spawn_local(async move { proxy.import_file_exact_v1(&submission(), 500).await });
        observe(|| control.imports.borrow().len() == 1).await;
        (observer, control, requester)
    });
    drop(runtime);
    assert_eq!(observer.state(), ManagedCarrierCleanupStateV1::Running);
    drop(local);
    assert_eq!(observer.state(), ManagedCarrierCleanupStateV1::OwnerLost);
    assert_eq!(control.reaps.get(), 0);
    drop(requester);
}
