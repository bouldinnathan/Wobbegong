//! Destroy the cleanup executor itself, not merely a requester. No reap claim.

use super::interruption_tests::{attach, cached_after_reopen, dispatch_result, settle_observation};
use super::*;
use crate::integration_evidence::managed_carrier::pending_tests;
use tokio::runtime::Runtime;

#[path = "native_runtime_loss_progress.rs"]
mod progress;
use progress::Progress;

const READY: &str = "native-managed-runtime-loss.ready";

#[derive(Clone, Copy)]
enum Order {
    LocalFirst,
    RuntimeFirst,
}

fn executor() -> Runtime {
    checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    )
}

// Called only synchronously outside block_on. Neither executor is resumed to
// finish the managed task's async shutdown. Drop may request synchronous kill.
fn destroy(local: LocalSet, runtime: Runtime, order: Order) {
    match order {
        Order::LocalFirst => {
            drop(local);
            drop(runtime);
        }
        Order::RuntimeFirst => {
            drop(runtime);
            drop(local);
        }
    }
}

async fn fixed_workers_absent() {
    checked(
        timeout(BOUND, async {
            loop {
                let observation = processes::observe().expect("fixed process observation refused");
                if observation.total == 0 && observation.grandchild == 0 {
                    break;
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await,
    );
}

pub(super) struct PendingOwner {
    case: Rc<Case>,
    source: Source,
    before: RepositoryContractModel,
    controller: Rc<Controller>,
    observation: NativeLifecycleObserverV1,
    cleanup: ManagedCarrierCleanupV1,
    request: tokio::task::JoinHandle<Result<OwnedCarrierStateV1, NativeLifecycleErrorV1>>,
    reached: bool,
    active: bool,
    pending_bits: u16,
}

impl PendingOwner {
    /// Test-only digest of the sealed expected model and opaque operation ID.
    /// No plaintext, key, source path or process-control target is returned.
    pub(super) fn namespace_cut_record(&self) -> Option<[u8; 64]> {
        if !self.reached
            || !self.active
            || self.request.is_finished()
            || self.cleanup.state() != ManagedCarrierCleanupStateV1::Running
            || !processes::observe().is_ok_and(|value| value.total > 0)
        {
            return None;
        }
        let operation = self.source.operation();
        let expected = begun(&self.before, operation, CarrierCallKind::Submit);
        let encoded = checked(encode_snapshot_v1(&expected));
        let mut record = [0; 64];
        record[..32].copy_from_slice(&Sha256::digest(encoded.as_bytes()));
        record[32..].copy_from_slice(&operation.as_bytes());
        Some(record)
    }

    /// Called outside `block_on`: retain owners without driving lifecycle timers.
    /// A parked thread cannot turn a delayed external cut into graceful timeout.
    pub(super) fn hold_for_namespace_loss(self) -> ! {
        loop {
            std::thread::park();
            std::hint::black_box(&self);
        }
    }
}

pub(super) async fn reach_pending(
    local: &LocalSet,
    root: &Path,
    id: u16,
    kind: Kind,
    dm: bool,
) -> PendingOwner {
    let case = Rc::new(checked(
        timeout(CASE_BOUND, Box::pin(Case::new(root, id, kind))).await,
    ));
    let source = if dm {
        let routes = [case.fixture.sender.route()];
        let packet = send(
            &case.fixture.receiver,
            &case.fixture.sender,
            181,
            NEXT_BODY,
            &routes,
            &[],
        )
        .await;
        Source::Dm(packet.submission.durable_operation_id())
    } else {
        let queued = case.queue().await;
        verify_ack(&case, &queued, &case.stored().await).await;
        Source::Ack(queued.submission().durable_operation_id())
    };
    let before = dispatch_stored(&case).await;
    let artifact = super::runtime();
    let (controller, observation) = Controller::new(local, kind);
    let controller = Rc::new(controller);
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    let deadlines = checked(WorkerDeadlinesV1::new(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    ));
    let (proxy, cleanup, pending) = checked(pending_tests::spawn_in(local, artifact, deadlines));
    let request_case = Rc::clone(&case);
    let request_controller = Rc::clone(&controller);
    let request = local.spawn_local(async move {
        attach(&request_controller, &request_case, proxy).await;
        dispatch_result(&request_controller, &request_case, source).await
    });
    // Retain only the outcomes of the original short-circuit observations.
    // No additional await, poll, process scan or diagnostic write here: this
    // helper also serves the independent namespace-loss fixture.
    let mut pending_bits = match timeout(CASE_BOUND, pending).await {
        Ok(Ok(())) => 1,
        Ok(Err(_)) => 1 << 1,
        Err(_) => 1 << 2,
    };
    let reached = pending_bits == 1;
    let active = if request.is_finished() {
        false
    } else {
        pending_bits |= 1 << 3;
        if cleanup.state() == ManagedCarrierCleanupStateV1::Running {
            pending_bits |= (1 << 4) | (1 << 5);
            match processes::observe() {
                Ok(value) => {
                    pending_bits |= 1 << 6;
                    if value.total > 0 {
                        pending_bits |= 1 << 7;
                        true
                    } else {
                        false
                    }
                }
                Err(()) => false,
            }
        } else {
            false
        }
    };
    PendingOwner {
        case,
        source,
        before,
        controller,
        observation,
        cleanup,
        request,
        reached,
        active,
        pending_bits,
    }
}

async fn verify_lost_model(
    outside: &LocalSet,
    case: &Rc<Case>,
    source: Source,
    before: &RepositoryContractModel,
    cleanup: &ManagedCarrierCleanupV1,
    trace: (u8, u16),
    progress: &mut Progress,
) {
    let (index, bits) = trace;
    let after = dispatch_stored(case).await;
    progress.record(index, 6, bits);
    same_model(
        &begun(before, source.operation(), CarrierCallKind::Submit),
        &after,
    );
    assert_eq!(after.verified_device_ack_count(source.operation()), 0);
    progress.record(index, 7, bits);
    // A fresh controller may unlock, but must not redrive/recover the abandoned
    // claim, even though the original fixed worker is absent.
    cached_after_reopen(
        outside,
        Rc::clone(case),
        source,
        OwnedCarrierStateV1::InFlight,
    )
    .await;
    progress.record(index, 8, bits);
    same_model(&after, &dispatch_stored(case).await);
    assert_eq!(cleanup.state(), ManagedCarrierCleanupStateV1::OwnerLost);
    progress.record(index, 9, bits);
}

fn one_case(root: &Path, index: u8, kind: Kind, dm: bool, order: Order, progress: &mut Progress) {
    progress.record(index, 0, 0);
    let id = 4000 + 3 * u16::from(index);
    let runtime = executor();
    let local = LocalSet::new();
    let PendingOwner {
        case,
        source,
        before,
        controller,
        observation,
        mut cleanup,
        mut request,
        reached,
        active,
        mut pending_bits,
    } = local.block_on(&runtime, reach_pending(&local, root, id, kind, dm));

    // Even a missing cut destroys both owned executors before reporting failure.
    // Retain the original controller/observers and requester handle externally.
    destroy(local, runtime, order);
    let lost_before_observation = cleanup.state() == ManagedCarrierCleanupStateV1::OwnerLost;
    pending_bits |= u16::from(lost_before_observation) << 8;
    // The first case outcome write is after executor destruction and its
    // existing cleanup sample. Diagnostic I/O cannot postpone the actual cut.
    progress.record(index, 1, pending_bits);
    let observing = executor();
    let outside = LocalSet::new();
    outside.block_on(&observing, async {
        let cancelled = matches!(timeout(BOUND, &mut request).await,
            Ok(Err(error)) if error.is_cancelled());
        let lost_after_observation = matches!(
            cleanup.wait(BOUND).await,
            Ok(ManagedCarrierCleanupStateV1::OwnerLost)
        );
        // This is only content-free fixed-role absence. Tokio's fresh process
        // driver may reap its global orphan queue; the destroyed managed task
        // cannot receive credit for that, and no discovered PID is acted upon.
        // Independent bounded observation tasks defer panics until both checks
        // have been attempted, even when the original cut/result was invalid.
        let custody_id = case.fixture.receiver.id;
        let (absent, released) = tokio::join!(
            settle_observation(outside.spawn_local(fixed_workers_absent()), BOUND),
            settle_observation(
                outside.spawn_local(async move {
                    incoming_released(custody_id).await;
                }),
                BOUND
            ),
        );
        pending_bits |= (u16::from(cancelled) << 9)
            | (u16::from(lost_after_observation) << 10)
            | (u16::from(absent) << 11)
            | (u16::from(released) << 12);
        progress.record(index, 2, pending_bits);
        let unavailable = match controller.as_ref() {
            Controller::First(owner) => owner.state() == FirstDeviceUnlockStateV1::Unavailable,
            Controller::Recovered(owner) => {
                owner.state() == RecoveredDeviceUnlockStateV1::Unavailable
            }
        };
        let config = case.fixture.receiver.config.clone();
        let unlock = match controller.as_ref() {
            Controller::First(owner) => owner.unlock(config).await,
            Controller::Recovered(owner) => owner.unlock(config).await,
        };
        let refused_unlock = matches!(unlock, Err(NativeLifecycleErrorV1::Stopped));
        let refused_dispatch = matches!(
            dispatch_result(&controller, &case, source).await,
            Err(NativeLifecycleErrorV1::Stopped)
        );
        pending_bits |= (u16::from(unavailable) << 13)
            | (u16::from(refused_unlock) << 14)
            | (u16::from(refused_dispatch) << 15);
        progress.record(index, 3, pending_bits);
        let controller = Rc::try_unwrap(controller)
            .unwrap_or_else(|_| panic!("lost requester retained controller"));
        controller.shutdown().await;
        drop(observation);
        progress.record(index, 4, pending_bits);

        assert!(
            reached && active,
            "native pending runtime-loss witness missing"
        );
        assert!(
            lost_before_observation && lost_after_observation,
            "runtime loss manufactured cleanup completion"
        );
        assert!(cancelled, "lost requester published a result");
        assert!(
            absent && released,
            "post-loss process or custody observation failed"
        );
        assert!(
            unavailable && refused_unlock && refused_dispatch,
            "lost controller retained usable authority"
        );
        progress.record(index, 5, pending_bits);

        verify_lost_model(
            &outside,
            &case,
            source,
            &before,
            &cleanup,
            (index, pending_bits),
            progress,
        )
        .await;
    });
}

#[test]
fn native_managed_runtime_loss() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_MANAGED_RUNTIME_LOSS_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(READY).expect("explicit private runtime-loss campaign required");
    let mut progress = Progress::start(&root);
    progress.record(8, 0, 0);
    let baseline = match processes::observe() {
        Ok(value) => {
            if value.total == 0 {
                3
            } else {
                1
            }
        }
        Err(()) => 0,
    };
    progress.record(8, 1, baseline);
    assert_eq!(baseline, 3);
    let mut index = 0_u8;
    for kind in [Kind::First, Kind::Recovered] {
        for dm in [false, true] {
            for order in [Order::LocalFirst, Order::RuntimeFirst] {
                one_case(&root, index, kind, dm, order, &mut progress);
                index += 1;
            }
        }
    }
    assert_eq!(index, 8);
    complete(&root, READY, b"native-managed-runtime-loss-v1:8\n");
}

#[test]
fn both_destruction_orders_drop_local_and_runtime_tasks_without_resuming_work() {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Dropped(Arc<AtomicUsize>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }
    for order in [Order::LocalFirst, Order::RuntimeFirst] {
        let runtime = executor();
        let local = LocalSet::new();
        let drops = Arc::new(AtomicUsize::new(0));
        let tasks = local.block_on(&runtime, async {
            let mut tasks = Vec::new();
            for is_local in [true, false] {
                let guard = Dropped(Arc::clone(&drops));
                let (entered, ready) = tokio::sync::oneshot::channel();
                let work = async move {
                    let _guard = guard;
                    checked(entered.send(()));
                    std::future::pending::<()>().await;
                    panic!("lost task resumed");
                };
                tasks.push(if is_local {
                    local.spawn_local(work)
                } else {
                    tokio::spawn(work)
                });
                checked(ready.await);
            }
            tasks
        });
        assert_eq!(drops.load(Ordering::SeqCst), 0);
        destroy(local, runtime, order);
        assert_eq!(drops.load(Ordering::SeqCst), 2);
        let outside = executor();
        for task in tasks {
            assert!(
                outside
                    .block_on(task)
                    .is_err_and(|error| error.is_cancelled())
            );
        }
    }
}
