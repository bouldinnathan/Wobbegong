//! Fixed native pause points, not real desktop events or process death.
//! A live controller remains owned until cleanup is observed, so its later Drop
//! cannot hide missing cancellation/lock revocation.

use super::*;
use wobbegong_secure_repository::AttemptState;

const READY: &str = "native-managed-interruptions.ready";

#[derive(Clone, Copy)]
enum Loss {
    Cancel,
    Lock,
}

pub(super) async fn settle_observation(
    mut task: tokio::task::JoinHandle<()>,
    bound: Duration,
) -> bool {
    if let Ok(result) = timeout(bound, &mut task).await {
        result.is_ok()
    } else {
        task.abort();
        let _ = task.await;
        false
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn observation_failures_are_deferred_and_waiters_are_dropped() {
    struct Released(Rc<std::cell::Cell<bool>>);
    impl Drop for Released {
        fn drop(&mut self) {
            self.0.set(true);
        }
    }
    let local = LocalSet::new();
    local
        .run_until(async {
            assert!(
                !settle_observation(
                    local.spawn_local(async { panic!("fixed observation panic") }),
                    BOUND
                )
                .await
            );
            let released = Rc::new(std::cell::Cell::new(false));
            let guard = Released(Rc::clone(&released));
            let (entered, ready) = tokio::sync::oneshot::channel();
            let task = local.spawn_local(async move {
                let _guard = guard;
                checked(entered.send(()));
                std::future::pending::<()>().await;
            });
            checked(ready.await);
            assert!(!released.get());
            assert!(!settle_observation(task, Duration::from_millis(1)).await);
            assert!(released.get());
            assert!(settle_observation(local.spawn_local(async {}), BOUND).await);
        })
        .await;
}

pub(super) async fn dispatch_result(
    controller: &Controller,
    case: &Case,
    source: Source,
) -> Result<OwnedCarrierStateV1, NativeLifecycleErrorV1> {
    match source {
        Source::Dm(operation) => {
            let routes = [case.fixture.sender.route()];
            let request = reply_request(case, &routes, 181, NEXT_BODY);
            match controller {
                Controller::First(owner) => {
                    owner
                        .dispatch_retained_dm_v1(&request, operation, CarrierCallKind::Submit, 800)
                        .await
                }
                Controller::Recovered(owner) => {
                    owner
                        .dispatch_retained_dm_v1(&request, operation, CarrierCallKind::Submit, 800)
                        .await
                }
            }
        }
        Source::Ack(_) => {
            let request = case.intent.request();
            match controller {
                Controller::First(owner) => {
                    owner
                        .dispatch_retained_incoming_ack_v1(&request, CarrierCallKind::Submit, 800)
                        .await
                }
                Controller::Recovered(owner) => {
                    owner
                        .dispatch_retained_incoming_ack_v1(&request, CarrierCallKind::Submit, 800)
                        .await
                }
            }
        }
    }
}

pub(super) async fn attach(controller: &Controller, case: &Case, proxy: ManagedCarrierProxyV1) {
    controller.unlock(&case.fixture.receiver).await;
    checked(match controller {
        Controller::First(owner) => owner.attach_supervised_carrier_v1(proxy).await,
        Controller::Recovered(owner) => owner.attach_supervised_carrier_v1(proxy).await,
    });
}

pub(super) fn fenced(controller: &Controller) -> bool {
    match controller {
        Controller::First(owner) => owner.state() == FirstDeviceUnlockStateV1::Fenced,
        Controller::Recovered(owner) => owner.state() == RecoveredDeviceUnlockStateV1::Fenced,
    }
}

async fn interrupted(
    local: &LocalSet,
    case: Rc<Case>,
    source: Source,
    point: Option<Point>,
    loss: Loss,
) {
    let custody_id = case.fixture.receiver.id;
    let artifact = runtime();
    let (controller, observation) = Controller::new(local, case.fixture.receiver.kind);
    let controller = Rc::new(controller);
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    let deadlines = checked(WorkerDeadlinesV1::new(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    ));
    let (proxy, mut cleanup, guard, reached) = if let Some(point) = point {
        let (proxy, cleanup) = checked(ManagedCarrierProxyV1::spawn_in(local, artifact, deadlines));
        let (guard, reached) = recovery_faults::arm(point);
        (proxy, cleanup, Some(guard), reached)
    } else {
        #[cfg(not(feature = "native-linux-supervised-carrier-test-fixture"))]
        panic!("explicit pending IPC test-fixture feature required");
        #[cfg(feature = "native-linux-supervised-carrier-test-fixture")]
        {
            let (proxy, cleanup, reached) = checked(
                crate::integration_evidence::managed_carrier::pending_tests::spawn_in(
                    local, artifact, deadlines,
                ),
            );
            (proxy, cleanup, None, reached)
        }
    };
    let request_controller = Rc::clone(&controller);
    let mut task = local.spawn_local(async move {
        attach(&request_controller, &case, proxy).await;
        dispatch_result(&request_controller, &case, source).await
    });
    let reached = matches!(timeout(CASE_BOUND, reached).await, Ok(Ok(())));
    let worker_was_active = cleanup.state() == ManagedCarrierCleanupStateV1::Running
        && processes::observe().is_ok_and(|value| value.total > 0);
    if reached && matches!(loss, Loss::Lock) {
        // Trusted manual lifecycle observation only, not a real OS lock event.
        observation.lock();
    } else {
        task.abort();
    }
    let result = if let Ok(result) = timeout(BOUND, &mut task).await {
        Some(result)
    } else {
        task.abort();
        let _ = task.await;
        None
    };
    drop(guard);
    // These inherited assertion helpers may panic as well as time out. Run
    // observations in a separate task so failure cannot unwind the cleanup-
    // driving outer LocalSet before we close the retained controller.
    let mut event_cleanup = cleanup.clone();
    let observation_task = local.spawn_local(async move {
        reap(&mut event_cleanup).await;
        incoming_released(custody_id).await;
    });
    let event_reaped_and_released = settle_observation(observation_task, BOUND).await;
    let is_fenced = fenced(&controller);
    // Only now release the still-live controller. Even on a failing assertion,
    // retain the separate cleanup task/runtime until actual direct-child reap.
    let controller =
        Rc::try_unwrap(controller).unwrap_or_else(|_| panic!("requester retained controller"));
    controller.shutdown().await;
    if !event_reaped_and_released {
        // Even a failing observation retains the managed owner while shutdown
        // drives fallback cleanup. OwnerLost/observation panic remains failure;
        // the outer namespace is the harness-loss containment boundary.
        let fallback = local.spawn_local(async move { reap(&mut cleanup).await });
        let _ = fallback.await;
    }
    assert!(reached, "native carrier cut was not reached");
    assert!(
        worker_was_active,
        "worker had stopped before the interruption"
    );
    assert!(
        event_reaped_and_released,
        "event failed to reap worker and release custody before shutdown"
    );
    assert!(
        is_fenced,
        "cancelled native authority did not remain fenced"
    );
    let result = result.expect("native interruption response exceeded bound");
    match loss {
        Loss::Cancel => assert!(result.is_err_and(|error| error.is_cancelled())),
        Loss::Lock => assert!(matches!(
            result,
            Ok(Err(NativeLifecycleErrorV1::Interrupted))
        )),
    }
}

pub(super) async fn cached_after_reopen(
    local: &LocalSet,
    case: Rc<Case>,
    source: Source,
    state: OwnedCarrierStateV1,
) {
    let artifact = runtime();
    let (controller, observation) = Controller::new(local, case.fixture.receiver.kind);
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    let deadlines = checked(WorkerDeadlinesV1::new(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    ));
    let (proxy, mut cleanup) = checked(ManagedCarrierProxyV1::spawn_in(local, artifact, deadlines));
    let mut task = local.spawn_local(async move {
        attach(&controller, &case, proxy).await;
        let actions: &[CarrierCallKind] = if state == OwnedCarrierStateV1::InFlight {
            &[
                CarrierCallKind::Submit,
                CarrierCallKind::Reconcile,
                CarrierCallKind::Cancel,
            ]
        } else {
            &[CarrierCallKind::Submit, CarrierCallKind::Reconcile]
        };
        for action in actions {
            // This newly launched worker is empty. An expired transport clock
            // makes accidental resubmission fail instead of resembling a retry.
            assert_eq!(
                call(&controller, &case, source, *action, 10_000).await,
                state
            );
        }
        controller.shutdown().await;
    });
    let result = if let Ok(value) = timeout(CASE_BOUND, &mut task).await {
        Some(value)
    } else {
        task.abort();
        let _ = task.await;
        None
    };
    reap(&mut cleanup).await;
    checked(result.expect("native cached control exceeded bound"));
}

async fn one_case(
    local: &LocalSet,
    root: &Path,
    id: u16,
    kind: Kind,
    dm: bool,
    point: Option<Point>,
    loss: Loss,
) {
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
    interrupted(local, Rc::clone(&case), source, point, loss).await;
    let after = dispatch_stored(&case).await;
    let committed = matches!(point, Some(Point::CarrierCommitted | Point::CarrierChecked));
    let (expected, state) = if committed {
        let Some(AttemptState::CarrierAccepted(receipt)) =
            after.attempt_state(source.operation(), 1)
        else {
            panic!("completed native cut lost carrier acceptance");
        };
        assert_eq!(receipt.operation_id(), source.operation());
        assert_eq!(receipt.evidence(), CarrierEvidence::Accepted);
        let accepted = Reconciliation::Accepted(receipt);
        (
            completed(
                &before,
                source.operation(),
                CarrierCallKind::Submit,
                CarrierCallOutcome::Definitive(accepted),
            ),
            OwnedCarrierStateV1::Definitive(accepted),
        )
    } else {
        (
            begun(&before, source.operation(), CarrierCallKind::Submit),
            OwnedCarrierStateV1::InFlight,
        )
    };
    same_model(&expected, &after);
    assert_eq!(after.verified_device_ack_count(source.operation()), 0);
    cached_after_reopen(local, Rc::clone(&case), source, state).await;
    same_model(&after, &dispatch_stored(&case).await);
}

#[test]
fn native_managed_dispatch_interruption_cuts() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_MANAGED_INTERRUPTION_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(READY).expect("explicit private native interruption campaign required");
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        let mut index = 0_u16;
        for kind in [Kind::First, Kind::Recovered] {
            for dm in [false, true] {
                for point in [
                    Point::CarrierClaimed,
                    Point::CarrierCalled,
                    Point::CarrierCommitted,
                    Point::CarrierChecked,
                ] {
                    for loss in [Loss::Cancel, Loss::Lock] {
                        Box::pin(one_case(
                            &local,
                            &root,
                            3400 + 3 * index,
                            kind,
                            dm,
                            Some(point),
                            loss,
                        ))
                        .await;
                        index += 1;
                    }
                }
            }
        }
        assert_eq!(index, 32);
    });
    complete(&root, READY, b"native-managed-interruptions-v1:32\n");
}

#[test]
#[cfg(feature = "native-linux-supervised-carrier-test-fixture")]
fn native_managed_dispatch_pending_ipc() {
    const MARKER: &str = "native-managed-pending-ipc.ready";
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_MANAGED_PENDING_IPC_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(MARKER).expect("explicit private native pending IPC campaign required");
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        let mut index = 0_u16;
        for kind in [Kind::First, Kind::Recovered] {
            for dm in [false, true] {
                for loss in [Loss::Cancel, Loss::Lock] {
                    // None selects the test-only actual IPC Pending rendezvous,
                    // not any native journal checkpoint or a worker-receipt claim.
                    Box::pin(one_case(
                        &local,
                        &root,
                        3600 + 3 * index,
                        kind,
                        dm,
                        None,
                        loss,
                    ))
                    .await;
                    index += 1;
                }
            }
        }
        assert_eq!(index, 8);
    });
    complete(&root, MARKER, b"native-managed-pending-ipc-v1:8\n");
}
