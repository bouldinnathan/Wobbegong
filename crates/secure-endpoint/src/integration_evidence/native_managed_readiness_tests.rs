//! Genuine runner-owned keyring replacement while native attachment awaits startup.

use super::interruption_tests::{fenced, settle_observation};
use super::*;
use crate::integration_evidence::NativeRecoveredDeviceError;
use crate::integration_evidence::managed_carrier::readiness_tests;

const READY: &str = "native-managed-readiness.ready";

async fn replace(root: &Path, index: usize) {
    assert!(index < 4, "fixed readiness replacement bound");
    let (request, expected) = [
        (b"replace-term\n".as_slice(), b"replaced-term\n".as_slice()),
        (b"replace-kill\n".as_slice(), b"replaced-kill\n".as_slice()),
    ][index % 2];
    let bus = checked(zbus::Connection::session().await);
    let dbus = checked(zbus::fdo::DBusProxy::new(&bus).await);
    let service = "org.freedesktop.secrets";
    let previous = checked(dbus.get_name_owner(service.try_into().unwrap()).await);
    let pending = format!("service-restart-{index}.pending");
    let published = root.join(format!("service-restart-{index}.request"));
    let ack = root.join(format!("service-restart-{index}.ready"));
    for path in [&published, &ack] {
        assert!(
            fs::symlink_metadata(path)
                .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
            "stale replacement control"
        );
    }
    complete(root, &pending, request);
    // One cooperative producer in the runner's newly private root. Publishing
    // the complete fixed record does not supply a PID, command or service name.
    checked(fs::rename(root.join(pending), published));
    let owner = checked(fs::metadata(root)).uid();
    checked(
        timeout(Duration::from_secs(20), async {
            loop {
                match OpenOptions::new()
                    .read(true)
                    .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
                    .open(&ack)
                {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                    Err(error) => panic!(
                        "private replacement acknowledgement refused: {:?}",
                        error.kind()
                    ),
                    Ok(mut file) => {
                        let metadata = checked(file.metadata());
                        assert!(
                            metadata.is_file()
                                && metadata.nlink() == 1
                                && metadata.uid() == owner
                                && metadata.mode() & 0o7777 == 0o600
                                && metadata.len() <= 64,
                            "invalid replacement acknowledgement"
                        );
                        if metadata.len() >= u64::try_from(expected.len()).unwrap() {
                            let mut bytes = Vec::new();
                            checked(Read::by_ref(&mut file).take(65).read_to_end(&mut bytes));
                            assert!(bytes == expected, "replacement acknowledgement mismatch");
                            break;
                        }
                    }
                }
                sleep(Duration::from_millis(10)).await;
            }
        })
        .await,
    );
    let current = checked(dbus.get_name_owner(service.try_into().unwrap()).await);
    assert!(previous != current, "private service owner did not change");
    assert!(
        !checked(
            dbus.name_has_owner(previous.as_str().try_into().unwrap())
                .await
        ),
        "previous private service owner survived"
    );
}

fn replaced_error(result: &Result<(), NativeLifecycleErrorV1>, kind: Kind) -> bool {
    match (result, kind) {
        (
            Err(NativeLifecycleErrorV1::Session(NativeFirstDeviceError::Storage(error))),
            Kind::First,
        )
        | (
            Err(NativeLifecycleErrorV1::RecoveredSession(NativeRecoveredDeviceError::Storage(
                error,
            ))),
            Kind::Recovered,
        ) => error.code() == "WB-LNX-017",
        _ => false,
    }
}

async fn replace_during_attachment(local: &LocalSet, root: &Path, case: Rc<Case>, index: usize) {
    let artifact = runtime();
    let kind = case.fixture.receiver.kind;
    let custody_id = case.fixture.receiver.id;
    let config = case.fixture.receiver.config.clone();
    let (controller, observation) = Controller::new(local, kind);
    let controller = Rc::new(controller);
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    let deadlines = checked(WorkerDeadlinesV1::new(
        Duration::from_secs(60),
        Duration::from_secs(5),
        Duration::from_secs(5),
    ));
    let (proxy, mut cleanup, controls) =
        checked(readiness_tests::spawn_in(local, artifact, deadlines));
    let request_controller = Rc::clone(&controller);
    let mut task = local.spawn_local(async move {
        request_controller.unlock(&case.fixture.receiver).await;
        match request_controller.as_ref() {
            Controller::First(owner) => owner.attach_supervised_carrier_v1(proxy).await,
            Controller::Recovered(owner) => owner.attach_supervised_carrier_v1(proxy).await,
        }
    });
    // Both are required. Startup starts independently; its Pending observation
    // alone says nothing about whether the first native Manifest has finished.
    let reached = matches!(
        timeout(BOUND, async {
            tokio::try_join!(controls.pending, controls.attached)
        })
        .await,
        Ok(Ok(((), ())))
    );
    let worker_active = cleanup.state() == ManagedCarrierCleanupStateV1::Running
        && !task.is_finished()
        && processes::observe().is_ok_and(|value| value.total > 0);
    let replaced = if reached && worker_active {
        let root = root.to_owned();
        settle_observation(
            local.spawn_local(async move { replace(&root, index).await }),
            Duration::from_secs(25),
        )
        .await
    } else {
        false
    };
    let released = replaced && controls.release.send(()).is_ok();
    if !released {
        task.abort();
    }
    let authenticated = matches!(timeout(BOUND, controls.authenticated).await, Ok(Ok(true)));
    let result = if let Ok(result) = timeout(BOUND, &mut task).await {
        Some(result)
    } else {
        task.abort();
        let _ = task.await;
        None
    };
    // Observe event-specific revocation while the original controller is alive.
    // Even failed/panicking observation tasks cannot unwind the cleanup driver.
    let mut event_cleanup = cleanup.clone();
    let event_clean = settle_observation(
        local.spawn_local(async move {
            reap(&mut event_cleanup).await;
            incoming_released(custody_id).await;
        }),
        BOUND,
    )
    .await;
    let old_fenced = fenced(&controller);
    let old_unlock_refused = matches!(
        timeout(BOUND, async {
            match controller.as_ref() {
                Controller::First(owner) => owner.unlock(config).await,
                Controller::Recovered(owner) => owner.unlock(config).await,
            }
        })
        .await,
        Ok(Err(_))
    );
    let controller =
        Rc::try_unwrap(controller).unwrap_or_else(|_| panic!("requester retained controller"));
    controller.shutdown().await;
    if !event_clean {
        let fallback = local.spawn_local(async move { reap(&mut cleanup).await });
        let _ = fallback.await;
    }
    assert!(
        reached && worker_active,
        "native readiness rendezvous missing"
    );
    assert!(
        replaced && released && authenticated,
        "native replacement/startup did not complete"
    );
    assert!(
        event_clean && old_fenced && old_unlock_refused,
        "replacement failed to revoke old authority"
    );
    assert!(
        matches!(result, Some(Ok(ref result)) if replaced_error(result, kind)),
        "post-readiness native check did not refuse the replaced service"
    );
}

#[test]
fn native_managed_readiness_replacement() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_MANAGED_READINESS_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(READY).expect("explicit private readiness campaign required");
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
            for _ in 0..2 {
                let case = Rc::new(checked(
                    timeout(
                        CASE_BOUND,
                        Box::pin(Case::new(&root, 3800 + 3 * index, kind)),
                    )
                    .await,
                ));
                let queued = case.queue().await;
                verify_ack(&case, &queued, &case.stored().await).await;
                let source = Source::Ack(queued.submission().durable_operation_id());
                // Retain a DM too: attachment refusal must leave the entire
                // journal/model unchanged, not merely the selected ACK.
                let routes = [case.fixture.sender.route()];
                let _ = send(
                    &case.fixture.receiver,
                    &case.fixture.sender,
                    181,
                    NEXT_BODY,
                    &routes,
                    &[],
                )
                .await;
                let before = dispatch_stored(&case).await;
                replace_during_attachment(&local, &root, Rc::clone(&case), usize::from(index))
                    .await;
                same_model(&before, &dispatch_stored(&case).await);
                // Explicit fresh controller/worker/native unlock succeeds with
                // the same retained identity and exact queued operation.
                let result = controller_case(&local, Rc::clone(&case), source, "submit")
                    .await
                    .unwrap();
                let OwnedCarrierStateV1::Definitive(accepted) = result else {
                    unreachable!()
                };
                let after = dispatch_stored(&case).await;
                same_model(
                    &completed(
                        &before,
                        source.operation(),
                        CarrierCallKind::Submit,
                        CarrierCallOutcome::Definitive(accepted),
                    ),
                    &after,
                );
                assert_eq!(after.verified_device_ack_count(source.operation()), 0);
                index += 1;
            }
        }
        assert_eq!(index, 4);
    });
    complete(&root, READY, b"native-managed-readiness-v1:4\n");
}
