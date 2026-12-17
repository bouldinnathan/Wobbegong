//! Genuine native intent preparation/reopen and pre/postcommit lock cuts.
//! No claim of process death, power loss, physical publication or delivery.
use super::*;
use crate::integration_evidence::{NativeLifecycleErrorV1, PreparedFileExportV1};
use wobbegong_secure_repository::RepositoryMutation;

const INTENT_READY: &str = "native-file-export-intent.ready";

#[cfg(feature = "native-linux-file-io-evidence")]
#[path = "native_prepared_file_crash_tests.rs"]
mod crash_tests;

async fn prepare(
    controller: &Controller,
    case: &Case,
    source: Source,
) -> Result<PreparedFileExportV1, NativeLifecycleErrorV1> {
    match source {
        Source::Dm(operation) => {
            let routes = [case.fixture.sender.route()];
            let request = reply_request(case, &routes, 181, NEXT_BODY);
            match controller {
                Controller::First(owner) => {
                    owner
                        .prepare_retained_file_package_dm_v1(&request, operation, 800)
                        .await
                }
                Controller::Recovered(owner) => {
                    owner
                        .prepare_retained_file_package_dm_v1(&request, operation, 800)
                        .await
                }
            }
        }
        Source::Ack(_) => {
            let request = case.intent.request();
            match controller {
                Controller::First(owner) => {
                    owner
                        .prepare_retained_file_package_incoming_ack_v1(&request, 800)
                        .await
                }
                Controller::Recovered(owner) => {
                    owner
                        .prepare_retained_file_package_incoming_ack_v1(&request, 800)
                        .await
                }
            }
        }
    }
}

fn checked_prepared(
    result: Result<PreparedFileExportV1, NativeLifecycleErrorV1>,
    diagnostic: Option<(usize, &'static str)>,
) -> PreparedFileExportV1 {
    match result {
        Ok(prepared) => prepared,
        Err(error) => {
            let category = match error {
                NativeLifecycleErrorV1::InvalidIdleTimeout => "INVALID_IDLE_TIMEOUT",
                NativeLifecycleErrorV1::Busy => "BUSY",
                NativeLifecycleErrorV1::NotReady => "NOT_READY",
                NativeLifecycleErrorV1::Interrupted => "INTERRUPTED",
                NativeLifecycleErrorV1::Stopped => "STOPPED",
                NativeLifecycleErrorV1::Session(
                    crate::integration_evidence::NativeFirstDeviceError::Endpoint(
                        crate::integration_evidence::FirstDeviceError::Unavailable,
                    ),
                ) => "SESSION_ENDPOINT_UNAVAILABLE",
                NativeLifecycleErrorV1::Session(
                    crate::integration_evidence::NativeFirstDeviceError::Endpoint(
                        crate::integration_evidence::FirstDeviceError::Fenced,
                    ),
                ) => "SESSION_ENDPOINT_FENCED",
                NativeLifecycleErrorV1::Session(
                    crate::integration_evidence::NativeFirstDeviceError::Endpoint(
                        crate::integration_evidence::FirstDeviceError::AlreadyInitialized,
                    ),
                ) => "SESSION_ENDPOINT_ALREADY_INITIALIZED",
                NativeLifecycleErrorV1::Session(
                    crate::integration_evidence::NativeFirstDeviceError::Endpoint(
                        crate::integration_evidence::FirstDeviceError::NotPristine,
                    ),
                ) => "SESSION_ENDPOINT_NOT_PRISTINE",
                NativeLifecycleErrorV1::Session(
                    crate::integration_evidence::NativeFirstDeviceError::Endpoint(
                        crate::integration_evidence::FirstDeviceError::EntropyUnavailable,
                    ),
                ) => "SESSION_ENDPOINT_ENTROPY_UNAVAILABLE",
                NativeLifecycleErrorV1::Session(
                    crate::integration_evidence::NativeFirstDeviceError::Endpoint(
                        crate::integration_evidence::FirstDeviceError::InvalidState,
                    ),
                ) => "SESSION_ENDPOINT_INVALID_STATE",
                NativeLifecycleErrorV1::Session(
                    crate::integration_evidence::NativeFirstDeviceError::Endpoint(
                        crate::integration_evidence::FirstDeviceError::CommitRejected,
                    ),
                ) => "SESSION_ENDPOINT_COMMIT_REJECTED",
                NativeLifecycleErrorV1::Session(
                    crate::integration_evidence::NativeFirstDeviceError::Storage(_),
                ) => "SESSION_STORAGE",
                NativeLifecycleErrorV1::RecoveredSession(_) => "RECOVERED_SESSION",
                NativeLifecycleErrorV1::RoleDenied => "ROLE_DENIED",
                #[cfg(feature = "native-linux-file-io-evidence")]
                NativeLifecycleErrorV1::FileIo(_) => "FILE_IO",
            };
            if category == "SESSION_ENDPOINT_FENCED"
                && let Some((index, phase)) = diagnostic
            {
                assert!(index < 8, "fixed prepared-file diagnostic index");
                panic!("NATIVE_PREPARE_ERROR_CASE_{index:02}_{phase}_{category}");
            }
            panic!("NATIVE_PREPARE_ERROR_{category}");
        }
    }
}

async fn inspect(
    controller: &Controller,
    source: Source,
) -> Result<PreparedFileExportV1, NativeLifecycleErrorV1> {
    match controller {
        Controller::First(owner) => {
            owner
                .inspect_prepared_file_package_v1(source.operation())
                .await
        }
        Controller::Recovered(owner) => {
            owner
                .inspect_prepared_file_package_v1(source.operation())
                .await
        }
    }
}

fn same_prepared(left: &PreparedFileExportV1, right: &PreparedFileExportV1) {
    assert_eq!(left.operation(), right.operation());
    assert_eq!(left.commit(), right.commit());
    assert!(
        left.package().as_bytes() == right.package().as_bytes(),
        "retained native package changed"
    );
    assert_eq!(format!("{left:?}"), "PreparedFileExportV1([redacted])");
}

async fn run(
    local: &LocalSet,
    case: Rc<Case>,
    source: Source,
    cut: Option<Point>,
    diagnostic_case: Option<usize>,
) -> (OwnedCarrierStateV1, Option<PreparedFileExportV1>) {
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
        controller.unlock(&case.fixture.receiver).await;
        checked(match &controller {
            Controller::First(owner) => owner.attach_supervised_carrier_v1(proxy).await,
            Controller::Recovered(owner) => owner.attach_supervised_carrier_v1(proxy).await,
        });
        let accepted = call(&controller, &case, source, CarrierCallKind::Submit, 800).await;
        assert!(matches!(
            accepted,
            OwnedCarrierStateV1::Definitive(Reconciliation::Accepted(_))
        ));
        let prepared = if let Some(point) = cut {
            let (guard, mut reached) = recovery_faults::arm(point);
            let mut pending = Box::pin(prepare(&controller, &case, source));
            tokio::select! {
                value = &mut reached => checked(value),
                _ = &mut pending => panic!("persistent preparation missed native cut"),
                () = sleep(Duration::from_secs(10)) => panic!("persistent native cut timed out"),
            }
            observation.lock();
            assert!(matches!(
                checked(timeout(Duration::from_secs(5), pending).await),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            drop(guard);
            incoming_released(case.fixture.receiver.id).await;
            None
        } else {
            let first = checked_prepared(
                prepare(&controller, &case, source).await,
                diagnostic_case.map(|index| (index, "FIRST")),
            );
            let again = checked_prepared(
                prepare(&controller, &case, source).await,
                diagnostic_case.map(|index| (index, "RETRY")),
            );
            same_prepared(&first, &again);
            Some(first)
        };
        controller.shutdown().await;
        (accepted, prepared)
    });
    let result = if let Ok(value) = timeout(CASE_BOUND, &mut task).await {
        Some(value)
    } else {
        task.abort();
        let _ = task.await;
        None
    };
    // Cleanup has an owner outside the requester, including panic/timeout paths.
    reap(&mut cleanup).await;
    checked(result.expect("persistent native case exceeded bound"))
}

async fn reopened(
    local: &LocalSet,
    case: &Case,
    source: Source,
    expected: Option<&PreparedFileExportV1>,
    present: bool,
) {
    // A new controller opens the on-disk snapshot; no worker/cache is attached.
    let (controller, observation) = Controller::new(local, case.fixture.receiver.kind);
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    controller.unlock(&case.fixture.receiver).await;
    let value = inspect(&controller, source).await;
    if present {
        let value = checked(value);
        if let Some(expected) = expected {
            same_prepared(expected, &value);
        }
        // Missing worker never becomes restaging/new-preparation permission.
        assert!(matches!(
            prepare(&controller, case, source).await,
            Err(NativeLifecycleErrorV1::NotReady)
        ));
    } else {
        assert!(value.is_err(), "precommit cancellation installed an intent");
    }
    controller.shutdown().await;
    incoming_released(case.fixture.receiver.id).await;
}

#[test]
#[allow(clippy::too_many_lines)] // Fixed role/source/cut matrix, isolated by case.
fn native_file_export_intent_roundtrip() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_FILE_EXPORT_INTENT_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(INTENT_READY).expect("explicit private native intent campaign required");
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        let mut index = 0_u16;
        let mut successes = 0;
        let mut retries = 0;
        let mut cuts = 0;
        for kind in [Kind::First, Kind::Recovered] {
            for dm in [false, true] {
                for cut in [
                    None,
                    Some(Point::PackageExportPrepared),
                    Some(Point::PackageExportCommitted),
                ] {
                    let case = Rc::new(checked(
                        timeout(
                            CASE_BOUND,
                            Box::pin(Case::new(&root, 5200 + index * 3, kind)),
                        )
                        .await,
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
                    let original = before.exact_attempt(source.operation(), 1).unwrap().clone();
                    let (result, prepared) = run(&local, Rc::clone(&case), source, cut, None).await;
                    let OwnedCarrierStateV1::Definitive(accepted) = result else {
                        unreachable!()
                    };
                    let mut expected = completed(
                        &before,
                        source.operation(),
                        CarrierCallKind::Submit,
                        CarrierCallOutcome::Definitive(accepted),
                    );
                    let after = dispatch_stored(&case).await;
                    let present = cut != Some(Point::PackageExportPrepared);
                    if present {
                        let record = after
                            .file_export_intent(source.operation())
                            .expect("committed native intent missing");
                        let tx = checked(
                            wobbegong_secure_repository::RepositoryTransaction::new_canonical(
                                expected.profile(),
                                expected.anchor(),
                                vec![RepositoryMutation::RecordFileExportIntent(Box::new(
                                    record.intent().clone(),
                                ))],
                            ),
                        );
                        let commit = checked(expected.transact(tx));
                        assert_eq!(record.commit(), commit);
                        if let Some(prepared) = &prepared {
                            assert_eq!(prepared.commit(), commit);
                            assert!(
                                prepared.package().as_bytes()
                                    == record.intent().package().as_bytes(),
                                "native result differed from stored package"
                            );
                            open_package_with_recipient_custody(
                                &case,
                                prepared.package(),
                                &original,
                            )
                            .await;
                        } else {
                            let package =
                                crate::integration_evidence::EncodedEncryptedFilePackageV1(
                                    record.intent().package().as_bytes().to_vec(),
                                );
                            open_package_with_recipient_custody(&case, &package, &original).await;
                        }
                    } else {
                        assert!(after.file_export_intent(source.operation()).is_none());
                    }
                    same_model(&expected, &after);
                    reopened(&local, &case, source, prepared.as_ref(), present).await;
                    same_model(&after, &dispatch_stored(&case).await);
                    assert_eq!(after.verified_device_ack_count(source.operation()), 0);
                    if cut.is_none() {
                        successes += 1;
                        retries += 2;
                    } else {
                        cuts += 1;
                    }
                    index += 1;
                }
            }
        }
        assert_eq!((successes, retries, cuts, index), (4, 8, 8, 12));
    });
    complete(&root, INTENT_READY, b"native-file-export-intent-v1:4:8:8\n");
}
