//! Separate opt-in combined native campaign. Only synthetic endpoint data.
//! The outer `LocalSet` survives requester failure until managed direct-child reap.

#[path = "native_managed_interruption_tests.rs"]
mod interruption_tests;

#[path = "native_file_export_intent_tests.rs"]
mod persisted_tests;

#[cfg(feature = "native-linux-supervised-carrier-test-fixture")]
#[path = "native_managed_readiness_tests.rs"]
mod readiness_tests;

#[cfg(feature = "native-linux-supervised-carrier-test-fixture")]
#[path = "native_managed_runtime_loss_tests.rs"]
mod runtime_loss_tests;

#[cfg(feature = "native-linux-supervised-carrier-test-fixture")]
#[path = "native_managed_namespace_loss_tests.rs"]
mod namespace_loss_tests;

use super::*;
use crate::integration_evidence::{
    ManagedCarrierCleanupStateV1, ManagedCarrierCleanupV1, ManagedCarrierProxyV1,
};
use std::rc::Rc;
use wobbegong_carrier_host::{WorkerDeadlinesV1, WorkerRuntimeV1};

#[path = "../../../carrier-host/src/bin/carrier-worker-sandbox-fixture/processes.rs"]
mod processes;

const READY: &str = "native-managed-dispatch.ready";
const BWRAP_SHA256: [u8; 32] = [
    0x7c, 0x44, 0xfa, 0x8e, 0x73, 0x26, 0xe6, 0x2e, 0x81, 0xab, 0x3f, 0x70, 0xff, 0x68, 0x2b, 0xfc,
    0x0e, 0xb3, 0xb4, 0x47, 0xb3, 0x9c, 0xf9, 0xfb, 0xb7, 0x79, 0xa3, 0x19, 0x48, 0x36, 0x47, 0x62,
];

pub(in super::super) fn runtime() -> WorkerRuntimeV1 {
    let Some(path) = std::env::var_os("WOBBEGONG_PROXY_WORKER_ARTIFACT") else {
        diagnostic_worker_admission("WORKER_PATH_ENV");
        panic!("explicit own-build worker admission required");
    };
    let opened = File::open(&path);
    if opened.is_err() {
        diagnostic_worker_admission("WORKER_OPEN");
    }
    let source = checked(opened);
    let metadata = source.metadata();
    if metadata.is_err() {
        diagnostic_worker_admission("WORKER_METADATA");
    }
    let length = checked(metadata).len();
    if !(64..=64 * 1024 * 1024).contains(&length) {
        diagnostic_worker_admission("WORKER_LENGTH");
    }
    assert!((64..=64 * 1024 * 1024).contains(&length));
    let mut hasher = Sha256::new();
    let mut source = source.take(length + 1);
    let mut buffer = [0; 16_384];
    let mut total = 0;
    loop {
        let read = source.read(&mut buffer);
        if read.is_err() {
            diagnostic_worker_admission("WORKER_READ");
        }
        let count = checked(read);
        if count == 0 {
            break;
        }
        total += u64::try_from(count).unwrap();
        hasher.update(&buffer[..count]);
    }
    if total != length {
        diagnostic_worker_admission("WORKER_LENGTH_CHANGED");
    }
    assert_eq!(total, length);
    let worker = File::open(path);
    if worker.is_err() {
        diagnostic_worker_admission("WORKER_REOPEN");
    }
    let bubblewrap = File::open("/usr/bin/bwrap");
    if bubblewrap.is_err() {
        diagnostic_worker_admission("BWRAP_OPEN");
    }
    // The fixed external runner has independently admitted this own-build
    // artifact. Computing its digest is not downloaded-release authorization.
    let staged = WorkerRuntimeV1::stage_authorized_local_build(
        checked(worker),
        hasher.finalize().into(),
        checked(bubblewrap),
        BWRAP_SHA256,
    );
    if staged.is_err() {
        diagnostic_worker_admission("WORKER_STAGE");
    }
    checked(staged)
}

fn diagnostic_worker_admission(stage: &'static str) {
    if std::env::var_os("WOBBEGONG_DIAG_NATIVE_FILE_PREPARE_FENCE").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        panic!("NATIVE_WORKER_ADMISSION_AT_{stage}");
    }
}

#[derive(Clone, Copy)]
enum Source {
    Dm(DurableOperationId),
    Ack(DurableOperationId),
}

impl Source {
    fn operation(self) -> DurableOperationId {
        match self {
            Self::Dm(operation) | Self::Ack(operation) => operation,
        }
    }
}

async fn call(
    controller: &Controller,
    case: &Case,
    source: Source,
    action: CarrierCallKind,
    now_ms: u64,
) -> OwnedCarrierStateV1 {
    match source {
        Source::Dm(operation) => {
            let routes = [case.fixture.sender.route()];
            let request = reply_request(case, &routes, 181, NEXT_BODY);
            checked(match controller {
                Controller::First(owner) => {
                    owner
                        .dispatch_retained_dm_v1(&request, operation, action, now_ms)
                        .await
                }
                Controller::Recovered(owner) => {
                    owner
                        .dispatch_retained_dm_v1(&request, operation, action, now_ms)
                        .await
                }
            })
        }
        Source::Ack(_) => {
            let request = case.intent.request();
            checked(match controller {
                Controller::First(owner) => {
                    owner
                        .dispatch_retained_incoming_ack_v1(&request, action, now_ms)
                        .await
                }
                Controller::Recovered(owner) => {
                    owner
                        .dispatch_retained_incoming_ack_v1(&request, action, now_ms)
                        .await
                }
            })
        }
    }
}

pub(in super::super) async fn reap(observer: &mut ManagedCarrierCleanupV1) {
    loop {
        match checked(observer.wait(Duration::from_secs(2)).await) {
            ManagedCarrierCleanupStateV1::DirectChildReaped => break,
            ManagedCarrierCleanupStateV1::OwnerLost => panic!("managed cleanup owner lost"),
            _ => println!("WBG_NATIVE_MANAGED_CLEANUP_PENDING"),
        }
    }
    sleep(Duration::from_millis(50)).await;
    assert!(
        processes::observe().is_ok_and(|value| value.total == 0 && value.grandchild == 0),
        "fixed managed process survived cleanup"
    );
}

async fn export_file(
    controller: &Controller,
    case: &Case,
    source: Source,
) -> Result<SealedSubmission, crate::integration_evidence::NativeLifecycleErrorV1> {
    match source {
        Source::Dm(operation) => {
            let routes = [case.fixture.sender.route()];
            let request = reply_request(case, &routes, 181, NEXT_BODY);
            match controller {
                Controller::First(owner) => {
                    owner
                        .export_retained_file_dm_v1(&request, operation, 800)
                        .await
                }
                Controller::Recovered(owner) => {
                    owner
                        .export_retained_file_dm_v1(&request, operation, 800)
                        .await
                }
            }
        }
        Source::Ack(_) => {
            let request = case.intent.request();
            match controller {
                Controller::First(owner) => {
                    owner
                        .export_retained_file_incoming_ack_v1(&request, 800)
                        .await
                }
                Controller::Recovered(owner) => {
                    owner
                        .export_retained_file_incoming_ack_v1(&request, 800)
                        .await
                }
            }
        }
    }
}

async fn export_package(
    controller: &Controller,
    case: &Case,
    source: Source,
) -> Result<
    crate::integration_evidence::EncodedEncryptedFilePackageV1,
    crate::integration_evidence::NativeLifecycleErrorV1,
> {
    match source {
        Source::Dm(operation) => {
            let routes = [case.fixture.sender.route()];
            let request = reply_request(case, &routes, 181, NEXT_BODY);
            match controller {
                Controller::First(owner) => {
                    owner
                        .export_retained_file_package_dm_v1(&request, operation, 800)
                        .await
                }
                Controller::Recovered(owner) => {
                    owner
                        .export_retained_file_package_dm_v1(&request, operation, 800)
                        .await
                }
            }
        }
        Source::Ack(_) => {
            let request = case.intent.request();
            match controller {
                Controller::First(owner) => {
                    owner
                        .export_retained_file_package_incoming_ack_v1(&request, 800)
                        .await
                }
                Controller::Recovered(owner) => {
                    owner
                        .export_retained_file_package_incoming_ack_v1(&request, 800)
                        .await
                }
            }
        }
    }
}

async fn open_package_with_recipient_custody(
    case: &Case,
    package: &crate::integration_evidence::EncodedEncryptedFilePackageV1,
    expected: &SealedSubmission,
) {
    use crate::integration_evidence::{MAX_FILE_PACKAGE_BYTES_V1, NativeFilePackageOpenRequestV1};
    let route = case.fixture.sender.route();
    let request = checked(NativeFilePackageOpenRequestV1::new(
        package.as_bytes(),
        &route,
        checked(ExpiryBucket::new(800)),
        MAX_FILE_PACKAGE_BYTES_V1,
    ));
    let mut recipient = Owner::open(&case.fixture.sender).await;
    // Only the endpoint's scoped native key path is used; the fixture does not
    // extract or serialize recipient private material to open this package.
    let opened = checked(match &mut recipient {
        Owner::First(owner) => owner.open_file_package_v1(&request).await.map_err(|_| ()),
        Owner::Recovered(owner) => owner.open_file_package_v1(&request).await.map_err(|_| ()),
    });
    assert_eq!(opened.submissions().len(), 1);
    assert!(
        opened.submissions()[0].eq(expected),
        "native package changed the original submission"
    );
    recipient.lock();
    recipient.assert_cleared(false);
    incoming_released(case.fixture.sender.id).await;
}

// Controller construction is outside the requester; moving it into a local task
// makes panic/abort drop its binding while the outer task still drives cleanup.
fn report_managed_dispatch_mode(mode: &'static str) {
    match mode {
        "submit" => eprintln!("NATIVE_MANAGED_DISPATCH_MODE_SUBMIT"),
        "cached" => eprintln!("NATIVE_MANAGED_DISPATCH_MODE_CACHED"),
        "panic" => eprintln!("NATIVE_MANAGED_DISPATCH_MODE_PANIC"),
        "abort" => eprintln!("NATIVE_MANAGED_DISPATCH_MODE_ABORT"),
        _ => eprintln!("NATIVE_MANAGED_DISPATCH_MODE_UNKNOWN"),
    }
}

async fn attach_with_fixed_diagnostic(
    controller: &Controller,
    proxy: ManagedCarrierProxyV1,
) -> Result<(), crate::integration_evidence::NativeLifecycleErrorV1> {
    eprintln!("NATIVE_MANAGED_DISPATCH_ATTACH_START");
    let result = match controller {
        Controller::First(owner) => owner.attach_supervised_carrier_v1(proxy).await,
        Controller::Recovered(owner) => owner.attach_supervised_carrier_v1(proxy).await,
    };
    eprintln!(
        "{}",
        if result.is_ok() {
            "NATIVE_MANAGED_DISPATCH_ATTACH_ACCEPTED"
        } else {
            "NATIVE_MANAGED_DISPATCH_ATTACH_REFUSED"
        }
    );
    if let Err(error) = &result {
        eprintln!(
            "{}",
            match error {
                crate::integration_evidence::NativeLifecycleErrorV1::NotReady =>
                    "NATIVE_MANAGED_DISPATCH_ATTACH_ERROR_NOT_READY",
                crate::integration_evidence::NativeLifecycleErrorV1::Stopped =>
                    "NATIVE_MANAGED_DISPATCH_ATTACH_ERROR_STOPPED",
                crate::integration_evidence::NativeLifecycleErrorV1::Interrupted =>
                    "NATIVE_MANAGED_DISPATCH_ATTACH_ERROR_INTERRUPTED",
                crate::integration_evidence::NativeLifecycleErrorV1::Busy =>
                    "NATIVE_MANAGED_DISPATCH_ATTACH_ERROR_BUSY",
                crate::integration_evidence::NativeLifecycleErrorV1::Session(_) =>
                    "NATIVE_MANAGED_DISPATCH_ATTACH_ERROR_SESSION",
                crate::integration_evidence::NativeLifecycleErrorV1::RecoveredSession(_) =>
                    "NATIVE_MANAGED_DISPATCH_ATTACH_ERROR_RECOVERED_SESSION",
                _ => "NATIVE_MANAGED_DISPATCH_ATTACH_ERROR_OTHER",
            }
        );
    }
    result
}

async fn dispatch_with_progress(
    controller: &Controller,
    case: &Case,
    source: Source,
    action: CarrierCallKind,
    now_ms: u64,
    stage: &'static str,
) -> OwnedCarrierStateV1 {
    eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_{stage}_START");
    let result = call(controller, case, source, action, now_ms).await;
    eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_{stage}_RETURNED");
    result
}

async fn dispatch_and_validate(
    controller: &Controller,
    case: &Case,
    source: Source,
    mode: &'static str,
) -> OwnedCarrierStateV1 {
    let (action, clock) = if mode == "cached" {
        (CarrierCallKind::Reconcile, 10_000)
    } else {
        (CarrierCallKind::Submit, 800)
    };
    let result =
        dispatch_with_progress(controller, case, source, action, clock, "INITIAL_CALL").await;
    let OwnedCarrierStateV1::Definitive(Reconciliation::Accepted(receipt)) = result else {
        panic!("native managed dispatch did not accept");
    };
    assert_eq!(receipt.operation_id(), source.operation());
    assert_eq!(receipt.evidence(), CarrierEvidence::Accepted);
    eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_RECEIPT_VALIDATED");
    for (index, action) in [CarrierCallKind::Submit, CarrierCallKind::Reconcile]
        .into_iter()
        .enumerate()
    {
        let repeated = dispatch_with_progress(
            controller,
            case,
            source,
            action,
            10_000,
            if index == 0 {
                "REPLAY_SUBMIT"
            } else {
                "REPLAY_RECONCILE"
            },
        )
        .await;
        assert_eq!(repeated, result);
        eprintln!(
            "{}",
            if index == 0 {
                "NATIVE_MANAGED_DISPATCH_PROGRESS_REPLAY_SUBMIT_VALIDATED"
            } else {
                "NATIVE_MANAGED_DISPATCH_PROGRESS_REPLAY_RECONCILE_VALIDATED"
            }
        );
    }
    result
}

async fn export_file_with_progress(
    controller: &Controller,
    case: &Case,
    source: Source,
    stage: &'static str,
) -> SealedSubmission {
    eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_{stage}_START");
    let result = export_file(controller, case, source).await;
    eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_{stage}_RETURNED");
    if let Err(error) = &result {
        eprintln!(
            "{}",
            match error {
                crate::integration_evidence::NativeLifecycleErrorV1::InvalidIdleTimeout => {
                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_INVALID_IDLE_TIMEOUT"
                }
                crate::integration_evidence::NativeLifecycleErrorV1::Busy => {
                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_BUSY"
                }
                crate::integration_evidence::NativeLifecycleErrorV1::NotReady => {
                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_NOT_READY"
                }
                crate::integration_evidence::NativeLifecycleErrorV1::Interrupted => {
                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_INTERRUPTED"
                }
                crate::integration_evidence::NativeLifecycleErrorV1::Stopped => {
                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_STOPPED"
                }
                crate::integration_evidence::NativeLifecycleErrorV1::Session(error) =>
                    match error {
                        crate::integration_evidence::NativeFirstDeviceError::Endpoint(error) => {
                            use crate::integration_evidence::FirstDeviceError;
                            match error {
                                FirstDeviceError::Unavailable => {
                                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_SESSION_ENDPOINT_UNAVAILABLE"
                                }
                                FirstDeviceError::Fenced => {
                                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_SESSION_ENDPOINT_FENCED"
                                }
                                FirstDeviceError::AlreadyInitialized => {
                                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_SESSION_ENDPOINT_ALREADY_INITIALIZED"
                                }
                                FirstDeviceError::NotPristine => {
                                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_SESSION_ENDPOINT_NOT_PRISTINE"
                                }
                                FirstDeviceError::EntropyUnavailable => {
                                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_SESSION_ENDPOINT_ENTROPY_UNAVAILABLE"
                                }
                                FirstDeviceError::InvalidState => {
                                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_SESSION_ENDPOINT_INVALID_STATE"
                                }
                                FirstDeviceError::CommitRejected => {
                                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_SESSION_ENDPOINT_COMMIT_REJECTED"
                                }
                            }
                        }
                        crate::integration_evidence::NativeFirstDeviceError::Storage(_) => {
                            "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_SESSION_STORAGE"
                        }
                    },
                crate::integration_evidence::NativeLifecycleErrorV1::RecoveredSession(_) => {
                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_RECOVERED_SESSION"
                }
                crate::integration_evidence::NativeLifecycleErrorV1::RoleDenied => {
                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_ROLE_DENIED"
                }
                crate::integration_evidence::NativeLifecycleErrorV1::FileIo(_) => {
                    "NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_ERROR_FILE_IO"
                }
            }
        );
    }
    let submission = checked(result);
    eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_{stage}_ACCEPTED");
    submission
}

async fn export_package_with_progress(
    controller: &Controller,
    case: &Case,
    source: Source,
    stage: &'static str,
) -> crate::integration_evidence::EncodedEncryptedFilePackageV1 {
    eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_PACKAGE_EXPORT_{stage}_START");
    let result = export_package(controller, case, source).await;
    eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_PACKAGE_EXPORT_{stage}_RETURNED");
    let package = checked(result);
    eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_PACKAGE_EXPORT_{stage}_ACCEPTED");
    package
}

async fn controller_case(
    local: &LocalSet,
    case: Rc<Case>,
    source: Source,
    mode: &'static str,
) -> Option<OwnedCarrierStateV1> {
    report_managed_dispatch_mode(mode);
    let artifact = runtime(); // synchronous admission before opening custody
    let expected_file = dispatch_stored(&case)
        .await
        .exact_attempt(source.operation(), 1)
        .expect("retained native file source missing")
        .clone();
    let (controller, observation) = Controller::new(local, case.fixture.receiver.kind);
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    let deadlines = checked(WorkerDeadlinesV1::new(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    ));
    let (proxy, mut cleanup) = checked(ManagedCarrierProxyV1::spawn_in(local, artifact, deadlines));
    let (entered, ready) = tokio::sync::oneshot::channel();
    let mut task = local.spawn_local(async move {
        controller.unlock(&case.fixture.receiver).await;
        let attachment = attach_with_fixed_diagnostic(&controller, proxy).await;
        checked(attachment);
        checked(entered.send(()));
        if mode == "abort" {
            std::future::pending::<()>().await;
        }
        assert_ne!(mode, "panic", "fixed native requester panic");
        // A fresh worker has no operation cache. Reopened reconciliation at an
        // expired transport clock must still return the persisted acceptance.
        let result = dispatch_and_validate(&controller, &case, source, mode).await;
        if mode == "submit" {
            for index in 0..2 {
                let stage = if index == 0 { "FIRST" } else { "SECOND" };
                let exported =
                    export_file_with_progress(&controller, &case, source, stage).await;
                assert!(exported == expected_file, "native file export substituted retained bytes");
                eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_FILE_EXPORT_{stage}_VALIDATED");
            }
            let first = export_package_with_progress(&controller, &case, source, "FIRST").await;
            let second = export_package_with_progress(&controller, &case, source, "SECOND").await;
            assert!(!first.as_bytes().eq(second.as_bytes()), "fresh package encryption was reused");
            eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_PACKAGES_DISTINCT");
            eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_PACKAGE_OPEN_FIRST_START");
            open_package_with_recipient_custody(&case, &first, &expected_file).await;
            eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_PACKAGE_OPEN_FIRST_RETURNED");
            eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_PACKAGE_OPEN_SECOND_START");
            open_package_with_recipient_custody(&case, &second, &expected_file).await;
            eprintln!("NATIVE_MANAGED_DISPATCH_PROGRESS_PACKAGE_OPEN_SECOND_RETURNED");
            let (guard, mut reached) = recovery_faults::arm(Point::FileExportPrepared);
            let mut pending = Box::pin(export_file(&controller, &case, source));
            tokio::select! {
                value = &mut reached => checked(value),
                _ = &mut pending => panic!("native export missed cancellation cut"),
                () = sleep(Duration::from_secs(5)) => panic!("native export preparation did not finish"),
            }
            observation.lock();
            assert!(matches!(checked(timeout(Duration::from_secs(5), pending).await),
                Err(crate::integration_evidence::NativeLifecycleErrorV1::Interrupted)));
            drop(guard);
            incoming_released(case.fixture.receiver.id).await;
        } else {
            assert_eq!(mode, "cached");
            // A fresh volatile worker has no staged submission. Persisted
            // acceptance is not permission to invent output or blindly restage.
            assert!(export_file(&controller, &case, source).await.is_err());
            incoming_released(case.fixture.receiver.id).await;
        }
        controller.shutdown().await;
        result
    });
    let entered = matches!(timeout(CASE_BOUND, ready).await, Ok(Ok(())));
    if mode == "abort" || !entered {
        task.abort();
    }
    let result = if let Ok(value) = timeout(CASE_BOUND, &mut task).await {
        Some(value)
    } else {
        task.abort();
        let _ = task.await;
        None
    };
    // No requester assertion or test timeout may discard this cleanup owner.
    // The separate outer PID namespace is an additional harness-loss boundary,
    // never a journal takeover capability or production process supervisor.
    reap(&mut cleanup).await;
    assert!(entered, "requester did not reach authenticated readiness");
    let result = result.expect("native managed requester exceeded its bound");
    match mode {
        "panic" => assert!(result.is_err_and(|error| error.is_panic())),
        "abort" => assert!(result.is_err_and(|error| error.is_cancelled())),
        _ => return Some(checked(result)),
    }
    None
}

#[test]
fn native_managed_dispatch_custody_roundtrip() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_MANAGED_DISPATCH_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(READY).expect("explicit private native campaign required");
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
                let case = Rc::new(checked(
                    timeout(
                        CASE_BOUND,
                        Box::pin(Case::new(&root, 3200 + 3 * index, kind)),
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
                assert_eq!(
                    controller_case(&local, Rc::clone(&case), source, "cached").await,
                    Some(result)
                );
                same_model(&after, &dispatch_stored(&case).await);
                for mode in ["abort", "panic"] {
                    assert!(
                        controller_case(&local, Rc::clone(&case), source, mode)
                            .await
                            .is_none()
                    );
                    same_model(&after, &dispatch_stored(&case).await);
                }
                index += 1;
            }
        }
        assert_eq!(index, 4);
    });
    complete(&root, READY, b"native-managed-dispatch-v2:4:8:8\n");
}
