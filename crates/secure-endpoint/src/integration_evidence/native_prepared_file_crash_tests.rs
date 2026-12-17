//! Genuine SIGKILL of a worker-free file publisher, after preparation-worker reap.
//! Whole-call cuts only: not live-carrier, mid-syscall, power-loss or delivery proof.
//! Complete/partial staged-file controls below are explicitly synthetic staging.
use super::super::super::super::super::crash_tests::{
    OwnedChild, ProofError, absent, observe_and_kill, read_owned, write_new,
};
use super::*;
use crate::integration_evidence::file_io_linux::asynchronous::{WorkPoint, paused_fixture_in};
use crate::integration_evidence::{
    FilePackageIoCleanupStateV1, FilePackageIoCleanupV1, FilePackagePublicationV1,
    FilePackageReconciliationV1, LinuxFilePackageDirectoryV1, MAX_FILE_PACKAGE_BYTES_V1,
    ManagedFilePackageIoV1, NativePreparedFileActionV1, NativePreparedFileOutcomeV1,
    NativePreparedFileRequestV1,
};
use std::os::unix::fs::DirBuilderExt;
use std::process::{Command, Stdio};

#[path = "native_prepared_file_crash_validation_tests.rs"]
mod validation;

#[path = "native_prepared_file_loss_tests.rs"]
mod loss_tests;

const COMPLETION: &str = "native-prepared-file-crashes.ready";
const WORKER_NAME: &str = "integration_evidence::first_device::native_custody::recovery_tests::owned_receive_tests::ack_queue_tests::carrier_dispatch_tests::managed_tests::persisted_tests::crash_tests::native_prepared_file_crash_worker";
const CAMPAIGN_ENV: &str = "WOBBEGONG_RUN_NATIVE_PREPARED_FILE_CRASH_TEST";
const WORKER_ENV: &str = "WOBBEGONG_NATIVE_PREPARED_FILE_CRASH_WORKER";
const INDEX_ENV: &str = "WOBBEGONG_NATIVE_PREPARED_FILE_CRASH_INDEX";
const CASES: usize = 8;
const INPUT_BYTES: usize = 41;
const READY_BOUND: Duration = Duration::from_secs(45);
const FILE_NAME: &str = "prepared.wbg";

struct Scenario {
    id: u16,
    receiver_id: u16,
    kind: Kind,
    dm: bool,
    point: WorkPoint,
}
fn scenario(index: usize) -> Result<Scenario, ProofError> {
    if index >= CASES {
        return Err(ProofError::Invalid);
    }
    let kind = if index < 4 {
        Kind::First
    } else {
        Kind::Recovered
    };
    let id = 5600 + 3 * u16::try_from(index).map_err(|_| ProofError::Invalid)?;
    Ok(Scenario {
        id,
        receiver_id: id + u16::from(matches!(kind, Kind::Recovered)),
        kind,
        dm: (index / 2) % 2 == 1,
        point: if index.is_multiple_of(2) {
            WorkPoint::BeforeCall
        } else {
            WorkPoint::AfterCall
        },
    })
}
fn parse_index(raw: &str) -> Result<usize, ProofError> {
    let index = raw.parse::<usize>().map_err(|_| ProofError::Invalid)?;
    scenario(index)?;
    if index.to_string() != raw {
        return Err(ProofError::Invalid);
    }
    Ok(index)
}
fn encode_input(
    index: usize,
    operation: DurableOperationId,
) -> Result<Zeroizing<Vec<u8>>, ProofError> {
    scenario(index)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(INPUT_BYTES));
    bytes.extend_from_slice(b"WBGFCR01");
    bytes.push(u8::try_from(index).map_err(|_| ProofError::Invalid)?);
    bytes.extend_from_slice(&operation.as_bytes());
    decode_input(&bytes, index)?;
    Ok(bytes)
}
fn decode_input(bytes: &[u8], index: usize) -> Result<DurableOperationId, ProofError> {
    scenario(index)?;
    if bytes.len() != INPUT_BYTES || &bytes[..8] != b"WBGFCR01" || usize::from(bytes[8]) != index {
        return Err(ProofError::Invalid);
    }
    DurableOperationId::from_opaque_bytes(bytes[9..41].try_into().map_err(|_| ProofError::Invalid)?)
        .map_err(|_| ProofError::Invalid)
}
fn ready_bytes(index: usize, input: &[u8]) -> Result<Vec<u8>, ProofError> {
    decode_input(input, index)?;
    let mut ready = Vec::with_capacity(INPUT_BYTES);
    ready.extend_from_slice(b"WBGFCK01");
    ready.push(u8::try_from(index).map_err(|_| ProofError::Invalid)?);
    ready.extend_from_slice(&Sha256::digest(input));
    Ok(ready)
}

async fn file_call(
    controller: &Controller,
    operation: DurableOperationId,
    name: &str,
    action: NativePreparedFileActionV1,
) -> Result<NativePreparedFileOutcomeV1, NativeLifecycleErrorV1> {
    let request = checked(NativePreparedFileRequestV1::new(operation, name, action));
    match controller {
        Controller::First(owner) => owner.prepared_file_io_v1(&request).await,
        Controller::Recovered(owner) => owner.prepared_file_io_v1(&request).await,
    }
}
async fn attach(controller: &Controller, files: ManagedFilePackageIoV1) {
    checked(match controller {
        Controller::First(owner) => owner.attach_file_io_v1(files).await,
        Controller::Recovered(owner) => owner.attach_file_io_v1(files).await,
    });
}
async fn stop(controller: Controller, receiver_id: u16, mut cleanup: FilePackageIoCleanupV1) {
    checked(timeout(BOUND, controller.shutdown()).await);
    assert_eq!(
        checked(cleanup.wait(BOUND).await),
        FilePackageIoCleanupStateV1::OperationsDrained
    );
    incoming_released(receiver_id).await;
}

async fn blocked_worker(
    local: &LocalSet,
    directory: &Path,
    index: usize,
    operation: DurableOperationId,
    ready: &[u8],
) {
    let scenario = checked(scenario(index));
    let (controller, observation) = Controller::new(local, scenario.kind);
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    let configuration = config(directory, scenario.receiver_id);
    checked(match &controller {
        Controller::First(owner) => owner.unlock(configuration).await,
        Controller::Recovered(owner) => owner.unlock(configuration).await,
    });
    let (send, mut reached) = tokio::sync::oneshot::channel();
    let (_release, wait) = std::sync::mpsc::sync_channel(1);
    let (files, _cleanup) = checked(paused_fixture_in(
        local,
        &directory.join("files"),
        scenario.point,
        send,
        wait,
    ));
    attach(&controller, files).await;
    let mut pending = Box::pin(file_call(
        &controller,
        operation,
        FILE_NAME,
        NativePreparedFileActionV1::Publish,
    ));
    checked(
        timeout(READY_BOUND, async {
            tokio::select! { biased;
                value = &mut reached => checked(value),
                _ = &mut pending => panic!("prepared file worker missed fixed file-job phase"),
            }
        })
        .await,
    );
    checked(write_new(&directory.join("reached"), ready));
    // The gate's release sender stays alive and never sends. BeforeCall cannot
    // reach file I/O even if its 15s gate expires (that path panics the job).
    // Fail by immediate process exit, never unwind after publishing readiness:
    // runtime destruction can wait for the gated blocking thread and would leave
    // a live-but-unwinding child with a stale marker. A non-SIGKILL exit cannot
    // satisfy the parent's exact signal/reap check. No owned future is dropped
    // between the hold deadline and this fixed subprocess-only fail-stop.
    tokio::select! {
        _ = &mut pending => std::process::exit(73),
        () = sleep(Duration::from_secs(12)) => std::process::exit(74),
    }
}

#[test]
#[ignore = "fixed private prepared-file crash subprocess only"]
fn native_prepared_file_crash_worker() {
    for key in [CAMPAIGN_ENV, WORKER_ENV] {
        assert!(
            std::env::var_os(key).as_deref() == Some(OsStr::new("1")),
            "prepared file worker opt-in required"
        );
    }
    let index = checked(parse_index(&checked(std::env::var(INDEX_ENV))));
    let root = test_root(COMPLETION).expect("private prepared file crash harness required");
    let directory = root.join(format!("native-prepared-file-crash-{index:02}"));
    let uid = checked(fs::symlink_metadata(&root)).uid();
    assert!(owned_directory(&directory, uid) && owned_directory(&directory.join("files"), uid));
    assert!(
        absent(&directory.join("reached")),
        "stale prepared file readiness"
    );
    let input = checked(read_owned(&directory.join("operation"), uid, INPUT_BYTES));
    let operation = checked(decode_input(&input, index));
    let ready = checked(ready_bytes(index, &input));
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(
        &executor,
        blocked_worker(&local, &directory, index, operation, &ready),
    );
}

async fn kill_at_phase(directory: &Path, index: usize, expected: &[u8]) {
    assert!(
        absent(&directory.join("reached")),
        "stale prepared file readiness"
    );
    let uid = checked(fs::symlink_metadata(directory)).uid();
    let mut child = OwnedChild::new(checked(
        Command::new(checked(std::env::current_exe()))
            .args(["--exact", WORKER_NAME, "--ignored", "--test-threads=1"])
            .env(WORKER_ENV, "1")
            .env(INDEX_ENV, index.to_string())
            .env_remove("WOBBEGONG_PROXY_WORKER_ARTIFACT")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            // Same fixed private group/namespace, no carrier descendants.
            .spawn(),
    ));
    checked(
        observe_and_kill(
            &mut child,
            &directory.join("reached"),
            expected,
            uid,
            READY_BOUND,
        )
        .await,
    );
    assert!(child.is_reaped(), "prepared file worker was not reaped");
    let observed = checked(read_owned(&directory.join("reached"), uid, 64));
    assert!(
        observed.as_slice() == expected,
        "prepared file readiness changed"
    );
    incoming_released(checked(scenario(index)).receiver_id).await;
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
}

fn exact_outcome(outcome: &NativePreparedFileOutcomeV1, expected: &PreparedFileExportV1) {
    assert_eq!(outcome.operation(), expected.operation());
    assert_eq!(outcome.commit(), expected.commit());
    assert!(outcome.file_result().package().is_none());
    assert_eq!(
        format!("{outcome:?}"),
        "NativePreparedFileOutcomeV1([redacted])"
    );
}
async fn applied_file(
    controller: &Controller,
    expected: &PreparedFileExportV1,
    name: &str,
    action: NativePreparedFileActionV1,
) -> NativePreparedFileOutcomeV1 {
    let outcome = checked(checked(
        timeout(
            BOUND,
            file_call(controller, expected.operation(), name, action),
        )
        .await,
    ));
    exact_outcome(&outcome, expected);
    outcome
}

// Independent fixed staging-name projection for synthetic complete/prefix
// controls. Never a production callback, unknown-writer claim or crash witness.
fn stage_path(files: &Path, name: &str, expected: &[u8]) -> PathBuf {
    let mut hash = Sha256::new();
    hash.update(b"wobbegong/file-stage/v1\0");
    hash.update(u64::try_from(name.len()).unwrap().to_be_bytes());
    hash.update(name.as_bytes());
    hash.update(expected);
    let mut stage = String::from(".wbg-stage-");
    for byte in hash.finalize() {
        checked(write!(stage, "{byte:02x}"));
    }
    files.join(stage)
}
async fn staged_controls(controller: &Controller, files: &Path, expected: &PreparedFileExportV1) {
    use NativePreparedFileActionV1::{Quarantine, Reconcile, Resume};
    let uid = checked(fs::symlink_metadata(files)).uid();
    let stage = stage_path(files, "complete.wbg", expected.package().as_bytes());
    checked(write_new(&stage, expected.package().as_bytes()));
    assert_eq!(
        applied_file(controller, expected, "complete.wbg", Reconcile)
            .await
            .file_result()
            .reconciliation(),
        Some(FilePackageReconciliationV1::StagedExact)
    );
    assert_eq!(
        applied_file(controller, expected, "complete.wbg", Resume)
            .await
            .file_result()
            .publication(),
        Some(FilePackagePublicationV1::PublishedAndSynced)
    );
    assert!(absent(&stage));
    let read = checked(
        checked(LinuxFilePackageDirectoryV1::open(files))
            .read_package("complete.wbg", MAX_FILE_PACKAGE_BYTES_V1),
    );
    assert!(
        read.as_bytes() == expected.package().as_bytes(),
        "resumed package differed"
    );
    let stage = stage_path(files, "partial.wbg", expected.package().as_bytes());
    let prefix = &expected.package().as_bytes()[..expected.package().as_bytes().len() / 2];
    checked(write_new(&stage, prefix));
    let outcome = applied_file(controller, expected, "partial.wbg", Quarantine).await;
    let receipt = outcome
        .file_result()
        .quarantine()
        .expect("native quarantine receipt missing");
    let preserved = checked(read_owned(
        &files.join(receipt.local_name()),
        uid,
        prefix.len(),
    ));
    assert!(
        preserved.as_slice() == prefix,
        "native quarantine changed bytes"
    );
    assert!(absent(&stage) && absent(&files.join("partial.wbg")));
}

async fn conflicts(local: &LocalSet, case: &Case, files: &Path, expected: &PreparedFileExportV1) {
    let path = files.join("unrelated.wbg");
    let control = b"unrelated synthetic file control\n";
    checked(write_new(&path, control));
    let before = checked(fs::symlink_metadata(&path));
    let uid = before.uid();
    let count = checked(fs::read_dir(files)).count();
    for action in [
        NativePreparedFileActionV1::Publish,
        NativePreparedFileActionV1::Reconcile,
        NativePreparedFileActionV1::Resume,
        NativePreparedFileActionV1::Quarantine,
    ] {
        // Every operation error revokes the native session and file binding.
        // A fresh controller/owner makes each action reach its own file check.
        let (controller, _observation, cleanup) = start_files(local, case, files).await;
        assert!(matches!(
            checked(
                timeout(
                    BOUND,
                    file_call(&controller, expected.operation(), "unrelated.wbg", action)
                )
                .await
            ),
            Err(NativeLifecycleErrorV1::FileIo(_))
        ));
        stop(controller, case.fixture.receiver.id, cleanup).await;
        let after = checked(fs::symlink_metadata(&path));
        assert!(
            (
                before.dev(),
                before.ino(),
                before.nlink(),
                before.len(),
                before.mode()
            ) == (
                after.dev(),
                after.ino(),
                after.nlink(),
                after.len(),
                after.mode()
            ),
            "conflict changed file identity"
        );
        assert!(
            checked(read_owned(&path, uid, INPUT_BYTES)).as_slice() == control,
            "conflict changed unrelated bytes"
        );
        assert_eq!(checked(fs::read_dir(files)).count(), count);
    }
}

async fn start_files(
    local: &LocalSet,
    case: &Case,
    files: &Path,
) -> (
    Controller,
    NativeLifecycleObserverV1,
    FilePackageIoCleanupV1,
) {
    let (controller, observation) = Controller::new(local, case.fixture.receiver.kind);
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    controller.unlock(&case.fixture.receiver).await;
    let (owner, cleanup) = checked(ManagedFilePackageIoV1::spawn_in(local, files));
    attach(&controller, owner).await;
    (controller, observation, cleanup)
}

async fn recover_files(
    local: &LocalSet,
    case: &Case,
    source: Source,
    files: &Path,
    expected: &PreparedFileExportV1,
    point: WorkPoint,
) {
    let (controller, _observation, cleanup) = start_files(local, case, files).await;
    same_prepared(expected, &checked(inspect(&controller, source).await));
    let initial = applied_file(
        &controller,
        expected,
        FILE_NAME,
        NativePreparedFileActionV1::Reconcile,
    )
    .await;
    assert_eq!(
        initial.file_result().reconciliation(),
        Some(if point == WorkPoint::BeforeCall {
            FilePackageReconciliationV1::NotObserved
        } else {
            FilePackageReconciliationV1::PublishedExactAndSynced
        })
    );
    if point == WorkPoint::BeforeCall {
        assert_eq!(
            applied_file(
                &controller,
                expected,
                FILE_NAME,
                NativePreparedFileActionV1::Publish
            )
            .await
            .file_result()
            .publication(),
            Some(FilePackagePublicationV1::PublishedAndSynced)
        );
    }
    // Repeated reconciliation never generates new package bytes or a commit.
    for _ in 0..2 {
        assert_eq!(
            applied_file(
                &controller,
                expected,
                FILE_NAME,
                NativePreparedFileActionV1::Reconcile
            )
            .await
            .file_result()
            .reconciliation(),
            Some(FilePackageReconciliationV1::PublishedExactAndSynced)
        );
    }
    staged_controls(&controller, files, expected).await;
    same_prepared(expected, &checked(inspect(&controller, source).await));
    stop(controller, case.fixture.receiver.id, cleanup).await;
    conflicts(local, case, files, expected).await;
    let (controller, _observation, cleanup) = start_files(local, case, files).await;
    let unknown = checked(DurableOperationId::from_opaque_bytes([0x65; 32]));
    assert_ne!(unknown, expected.operation());
    assert!(
        checked(
            timeout(
                BOUND,
                file_call(
                    &controller,
                    unknown,
                    "unknown.wbg",
                    NativePreparedFileActionV1::Publish
                )
            )
            .await
        )
        .is_err()
    );
    assert!(absent(&files.join("unknown.wbg")));
    stop(controller, case.fixture.receiver.id, cleanup).await;
    let read = checked(
        checked(LinuxFilePackageDirectoryV1::open(files))
            .read_package(FILE_NAME, MAX_FILE_PACKAGE_BYTES_V1),
    );
    assert!(
        read.as_bytes() == expected.package().as_bytes(),
        "recovered physical package differed"
    );
}

async fn crash_case(local: &LocalSet, root: &Path, index: usize) {
    let scenario = checked(scenario(index));
    let directory = root.join(format!("native-prepared-file-crash-{index:02}"));
    checked(fs::DirBuilder::new().mode(0o700).create(&directory));
    let files = directory.join("files");
    checked(fs::DirBuilder::new().mode(0o700).create(&files));
    let case = Rc::new(Box::pin(Case::new(&directory, scenario.id, scenario.kind)).await);
    assert_eq!(case.fixture.receiver.id, scenario.receiver_id);
    let source = if scenario.dm {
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
    // The reusable parent preparation helper owns and reaps its managed worker
    // before return. The subsequent publisher subprocess has only file threads.
    let (_, prepared) = run(local, Rc::clone(&case), source, None, Some(index)).await;
    let prepared = prepared.expect("genuine retained preparation missing");
    let before = dispatch_stored(&case).await;
    let original = before.exact_attempt(source.operation(), 1).unwrap().clone();
    let record = before.file_export_intent(source.operation()).unwrap();
    assert_eq!(record.commit(), prepared.commit());
    assert!(
        record.intent().package().as_bytes() == prepared.package().as_bytes(),
        "retained record differed from preparation"
    );
    let input = checked(encode_input(index, source.operation()));
    let ready = checked(ready_bytes(index, &input));
    checked(write_new(&directory.join("operation"), &input));
    let uid = checked(fs::symlink_metadata(&directory)).uid();
    assert!(
        checked(read_owned(&directory.join("operation"), uid, INPUT_BYTES)) == input,
        "prepared operation changed before child admission"
    );
    case.fixture.released().await;
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
    kill_at_phase(&directory, index, &ready).await;
    same_model(&before, &dispatch_stored(&case).await);
    recover_files(local, &case, source, &files, &prepared, scenario.point).await;
    same_model(&before, &dispatch_stored(&case).await);
    open_package_with_recipient_custody(&case, prepared.package(), &original).await;
    // Reopen again with a fresh controller and no carrier worker after file work.
    reopened(local, &case, source, Some(&prepared), true).await;
    same_model(&before, &dispatch_stored(&case).await);
    assert!(
        checked(read_owned(&directory.join("operation"), uid, INPUT_BYTES)) == input,
        "prepared operation changed across recovery"
    );
    case.fixture.released().await;
}

#[test]
fn native_prepared_file_crash_roundtrip() {
    if std::env::var_os(CAMPAIGN_ENV).as_deref() != Some(OsStr::new("1")) {
        return;
    }
    let root = test_root(COMPLETION).expect("explicit private prepared file campaign required");
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        let mut completed_cases = 0;
        for index in 0..CASES {
            checked(
                timeout(
                    Duration::from_secs(90),
                    Box::pin(crash_case(&local, &root, index)),
                )
                .await,
            );
            completed_cases += 1;
        }
        assert_eq!(completed_cases, 8);
    });
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
    complete(
        &root,
        COMPLETION,
        b"native-prepared-file-crashes-v1:8:8:8\n",
    );
}
