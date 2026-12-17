//! Opt-in joined physical-file/native-custody evidence; synthetic data only.
//! No network/file-carrier-worker, durable package intent or power-loss claim.
use super::*;
use crate::integration_evidence::file_io_linux::asynchronous::{WorkPoint, paused_fixture_in};
use crate::integration_evidence::{
    FilePackageIoCleanupStateV1, FilePackageIoCleanupV1, FilePackageIoOutcomeV1,
    FilePackageIoRequestV1, FilePackagePublicationV1, FilePackageReconciliationV1,
    LinuxFilePackageDirectoryV1, ManagedFilePackageIoV1, NativeFilePackagePathRequestV1,
};
use std::fs::DirBuilder;
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;

const PHYSICAL_READY: &str = "native-file-package-io.ready";

#[path = "native_file_package_rejection_tests.rs"]
mod rejection_tests;

#[path = "native_file_readiness_tests.rs"]
mod readiness_tests;

fn files(root: &Path, id: u16) -> PathBuf {
    let path = root.join(format!("package-files-{id}"));
    checked(DirBuilder::new().mode(0o700).create(&path));
    path
}
fn name(source: Source) -> &'static str {
    match source {
        Source::Dm => "dm.wbg",
        Source::Ack => "ack.wbg",
    }
}
async fn attach(controller: &Controller, owner: ManagedFilePackageIoV1) {
    checked(match controller {
        Controller::First(value) => value.attach_file_io_v1(owner).await,
        Controller::Recovered(value) => value.attach_file_io_v1(owner).await,
    });
}
async fn start_files(
    local: &LocalSet,
    party: &Party,
    path: &Path,
) -> (
    Controller,
    NativeLifecycleObserverV1,
    FilePackageIoCleanupV1,
) {
    let (controller, observation) = start(local, party).await;
    let (owner, cleanup) = checked(ManagedFilePackageIoV1::spawn_in(local, path));
    attach(&controller, owner).await;
    (controller, observation, cleanup)
}
async fn drain(cleanup: &mut FilePackageIoCleanupV1) {
    assert_eq!(
        checked(cleanup.wait(BOUND).await),
        FilePackageIoCleanupStateV1::OperationsDrained
    );
}
async fn stop_files(controller: Controller, party: &Party, mut cleanup: FilePackageIoCleanupV1) {
    stop(controller, party).await;
    drain(&mut cleanup).await;
}
async fn io(
    controller: &Controller,
    request: &FilePackageIoRequestV1<'_>,
) -> Result<FilePackageIoOutcomeV1, NativeLifecycleErrorV1> {
    match controller {
        Controller::First(value) => value.file_io_v1(request).await,
        Controller::Recovered(value) => value.file_io_v1(request).await,
    }
}
async fn physical_open(
    controller: &Controller,
    case: &PackageCase,
    source: Source,
) -> Result<OpenedEncryptedFilePackageV1, NativeLifecycleErrorV1> {
    let request = checked(NativeFilePackagePathRequestV1::new(
        name(source),
        case.route(source),
        checked(ExpiryBucket::new(800)),
        MAX_FILE_PACKAGE_BYTES_V1,
    ));
    match controller {
        Controller::First(value) => value.open_file_package_from_file_v1(&request).await,
        Controller::Recovered(value) => value.open_file_package_from_file_v1(&request).await,
    }
}
async fn opened_file(
    controller: &Controller,
    case: &PackageCase,
    source: Source,
) -> OpenedEncryptedFilePackageV1 {
    checked(checked(
        timeout(BOUND, physical_open(controller, case, source)).await,
    ))
}

async fn source_files(local: &LocalSet, case: &PackageCase, source: Source, path: &Path) {
    let original = case.package(source);
    let before = snapshot(case, source).await;
    let party = &case.base.fixture.receiver;
    let (controller, _observation, cleanup) = start_files(local, party, path).await;
    let request = checked(FilePackageIoRequestV1::export(name(source), &original));
    assert_eq!(
        checked(checked(timeout(BOUND, io(&controller, &request)).await)).publication(),
        Some(FilePackagePublicationV1::PublishedAndSynced)
    );
    let read = opened_file(&controller, case, source).await;
    exact_candidate(&read, case.expected(source));
    stop_files(controller, party, cleanup).await;
    // File publication and package opening did not mutate the native repository.
    unchanged_snapshot(&before, &snapshot(case, source).await);

    let (controller, _observation, cleanup) = start_files(local, party, path).await;
    let read = opened_file(&controller, case, source).await;
    let first = applied(
        &controller,
        case,
        source,
        exact_candidate(&read, case.expected(source)),
    )
    .await;
    assert!(!first.duplicate());
    let read = opened_file(&controller, case, source).await;
    first.same(
        &applied(
            &controller,
            case,
            source,
            exact_candidate(&read, case.expected(source)),
        )
        .await,
    );
    stop_files(controller, party, cleanup).await;
    let settled = snapshot(case, source).await;
    advanced(source, &before, &settled, &first, case);

    let (controller, _observation, cleanup) = start_files(local, party, path).await;
    let read = opened_file(&controller, case, source).await;
    first.same(
        &applied(
            &controller,
            case,
            source,
            exact_candidate(&read, case.expected(source)),
        )
        .await,
    );
    stop_files(controller, party, cleanup).await;
    unchanged_snapshot(&settled, &snapshot(case, source).await);
    let directory = checked(LinuxFilePackageDirectoryV1::open(path));
    let retained = checked(directory.read_package(name(source), MAX_FILE_PACKAGE_BYTES_V1));
    assert!(
        retained.as_bytes().eq(original.as_bytes()),
        "physical package changed across retries"
    );
}
async fn roundtrip_files(root: &Path, id: u16, kind: Kind, local: &LocalSet) {
    let case = Box::pin(PackageCase::new(root, id, kind)).await;
    let path = files(root, id);
    source_files(local, &case, Source::Ack, &path).await;
    source_files(local, &case, Source::Dm, &path).await;
    case.base.fixture.released().await;
}

struct Release(Option<std::sync::mpsc::SyncSender<()>>);
impl Drop for Release {
    fn drop(&mut self) {
        if let Some(send) = self.0.take() {
            let _ = send.try_send(());
        }
    }
}

async fn lock_file_job(
    root: &Path,
    id: u16,
    kind: Kind,
    point: WorkPoint,
    read: bool,
    local: &LocalSet,
) {
    let case = Box::pin(PackageCase::new(root, id, kind)).await;
    let path = files(root, id);
    let original = case.package(Source::Dm);
    if read {
        checked(
            checked(LinuxFilePackageDirectoryV1::open(&path))
                .export_new(name(Source::Dm), &original),
        );
    }
    let before = snapshot(&case, Source::Dm).await;
    let party = &case.base.fixture.receiver;
    let (controller, observation) = start(local, party).await;
    let (send, mut reached) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::sync_channel(1);
    let release = Release(Some(release));
    let (owner, mut cleanup) = checked(paused_fixture_in(local, &path, point, send, wait));
    attach(&controller, owner).await;
    let operation = async {
        if read {
            physical_open(&controller, &case, Source::Dm)
                .await
                .map(|_| ())
        } else {
            let request = checked(FilePackageIoRequestV1::export(name(Source::Dm), &original));
            io(&controller, &request).await.map(|_| ())
        }
    };
    let mut pending = Box::pin(operation);
    tokio::select! {
        value = &mut reached => checked(value),
        _ = &mut pending => panic!("native file operation missed its blocking cut"),
        () = sleep(Duration::from_secs(5)) => panic!("native file operation did not reach its blocking cut"),
    }
    observation.lock();
    assert!(matches!(
        checked(timeout(BOUND, pending).await),
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    incoming_released(party.id).await;
    controller.assert_locked();
    assert_eq!(
        checked(cleanup.wait(Duration::from_millis(5)).await),
        FilePackageIoCleanupStateV1::CleanupPending
    );
    assert!(checked(timeout(BOUND, physical_open(&controller, &case, Source::Dm)).await).is_err());
    // Cancellation released custody and refused publication while the actual
    // keyless blocking closure was still gated. Releasing it may finish a write.
    drop(release);
    drain(&mut cleanup).await;
    stop_files(controller, party, cleanup).await;
    unchanged_snapshot(&before, &snapshot(&case, Source::Dm).await);
    let directory = checked(LinuxFilePackageDirectoryV1::open(&path));
    assert_eq!(
        checked(directory.reconcile_export(name(Source::Dm), &original)),
        FilePackageReconciliationV1::PublishedExactAndSynced
    );
    case.base.fixture.released().await;
}

#[test]
fn native_file_package_io_roundtrip() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_FILE_IO_TEST").as_deref() != Some(OsStr::new("1")) {
        return;
    }
    let root =
        test_root(PHYSICAL_READY).expect("explicit private native file I/O campaign required");
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        Box::pin(roundtrip_files(&root, 4700, Kind::First, &local)).await;
        Box::pin(roundtrip_files(&root, 4720, Kind::Recovered, &local)).await;
        for (id, kind, point, read) in [
            (4740, Kind::First, WorkPoint::BeforeCall, false),
            (4750, Kind::First, WorkPoint::AfterCall, false),
            (4760, Kind::First, WorkPoint::AfterCall, true),
            (4770, Kind::Recovered, WorkPoint::BeforeCall, false),
            (4780, Kind::Recovered, WorkPoint::AfterCall, false),
            (4790, Kind::Recovered, WorkPoint::AfterCall, true),
        ] {
            Box::pin(lock_file_job(&root, id, kind, point, read, &local)).await;
        }
    });
    complete(&root, PHYSICAL_READY, b"native-file-package-io-v1:4:8:6\n");
}
