//! Genuine prepared-file lifecycle losses, not process death or desktop events.
//! Preparation workers are reaped before these worker-free file operations.
use super::*;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

const LOSS_READY: &str = "native-prepared-file-loss.ready";

#[derive(Clone, Copy)]
enum Loss {
    Caller,
    ControllerTask,
    Observer,
    SourceLost,
    Lock,
}

struct Release(Option<std::sync::mpsc::SyncSender<()>>);
impl Drop for Release {
    fn drop(&mut self) {
        if let Some(send) = self.0.take() {
            let _ = send.try_send(());
        }
    }
}

fn pending_once<T>(future: Pin<&mut impl Future<Output = T>>) {
    assert!(matches!(
        future.poll(&mut Context::from_waker(Waker::noop())),
        Poll::Pending
    ));
}

async fn manifest(controller: &Controller) -> Result<DeviceManifest, NativeLifecycleErrorV1> {
    match controller {
        Controller::First(value) => value.manifest().await,
        Controller::Recovered(value) => value.manifest().await,
    }
}

async fn drain(cleanup: &mut FilePackageIoCleanupV1) {
    assert_eq!(
        checked(cleanup.wait(BOUND).await),
        FilePackageIoCleanupStateV1::OperationsDrained
    );
}

fn assert_revoked(controller: &Controller, source_lost: bool) {
    if source_lost {
        match controller {
            Controller::First(value) => {
                assert_eq!(value.state(), FirstDeviceUnlockStateV1::Unavailable);
            }
            Controller::Recovered(value) => {
                assert_eq!(value.state(), RecoveredDeviceUnlockStateV1::Unavailable);
            }
        }
    } else {
        controller.assert_locked();
    }
}

async fn reached_cut<T>(reached: &mut tokio::sync::oneshot::Receiver<()>, pending: &mut Pin<Box<T>>)
where
    T: Future,
{
    checked(
        timeout(Duration::from_secs(5), async {
            tokio::select! { biased;
                reached = reached => checked(reached),
                _ = pending => panic!("prepared loss missed the real file-job cut"),
            }
        })
        .await,
    );
}

fn exact_bytes(files: &Path, name: &str, expected: &PreparedFileExportV1) {
    let package = checked(
        checked(LinuxFilePackageDirectoryV1::open(files))
            .read_package(name, MAX_FILE_PACKAGE_BYTES_V1),
    );
    assert!(
        package.as_bytes() == expected.package().as_bytes(),
        "prepared lifecycle loss changed physical package"
    );
}

async fn reconcile_completed(
    local: &LocalSet,
    case: &Case,
    source: Source,
    files: &Path,
    name: &str,
    expected: &PreparedFileExportV1,
) {
    let (controller, _observation, cleanup) = start_files(local, case, files).await;
    same_prepared(expected, &checked(inspect(&controller, source).await));
    let result = applied_file(
        &controller,
        expected,
        name,
        NativePreparedFileActionV1::Reconcile,
    )
    .await;
    assert_eq!(
        result.file_result().reconciliation(),
        Some(FilePackageReconciliationV1::PublishedExactAndSynced)
    );
    stop(controller, case.fixture.receiver.id, cleanup).await;
    exact_bytes(files, name, expected);
}

#[allow(clippy::too_many_lines)] // One bounded loss with independent custody and job-drain observations.
async fn publication_loss(
    local: &LocalSet,
    case: &Case,
    source: Source,
    files: &Path,
    expected: &PreparedFileExportV1,
    cut: (usize, WorkPoint, Loss),
) {
    let (index, point, loss) = cut;
    let name = format!("lost-{index:02}.wbg");
    let before = dispatch_stored(case).await;
    let party = &case.fixture.receiver;
    let (controller, observer) = Controller::new(local, party.kind);
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    controller.unlock(party).await;
    let mut observer = Some(observer);
    let (send, mut reached) = tokio::sync::oneshot::channel();
    let (release, wait) = std::sync::mpsc::sync_channel(1);
    let release = Release(Some(release));
    let (owner, mut cleanup) = checked(paused_fixture_in(local, files, point, send, wait));
    attach(&controller, owner).await;
    let controller = if matches!(loss, Loss::ControllerTask) {
        let operation = expected.operation();
        let name = name.clone();
        // This task owns both the controller and its pending borrowed request.
        // Aborting it models losing the requester/controller together, while the
        // outer LocalSet and separately held file-cleanup observer stay alive.
        let mut task = local.spawn_local(async move {
            file_call(
                &controller,
                operation,
                &name,
                NativePreparedFileActionV1::Publish,
            )
            .await
        });
        checked(
            timeout(Duration::from_secs(5), async {
                tokio::select! { biased;
                    value = &mut reached => checked(value),
                    _ = &mut task => panic!("controller loss missed the real file-job cut"),
                }
            })
            .await,
        );
        task.abort();
        assert!(matches!(checked(timeout(BOUND, task).await), Err(error) if error.is_cancelled()));
        None
    } else {
        let mut pending = Box::pin(file_call(
            &controller,
            expected.operation(),
            &name,
            NativePreparedFileActionV1::Publish,
        ));
        reached_cut(&mut reached, &mut pending).await;
        if matches!(loss, Loss::Caller) {
            drop(pending);
        } else {
            match loss {
                Loss::Observer => drop(observer.take()),
                Loss::SourceLost => observer
                    .as_ref()
                    .unwrap()
                    .observe(NativeLifecycleObservationV1::SourceLost),
                Loss::Lock => observer.as_ref().unwrap().lock(),
                Loss::Caller | Loss::ControllerTask => unreachable!(),
            }
            assert!(matches!(
                checked(timeout(BOUND, pending).await),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
        }
        Some(controller)
    };
    incoming_released(party.id).await;
    if let Some(controller) = &controller {
        assert_revoked(
            controller,
            matches!(loss, Loss::Observer | Loss::SourceLost),
        );
        assert!(checked(timeout(BOUND, manifest(controller)).await).is_err());
    }
    assert_eq!(
        checked(cleanup.wait(Duration::from_millis(5)).await),
        FilePackageIoCleanupStateV1::CleanupPending
    );
    if point == WorkPoint::BeforeCall {
        assert!(
            absent(&files.join(&name)),
            "blocked before-call work already published"
        );
    } else {
        exact_bytes(files, &name, expected);
    }
    // Lost publication is not rollback. The already started closure can finish
    // after native custody was released, and must be joined before reopening.
    drop(release);
    drain(&mut cleanup).await;
    if let Some(controller) = controller {
        checked(timeout(BOUND, controller.shutdown()).await);
    }
    drop(observer);
    same_model(&before, &dispatch_stored(case).await);
    reconcile_completed(local, case, source, files, &name, expected).await;
    same_model(&before, &dispatch_stored(case).await);
}

fn prepare_buffered_action(
    files: &Path,
    name: &str,
    expected: &PreparedFileExportV1,
    action: NativePreparedFileActionV1,
) {
    match action {
        NativePreparedFileActionV1::Publish => {}
        NativePreparedFileActionV1::Reconcile => {
            checked(
                checked(LinuxFilePackageDirectoryV1::open(files))
                    .export_new(name, expected.package()),
            );
        }
        NativePreparedFileActionV1::Resume => {
            checked(write_new(
                &stage_path(files, name, expected.package().as_bytes()),
                expected.package().as_bytes(),
            ));
        }
        NativePreparedFileActionV1::Quarantine => {
            let bytes = expected.package().as_bytes();
            checked(write_new(
                &stage_path(files, name, bytes),
                &bytes[..bytes.len() / 2],
            ));
        }
    }
}

fn inspect_buffered_effect(
    files: &Path,
    name: &str,
    expected: &PreparedFileExportV1,
    action: NativePreparedFileActionV1,
) {
    if action != NativePreparedFileActionV1::Quarantine {
        exact_bytes(files, name, expected);
        return;
    }
    let stage = stage_path(files, name, expected.package().as_bytes());
    assert!(absent(&stage) && absent(&files.join(name)));
    // This action has its own fresh directory, so the sole preserved file must
    // hold exactly the staged synthetic prefix, without needing the withheld
    // quarantine receipt or exposing its sensitive local name in diagnostics.
    let entries = checked(fs::read_dir(files))
        .map(checked)
        .collect::<Vec<_>>();
    assert_eq!(entries.len(), 1);
    let uid = checked(fs::symlink_metadata(files)).uid();
    let bytes = expected.package().as_bytes();
    let prefix = &bytes[..bytes.len() / 2];
    assert!(
        checked(read_owned(&entries[0].path(), uid, prefix.len())).as_slice() == prefix,
        "buffered quarantine changed preserved prefix"
    );
}

async fn buffered_loss(
    local: &LocalSet,
    case: &Case,
    files: &Path,
    expected: &PreparedFileExportV1,
    action: NativePreparedFileActionV1,
    observer_drop: bool,
) {
    let name = "buffered.wbg";
    prepare_buffered_action(files, name, expected, action);
    let before = dispatch_stored(case).await;
    let (controller, observer, mut cleanup) = start_files(local, case, files).await;
    let mut observer = Some(observer);
    let mut buffered = Box::pin(file_call(&controller, expected.operation(), name, action));
    pending_once(buffered.as_mut());
    // A later successful native Manifest proves the owner completed the file
    // operation while its original caller remained unpolled. File errors revoke
    // custody, so they cannot satisfy this barrier and masquerade as late success.
    let value = checked(checked(
        timeout(BOUND, async {
            loop {
                match manifest(&controller).await {
                    Err(NativeLifecycleErrorV1::Busy) => tokio::task::yield_now().await,
                    result => break result,
                }
            }
        })
        .await,
    ));
    assert!(
        value == *case.fixture.receiver.history.current_manifest().manifest(),
        "buffered barrier changed native identity"
    );
    inspect_buffered_effect(files, name, expected, action);
    if observer_drop {
        drop(observer.take());
    } else {
        observer.as_ref().unwrap().lock();
    }
    // Request consumption must refuse without an intervening owner turn.
    assert!(matches!(
        checked(timeout(BOUND, buffered).await),
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    incoming_released(case.fixture.receiver.id).await;
    assert_revoked(&controller, observer_drop);
    checked(timeout(BOUND, controller.shutdown()).await);
    drain(&mut cleanup).await;
    inspect_buffered_effect(files, name, expected, action);
    same_model(&before, &dispatch_stored(case).await);
}

async fn role_source_case(local: &LocalSet, root: &Path, index: u16, kind: Kind, dm: bool) {
    let directory = root.join(format!("prepared-file-loss-{index:02}"));
    checked(fs::DirBuilder::new().mode(0o700).create(&directory));
    let files = directory.join("files");
    checked(fs::DirBuilder::new().mode(0o700).create(&files));
    let case = Rc::new(Box::pin(Case::new(&directory, 6200 + index * 3, kind)).await);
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
    let (_, prepared) = run(local, Rc::clone(&case), source, None, None).await;
    let prepared = prepared.expect("genuine retained loss-fixture preparation missing");
    let baseline = dispatch_stored(&case).await;
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
    let mut losses = 0;
    for point in [WorkPoint::BeforeCall, WorkPoint::AfterCall] {
        for loss in [
            Loss::Caller,
            Loss::ControllerTask,
            Loss::Observer,
            Loss::SourceLost,
            Loss::Lock,
        ] {
            publication_loss(
                local,
                &case,
                source,
                &files,
                &prepared,
                (losses, point, loss),
            )
            .await;
            losses += 1;
        }
    }
    assert_eq!(losses, 10);
    let mut buffered = 0;
    for action in [
        NativePreparedFileActionV1::Publish,
        NativePreparedFileActionV1::Reconcile,
        NativePreparedFileActionV1::Resume,
        NativePreparedFileActionV1::Quarantine,
    ] {
        for observer_drop in [false, true] {
            let files = directory.join(format!("buffered-{buffered:02}"));
            checked(fs::DirBuilder::new().mode(0o700).create(&files));
            buffered_loss(local, &case, &files, &prepared, action, observer_drop).await;
            buffered += 1;
        }
    }
    assert_eq!(buffered, 8);
    same_model(&baseline, &dispatch_stored(&case).await);
    let original = baseline.exact_attempt(source.operation(), 1).unwrap();
    open_package_with_recipient_custody(&case, prepared.package(), original).await;
    case.fixture.released().await;
}

#[test]
fn native_prepared_file_loss_roundtrip() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_PREPARED_FILE_LOSS_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(LOSS_READY).expect("explicit private prepared loss campaign required");
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        for (index, kind, dm) in [
            (0, Kind::First, false),
            (1, Kind::First, true),
            (2, Kind::Recovered, false),
            (3, Kind::Recovered, true),
        ] {
            checked(
                timeout(
                    Duration::from_secs(75),
                    Box::pin(role_source_case(&local, &root, index, kind, dm)),
                )
                .await,
            );
        }
    });
    assert!(processes::observe().is_ok_and(|value| value.total == 0));
    complete(&root, LOSS_READY, b"native-prepared-file-loss-v1:40:32\n");
}
