//! Actual native attachment/read deadlines; no simulated clock or desktop claim.
use super::*;
use crate::integration_evidence::file_io_linux::asynchronous::deadline_fixture_in;
use std::pin::Pin;
use std::time::Instant as WallInstant;
use tokio::sync::oneshot;

const READY_DEADLINE: &str = "native-file-readiness-deadline.ready";
const IDLE: Duration = Duration::from_secs(3);
const OPERATION: Duration = Duration::from_secs(30);

#[derive(Clone, Copy)]
enum Loss {
    Caller,
    ControllerTask,
    Observer,
    SourceLost,
    Lock,
}

async fn attaching(
    controller: &Controller,
    owner: ManagedFilePackageIoV1,
) -> Result<(), NativeLifecycleErrorV1> {
    match controller {
        Controller::First(value) => value.attach_file_io_v1(owner).await,
        Controller::Recovered(value) => value.attach_file_io_v1(owner).await,
    }
}

async fn two_cuts<T: Future>(
    retained: oneshot::Receiver<()>,
    opened: oneshot::Receiver<()>,
    pending: &mut Pin<Box<T>>,
) {
    let reached = async {
        checked(retained.await);
        checked(opened.await);
    };
    tokio::select! { biased;
        () = reached => {},
        _ = pending => panic!("attachment finished before both ownership/readiness cuts"),
        () = sleep(Duration::from_secs(5)) => panic!("attachment missed its two real cuts"),
    }
}

fn revoked(controller: &Controller, source_lost: bool) {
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

fn exact_file(path: &Path, source: Source, original: &EncodedEncryptedFilePackageV1) {
    let bytes = checked(
        checked(LinuxFilePackageDirectoryV1::open(path))
            .read_package(name(source), MAX_FILE_PACKAGE_BYTES_V1),
    );
    assert!(
        bytes.as_bytes() == original.as_bytes(),
        "native deadline changed retained package"
    );
    assert_eq!(checked(std::fs::read_dir(path)).count(), 1);
}

async fn positive(
    local: &LocalSet,
    case: &PackageCase,
    source: Source,
    path: &Path,
    before: &Snapshot,
) {
    unchanged_snapshot(before, &snapshot(case, source).await);
    let party = &case.base.fixture.receiver;
    let (controller, _observation, cleanup) = start_files(local, party, path).await;
    exact_candidate(
        &opened_file(&controller, case, source).await,
        case.expected(source),
    );
    stop_files(controller, party, cleanup).await;
    unchanged_snapshot(before, &snapshot(case, source).await);
}

async fn attachment_loss(
    local: &LocalSet,
    case: &PackageCase,
    path: &Path,
    point: WorkPoint,
    loss: Loss,
) {
    let party = &case.base.fixture.receiver;
    let (controller, observation) = start(local, party).await;
    let mut observation = Some(observation);
    let (signal, opened) = oneshot::channel();
    let (send, wait) = std::sync::mpsc::sync_channel(1);
    let release = Release(Some(send));
    let (owner, mut cleanup) = checked(paused_fixture_in(local, path, point, signal, wait));
    let (guard, retained) = recovery_faults::observe_file_attachment();
    let controller = if matches!(loss, Loss::ControllerTask) {
        // The requester task owns the controller; no hidden Rc keeps it alive.
        let task = local.spawn_local(async move { attaching(&controller, owner).await });
        let mut task = Box::pin(task);
        two_cuts(retained, opened, &mut task).await;
        task.as_ref().abort();
        assert!(matches!(checked(timeout(BOUND, task).await), Err(error) if error.is_cancelled()));
        None
    } else {
        let mut pending = Box::pin(attaching(&controller, owner));
        two_cuts(retained, opened, &mut pending).await;
        if matches!(loss, Loss::Caller) {
            drop(pending);
        } else {
            match loss {
                Loss::Observer => drop(observation.take()),
                Loss::SourceLost => observation
                    .as_ref()
                    .unwrap()
                    .observe(NativeLifecycleObservationV1::SourceLost),
                Loss::Lock => observation.as_ref().unwrap().lock(),
                Loss::Caller | Loss::ControllerTask => unreachable!(),
            }
            assert!(matches!(
                checked(timeout(BOUND, pending).await),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
        }
        Some(controller)
    };
    drop(guard);
    incoming_released(party.id).await;
    if let Some(controller) = &controller {
        revoked(
            controller,
            matches!(loss, Loss::Observer | Loss::SourceLost),
        );
    }
    // Before explicit controller shutdown, native custody is gone but the actual
    // directory-open closure remains blocked and independently owned.
    assert_eq!(
        checked(cleanup.wait(Duration::from_millis(5)).await),
        FilePackageIoCleanupStateV1::CleanupPending
    );
    drop(release);
    drain(&mut cleanup).await;
    if let Some(controller) = controller {
        assert!(
            checked(timeout(BOUND, physical_open(&controller, case, Source::Dm)).await).is_err()
        );
        stop(controller, party).await;
    }
    drop(observation);
}

async fn attachment_group(root: &Path, id: u16, kind: Kind, local: &LocalSet) {
    let case = Box::pin(PackageCase::new(root, id, kind)).await;
    let path = files(root, id);
    let original = case.package(Source::Dm);
    checked(
        checked(LinuxFilePackageDirectoryV1::open(&path)).export_new(name(Source::Dm), &original),
    );
    let before = snapshot(&case, Source::Dm).await;
    for point in [WorkPoint::BeforeOpen, WorkPoint::AfterOpen] {
        for loss in [
            Loss::Caller,
            Loss::ControllerTask,
            Loss::Observer,
            Loss::SourceLost,
            Loss::Lock,
        ] {
            attachment_loss(local, &case, &path, point, loss).await;
            positive(local, &case, Source::Dm, &path, &before).await;
            exact_file(&path, Source::Dm, &original);
        }
    }
    case.base.fixture.released().await;
}

async fn start_deadline(
    local: &LocalSet,
    party: &Party,
    idle: Duration,
) -> (Controller, NativeLifecycleObserverV1, WallInstant) {
    let (controller, observation) = match party.kind {
        Kind::First => {
            let (value, observer) = checked(NativeLifecycleControllerV1::start_in(local, idle));
            (Controller::First(value), observer)
        }
        Kind::Recovered => {
            let (value, observer) =
                checked(NativeRecoveredLifecycleControllerV1::start_in(local, idle));
            (Controller::Recovered(value), observer)
        }
    };
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    // Unlock sets the core idle deadline after this timestamp. No Activity,
    // observer change or simulated clock advancement occurs during the test.
    let before_unlock = WallInstant::now();
    checked(timeout(BOUND, controller.unlock(party)).await);
    (controller, observation, before_unlock)
}

async fn elapsed_cut(
    local: &LocalSet,
    case: &PackageCase,
    source: Source,
    path: &Path,
    operation: bool,
    point: WorkPoint,
) {
    let party = &case.base.fixture.receiver;
    let idle = if operation {
        Duration::from_secs(120)
    } else {
        IDLE
    };
    let (controller, _observation, before_unlock) = start_deadline(local, party, idle).await;
    let (signal, mut reached) = oneshot::channel();
    let (send, wait) = std::sync::mpsc::sync_channel(1);
    let release = Release(Some(send));
    let (owner, mut cleanup) = checked(if operation {
        assert_eq!(point, WorkPoint::AfterCall);
        deadline_fixture_in(local, path, signal, wait)
    } else {
        paused_fixture_in(local, path, point, signal, wait)
    });
    attach(&controller, owner).await;
    let admitted = WallInstant::now();
    let mut pending = Box::pin(physical_open(&controller, case, source));
    tokio::select! { biased;
        value = &mut reached => checked(value),
        _ = &mut pending => panic!("deadline finished before actual file-work cut"),
        () = sleep(Duration::from_secs(5)) => panic!("deadline missed actual file-work cut"),
    }
    let limit = if operation {
        Duration::from_secs(40)
    } else {
        Duration::from_secs(8)
    };
    assert!(matches!(
        checked(timeout(limit, pending).await),
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    if operation {
        // This cannot be the much later idle deadline or a shortened fixture
        // timeout. The actual file closure is still held by the 45-second gate.
        assert!(admitted.elapsed() >= OPERATION);
        assert!(before_unlock.elapsed() < idle);
    } else {
        assert!(before_unlock.elapsed() >= IDLE);
        assert!(admitted.elapsed() < OPERATION);
    }
    incoming_released(party.id).await;
    controller.assert_locked();
    assert_eq!(
        checked(cleanup.wait(Duration::from_millis(5)).await),
        FilePackageIoCleanupStateV1::CleanupPending
    );
    // Custody release/refusal does not certify termination of a blocking syscall.
    drop(release);
    drain(&mut cleanup).await;
    assert!(checked(timeout(BOUND, physical_open(&controller, case, source)).await).is_err());
    stop(controller, party).await;
}

async fn deadline_group(root: &Path, id: u16, kind: Kind, source: Source, local: &LocalSet) {
    let case = Box::pin(PackageCase::new(root, id, kind)).await;
    let path = files(root, id);
    let original = case.package(source);
    checked(checked(LinuxFilePackageDirectoryV1::open(&path)).export_new(name(source), &original));
    let before = snapshot(&case, source).await;
    for (operation, point) in [
        (false, WorkPoint::BeforeCall),
        (false, WorkPoint::AfterCall),
        (true, WorkPoint::AfterCall),
    ] {
        elapsed_cut(local, &case, source, &path, operation, point).await;
        positive(local, &case, source, &path, &before).await;
        exact_file(&path, source, &original);
    }
    case.base.fixture.released().await;
}

#[test]
fn native_file_readiness_deadlines() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_FILE_READINESS_TEST").as_deref()
        != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(READY_DEADLINE)
        .expect("explicit private native file readiness campaign required");
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        for (id, kind) in [(6600, Kind::First), (6620, Kind::Recovered)] {
            checked(
                timeout(
                    Duration::from_secs(45),
                    Box::pin(attachment_group(&root, id, kind, &local)),
                )
                .await,
            );
        }
        for (id, kind, source) in [
            (6700, Kind::First, Source::Dm),
            (6720, Kind::First, Source::Ack),
            (6740, Kind::Recovered, Source::Dm),
            (6760, Kind::Recovered, Source::Ack),
        ] {
            checked(
                timeout(
                    Duration::from_secs(60),
                    Box::pin(deadline_group(&root, id, kind, source, &local)),
                )
                .await,
            );
        }
    });
    complete(
        &root,
        READY_DEADLINE,
        b"native-file-readiness-deadline-v1:20:8:4:32\n",
    );
}
