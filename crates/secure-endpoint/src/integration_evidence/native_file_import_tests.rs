//! Opt-in genuine native file-worker ingress. Only fixed synthetic endpoint data.
//! Cleanup ownership outlives requester failure; lock cuts precede native commit.

use super::super::carrier_dispatch_tests::managed_tests::{reap, runtime};
use super::*;
use crate::integration_evidence::ManagedCarrierProxyV1;
use std::rc::Rc;
use wobbegong_carrier_host::WorkerDeadlinesV1;

#[path = "native_file_import_crash_tests.rs"]
mod crash_tests;

const READY: &str = "native-file-import.ready";

struct ImportCase {
    base: ReceivedCase,
    dm: Packet,
}

impl ImportCase {
    async fn new(root: &Path, id: u16, kind: Kind) -> Self {
        let base = Box::pin(ReceivedCase::new(root, id, kind)).await;
        // The genuine signed ACK and this later DM have not been received by
        // the target. Existing fixtures that already consume a DM are not a
        // substitute for proving a fresh import advances the native repository.
        let dm = base.fixture.send(173, false).await;
        Self { base, dm }
    }
}

#[derive(Clone, Copy)]
enum Source {
    Dm,
    Ack,
}

enum Outcome {
    Dm(OwnedIncomingOutcomeV1),
    Ack(OwnedReceivedAckOutcomeV1),
}

impl Outcome {
    fn duplicate(&self) -> bool {
        match self {
            Self::Dm(value) => value.is_duplicate(),
            Self::Ack(value) => value.is_duplicate(),
        }
    }

    fn same(&self, retry: &Self) {
        match (self, retry) {
            (Self::Dm(first), Self::Dm(retry)) => same_outcome(first, retry),
            (Self::Ack(first), Self::Ack(retry)) => same_received(first, retry),
            _ => panic!("native file import returned a different receipt kind"),
        }
    }
}

async fn import(
    controller: &Controller,
    case: &ImportCase,
    source: Source,
) -> Result<Outcome, NativeLifecycleErrorV1> {
    match source {
        Source::Dm => {
            let request = case.dm.request();
            match controller {
                Controller::First(owner) => owner.import_file_and_commit_dm_v1(&request).await,
                Controller::Recovered(owner) => owner.import_file_and_commit_dm_v1(&request).await,
            }
            .map(Outcome::Dm)
        }
        Source::Ack => {
            let request = case.base.ack.input.request();
            match controller {
                Controller::First(owner) => owner.import_file_and_commit_ack_v1(&request).await,
                Controller::Recovered(owner) => owner.import_file_and_commit_ack_v1(&request).await,
            }
            .map(Outcome::Ack)
        }
    }
}

#[derive(Clone, Copy)]
enum Mode {
    Fresh,
    Retry,
    Lock,
}

async fn lock_cut(
    controller: &Controller,
    observation: &NativeLifecycleObserverV1,
    case: &ImportCase,
    source: Source,
) {
    let (guard, mut reached) = recovery_faults::arm(Point::FileImportCompared);
    let mut pending = Box::pin(import(controller, case, source));
    tokio::select! {
        value = &mut reached => checked(value),
        _ = &mut pending => panic!("native file import missed cancellation cut"),
        () = sleep(Duration::from_secs(5)) => panic!("native file comparison did not finish"),
    }
    observation.lock();
    assert!(matches!(
        checked(timeout(BOUND, pending).await),
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    drop(guard);
    incoming_released(case.base.fixture.receiver.id).await;
    match controller {
        Controller::First(owner) => assert_eq!(owner.state(), FirstDeviceUnlockStateV1::Fenced),
        Controller::Recovered(owner) => {
            assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
        }
    }
    // Lock is not an implicit restart or reauthentication capability.
    assert!(import(controller, case, source).await.is_err());
}

// The requester cannot drop the outer cleanup observer. On a lock cut the
// worker must be reaped while the controller remains alive, before shutdown.
async fn controller_case(
    local: &LocalSet,
    case: Rc<ImportCase>,
    source: Source,
    mode: Mode,
) -> Option<Outcome> {
    let artifact = runtime();
    let (controller, observation) = Controller::new(local, case.base.fixture.receiver.kind);
    observation.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    let deadlines = checked(WorkerDeadlinesV1::new(
        Duration::from_secs(5),
        Duration::from_secs(5),
        Duration::from_secs(5),
    ));
    let (proxy, mut cleanup) = checked(ManagedCarrierProxyV1::spawn_in(local, artifact, deadlines));
    let (cleanup_requested, request_cleanup) = tokio::sync::oneshot::channel();
    let (cleanup_finished, finish_cleanup) = tokio::sync::oneshot::channel();
    let mut task = local.spawn_local(async move {
        controller.unlock(&case.base.fixture.receiver).await;
        checked(match &controller {
            Controller::First(owner) => owner.attach_supervised_carrier_v1(proxy).await,
            Controller::Recovered(owner) => owner.attach_supervised_carrier_v1(proxy).await,
        });
        let result = if matches!(mode, Mode::Lock) {
            lock_cut(&controller, &observation, &case, source).await;
            checked(cleanup_requested.send(()));
            checked(finish_cleanup.await);
            None
        } else {
            let first = checked(import(&controller, &case, source).await);
            assert_eq!(first.duplicate(), matches!(mode, Mode::Retry));
            if matches!(mode, Mode::Fresh) {
                first.same(&checked(import(&controller, &case, source).await));
            }
            drop(cleanup_requested);
            Some(first)
        };
        controller.shutdown().await;
        result
    });
    let reached = timeout(CASE_BOUND, request_cleanup).await;
    if reached.is_err() {
        task.abort();
    }
    // Assertion/timeout during observation cannot unwind the cleanup-driving
    // LocalSet while the still-live requester is waiting for this handshake.
    let mut event_cleanup = cleanup.clone();
    let mut observation_task = local.spawn_local(async move { reap(&mut event_cleanup).await });
    let event_reaped = if let Ok(result) = timeout(BOUND, &mut observation_task).await {
        result.is_ok()
    } else {
        observation_task.abort();
        let _ = observation_task.await;
        false
    };
    let _ = cleanup_finished.send(());
    let result = if let Ok(result) = timeout(CASE_BOUND, &mut task).await {
        Some(result)
    } else {
        task.abort();
        let _ = task.await;
        None
    };
    if !event_reaped {
        // Requester shutdown/drop now drives fallback cleanup. Preserve the
        // original observation failure, even if fallback eventually succeeds.
        // The outer PID namespace remains harness-loss containment only.
        let fallback = local.spawn_local(async move { reap(&mut cleanup).await });
        let _ = fallback.await;
    }
    assert!(
        event_reaped,
        "native import failed to reap before requester shutdown"
    );
    assert!(
        reached.is_ok(),
        "native import requester exceeded cleanup bound"
    );
    checked(result.expect("native import requester exceeded its bound"))
}

async fn roundtrip(root: &Path, id: u16, kind: Kind, local: &LocalSet) {
    let case = Rc::new(Box::pin(ImportCase::new(root, id, kind)).await);
    let before_ack = case.base.read(&case.base.ack).await;
    let ack = controller_case(local, Rc::clone(&case), Source::Ack, Mode::Fresh)
        .await
        .unwrap();
    let after_ack = case.base.read(&case.base.ack).await;
    advanced_received(&before_ack, &after_ack);
    let Outcome::Ack(ref value) = ack else {
        unreachable!()
    };
    received_matches(value, &after_ack, &case.base.ack);

    let before_dm = case.base.fixture.receiver.stored(&case.dm).await;
    let dm = controller_case(local, Rc::clone(&case), Source::Dm, Mode::Fresh)
        .await
        .unwrap();
    let after_dm = case.base.fixture.receiver.stored(&case.dm).await;
    advanced_once(&before_dm, &after_dm, false);
    let Outcome::Dm(ref value) = dm else {
        unreachable!()
    };
    receipt_matches(value, &after_dm, &case.dm);

    // Fresh controller, reopened custody and an empty newly started worker.
    let settled = case.base.read(&case.base.ack).await;
    for (source, original) in [(Source::Ack, ack), (Source::Dm, dm)] {
        original.same(
            &controller_case(local, Rc::clone(&case), source, Mode::Retry)
                .await
                .unwrap(),
        );
        same_received_store(&settled, &case.base.read(&case.base.ack).await);
        unchanged(
            &after_dm,
            &case.base.fixture.receiver.stored(&case.dm).await,
        );
    }
    case.base
        .assert_original_retries(&case.base.ack, &settled)
        .await;
    case.base.fixture.released().await;
}

async fn cancellation(root: &Path, id: u16, kind: Kind, source: Source, local: &LocalSet) {
    let case = Rc::new(Box::pin(ImportCase::new(root, id, kind)).await);
    if matches!(source, Source::Dm) {
        // Apply the earlier genuine ACK as an explicit precondition; the DM
        // remains fresh. This does not claim out-of-order ratchet acceptance.
        assert!(!case.base.apply(&case.base.ack.input).await.is_duplicate());
    }
    let before_ack = case.base.read(&case.base.ack).await;
    let before_dm = case.base.fixture.receiver.stored(&case.dm).await;
    assert!(
        controller_case(local, Rc::clone(&case), source, Mode::Lock)
            .await
            .is_none()
    );
    same_received_store(&before_ack, &case.base.read(&case.base.ack).await);
    unchanged(
        &before_dm,
        &case.base.fixture.receiver.stored(&case.dm).await,
    );
    case.base.fixture.released().await;
}

#[test]
fn native_file_import_roundtrip() {
    if std::env::var_os("WOBBEGONG_RUN_NATIVE_FILE_IMPORT_TEST").as_deref() != Some(OsStr::new("1"))
    {
        return;
    }
    let root = test_root(READY).expect("explicit private native import campaign required");
    let executor = checked(
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build(),
    );
    let local = LocalSet::new();
    local.block_on(&executor, async {
        let mut index = 0_u16;
        for kind in [Kind::First, Kind::Recovered] {
            Box::pin(roundtrip(&root, 4300 + 3 * index, kind, &local)).await;
            index += 1;
            for source in [Source::Dm, Source::Ack] {
                cancellation(&root, 4300 + 3 * index, kind, source, &local).await;
                index += 1;
            }
        }
        assert_eq!(index, 6);
    });
    complete(&root, READY, b"native-file-import-v1:4:8:4\n");
}
