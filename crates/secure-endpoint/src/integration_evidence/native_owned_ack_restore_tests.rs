//! Fresh native execution required; these fixtures are not portable acceptance.
use super::*;

const RESTORE: &str = "native-owned-ack-restore-roundtrip.ready";
const CANCEL: &str = "native-owned-ack-restore-cancellation.ready";
const LIFECYCLE: &str = "native-owned-ack-restore-lifecycle.ready";

async fn controller_restore(
    controller: &Controller,
    claim: OpaqueStateHandle,
) -> Result<OwnedIncomingAckOutcomeV1, NativeLifecycleErrorV1> {
    let at = checked(ExpiryBucket::new(800));
    match controller {
        Controller::First(owner) => owner.restore_queued_ack_v1(claim, at).await,
        Controller::Recovered(owner) => owner.restore_queued_ack_v1(claim, at).await,
    }
}

async fn lifecycle_restore(root: &Path, id: u16, kind: Kind, revoke: bool, local: &LocalSet) {
    // Destroy the original intent/request before entering either public facade.
    let (fixture, packet, original, before, claim) = {
        let case = Box::pin(Case::new(root, id, kind)).await;
        let original = case.queue().await;
        let before = case.stored().await;
        verify_ack(&case, &original, &before).await;
        let claim = case.intent.claim;
        let Case {
            fixture, packet, ..
        } = case;
        (fixture, packet, original, before, claim)
    };
    let (controller, observer) = Controller::new(local, kind);
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    controller.unlock(&fixture.receiver).await;
    if revoke {
        let (guard, reached) = recovery_faults::revoke_checked_incoming_ack(observer.clone());
        assert!(matches!(
            controller_restore(&controller, claim).await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
        checked(checked(timeout(BOUND, reached).await));
        drop(guard);
        incoming_released(fixture.receiver.id).await;
        controller.assert_locked();
        assert_refused(kind, controller_restore(&controller, claim).await, false);
        for observation in [
            NativeLifecycleObservationV1::Unknown,
            NativeLifecycleObservationV1::SessionLocked,
        ] {
            observer.observe(observation);
            tokio::task::yield_now().await;
            assert!(matches!(
                controller_restore(&controller, claim).await,
                Err(NativeLifecycleErrorV1::NotReady)
            ));
            controller.assert_locked();
        }
        observer.observe(NativeLifecycleObservationV1::Active);
        tokio::task::yield_now().await;
        assert_refused(kind, controller_restore(&controller, claim).await, false);
        controller.assert_locked();
        unchanged(&before.base, &stored(&fixture.receiver, &packet).await.base);
        controller.unlock(&fixture.receiver).await;
    }
    let restored = checked(controller_restore(&controller, claim).await);
    same_queue(&original, &restored);
    assert!(restored.is_duplicate());
    assert!(!restored.may_report_local_durable());
    controller.shutdown().await;
    incoming_released(fixture.receiver.id).await;
    let after = stored(&fixture.receiver, &packet).await;
    matches_stored(&restored, &after);
    unchanged(&before.base, &after.base);
    // A fresh owner must recover the same ACK after the first owner shuts down.
    let (reopened, observer) = Controller::new(local, kind);
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    reopened.unlock(&fixture.receiver).await;
    same_queue(
        &original,
        &checked(controller_restore(&reopened, claim).await),
    );
    reopened.shutdown().await;
    incoming_released(fixture.receiver.id).await;
    unchanged(&before.base, &stored(&fixture.receiver, &packet).await.base);
    fixture.released().await;
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires explicit native disposable-root opt-ins and terminal marker verification"]
async fn native_ack_restore_lifecycle_publication_and_same_poll_revocation() {
    let Some(root) = test_root(LIFECYCLE) else {
        return;
    };
    let local = LocalSet::new();
    let mut index = 0_u16;
    for kind in [Kind::First, Kind::Recovered] {
        for revoke in [false, true] {
            let id = 1160 + index * 3;
            checked(
                timeout(
                    CASE_BOUND,
                    local.run_until(Box::pin(lifecycle_restore(&root, id, kind, revoke, &local))),
                )
                .await,
            );
            index += 1;
        }
    }
    assert_eq!(index, 4);
    complete(
        &root,
        LIFECYCLE,
        b"native-owned-ack-restore-lifecycle-v1:4\n",
    );
}

// Fixed numeric diagnostics only; all files live inside original owned scratch.
fn phase(root: &Path, id: u16, step: u8) {
    assert!(matches!(
        id,
        1000 | 1003 | 1030 | 1033 | 1036 | 1039 | 1042 | 1045 | 1048 | 1051
    ));
    assert!(step <= 31);
    // These transient observations are read after the child exits; they do not
    // certify crash durability. Keep completion markers on complete(), but do
    // not add a storage flush to every observed step inside the case deadline.
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(format!("native-ack-restore-{id}-{step}.phase"))),
    );
    checked(file.write_all(b"native-ack-restore-phase-v1\n"));
}

// Setup observations only for this campaign's fixed IDs; other fixtures emit nothing.
pub(super) fn setup_phase(root: &Path, id: u16, step: u8) {
    if matches!(
        id,
        1000 | 1003 | 1030 | 1033 | 1036 | 1039 | 1042 | 1045 | 1048 | 1051
    ) {
        assert!((20..=29).contains(&step));
        phase(root, id, step);
    }
}

async fn owner_restore(
    owner: &mut Owner,
    claim: OpaqueStateHandle,
    at: ExpiryBucket,
) -> Result<OwnedIncomingAckOutcomeV1, NativeLifecycleErrorV1> {
    match owner {
        Owner::First(owner) => owner
            .restore_queued_ack_v1(claim, at)
            .await
            .map_err(NativeLifecycleErrorV1::Session),
        Owner::Recovered(owner) => owner
            .restore_queued_ack_v1(claim, at)
            .await
            .map_err(NativeLifecycleErrorV1::RecoveredSession),
    }
}

async fn roundtrip(root: &Path, id: u16, kind: Kind) {
    phase(root, id, 0);
    let (fixture, packet, original, before, claim) = {
        let case = Box::pin(Case::new(root, id, kind)).await;
        phase(root, id, 1);
        let original = case.queue().await;
        phase(root, id, 2);
        let before = case.stored().await;
        phase(root, id, 3);
        verify_ack(&case, &original, &before).await;
        phase(root, id, 4);
        let claim = case.intent.claim;
        let Case {
            fixture, packet, ..
        } = case;
        (fixture, packet, original, before, claim)
    };
    phase(root, id, 5);
    for iteration in 0..2 {
        let mut owner = Owner::open(&fixture.receiver).await;
        phase(root, id, 6 + iteration * 4);
        let restored =
            checked(owner_restore(&mut owner, claim, checked(ExpiryBucket::new(800))).await);
        phase(root, id, 7 + iteration * 4);
        same_queue(&original, &restored);
        assert!(restored.is_duplicate());
        assert!(!restored.may_report_local_durable());
        owner.lock();
        owner.assert_cleared(false);
        assert_refused(
            kind,
            owner_restore(&mut owner, claim, checked(ExpiryBucket::new(800))).await,
            false,
        );
        incoming_released(fixture.receiver.id).await;
        phase(root, id, 8 + iteration * 4);
        unchanged(&before.base, &stored(&fixture.receiver, &packet).await.base);
        phase(root, id, 9 + iteration * 4);
    }
    for (iteration, (selected, at)) in (0_u8..).zip([
        (
            checked(OpaqueStateHandle::from_opaque_bytes([0xe7; 32])),
            checked(ExpiryBucket::new(800)),
        ),
        (
            claim,
            checked(ExpiryBucket::new(
                original.submission().expiry().unix_ms_bucket(),
            )),
        ),
    ]) {
        let mut owner = Owner::open(&fixture.receiver).await;
        phase(root, id, 14 + iteration * 3);
        assert_refused(kind, owner_restore(&mut owner, selected, at).await, true);
        owner.assert_cleared(true);
        incoming_released(fixture.receiver.id).await;
        phase(root, id, 15 + iteration * 3);
        owner.assert_sticky(&fixture.receiver).await;
        unchanged(&before.base, &stored(&fixture.receiver, &packet).await.base);
        phase(root, id, 16 + iteration * 3);
    }
    fixture.released().await;
    phase(root, id, 30);
}

async fn cancellation(root: &Path, id: u16, kind: Kind, point: Point) {
    phase(root, id, 0);
    let (fixture, packet, original, before, claim) = {
        let case = Box::pin(Case::new(root, id, kind)).await;
        phase(root, id, 1);
        let original = case.queue().await;
        phase(root, id, 2);
        let before = case.stored().await;
        phase(root, id, 3);
        verify_ack(&case, &original, &before).await;
        phase(root, id, 4);
        let claim = case.intent.claim;
        let Case {
            fixture, packet, ..
        } = case;
        (fixture, packet, original, before, claim)
    };
    phase(root, id, 5);
    let at = checked(ExpiryBucket::new(800));
    let mut owner = Owner::open(&fixture.receiver).await;
    phase(root, id, 6);
    cancel_at(point, owner_restore(&mut owner, claim, at)).await;
    phase(root, id, 7);
    owner.assert_cleared(true);
    incoming_released(fixture.receiver.id).await;
    assert_refused(kind, owner_restore(&mut owner, claim, at).await, true);
    phase(root, id, 8);
    owner.assert_sticky(&fixture.receiver).await;
    phase(root, id, 9);
    unchanged(&before.base, &stored(&fixture.receiver, &packet).await.base);
    phase(root, id, 10);
    let mut reopened = Owner::open(&fixture.receiver).await;
    phase(root, id, 11);
    same_queue(
        &original,
        &checked(owner_restore(&mut reopened, claim, at).await),
    );
    phase(root, id, 12);
    reopened.lock();
    incoming_released(fixture.receiver.id).await;
    phase(root, id, 13);
    let after = stored(&fixture.receiver, &packet).await;
    phase(root, id, 14);
    matches_stored(&original, &after);
    unchanged(&before.base, &after.base);
    fixture.released().await;
    phase(root, id, 30);
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires explicit native disposable-root opt-ins and terminal marker verification"]
async fn native_ack_restore_without_original_request_roundtrip() {
    let Some(root) = test_root(RESTORE) else {
        return;
    };
    for (kind, id) in [(Kind::First, 1000), (Kind::Recovered, 1003)] {
        let outcome = timeout(CASE_BOUND, Box::pin(roundtrip(&root, id, kind))).await;
        if outcome.is_err() {
            phase(&root, id, 31);
        }
        checked(outcome);
    }
    complete(&root, RESTORE, b"native-owned-ack-restore-roundtrip-v1:2\n");
}

#[tokio::test(flavor = "current_thread")]
#[ignore = "requires explicit native disposable-root opt-ins and terminal marker verification"]
async fn native_ack_restore_cancellation_cut_matrix() {
    let Some(root) = test_root(CANCEL) else {
        return;
    };
    let mut index = 0_u16;
    for kind in [Kind::First, Kind::Recovered] {
        for point in [
            Point::IncomingAckBegun,
            Point::IncomingAckPrepared,
            Point::IncomingAckCommitResolved,
            Point::IncomingAckChecked,
        ] {
            let id = 1030_u16.checked_add(index.checked_mul(3).unwrap()).unwrap();
            let outcome = timeout(CASE_BOUND, Box::pin(cancellation(&root, id, kind, point))).await;
            if outcome.is_err() {
                phase(&root, id, 31);
            }
            checked(outcome);
            index += 1;
        }
    }
    assert_eq!(index, 8);
    complete(
        &root,
        CANCEL,
        b"native-owned-ack-restore-cancellation-v1:8\n",
    );
}
