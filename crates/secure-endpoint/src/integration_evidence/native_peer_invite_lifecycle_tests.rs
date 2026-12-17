//! Extra native checks inside each private peer initialization stage.
//! Manual trusted observations are not actual desktop lock/suspend evidence.
use super::*;
use crate::integration_evidence::{
    NativeLifecycleControllerV1, NativeLifecycleErrorV1, NativeLifecycleObservationV1,
};
use std::future::Future;
use std::task::{Context, Waker};
use std::time::Duration;
use tokio::task::LocalSet;
use wobbegong_secure_identity::ExpiringContactInviteV1;

fn pending_once<T>(operation: std::pin::Pin<&mut impl Future<Output = T>>) {
    assert!(
        operation
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending(),
        "native invite request did not queue"
    );
}

pub(super) async fn exercise(
    party: &Party,
    request: &ContactInviteRequestV1,
) -> ExpiringContactInviteV1 {
    let local = LocalSet::new();
    checked(
        tokio::time::timeout(
            Duration::from_secs(60),
            local.run_until(Box::pin(run(party, request, &local))),
        )
        .await,
    )
}

async fn start(
    party: &Party,
    local: &LocalSet,
) -> (
    NativeLifecycleControllerV1,
    crate::integration_evidence::NativeLifecycleObserverV1,
) {
    let (controller, observer) = checked(NativeLifecycleControllerV1::start_in(
        local,
        Duration::from_secs(60),
    ));
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    checked(controller.unlock(party.config.clone()).await);
    (controller, observer)
}

async fn run(
    party: &Party,
    request: &ContactInviteRequestV1,
    local: &LocalSet,
) -> ExpiringContactInviteV1 {
    let before = local_model_digest(party).await;
    let mut interrupted = 0;
    for point in [
        Point::ContactInviteBegun,
        Point::ContactInvitePrepared,
        Point::ContactInviteChecked,
    ] {
        for observation in [
            NativeLifecycleObservationV1::SessionLocked,
            NativeLifecycleObservationV1::Suspending,
        ] {
            let (controller, observer) = start(party, local).await;
            let (guard, mut reached) = recovery_faults::arm(point);
            let mut operation = Box::pin(controller.issue_contact_invite_v1(request));
            tokio::select! {
                result = &mut reached => checked(result),
                _ = &mut operation => panic!("native invite finished before cancellation cut"),
                () = tokio::time::sleep(Duration::from_secs(10)) => panic!("native invite cut was not reached"),
            }
            observer.observe(observation);
            assert!(matches!(
                checked(tokio::time::timeout(Duration::from_secs(5), operation).await),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            drop(guard);
            // The paused native future has dropped before owner cleanup/reply.
            incoming_released(party.id).await;
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Fenced);
            assert!(
                checked(
                    tokio::time::timeout(
                        Duration::from_secs(5),
                        controller.issue_contact_invite_v1(request),
                    )
                    .await
                )
                .is_err()
            );
            controller.shutdown().await;
            assert!(
                before == local_model_digest(party).await,
                "lifecycle invite cancellation changed store"
            );
            interrupted += 1;
        }
    }
    assert_eq!(interrupted, 6);

    let (controller, observer) = start(party, local).await;
    let (guard, reached) = recovery_faults::revoke_checked_contact_invite(observer.clone());
    assert!(matches!(
        controller.issue_contact_invite_v1(request).await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    checked(checked(
        tokio::time::timeout(Duration::from_secs(10), reached).await,
    ));
    drop(guard);
    incoming_released(party.id).await;
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
    controller.shutdown().await;
    assert!(
        before == local_model_digest(party).await,
        "same-poll invite revocation changed store"
    );

    let (controller, observer) = start(party, local).await;
    let mut buffered = Box::pin(controller.issue_contact_invite_v1(request));
    pending_once(buffered.as_mut());
    // Complete a later real owner command without polling the original caller.
    // FIFO execution + successful custody/history read proves issuance finished
    // with a retained unlocked owner. Busy means only the one queue slot is full;
    // the invitation itself is never restarted or re-enqueued.
    let manifest = checked(
        tokio::time::timeout(Duration::from_secs(10), async {
            loop {
                match controller.manifest().await {
                    Err(NativeLifecycleErrorV1::Busy) => tokio::task::yield_now().await,
                    result => break checked(result),
                }
            }
        })
        .await,
    );
    assert!(
        manifest == *party.history.current_manifest().manifest(),
        "queued manifest changed local identity"
    );
    observer.lock();
    // No owner turn is needed to suppress this already-buffered native result.
    assert!(matches!(
        buffered.await,
        Err(NativeLifecycleErrorV1::Interrupted)
    ));
    incoming_released(party.id).await;
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
    controller.shutdown().await;
    assert!(
        before == local_model_digest(party).await,
        "buffered invite refusal changed store"
    );

    positive(party, request, local, before).await
}

async fn positive(
    party: &Party,
    request: &ContactInviteRequestV1,
    local: &LocalSet,
    before: [u8; 32],
) -> ExpiringContactInviteV1 {
    let (controller, observer) = start(party, local).await;
    let invite = checked(controller.issue_contact_invite_v1(request).await);
    let next = checked(controller.issue_contact_invite_v1(request).await);
    assert!(
        invite.material() != next.material(),
        "lifecycle invite entropy repeated"
    );
    let root = party.contact.identity_root();
    checked(verify_expiring_contact_v1(
        root,
        root.safety_code(),
        &invite,
        request.direction(),
        500,
    ));
    observer.observe(NativeLifecycleObservationV1::Suspending);
    incoming_released(party.id).await;
    assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
    observer.observe(NativeLifecycleObservationV1::Active);
    tokio::task::yield_now().await;
    assert!(controller.issue_contact_invite_v1(request).await.is_err());
    controller.shutdown().await;
    assert!(
        before == local_model_digest(party).await,
        "lifecycle invite issuance changed store"
    );
    // Public fixture bytes returned before revocation remain public bytes. This
    // private OOB courier does not pretend to be a live GUI display lease.
    invite
}
