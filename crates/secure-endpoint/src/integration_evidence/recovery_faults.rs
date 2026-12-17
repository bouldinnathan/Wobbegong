//! Unit-test-only recovery interruption controls; no library feature/runtime ingress.

use super::NativeLifecycleObserverV1;
use std::cell::RefCell;
use std::future::pending;
use std::rc::Rc;
use tokio::sync::oneshot;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Point {
    RouteBegun,
    RouteIssueBegun,
    RouteIssuePrepared,
    RouteIssueCommitted,
    RouteIssueChecked,
    RoutePrepared,
    RouteCommitted,
    RouteChecked,
    ClientCatalogueBegun,
    ClientCatalogueChecked,
    ClientConversationBegun,
    ClientConversationChecked,
    ClientMessageDraftBegun,
    ClientMessageDraftChecked,
    MessagePageBegun,
    MessagePageChecked,
    #[cfg(all(
        feature = "native-linux-file-io-evidence",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    FileAttachmentRetained,
    ContactInviteBegun,
    ContactInvitePrepared,
    ContactInviteChecked,
    OfferPrepared,
    OfferCommitted,
    OfferChecked,
    ExportPrepared,
    ExportCommitted,
    ExportChecked,
    ImportPrepared,
    ImportCommitted,
    ImportChecked,
    RecoveredUnlockBegun,
    RecoveredUnlockOpened,
    RecoveredUnlockChecked,
    RecoveredRefreshBegun,
    RecoveredRefreshChecked,
    DmBegun,
    DmPrepared,
    DmCommitted,
    DmChecked,
    ContactPinBegun,
    ContactPinPrepared,
    #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
    ContactIntentCommitted,
    ContactPinCommitted,
    ContactPinChecked,
    ContactReadBegun,
    ContactReadChecked,
    PrekeyIssueBegun,
    PrekeyIssuePrepared,
    PrekeyIssueCommitted,
    PrekeyIssueChecked,
    PrekeyReadBegun,
    PrekeyReadChecked,
    IncomingBegun,
    IncomingPrepared,
    IncomingCommitResolved,
    IncomingChecked,
    IncomingAckBegun,
    IncomingAckPrepared,
    IncomingAckCommitResolved,
    IncomingAckChecked,
    ReceivedAckBegun,
    ReceivedAckPrepared,
    ReceivedAckCommitResolved,
    ReceivedAckChecked,
    CarrierRetryReserved,
    CarrierClaimed,
    CarrierCalled,
    CarrierCommitted,
    CarrierChecked,
    PackageOpenBegun,
    PackageOpenPrepared,
    PackageOpenChecked,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    PackageExportBegun,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    PackageExportPrepared,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    PackageExportCommitted,
    #[cfg(feature = "native-linux-supervised-carrier-evidence")]
    PackageExportChecked,
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    FileExportPrepared,
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    FileExportCalled,
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    FileExportChecked,
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    FileImportStaged,
    #[cfg(all(
        target_os = "linux",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    FileImportCompared,
}

enum Action {
    Pause,
    Revoke(NativeLifecycleObserverV1),
    #[cfg(all(
        feature = "native-linux-file-io-evidence",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    Observe,
}

struct Hook {
    identity: Rc<()>,
    point: Point,
    reached: oneshot::Sender<()>,
    action: Action,
}

thread_local! {
    static NEXT: RefCell<Option<Hook>> = const { RefCell::new(None) };
}

/// Non-Send scoped registration; it never owns a key, store, path or callback.
pub(super) struct Guard(Rc<()>);

impl Drop for Guard {
    fn drop(&mut self) {
        NEXT.with(|next| {
            let mut next = next.borrow_mut();
            if next
                .as_ref()
                .is_some_and(|hook| Rc::ptr_eq(&self.0, &hook.identity))
            {
                *next = None;
            }
        });
    }
}

fn register(point: Point, action: Action) -> (Guard, oneshot::Receiver<()>) {
    let (reached, observed) = oneshot::channel();
    let identity = Rc::new(());
    NEXT.with(|next| {
        let mut next = next.borrow_mut();
        assert!(
            next.is_none(),
            "only one recovery test control may be armed"
        );
        *next = Some(Hook {
            identity: identity.clone(),
            point,
            reached,
            action,
        });
    });
    (Guard(identity), observed)
}

pub(super) fn arm(point: Point) -> (Guard, oneshot::Receiver<()>) {
    register(point, Action::Pause)
}

pub(super) fn revoke_checked_client_catalogue(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::ClientCatalogueChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_client_conversation(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::ClientConversationChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_message_page(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::MessagePageChecked, Action::Revoke(observer))
}

/// Signals the actual post-authentication retained-owner seam without pausing.
/// Test-binary only; the independent file-open gate supplies the real wait.
#[cfg(all(
    feature = "native-linux-file-io-evidence",
    feature = "native-linux-supervised-carrier-evidence"
))]
pub(super) fn observe_file_attachment() -> (Guard, oneshot::Receiver<()>) {
    register(Point::FileAttachmentRetained, Action::Observe)
}

/// Observe one real durable carrier completion without changing its execution.
#[cfg(all(
    feature = "native-linux-file-io-evidence",
    feature = "native-linux-supervised-carrier-evidence"
))]
pub(super) fn observe_carrier_commit() -> (Guard, oneshot::Receiver<()>) {
    register(Point::CarrierCommitted, Action::Observe)
}

pub(super) fn revoke_checked_contact_invite(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::ContactInviteChecked, Action::Revoke(observer))
}

/// Revokes a trusted manual observer during the final successful export poll.
/// This fixed test action is not an arbitrary callback or an OS observation.
pub(super) fn revoke_checked_export(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::ExportChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_recovered_unlock(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::RecoveredUnlockChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_recovered_refresh(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::RecoveredRefreshChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_dm(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::DmChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_contact_pin(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::ContactPinChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_contact_read(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::ContactReadChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_prekey_issue(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::PrekeyIssueChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_prekey_read(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::PrekeyReadChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_incoming(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::IncomingChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_incoming_ack(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::IncomingAckChecked, Action::Revoke(observer))
}

pub(super) fn revoke_checked_received_ack(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::ReceivedAckChecked, Action::Revoke(observer))
}

pub(super) async fn checkpoint(point: Point) {
    if matches!(
        point,
        Point::ClientCatalogueBegun
            | Point::ClientCatalogueChecked
            | Point::ClientConversationBegun
            | Point::ClientConversationChecked
            | Point::ClientMessageDraftBegun
            | Point::ClientMessageDraftChecked
            | Point::MessagePageBegun
            | Point::MessagePageChecked
    ) {
        assert!(
            super::native_role_admission::working().is_err(),
            "native projection checkpoint lost its original working reservation"
        );
    }
    let contact_work = match point {
        Point::ContactPinPrepared
        | Point::ContactPinCommitted
        | Point::ContactPinChecked
        | Point::ContactReadChecked => true,
        #[cfg(feature = "native-linux-contact-ceremony-prompt-evidence")]
        Point::ContactIntentCommitted => true,
        _ => false,
    };
    if contact_work {
        assert!(
            crate::integration_evidence::native_role_admission::working().is_err(),
            "contact workspace released before native publication"
        );
    }
    if matches!(
        point,
        Point::PrekeyIssuePrepared
            | Point::PrekeyIssueCommitted
            | Point::PrekeyIssueChecked
            | Point::PrekeyReadChecked
    ) {
        assert!(
            super::native_role_admission::working().is_err(),
            "native prekey checkpoint lost its original working reservation"
        );
    }
    if matches!(
        point,
        Point::RoutePrepared
            | Point::RouteCommitted
            | Point::RouteChecked
            | Point::RouteIssuePrepared
            | Point::RouteIssueCommitted
            | Point::RouteIssueChecked
    ) {
        assert!(
            super::native_role_admission::working().is_err(),
            "native route checkpoint lost its original working reservation"
        );
    }
    let hook = NEXT.with(|next| {
        let mut next = next.borrow_mut();
        if next.as_ref().is_some_and(|hook| hook.point == point) {
            next.take()
        } else {
            None
        }
    });
    if let Some(hook) = hook {
        let _ = hook.reached.send(());
        match hook.action {
            Action::Pause => pending::<()>().await,
            Action::Revoke(observer) => observer.lock(),
            #[cfg(all(
                feature = "native-linux-file-io-evidence",
                feature = "native-linux-supervised-carrier-evidence"
            ))]
            Action::Observe => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::task::LocalSet;
    use tokio::time::{Duration, timeout};

    #[cfg(all(
        feature = "native-linux-file-io-evidence",
        feature = "native-linux-supervised-carrier-evidence"
    ))]
    #[tokio::test(flavor = "current_thread")]
    async fn attachment_observation_is_point_scoped_nonblocking_and_one_shot() {
        let (guard, mut reached) = observe_file_attachment();
        checkpoint(Point::OfferPrepared).await;
        assert!(matches!(
            reached.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        timeout(
            Duration::from_secs(1),
            checkpoint(Point::FileAttachmentRetained),
        )
        .await
        .unwrap();
        assert_eq!(reached.try_recv(), Ok(()));
        timeout(
            Duration::from_secs(1),
            checkpoint(Point::FileAttachmentRetained),
        )
        .await
        .unwrap();
        drop(guard);
        let (guard, reached) = observe_file_attachment();
        drop(guard);
        assert!(reached.await.is_err());
        checkpoint(Point::FileAttachmentRetained).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn control_is_one_shot_point_scoped_and_guard_cannot_clear_its_successor() {
        let (old, mut reached) = arm(Point::OfferPrepared);
        checkpoint(Point::ImportPrepared).await;
        assert!(matches!(
            reached.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        let mut operation = Box::pin(checkpoint(Point::OfferPrepared));
        tokio::select! { biased;
            result = &mut reached => result.unwrap(),
            () = &mut operation => panic!("armed pause unexpectedly returned"),
            () = tokio::time::sleep(Duration::from_secs(1)) => panic!("pause was not reached"),
        }
        let (new, mut next_reached) = arm(Point::OfferChecked);
        drop(old);
        drop(operation);
        let mut next = Box::pin(checkpoint(Point::OfferChecked));
        tokio::select! { biased;
            result = &mut next_reached => result.unwrap(),
            () = &mut next => panic!("old guard cleared a newer control"),
            () = tokio::time::sleep(Duration::from_secs(1)) => panic!("successor pause was not reached"),
        }
        drop(next);
        drop(new);
        checkpoint(Point::OfferChecked).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn abandoned_control_drops_notification_and_revocation_is_fixed_and_nonblocking() {
        let (guard, reached) = arm(Point::ExportPrepared);
        drop(guard);
        assert!(reached.await.is_err());
        checkpoint(Point::ExportPrepared).await;
        let local = LocalSet::new();
        let (controller, observer) =
            super::super::NativeLifecycleControllerV1::start_in(&local, Duration::from_secs(10))
                .unwrap();
        let (guard, reached) = revoke_checked_export(observer);
        timeout(Duration::from_secs(1), checkpoint(Point::ExportChecked))
            .await
            .unwrap();
        reached.await.unwrap();
        drop(guard);
        timeout(
            Duration::from_secs(1),
            local.run_until(controller.shutdown()),
        )
        .await
        .unwrap();
    }
}

pub(super) fn revoke_checked_client_message_draft(
    observer: NativeLifecycleObserverV1,
) -> (Guard, oneshot::Receiver<()>) {
    register(Point::ClientMessageDraftChecked, Action::Revoke(observer))
}

#[cfg(test)]
#[path = "native_projection_fault_tests.rs"]
mod projection_work_tests;
