//! Memory-only public admission tests. These do not establish native ACK acceptance.
use super::*;
use crate::integration_evidence::first_device::recovery_tests::recovered_unlock_fixture;
use crate::integration_evidence::{NativeRecoveredDeviceSessionV1, OpaqueStateHandle};
use std::pin::Pin;
use std::task::{Context, Poll, Waker};

type Restore =
    Pin<Box<dyn Future<Output = Result<OwnedIncomingAckOutcomeV1, NativeLifecycleErrorV1>>>>;

enum Facade {
    First(NativeLifecycleControllerV1),
    Recovered(NativeRecoveredLifecycleControllerV1),
}

impl Facade {
    fn new(local: &LocalSet, recovered: bool) -> (Self, NativeLifecycleObserverV1) {
        if recovered {
            let owner = NativeRecoveredDeviceSessionV1::test_with_roles(recovered_unlock_fixture());
            let (inner, observer) = tests::seeded_with_session(
                local,
                Duration::from_secs(3600),
                Session::Recovered(Box::new(owner)),
            );
            (
                Self::Recovered(NativeRecoveredLifecycleControllerV1 { inner }),
                observer,
            )
        } else {
            let (owner, observer) = tests::seeded(local, Duration::from_secs(3600));
            (Self::First(owner), observer)
        }
    }

    fn inner(&self) -> &NativeLifecycleControllerV1 {
        match self {
            Self::First(owner) => owner,
            Self::Recovered(owner) => &owner.inner,
        }
    }

    fn inner_mut(&mut self) -> &mut NativeLifecycleControllerV1 {
        match self {
            Self::First(owner) => owner,
            Self::Recovered(owner) => &mut owner.inner,
        }
    }

    fn restore(&self) -> Restore {
        let claim = OpaqueStateHandle::from_opaque_bytes([0x52; 32]).unwrap();
        let at = crate::ExpiryBucket::new(800).unwrap();
        match self {
            Self::First(owner) => Box::pin(owner.restore_queued_ack_v1(claim, at)),
            Self::Recovered(owner) => Box::pin(owner.restore_queued_ack_v1(claim, at)),
        }
    }

    async fn shutdown(self, local: &LocalSet) {
        match self {
            Self::First(owner) => local.run_until(owner.shutdown()).await,
            Self::Recovered(owner) => local.run_until(owner.shutdown()).await,
        }
    }
}

fn interrupted(operation: &mut Restore) {
    assert!(matches!(
        operation
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop())),
        Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
    ));
}

async fn settle() {
    for _ in 0..8 {
        tokio::task::yield_now().await;
    }
}

fn buffer_restored_ack(
    receiver: &mut mpsc::Receiver<Request>,
    outcome: OwnedIncomingAckOutcomeV1,
    deadline: Instant,
) {
    let request = receiver.try_recv().unwrap();
    assert_eq!(request.deadline, deadline);
    assert_eq!((request.revision, request.epoch), (0, 0));
    let Command::RestoreQueuedAck(claim, at) = request.command else {
        panic!("wrong restored ACK command");
    };
    assert_eq!(
        claim,
        OpaqueStateHandle::from_opaque_bytes([0x52; 32]).unwrap()
    );
    assert_eq!(at, crate::ExpiryBucket::new(800).unwrap());
    assert!(
        request
            .reply
            .send(Ok(Response::QueuedIncomingAck(Box::new(outcome))))
            .is_ok()
    );
}

// The caller supplies a genuine authenticated model restoration. Only owner I/O
// is replaced here: the public facades, queue admission, reply and consumption
// fences are real. This is not evidence of native storage or custody execution.
pub(in crate::integration_evidence::first_device) async fn check_restored_ack_publication_for_test(
    outcome: OwnedIncomingAckOutcomeV1,
    recovered: bool,
    fault: u8,
) {
    assert!(
        fault < 10 || (cfg!(feature = "native-linux-profile-lifecycle-evidence") && fault < 15)
    );
    assert!(outcome.is_duplicate());
    let expected_commit = outcome.contract_commit();
    let expected_submission = outcome.submission().clone();
    let local = LocalSet::new();
    let (mut facade, observer) = Facade::new(&local, recovered);
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    let mut selected = (fault >= 10).then(profiles::ack_restore_tests::Selected::new);
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    if let Some(selected) = &selected {
        facade.inner_mut().profile = Some(selected.scope());
    }
    let mut observer = Some(observer);
    let (requests, mut receiver) = mpsc::channel(1);
    let original_requests = std::mem::replace(&mut facade.inner_mut().requests, requests);
    let (status, read_status) = watch::channel(Status {
        revision: 0,
        epoch: 0,
        state: FirstDeviceUnlockStateV1::Unlocked,
        idle_deadline: Some(Instant::now() + Duration::from_secs(60)),
    });
    let mut status = Some(status);
    let original_status = std::mem::replace(&mut facade.inner_mut().status, read_status);
    let deadline = Instant::now() + OPERATION_TIMEOUT;
    let mut restore = facade.restore();
    assert!(
        restore
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    buffer_restored_ack(&mut receiver, outcome, deadline);
    let mut facade = Some(facade);
    match fault {
        0 => (),
        1 => {
            observer
                .as_ref()
                .unwrap()
                .observe(NativeLifecycleObservationV1::SessionLocked);
            observer
                .as_ref()
                .unwrap()
                .observe(NativeLifecycleObservationV1::Active);
        }
        2 => status.as_ref().unwrap().send_modify(|s| s.epoch += 1),
        3 => status.as_ref().unwrap().send_modify(|s| s.revision += 1),
        4 => status
            .as_ref()
            .unwrap()
            .send_modify(|s| s.state = FirstDeviceUnlockStateV1::Locked),
        5 => status
            .as_ref()
            .unwrap()
            .send_modify(|s| s.idle_deadline = Some(Instant::now())),
        6 => tokio::time::advance(OPERATION_TIMEOUT).await,
        7 => drop(observer.take()),
        8 => drop(status.take()),
        9 => drop(facade.take()),
        #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
        10..=14 => selected.as_mut().unwrap().invalidate(fault - 10),
        _ => unreachable!(),
    }
    // No LocalSet turn occurs between buffering and consumption/refusal.
    if matches!(fault, 0 | 10) {
        let Poll::Ready(Ok(result)) = restore
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("fresh restored ACK refused");
        };
        assert_eq!(result.contract_commit(), expected_commit);
        assert_eq!(result.submission(), &expected_submission);
        assert!(result.is_duplicate());
        assert!(!result.may_report_local_durable());
    } else {
        interrupted(&mut restore);
    }
    drop(restore);
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected)
    ));
    if let Some(mut facade) = facade {
        facade.inner_mut().requests = original_requests;
        facade.inner_mut().status = original_status;
        facade.shutdown(&local).await;
    } else {
        drop(original_requests);
        local.run_until(settle()).await;
    }
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    if let Some(selected) = selected {
        selected.finish();
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn both_facades_capture_admission_before_first_poll_and_unpolled_drop_enqueues_nothing() {
    for recovered in [false, true] {
        for expired in [false, true] {
            let local = LocalSet::new();
            let (facade, observer) = Facade::new(&local, recovered);
            let weak = facade.inner().requests.downgrade();
            let strong = weak.strong_count();
            let unused = facade.restore();
            assert_eq!(weak.strong_count(), strong);
            drop(unused);
            assert_eq!(facade.inner().requests.capacity(), 1);
            let mut retained = facade.restore();
            if expired {
                tokio::time::advance(OPERATION_TIMEOUT).await;
            } else {
                observer.observe(NativeLifecycleObservationV1::SessionLocked);
                observer.observe(NativeLifecycleObservationV1::Active);
            }
            interrupted(&mut retained);
            assert_eq!(facade.inner().requests.capacity(), 1);
            assert_eq!(weak.strong_count(), strong);
            drop(retained);
            facade.shutdown(&local).await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn both_facades_bound_queue_and_cancel_unstarted_restore_without_native_work() {
    for recovered in [false, true] {
        let local = LocalSet::new();
        let (facade, _observer) = Facade::new(&local, recovered);
        let mut first = facade.restore();
        assert!(
            first
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        assert_eq!(facade.inner().requests.capacity(), 0);
        let mut overflow = facade.restore();
        assert!(matches!(
            overflow
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(NativeLifecycleErrorV1::Busy))
        ));
        drop(overflow);
        drop(first);
        local.run_until(settle()).await;
        assert_eq!(facade.inner().requests.capacity(), 1);
        assert_eq!(facade.inner().state(), FirstDeviceUnlockStateV1::Unlocked);
        local
            .run_until(facade.inner().user_activity())
            .await
            .unwrap();
        let mut retained = facade.restore();
        let weak = facade.inner().requests.downgrade();
        facade.shutdown(&local).await;
        assert!(weak.upgrade().is_none_or(|sender| sender.is_closed()));
        interrupted(&mut retained);
    }
}

#[tokio::test(flavor = "current_thread")]
async fn fixed_restore_dispatch_preserves_both_locked_role_refusals() {
    for recovered in [false, true] {
        let mut session = if recovered {
            Session::recovered()
        } else {
            Session::first()
        };
        let result = session
            .execute(Command::RestoreQueuedAck(
                OpaqueStateHandle::from_opaque_bytes([0x52; 32]).unwrap(),
                crate::ExpiryBucket::new(800).unwrap(),
            ))
            .await;
        if recovered {
            assert!(matches!(
                result,
                Err(NativeLifecycleErrorV1::RecoveredSession(_))
            ));
        } else {
            assert!(matches!(result, Err(NativeLifecycleErrorV1::Session(_))));
        }
        assert_eq!(session.state(), FirstDeviceUnlockStateV1::Locked);
    }
}
