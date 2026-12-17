//! Memory-only queue mechanics; no native custody or dispatch-success permit.
use super::super::super::{
    NativeLifecycleObservationV1, NativeLifecycleObserverV1,
    tests::{begin_pending, enqueue, seeded, seeded_with_session},
};
use super::*;
use crate::integration_evidence::first_device::recovery_tests::recovered_unlock_fixture;
use crate::integration_evidence::managed_carrier::lifecycle_fixture_in;
use crate::integration_evidence::{
    FirstDeviceUnlockStateV1, ManagedCarrierCleanupStateV1, ManagedCarrierCleanupV1,
    NativeRecoveredDeviceSessionV1,
};
use crate::{
    ConversationId, EventId, ExpiryBucket, OpaqueRouteHandle, RecipientRoute, RouteDirection,
};
use ed25519_dalek::{Signer, SigningKey};
use hpke::{Serializable, kem::Kem};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use std::{cell::Cell, rc::Rc, time::Duration};
use tokio::task::LocalSet;
use wobbegong_carrier_api::Lane;
use wobbegong_secure_identity::{
    ContactInvite, DeviceId, IdentityRoot, VerifiedContact, verify_contact,
};
use wobbegong_secure_repository::OpaqueStateHandle;

fn peer() -> VerifiedContact {
    let signing = SigningKey::from_bytes(&[0x61; 32]);
    let root = IdentityRoot::from_bytes(signing.verifying_key().to_bytes()).unwrap();
    let material = vec![0x71; 16];
    let mut statement = b"wobbegong.secure-v1.contact-invite\0".to_vec();
    statement.extend_from_slice(&root.to_bytes());
    statement.extend_from_slice(&16_u16.to_be_bytes());
    statement.extend_from_slice(&material);
    let invite =
        ContactInvite::from_signed_parts(root, material, signing.sign(&statement).to_bytes())
            .unwrap();
    verify_contact(root, root.safety_code(), &invite).unwrap()
}
struct Inputs {
    peer: VerifiedContact,
    routes: Vec<RecipientRoute>,
    body: String,
}
impl Inputs {
    fn new() -> Self {
        let (_, public) = <hpke::kem::X25519HkdfSha256 as Kem>::gen_keypair();
        let route = RecipientRoute::from_parts(
            DeviceId::from_bytes([0x62; 32]),
            public.to_bytes().into(),
            1,
            RouteDirection::Outbound,
            OpaqueRouteHandle::from_bytes([0x63; 32]),
            Lane::Standard,
            ExpiryBucket::new(900).unwrap(),
        )
        .unwrap();
        Self {
            peer: peer(),
            routes: vec![route],
            body: "bounded dispatch fixture".to_owned(),
        }
    }
    fn dm(&self) -> OwnedDmRequestV1<'_> {
        OwnedDmRequestV1::new(
            ConversationId::from_bytes([0x64; 32]),
            EventId::from_bytes([0x65; 32]),
            1,
            &self.body,
            self.peer,
            ExpiryBucket::new(800).unwrap(),
            &self.routes,
            &[],
            800,
        )
        .unwrap()
    }
    fn ack(&self) -> OwnedIncomingAckRequestV1<'_> {
        OwnedIncomingAckRequestV1::new(
            OpaqueStateHandle::from_opaque_bytes([0x66; 32]).unwrap(),
            self.peer,
            ExpiryBucket::new(800).unwrap(),
            &self.routes[0],
        )
        .unwrap()
    }
    fn queued(&self, ack: bool, kind: CarrierCallKind) -> QueuedDispatch {
        if ack {
            QueuedDispatch::ack(&self.ack(), Action::Dispatch(kind), 800)
        } else {
            QueuedDispatch::dm(&self.dm(), operation(), Action::Dispatch(kind), 800)
        }
    }
}
fn operation() -> DurableOperationId {
    DurableOperationId::from_opaque_bytes([0x67; 32]).unwrap()
}

type RestoredDispatch = std::pin::Pin<
    Box<dyn std::future::Future<Output = Result<OwnedCarrierStateV1, NativeLifecycleErrorV1>>>,
>;

type OutboxRead = std::pin::Pin<
    Box<
        dyn std::future::Future<
                Output = Result<
                    crate::integration_evidence::OutboxDmPageV1,
                    NativeLifecycleErrorV1,
                >,
            >,
    >,
>;

enum Facade {
    First(NativeLifecycleControllerV1),
    Recovered(NativeRecoveredLifecycleControllerV1),
}
impl Facade {
    fn discovery(&self) -> OutboxRead {
        let query = crate::integration_evidence::OutboxDmScanV1::new(64).unwrap();
        match self {
            Self::First(owner) => Box::pin(owner.scan_outbox_dm_v1(query)),
            Self::Recovered(owner) => Box::pin(owner.scan_outbox_dm_v1(query)),
        }
    }

    fn automatic(&self) -> RestoredDispatch {
        match self {
            Self::First(owner) => Box::pin(owner.dispatch_due_restored_dm_v1(operation(), 800)),
            Self::Recovered(owner) => Box::pin(owner.dispatch_due_restored_dm_v1(operation(), 800)),
        }
    }

    fn restored(&self, kind: CarrierCallKind) -> RestoredDispatch {
        match self {
            Self::First(owner) => Box::pin(owner.dispatch_restored_dm_v1(operation(), kind, 800)),
            Self::Recovered(owner) => {
                Box::pin(owner.dispatch_restored_dm_v1(operation(), kind, 800))
            }
        }
    }

    fn seeded(local: &LocalSet, recovered: bool) -> (Self, NativeLifecycleObserverV1) {
        if recovered {
            let native =
                NativeRecoveredDeviceSessionV1::test_with_roles(recovered_unlock_fixture());
            let (inner, observer) = seeded_with_session(
                local,
                Duration::from_secs(10),
                Session::Recovered(Box::new(native)),
            );
            (
                Self::Recovered(NativeRecoveredLifecycleControllerV1 { inner }),
                observer,
            )
        } else {
            let (owner, observer) = seeded(local, Duration::from_secs(10));
            (Self::First(owner), observer)
        }
    }
    fn core_mut(&mut self) -> &mut NativeLifecycleControllerV1 {
        match self {
            Self::First(owner) => owner,
            Self::Recovered(owner) => &mut owner.inner,
        }
    }

    fn core(&self) -> &NativeLifecycleControllerV1 {
        match self {
            Self::First(owner) => owner,
            Self::Recovered(owner) => &owner.inner,
        }
    }
    async fn dispatch(
        &self,
        inputs: &Inputs,
        ack: bool,
        kind: CarrierCallKind,
    ) -> Result<OwnedCarrierStateV1, NativeLifecycleErrorV1> {
        // Exercise all four public methods, not only the private shared helper.
        match (self, ack) {
            (Self::First(owner), false) => {
                owner
                    .dispatch_retained_dm_v1(&inputs.dm(), operation(), kind, 800)
                    .await
            }
            (Self::First(owner), true) => {
                owner
                    .dispatch_retained_incoming_ack_v1(&inputs.ack(), kind, 800)
                    .await
            }
            (Self::Recovered(owner), false) => {
                owner
                    .dispatch_retained_dm_v1(&inputs.dm(), operation(), kind, 800)
                    .await
            }
            (Self::Recovered(owner), true) => {
                owner
                    .dispatch_retained_incoming_ack_v1(&inputs.ack(), kind, 800)
                    .await
            }
        }
    }
    async fn install_fake(&self, local: &LocalSet) -> (ManagedCarrierCleanupV1, Rc<Cell<bool>>) {
        let (proxy, observer, release) = lifecycle_fixture_in(local, false);
        assert!(matches!(
            self.core()
                .request(Command::InstallCarrierFixture(proxy))
                .await,
            Ok(Response::Done)
        ));
        (observer, release)
    }
    async fn shutdown(self) {
        match self {
            Self::First(owner) => owner.shutdown().await,
            Self::Recovered(owner) => owner.shutdown().await,
        }
    }
}
async fn reap(observer: &mut ManagedCarrierCleanupV1, release: &Cell<bool>) {
    assert_eq!(
        observer.wait(Duration::from_millis(1)).await.unwrap(),
        ManagedCarrierCleanupStateV1::CleanupPending
    );
    release.set(true);
    assert_eq!(
        observer.wait(Duration::from_secs(1)).await.unwrap(),
        ManagedCarrierCleanupStateV1::DirectChildReaped
    );
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn all_source_action_and_owner_combinations_require_a_worker() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                for ack in [false, true] {
                    for kind in [
                        CarrierCallKind::Submit,
                        CarrierCallKind::Cancel,
                        CarrierCallKind::Reconcile,
                    ] {
                        let (owner, _lifecycle) = Facade::seeded(&local, recovered);
                        assert_eq!(owner.core().state(), FirstDeviceUnlockStateV1::Unlocked);
                        assert!(matches!(
                            owner.dispatch(&inputs, ack, kind).await,
                            Err(NativeLifecycleErrorV1::NotReady)
                        ));
                        owner.shutdown().await;
                    }
                }
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn restored_dispatch_requires_worker_for_both_roles_and_all_actions() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                for kind in [
                    CarrierCallKind::Submit,
                    CarrierCallKind::Cancel,
                    CarrierCallKind::Reconcile,
                ] {
                    let (owner, _observer) = Facade::seeded(&local, recovered);
                    assert!(matches!(
                        owner.restored(kind).await,
                        Err(NativeLifecycleErrorV1::NotReady)
                    ));
                    owner.shutdown().await;
                }
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn restored_dispatch_captures_invocation_and_does_not_retain_owner() {
    use super::super::super::OPERATION_TIMEOUT;
    use std::task::{Context, Poll, Waker};
    for recovered in [false, true] {
        for fault in 0..3 {
            let local = LocalSet::new();
            let (owner, observer) = Facade::seeded(&local, recovered);
            let weak = owner.core().requests.downgrade();
            let count = weak.strong_count();
            let unused = owner.restored(CarrierCallKind::Submit);
            assert_eq!(weak.strong_count(), count);
            drop(unused);
            assert_eq!(owner.core().requests.capacity(), 1);
            let mut retained = owner.restored(CarrierCallKind::Reconcile);
            if fault == 0 {
                observer.observe(NativeLifecycleObservationV1::SessionLocked);
                observer.observe(NativeLifecycleObservationV1::Active);
            } else if fault == 1 {
                tokio::time::advance(OPERATION_TIMEOUT).await;
            }
            let owner = if fault == 2 {
                local.run_until(owner.shutdown()).await;
                assert!(weak.upgrade().is_none_or(|sender| sender.is_closed()));
                None
            } else {
                assert_eq!(weak.strong_count(), count);
                assert_eq!(owner.core().requests.capacity(), 1);
                Some(owner)
            };
            assert!(matches!(
                retained
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
            if let Some(owner) = owner {
                assert_eq!(owner.core().requests.capacity(), 1);
                local.run_until(owner.shutdown()).await;
            }
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn attached_worker_does_not_turn_portable_roles_into_native_custody() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                for ack in [false, true] {
                    for kind in [
                        CarrierCallKind::Submit,
                        CarrierCallKind::Cancel,
                        CarrierCallKind::Reconcile,
                    ] {
                        let (owner, _lifecycle) = Facade::seeded(&local, recovered);
                        let (mut cleanup, release) = owner.install_fake(&local).await;
                        let result = owner.dispatch(&inputs, ack, kind).await;
                        assert!(matches!(
                            (recovered, result),
                            (false, Err(NativeLifecycleErrorV1::Session(_)))
                                | (true, Err(NativeLifecycleErrorV1::RecoveredSession(_)))
                        ));
                        assert!(owner.core().request(Command::AssertCleared).await.is_ok());
                        // Observe revocation before shutdown can mask a missing path.
                        reap(&mut cleanup, &release).await;
                        owner.shutdown().await;
                    }
                }
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn full_queue_refuses_both_sources_and_does_not_renew_idle() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                let (owner, _lifecycle) = Facade::seeded(&local, recovered);
                owner.core().user_activity().await.unwrap();
                let (mut cleanup, release) = owner.install_fake(&local).await;
                let (pending, _) = begin_pending(owner.core()).await;
                let waiting = enqueue(owner.core(), Command::Touch(Arc::new(AtomicUsize::new(0))));
                tokio::time::advance(Duration::from_secs(9)).await;
                for ack in [false, true] {
                    assert!(matches!(
                        owner.dispatch(&inputs, ack, CarrierCallKind::Submit).await,
                        Err(NativeLifecycleErrorV1::Busy)
                    ));
                }
                tokio::time::advance(Duration::from_secs(1)).await;
                assert!(matches!(
                    pending.await.unwrap(),
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert!(matches!(
                    waiting.await.unwrap(),
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                reap(&mut cleanup, &release).await;
                owner.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn source_copy_lifetime_and_selector_do_not_grant_native_authority() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let queued = {
                let mut inputs = Inputs::new();
                inputs.body = "x".repeat(crate::integration_evidence::MAX_TEXT_BODY_BYTES);
                [
                    inputs.queued(false, CarrierCallKind::Submit),
                    inputs.queued(true, CarrierCallKind::Reconcile),
                ]
            };
            for (ack, queued) in [false, true].into_iter().zip(queued) {
                assert_eq!(queued.now_ms, 800);
                match (&queued.source, ack) {
                    (
                        Source::Dm {
                            request,
                            operation: selected,
                        },
                        false,
                    ) => {
                        assert_eq!(*selected, operation());
                        assert!(matches!(
                            queued.action,
                            Action::Dispatch(CarrierCallKind::Submit)
                        ));
                        let _ = request.borrow();
                    }
                    (Source::IncomingAck(request), true) => {
                        assert!(matches!(
                            queued.action,
                            Action::Dispatch(CarrierCallKind::Reconcile)
                        ));
                        let _ = request.borrow();
                    }
                    _ => panic!("source selection changed"),
                }
                let (owner, _lifecycle) = Facade::seeded(&local, false);
                let (mut cleanup, release) = owner.install_fake(&local).await;
                assert!(matches!(
                    owner.core().dispatch_queued(queued).await,
                    Err(NativeLifecycleErrorV1::Session(_))
                ));
                reap(&mut cleanup, &release).await;
                owner.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn queued_dispatch_is_invalidated_before_any_native_dispatch() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                for ack in [false, true] {
                    let (owner, lifecycle) = Facade::seeded(&local, recovered);
                    let (mut cleanup, release) = owner.install_fake(&local).await;
                    let (pending, _) = begin_pending(owner.core()).await;
                    let queued = enqueue(
                        owner.core(),
                        Command::DispatchCarrier(
                            Inputs::new().queued(ack, CarrierCallKind::Submit),
                        ),
                    );
                    lifecycle.observe(NativeLifecycleObservationV1::SessionLocked);
                    lifecycle.observe(NativeLifecycleObservationV1::Active);
                    assert!(matches!(
                        pending.await.unwrap(),
                        Err(NativeLifecycleErrorV1::Interrupted)
                    ));
                    // Execution here would produce a native Session error instead.
                    assert!(matches!(
                        queued.await.unwrap(),
                        Err(NativeLifecycleErrorV1::Interrupted)
                    ));
                    reap(&mut cleanup, &release).await;
                    owner.shutdown().await;
                }
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn dropped_waiting_dispatch_does_not_interrupt_the_active_request() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for ack in [false, true] {
                let (owner, _lifecycle) = Facade::seeded(&local, false);
                let (mut cleanup, release) = owner.install_fake(&local).await;
                let (pending, dropped) = begin_pending(owner.core()).await;
                let queued = enqueue(
                    owner.core(),
                    Command::DispatchCarrier(Inputs::new().queued(ack, CarrierCallKind::Submit)),
                );
                drop(queued);
                tokio::task::yield_now().await;
                assert!(!dropped.load(Ordering::SeqCst));
                assert_eq!(owner.core().state(), FirstDeviceUnlockStateV1::Unlocked);
                drop(pending);
                reap(&mut cleanup, &release).await;
                owner.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn nonactive_dispatch_is_refused_without_unlocking() {
    let local = LocalSet::new();
    local
        .run_until(async {
            let inputs = Inputs::new();
            for recovered in [false, true] {
                let (owner, lifecycle) = Facade::seeded(&local, recovered);
                lifecycle.observe(NativeLifecycleObservationV1::SessionLocked);
                for ack in [false, true] {
                    assert!(matches!(
                        owner.dispatch(&inputs, ack, CarrierCallKind::Submit).await,
                        Err(NativeLifecycleErrorV1::NotReady)
                    ));
                }
                assert_ne!(owner.core().state(), FirstDeviceUnlockStateV1::Unlocked);
                owner.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn automatic_retry_captures_invocation_and_does_not_retain_owner() {
    use super::super::super::OPERATION_TIMEOUT;
    use std::task::{Context, Poll, Waker};
    for recovered in [false, true] {
        for fault in 0..3 {
            let local = LocalSet::new();
            let (owner, observer) = Facade::seeded(&local, recovered);
            let weak = owner.core().requests.downgrade();
            let count = weak.strong_count();
            let unused = owner.automatic();
            assert_eq!(weak.strong_count(), count);
            drop(unused);
            assert_eq!(owner.core().requests.capacity(), 1);
            let mut retained = owner.automatic();
            if fault == 0 {
                observer.observe(NativeLifecycleObservationV1::SessionLocked);
                observer.observe(NativeLifecycleObservationV1::Active);
            } else if fault == 1 {
                tokio::time::advance(OPERATION_TIMEOUT).await;
            }
            let owner = if fault == 2 {
                local.run_until(owner.shutdown()).await;
                assert!(weak.upgrade().is_none_or(|sender| sender.is_closed()));
                None
            } else {
                assert_eq!(weak.strong_count(), count);
                assert_eq!(owner.core().requests.capacity(), 1);
                Some(owner)
            };
            assert!(matches!(
                retained
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
            if let Some(owner) = owner {
                assert_eq!(owner.core().requests.capacity(), 1);
                local.run_until(owner.shutdown()).await;
            }
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn automatic_retry_requires_worker_for_both_roles() {
    let local = LocalSet::new();
    local
        .run_until(async {
            for recovered in [false, true] {
                let (owner, _observer) = Facade::seeded(&local, recovered);
                assert!(matches!(
                    owner.automatic().await,
                    Err(NativeLifecycleErrorV1::NotReady)
                ));
                owner.shutdown().await;
            }
        })
        .await;
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn automatic_retry_discovery_captures_invocation_and_does_not_retain_owner() {
    use super::super::super::OPERATION_TIMEOUT;
    use std::task::{Context, Poll, Waker};
    for recovered in [false, true] {
        for fault in 0..3 {
            let local = LocalSet::new();
            let (owner, observer) = Facade::seeded(&local, recovered);
            let weak = owner.core().requests.downgrade();
            let count = weak.strong_count();
            let unused = owner.discovery();
            assert_eq!(weak.strong_count(), count);
            drop(unused);
            assert_eq!(owner.core().requests.capacity(), 1);
            let mut retained = owner.discovery();
            if fault == 0 {
                observer.observe(NativeLifecycleObservationV1::SessionLocked);
                observer.observe(NativeLifecycleObservationV1::Active);
            } else if fault == 1 {
                tokio::time::advance(OPERATION_TIMEOUT).await;
            }
            let owner = if fault == 2 {
                local.run_until(owner.shutdown()).await;
                assert!(weak.upgrade().is_none_or(|sender| sender.is_closed()));
                None
            } else {
                assert_eq!(weak.strong_count(), count);
                assert_eq!(owner.core().requests.capacity(), 1);
                Some(owner)
            };
            assert!(matches!(
                retained
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
            if let Some(owner) = owner {
                assert_eq!(owner.core().requests.capacity(), 1);
                local.run_until(owner.shutdown()).await;
            }
        }
    }
}

fn buffer_outbox_reply(
    receiver: &mut tokio::sync::mpsc::Receiver<super::super::super::Request>,
    deadline: tokio::time::Instant,
) {
    let request = receiver.try_recv().unwrap();
    assert_eq!(request.deadline, deadline);
    assert_eq!((request.revision, request.epoch), (0, 0));
    let Command::ScanOutboxDm(query) = request.command else {
        panic!("wrong discovery query")
    };
    // Only storage I/O is replaced. The actual facade and consumption fences run.
    let model = crate::integration_evidence::tests::repository();
    let page =
        crate::integration_evidence::owned_outbox::scan(&model, model.anchor(), &query).unwrap();
    assert!(
        request
            .reply
            .send(Ok(Response::OutboxDmPage(Box::new(page))))
            .is_ok()
    );
}

async fn buffered_outbox_case(recovered: bool, fault: u8) {
    use super::super::super::{OPERATION_TIMEOUT, Status};
    use std::task::{Context, Poll, Waker};
    use tokio::sync::{mpsc, watch};
    let local = LocalSet::new();
    let (mut facade, observer) = Facade::seeded(&local, recovered);
    let mut observer = Some(observer);
    let (requests, mut receiver) = mpsc::channel(1);
    let original_requests = std::mem::replace(&mut facade.core_mut().requests, requests);
    let (status, read_status) = watch::channel(Status {
        revision: 0,
        epoch: 0,
        state: FirstDeviceUnlockStateV1::Unlocked,
        idle_deadline: Some(tokio::time::Instant::now() + Duration::from_secs(60)),
    });
    let mut status = Some(status);
    let original_status = std::mem::replace(&mut facade.core_mut().status, read_status);
    let deadline = tokio::time::Instant::now() + OPERATION_TIMEOUT;
    let mut read = facade.discovery();
    assert!(
        read.as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
            .is_pending()
    );
    buffer_outbox_reply(&mut receiver, deadline);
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
            .send_modify(|s| s.idle_deadline = Some(tokio::time::Instant::now())),
        6 => tokio::time::advance(OPERATION_TIMEOUT).await,
        7 => drop(observer.take()),
        8 => drop(status.take()),
        9 => drop(facade.take()),
        _ => unreachable!(),
    }
    let result = read.as_mut().poll(&mut Context::from_waker(Waker::noop()));
    if fault == 0 {
        let Poll::Ready(Ok(page)) = result else {
            panic!("fresh discovery refused")
        };
        assert_eq!(page.operations().count(), 0);
        assert!(page.next_page().is_none());
    } else {
        assert!(matches!(
            result,
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
    }
    drop(read);
    assert!(matches!(
        receiver.try_recv(),
        Err(mpsc::error::TryRecvError::Empty | mpsc::error::TryRecvError::Disconnected)
    ));
    if let Some(mut facade) = facade {
        facade.core_mut().requests = original_requests;
        facade.core_mut().status = original_status;
        local.run_until(facade.shutdown()).await;
    } else {
        drop(original_requests);
        local
            .run_until(async {
                for _ in 0..8 {
                    tokio::task::yield_now().await;
                }
            })
            .await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn automatic_retry_discovery_buffered_reply_rechecks_both_facades() {
    for recovered in [false, true] {
        for fault in 0..10 {
            buffered_outbox_case(recovered, fault).await;
        }
    }
}
