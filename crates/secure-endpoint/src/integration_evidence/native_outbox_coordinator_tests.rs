//! Actual coordinator/queue/fence controls with only native I/O replaced.
use super::super::{
    Command, FirstDeviceUnlockStateV1, NativeLifecycleObservationV1, NativeLifecycleObserverV1,
    Request, Session, Status,
    tests::{enqueue, seeded, seeded_with_session},
};
use super::*;
use crate::integration_evidence::first_device::recovery_tests::recovered_unlock_fixture;
use crate::integration_evidence::{NativeRecoveredDeviceSessionV1, OwnedCarrierStateV1};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use tokio::{
    sync::{mpsc, watch},
    task::LocalSet,
};

enum Facade {
    First(NativeLifecycleControllerV1),
    Recovered(NativeRecoveredLifecycleControllerV1),
}
impl Facade {
    fn core(&self) -> &NativeLifecycleControllerV1 {
        match self {
            Self::First(v) => v,
            Self::Recovered(v) => &v.inner,
        }
    }
    fn driver(&self) -> Result<NativeOutboxCoordinatorV1, NativeLifecycleErrorV1> {
        match self {
            Self::First(v) => v.outbox_coordinator_v1(),
            Self::Recovered(v) => v.outbox_coordinator_v1(),
        }
    }
}

struct Harness {
    facade: Option<Facade>,
    observer: Option<NativeLifecycleObserverV1>,
    status: watch::Sender<Status>,
    receiver: mpsc::Receiver<Request>,
    local: LocalSet,
}
impl Harness {
    fn new(recovered: bool) -> Self {
        let local = LocalSet::new();
        let (mut core, observer) = if recovered {
            let native =
                NativeRecoveredDeviceSessionV1::test_with_roles(recovered_unlock_fixture());
            seeded_with_session(
                &local,
                Duration::from_secs(60),
                Session::Recovered(Box::new(native)),
            )
        } else {
            seeded(&local, Duration::from_secs(60))
        };
        let (requests, receiver) = mpsc::channel(1);
        let (status, reads) = watch::channel(Status {
            revision: 0,
            epoch: 0,
            state: FirstDeviceUnlockStateV1::Unlocked,
            idle_deadline: Some(Instant::now() + Duration::from_secs(60)),
        });
        // The native owner remains undriven. Its request sender is replaced;
        // only this channel models native I/O, while real facade checks execute.
        core.requests = requests;
        core.status = reads;
        let facade = if recovered {
            Facade::Recovered(NativeRecoveredLifecycleControllerV1 { inner: core })
        } else {
            Facade::First(core)
        };
        Self {
            facade: Some(facade),
            observer: Some(observer),
            status,
            receiver,
            local,
        }
    }
    fn core(&self) -> &NativeLifecycleControllerV1 {
        self.facade.as_ref().unwrap().core()
    }
    fn driver(&self) -> NativeOutboxCoordinatorV1 {
        self.facade.as_ref().unwrap().driver().unwrap()
    }
    fn empty_reply(&mut self, deadline: Instant) {
        let request = self.receiver.try_recv().unwrap();
        assert_eq!(request.deadline, deadline);
        assert_eq!((request.revision, request.epoch), (0, 0));
        let Command::ScanOutboxDm(query) = request.command else {
            panic!("wrong request");
        };
        let model = crate::integration_evidence::tests::repository();
        let page = crate::integration_evidence::owned_outbox::scan(&model, model.anchor(), &query)
            .unwrap();
        assert!(
            request
                .reply
                .send(Ok(Response::OutboxDmPage(Box::new(page))))
                .is_ok()
        );
    }
    async fn finish(mut self) {
        drop(self.facade.take());
        drop(self.observer.take());
        self.local.run_until(tokio::task::yield_now()).await;
    }
}

fn poll<T>(future: Pin<&mut impl Future<Output = T>>) -> Poll<T> {
    future.poll(&mut Context::from_waker(Waker::noop()))
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn automatic_coordinator_singleton_original_admission_and_owner_loss() {
    for recovered in [false, true] {
        let mut h = Harness::new(recovered);
        let driver = h.driver();
        assert_eq!(h.core().requests.strong_count(), 1);
        assert!(matches!(
            h.facade.as_ref().unwrap().driver(),
            Err(NativeLifecycleErrorV1::Busy)
        ));
        let weak = h.core().requests.downgrade();
        tokio::time::advance(OPERATION_TIMEOUT).await;
        let mut run = Box::pin(driver.run());
        assert!(matches!(
            poll(run.as_mut()),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        drop(run);
        assert!(h.receiver.try_recv().is_err());
        let driver = h.driver();
        drop(h.facade.take());
        assert!(weak.upgrade().is_none());
        assert!(matches!(
            driver.run().await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
        h.finish().await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn automatic_coordinator_fixed_cadence_no_idle_renewal_or_epoch_retarget() {
    for recovered in [false, true] {
        let mut h = Harness::new(recovered);
        let idle = h.status.borrow().idle_deadline;
        let deadline = Instant::now() + OPERATION_TIMEOUT;
        let mut run = Box::pin(h.driver().run());
        assert!(poll(run.as_mut()).is_pending());
        h.empty_reply(deadline);
        assert!(poll(run.as_mut()).is_pending());
        assert!(h.receiver.try_recv().is_err());
        tokio::time::advance(POLL_INTERVAL).await;
        assert!(poll(run.as_mut()).is_pending());
        h.empty_reply(deadline + POLL_INTERVAL);
        assert!(poll(run.as_mut()).is_pending());
        assert_eq!(h.status.borrow().idle_deadline, idle);
        h.observer
            .as_ref()
            .unwrap()
            .observe(NativeLifecycleObservationV1::SessionLocked);
        h.observer
            .as_ref()
            .unwrap()
            .observe(NativeLifecycleObservationV1::Active);
        assert!(matches!(
            poll(run.as_mut()),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        drop(run);
        assert!(h.receiver.try_recv().is_err());
        h.finish().await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn automatic_coordinator_busy_queue_preserves_operation_and_pending_deadline() {
    for recovered in [false, true] {
        let mut h = Harness::new(recovered);
        let held = enqueue(h.core(), Command::Activity);
        let operation = DurableOperationId::from_opaque_bytes([71; 32]).unwrap();
        let mut queue = Queue::new();
        queue.pending[0] = Some(operation);
        queue.count = 1;
        assert!(matches!(
            queue.step(CatalogueRead::new(h.core()).unwrap(), 800).await,
            Err(NativeLifecycleErrorV1::Busy)
        ));
        assert_eq!((queue.position, queue.pending[0]), (0, Some(operation)));
        drop(h.receiver.try_recv().unwrap());
        drop(held);
        let mut step = Box::pin(queue.step(CatalogueRead::new(h.core()).unwrap(), 800));
        assert!(poll(step.as_mut()).is_pending());
        let request = h.receiver.try_recv().unwrap();
        assert!(matches!(request.command, Command::DispatchCarrier(_)));
        tokio::time::advance(OPERATION_TIMEOUT).await;
        assert!(
            request
                .reply
                .send(Ok(Response::CarrierState(
                    OwnedCarrierStateV1::AutomaticDeferred {
                        next_due_ms: Some(1800),
                    }
                )))
                .is_ok()
        );
        assert!(matches!(
            poll(step.as_mut()),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        drop(step);
        assert_eq!((queue.position, queue.pending[0]), (0, Some(operation)));
        h.finish().await;
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn automatic_coordinator_buffered_scan_and_idle_fence_are_not_renewed() {
    for recovered in [false, true] {
        for buffered in [false, true] {
            let mut h = Harness::new(recovered);
            let deadline = Instant::now() + OPERATION_TIMEOUT;
            let mut run = Box::pin(h.driver().run());
            assert!(poll(run.as_mut()).is_pending());
            h.empty_reply(deadline);
            if !buffered {
                assert!(poll(run.as_mut()).is_pending());
            }
            h.status
                .send_modify(|s| s.idle_deadline = Some(Instant::now()));
            assert!(matches!(
                poll(run.as_mut()),
                Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
            drop(run);
            assert!(h.receiver.try_recv().is_err());
            h.finish().await;
        }
    }
}

#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn automatic_coordinator_deferred_or_inflight_rows_do_not_starve_later_work() {
    for recovered in [false, true] {
        let mut h = Harness::new(recovered);
        let mut queue = Queue::new();
        let states = [
            OwnedCarrierStateV1::AutomaticDeferred { next_due_ms: None },
            OwnedCarrierStateV1::AutomaticDeferred {
                next_due_ms: Some(1800),
            },
            OwnedCarrierStateV1::InFlight,
            OwnedCarrierStateV1::Definitive(wobbegong_carrier_api::Reconciliation::Rejected),
        ];
        queue.count = states.len();
        for (index, row) in queue.pending.iter_mut().take(states.len()).enumerate() {
            *row = Some(
                DurableOperationId::from_opaque_bytes([u8::try_from(index + 1).unwrap(); 32])
                    .unwrap(),
            );
        }
        for (index, state) in states.into_iter().enumerate() {
            let mut step = Box::pin(queue.step(CatalogueRead::new(h.core()).unwrap(), 800));
            assert!(poll(step.as_mut()).is_pending());
            let request = h.receiver.try_recv().unwrap();
            assert!(matches!(request.command, Command::DispatchCarrier(_)));
            assert!(
                request
                    .reply
                    .send(Ok(Response::CarrierState(state)))
                    .is_ok()
            );
            assert!(matches!(poll(step.as_mut()), Poll::Ready(Ok(()))));
            drop(step);
            assert_eq!(queue.position, index + 1);
            assert!(queue.pending[index].is_none());
            assert!(h.receiver.try_recv().is_err());
        }
        h.finish().await;
    }
}
