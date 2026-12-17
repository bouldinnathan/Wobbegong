//! Fixed controller admission across queued, executing and buffered replies.
//! Two slots preserve one active plus one queued operation. Caller-owned results
//! and process-wide byte accounting remain separate scopes.
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, oneshot};

#[derive(Clone)]
pub(super) struct Budget(Arc<Semaphore>);

impl Default for Budget {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(2)))
    }
}

impl Budget {
    pub(super) fn channel<T>(
        &self,
    ) -> Result<(Sender<T>, Receiver<T>), tokio::sync::TryAcquireError> {
        let permit = Arc::clone(&self.0).try_acquire_owned()?;
        let (send, receive) = oneshot::channel();
        Ok((
            Sender {
                send,
                #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
                message_charge: None,
                permit,
            },
            Receiver(receive),
        ))
    }
}

pub(super) struct Sender<T> {
    send: oneshot::Sender<Envelope<T>>,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    message_charge: Option<wobbegong_secure_client_session::CoreMessagePageDataChargeV1>,
    permit: OwnedSemaphorePermit,
}

// Declaration order is significant: retire payload before releasing capacity.
pub(super) struct Envelope<T> {
    value: T,
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    _message_charge: Option<wobbegong_secure_client_session::CoreMessagePageDataChargeV1>,
    _permit: OwnedSemaphorePermit,
}

pub(super) struct Receiver<T>(oneshot::Receiver<Envelope<T>>);

#[cfg(all(test, feature = "native-linux-supervised-carrier-evidence"))]
impl<T> Receiver<T> {
    pub(super) fn try_recv(&mut self) -> Result<T, oneshot::error::TryRecvError> {
        self.0.try_recv().map(|envelope| envelope.value)
    }
}

impl<T> Sender<T> {
    #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
    pub(super) fn retain_message_charge(
        &mut self,
        charge: wobbegong_secure_client_session::CoreMessagePageDataChargeV1,
    ) -> Result<(), ()> {
        if self.message_charge.is_some() {
            return Err(());
        }
        self.message_charge = Some(charge);
        Ok(())
    }

    pub(super) fn send(self, value: T) -> Result<(), Envelope<T>> {
        self.send.send(Envelope {
            value,
            #[cfg(feature = "native-linux-core-unlock-composition-evidence")]
            _message_charge: self.message_charge,
            _permit: self.permit,
        })
    }
    pub(super) fn is_closed(&self) -> bool {
        self.send.is_closed()
    }
    pub(super) async fn closed(&mut self) {
        self.send.closed().await;
    }
}

impl<T> Future for Receiver<T> {
    type Output = Result<T, oneshot::error::RecvError>;
    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        Pin::new(&mut self.0)
            .poll(cx)
            .map(|result| result.map(|envelope| envelope.value))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::Waker;

    struct Payload {
        budget: Budget,
        dropped: Arc<AtomicUsize>,
    }
    impl Drop for Payload {
        fn drop(&mut self) {
            assert_eq!(self.budget.0.available_permits(), 0);
            self.dropped.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn cancelled_receiver_does_not_release_queued_sender_or_failed_send_payload() {
        let budget = Budget::default();
        let (first, receiver) = budget.channel::<Payload>().unwrap();
        let (_other, _receive) = budget.channel::<()>().unwrap();
        drop(receiver);
        assert!(first.is_closed());
        assert!(budget.channel::<()>().is_err());
        let dropped = Arc::new(AtomicUsize::new(0));
        let failed = first.send(Payload {
            budget: budget.clone(),
            dropped: dropped.clone(),
        });
        assert!(failed.is_err());
        assert!(budget.channel::<()>().is_err());
        drop(failed);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(budget.0.available_permits(), 1);
    }

    #[test]
    fn buffered_payload_drops_before_capacity_is_returned() {
        let budget = Budget::default();
        let (send, receive) = budget.channel::<Payload>().unwrap();
        let (_other, _receive) = budget.channel::<()>().unwrap();
        let dropped = Arc::new(AtomicUsize::new(0));
        assert!(
            send.send(Payload {
                budget: budget.clone(),
                dropped: dropped.clone()
            })
            .is_ok()
        );
        assert!(budget.channel::<()>().is_err());
        drop(receive);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(budget.0.available_permits(), 1);
    }

    #[test]
    fn actual_consumption_transfers_value_and_releases_exactly_one_slot() {
        let budget = Budget::default();
        let (send, receive) = budget.channel::<u32>().unwrap();
        let (_other, _receive) = budget.channel::<()>().unwrap();
        assert!(send.send(7).is_ok());
        let mut receive = std::pin::pin!(receive);
        assert_eq!(
            receive
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Ok(7))
        );
        assert_eq!(budget.0.available_permits(), 1);
    }

    #[test]
    fn undriven_buffered_receivers_exhaust_shared_budget_until_disposal() {
        let budget = Budget::default();
        let clone = budget.clone();
        let (first, first_receive) = budget.channel::<u32>().unwrap();
        let (second, second_receive) = clone.channel::<u32>().unwrap();
        assert!(first.send(1).is_ok());
        assert!(second.send(2).is_ok());
        for _ in 0..100 {
            assert!(budget.channel::<u32>().is_err());
            assert!(clone.channel::<u32>().is_err());
        }
        drop(first_receive);
        let replacement = clone.channel::<u32>().unwrap();
        assert!(budget.channel::<u32>().is_err());
        drop(second_receive);
        drop(replacement);
        assert_eq!(budget.0.available_permits(), 2);
    }

    #[test]
    fn receiver_closure_wakes_sender_without_releasing_its_live_slot() {
        let budget = Budget::default();
        let (mut send, receive) = budget.channel::<u32>().unwrap();
        let (_other, _other_receive) = budget.channel::<u32>().unwrap();
        {
            let mut closed = std::pin::pin!(send.closed());
            assert!(
                closed
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            drop(receive);
            assert!(
                closed
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_ready()
            );
        }
        assert!(budget.channel::<u32>().is_err());
        drop(send);
        assert_eq!(budget.0.available_permits(), 1);
    }
}
