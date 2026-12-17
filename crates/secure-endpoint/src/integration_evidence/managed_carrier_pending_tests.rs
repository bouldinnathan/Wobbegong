//! Test-binary-only rendezvous at an actual pending encrypted reply read.
//! This is not proof that the worker consumed or authenticated the request.

use super::*;
use std::future::{pending, poll_fn};
use std::pin::pin;
use std::task::Poll;

async fn pause_on_pending<T>(
    work: impl Future<Output = T>,
    reached: oneshot::Sender<()>,
    reply_waiting: impl Fn() -> bool,
) -> T {
    let mut work = pin!(work);
    // Poll real work first. A queued request, synthetic pre-call pause or timer
    // cannot manufacture this observation. Synchronous completion closes the
    // observer without a notification and makes the native cut refuse.
    let result = poll_fn(|context| match work.as_mut().poll(context) {
        Poll::Ready(result) => Poll::Ready(Poll::Ready(result)),
        Poll::Pending if reply_waiting() => Poll::Ready(Poll::Pending),
        // Continue driving request writes. Pending error cleanup must not
        // manufacture evidence: the supervisor clears the phase before it.
        Poll::Pending => Poll::Pending,
    })
    .await;
    if let Poll::Ready(result) = result {
        return result;
    }
    let _ = reached.send(());
    // Retain the exact polled future through cancellation, including its real
    // supervisor lease. Even losing the observer never resumes or retries it.
    pending::<()>().await;
    work.await
}

struct ObservedWorker {
    worker: SupervisedCarrierProxyV1,
    reached: Option<oneshot::Sender<()>>,
}

impl ManagedWorker for ObservedWorker {
    async fn start(&mut self) -> Result<(), WorkerSupervisorError> {
        self.worker.start().await
    }

    async fn call(&mut self, operation: Operation) -> Reply {
        let observation = self.worker.test_reply_wait_observer();
        let work = ManagedWorker::call(&mut self.worker, operation);
        if let Some(reached) = self.reached.take() {
            pause_on_pending(work, reached, || observation.is_waiting()).await
        } else {
            work.await
        }
    }

    async fn shutdown(&mut self) -> WorkerStopObservationV1 {
        self.worker.shutdown().await
    }

    fn is_terminal(&self) -> bool {
        self.worker.is_terminal()
    }
}

/// Only an independently admitted real worker is accepted, never a fake permit.
pub(crate) fn spawn_in(
    local: &LocalSet,
    runtime: WorkerRuntimeV1,
    deadlines: WorkerDeadlinesV1,
) -> Result<
    (
        ManagedCarrierProxyV1,
        ManagedCarrierCleanupV1,
        oneshot::Receiver<()>,
    ),
    WorkerSupervisorError,
> {
    let worker = SupervisedCarrierProxyV1::spawn(runtime, deadlines)?;
    let (reached, observed) = oneshot::channel();
    let (proxy, cleanup) = ManagedCarrierProxyV1::spawn_worker_in(
        local,
        ObservedWorker {
            worker,
            reached: Some(reached),
        },
    );
    Ok((proxy, cleanup, observed))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::pin::Pin;
    use std::rc::Rc;
    use std::task::{Context, Waker};

    struct Probe {
        ready: Rc<Cell<bool>>,
        polls: Rc<Cell<usize>>,
        dropped: Rc<Cell<bool>>,
    }
    impl Future for Probe {
        type Output = u8;
        fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<u8> {
            self.polls.set(self.polls.get() + 1);
            if self.ready.get() {
                Poll::Ready(7)
            } else {
                Poll::Pending
            }
        }
    }
    impl Drop for Probe {
        fn drop(&mut self) {
            self.dropped.set(true);
        }
    }

    #[test]
    fn immediate_completion_does_not_manufacture_pending_evidence() {
        let (notify, mut observed) = oneshot::channel();
        let mut work = Box::pin(pause_on_pending(std::future::ready(7), notify, || true));
        assert_eq!(
            work.as_mut().poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(7)
        );
        assert_eq!(
            observed.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
    }

    #[test]
    fn pending_retains_the_polled_future_until_cancel_without_repoll_or_resume() {
        for lose_observer in [false, true] {
            let ready = Rc::new(Cell::new(false));
            let polls = Rc::new(Cell::new(0));
            let dropped = Rc::new(Cell::new(false));
            let reply_waiting = Rc::new(Cell::new(false));
            let (notify, mut observed) = oneshot::channel();
            let mut work = Box::pin(pause_on_pending(
                Probe {
                    ready: ready.clone(),
                    polls: polls.clone(),
                    dropped: dropped.clone(),
                },
                notify,
                || reply_waiting.get(),
            ));
            assert_eq!(
                observed.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            );
            if lose_observer {
                observed.close();
            }
            let mut context = Context::from_waker(Waker::noop());
            assert!(work.as_mut().poll(&mut context).is_pending());
            if !lose_observer {
                assert_eq!(
                    observed.try_recv(),
                    Err(oneshot::error::TryRecvError::Empty)
                );
            }
            assert_eq!(polls.get(), 1);
            reply_waiting.set(true);
            assert!(work.as_mut().poll(&mut context).is_pending());
            if !lose_observer {
                assert_eq!(observed.try_recv(), Ok(()));
            }
            assert_eq!(polls.get(), 2);
            assert!(!dropped.get());
            ready.set(true);
            assert!(work.as_mut().poll(&mut context).is_pending());
            assert_eq!(polls.get(), 2);
            assert!(!dropped.get());
            drop(work);
            assert!(dropped.get());
        }
    }

    #[test]
    fn pending_cleanup_without_reply_wait_never_notifies() {
        let ready = Rc::new(Cell::new(false));
        let (notify, mut observed) = oneshot::channel();
        let mut work = Box::pin(pause_on_pending(
            Probe {
                ready: ready.clone(),
                polls: Rc::new(Cell::new(0)),
                dropped: Rc::new(Cell::new(false)),
            },
            notify,
            || false,
        ));
        let mut context = Context::from_waker(Waker::noop());
        assert!(work.as_mut().poll(&mut context).is_pending());
        assert_eq!(
            observed.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        ready.set(true);
        assert_eq!(work.as_mut().poll(&mut context), Poll::Ready(7));
        assert_eq!(
            observed.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
    }
}
