//! Portable synthetic checks of the test-only readiness rendezvous.
//! These observations provide no worker, custody or native acceptance evidence.

use super::*;
use std::cell::Cell;
use std::marker::PhantomPinned;
use std::pin::Pin;
use std::rc::Rc;
use std::task::{Context, Waker};

#[derive(Default)]
struct Control {
    result: Cell<Option<Result<(), WorkerSupervisorError>>>,
    polls: Cell<usize>,
    drops: Cell<usize>,
    address: Cell<Option<*const Probe>>,
    waiting: Cell<bool>,
    phase_checks: Cell<usize>,
}

impl Control {
    fn is_waiting(&self) -> bool {
        assert!(self.polls.get() > 0, "real work must be polled first");
        self.phase_checks.set(self.phase_checks.get() + 1);
        self.waiting.get()
    }
}

struct Probe {
    control: Rc<Control>,
    _pin: PhantomPinned,
}

impl Probe {
    fn new() -> (Self, Rc<Control>) {
        let control = Rc::new(Control::default());
        (
            Self {
                control: control.clone(),
                _pin: PhantomPinned,
            },
            control,
        )
    }
}

impl Future for Probe {
    type Output = Result<(), WorkerSupervisorError>;

    fn poll(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<Self::Output> {
        let probe = self.as_ref().get_ref();
        let address = std::ptr::from_ref(probe);
        if let Some(previous) = probe.control.address.get() {
            assert_eq!(address, previous, "the original future must stay pinned");
        }
        probe.control.address.set(Some(address));
        probe.control.polls.set(probe.control.polls.get() + 1);
        probe
            .control
            .result
            .get()
            .map_or(Poll::Pending, Poll::Ready)
    }
}

impl Drop for Probe {
    fn drop(&mut self) {
        if let Some(previous) = self.control.address.get() {
            assert_eq!(std::ptr::from_ref(self), previous);
        }
        self.control.drops.set(self.control.drops.get() + 1);
    }
}

fn poll_once<F: Future>(work: Pin<&mut F>) -> Poll<F::Output> {
    work.poll(&mut Context::from_waker(Waker::noop()))
}

#[test]
fn immediate_results_never_manufacture_pending_evidence_or_check_phase() {
    for expected in [Ok(()), Err(WorkerSupervisorError)] {
        let (probe, control) = Probe::new();
        control.result.set(Some(expected));
        let (reached, mut observed) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        let mut held = Box::pin(hold_readiness(
            probe,
            || panic!("immediate completion must not inspect the phase"),
            reached,
            release,
        ));

        assert_eq!(poll_once(held.as_mut()), Poll::Ready(expected));
        assert_eq!(
            observed.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
        assert_eq!(control.polls.get(), 1);
        assert_eq!(control.drops.get(), 1);
        assert!(resume.is_closed());
    }
}

#[test]
fn wrong_phase_pending_continues_real_work_without_notifying() {
    for expected in [Ok(()), Err(WorkerSupervisorError)] {
        let (probe, control) = Probe::new();
        let (reached, mut observed) = oneshot::channel();
        let (_resume, release) = oneshot::channel();
        let mut held = Box::pin(hold_readiness(
            probe,
            || control.is_waiting(),
            reached,
            release,
        ));

        for polls in 1..=2 {
            assert!(poll_once(held.as_mut()).is_pending());
            assert_eq!(control.polls.get(), polls);
            assert_eq!(control.phase_checks.get(), polls);
            assert_eq!(
                observed.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            );
            assert_eq!(control.drops.get(), 0);
        }
        control.result.set(Some(expected));
        assert_eq!(poll_once(held.as_mut()), Poll::Ready(expected));
        assert_eq!(control.polls.get(), 3);
        assert_eq!(control.phase_checks.get(), 2);
        assert_eq!(control.drops.get(), 1);
        assert_eq!(
            observed.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
    }
}

#[test]
fn observed_pending_retains_exact_future_without_repoll_until_explicit_release() {
    for expected in [Ok(()), Err(WorkerSupervisorError)] {
        let (probe, control) = Probe::new();
        let (reached, mut observed) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        let mut held = Box::pin(hold_readiness(
            probe,
            || control.is_waiting(),
            reached,
            release,
        ));

        assert!(poll_once(held.as_mut()).is_pending());
        assert_eq!(
            observed.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        );
        control.waiting.set(true);
        assert!(poll_once(held.as_mut()).is_pending());
        assert_eq!(observed.try_recv(), Ok(()));
        assert_eq!(control.polls.get(), 2);
        control.result.set(Some(expected));
        control.waiting.set(false);
        for _ in 0..3 {
            assert!(poll_once(held.as_mut()).is_pending());
            assert_eq!(control.polls.get(), 2);
            assert_eq!(control.phase_checks.get(), 2);
            assert_eq!(control.drops.get(), 0);
        }
        resume.send(()).unwrap();
        assert_eq!(poll_once(held.as_mut()), Poll::Ready(expected));
        assert_eq!(control.polls.get(), 3);
        assert_eq!(control.drops.get(), 1);
    }
}

#[test]
fn release_waits_for_actual_completion_and_propagates_success_or_error() {
    for expected in [Ok(()), Err(WorkerSupervisorError)] {
        let (probe, control) = Probe::new();
        control.waiting.set(true);
        let (reached, mut observed) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        let mut held = Box::pin(hold_readiness(
            probe,
            || control.is_waiting(),
            reached,
            release,
        ));

        assert!(poll_once(held.as_mut()).is_pending());
        assert_eq!(observed.try_recv(), Ok(()));
        resume.send(()).unwrap();
        for polls in 2..=3 {
            assert!(poll_once(held.as_mut()).is_pending());
            assert_eq!(control.polls.get(), polls);
            assert_eq!(control.phase_checks.get(), 1);
            assert_eq!(control.drops.get(), 0);
        }
        control.result.set(Some(expected));
        assert_eq!(poll_once(held.as_mut()), Poll::Ready(expected));
        assert_eq!(control.polls.get(), 4);
        assert_eq!(control.drops.get(), 1);
    }
}

#[test]
fn lost_release_refuses_and_drops_work_without_resuming_it() {
    for lose_before_reached in [false, true] {
        let (probe, control) = Probe::new();
        control.waiting.set(true);
        let (reached, mut observed) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        let mut held = Box::pin(hold_readiness(
            probe,
            || control.is_waiting(),
            reached,
            release,
        ));

        if !lose_before_reached {
            assert!(poll_once(held.as_mut()).is_pending());
            assert_eq!(control.drops.get(), 0);
            // Even completed underlying work cannot bypass a lost release.
            control.result.set(Some(Ok(())));
        }
        drop(resume);
        assert_eq!(
            poll_once(held.as_mut()),
            Poll::Ready(Err(WorkerSupervisorError))
        );
        assert_eq!(observed.try_recv(), Ok(()));
        assert_eq!(control.polls.get(), 1);
        assert_eq!(control.phase_checks.get(), 1);
        assert_eq!(control.drops.get(), 1);
    }
}

#[test]
fn cancellation_drops_original_future_before_during_and_after_the_gate() {
    for stage in 0..3 {
        let (probe, control) = Probe::new();
        control.waiting.set(stage != 0);
        let (reached, mut observed) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        let mut held = Box::pin(hold_readiness(
            probe,
            || control.is_waiting(),
            reached,
            release,
        ));

        assert!(poll_once(held.as_mut()).is_pending());
        if stage == 0 {
            assert_eq!(
                observed.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            );
        } else {
            assert_eq!(observed.try_recv(), Ok(()));
        }
        if stage == 2 {
            resume.send(()).unwrap();
            assert!(poll_once(held.as_mut()).is_pending());
            assert_eq!(control.polls.get(), 2);
        } else {
            assert_eq!(control.polls.get(), 1);
        }
        assert_eq!(control.drops.get(), 0);
        drop(held);
        assert_eq!(control.drops.get(), 1);
        assert_eq!(
            observed.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
    }
}

#[test]
fn lost_observer_does_not_release_or_replace_the_real_work() {
    for lose_before_reached in [false, true] {
        let (probe, control) = Probe::new();
        control.waiting.set(true);
        let (reached, mut observed) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        let mut held = Box::pin(hold_readiness(
            probe,
            || control.is_waiting(),
            reached,
            release,
        ));

        if lose_before_reached {
            observed.close();
        }
        assert!(poll_once(held.as_mut()).is_pending());
        if !lose_before_reached {
            assert_eq!(observed.try_recv(), Ok(()));
        }
        drop(observed);
        assert!(poll_once(held.as_mut()).is_pending());
        assert_eq!(control.polls.get(), 1);
        assert_eq!(control.drops.get(), 0);
        resume.send(()).unwrap();
        assert!(poll_once(held.as_mut()).is_pending());
        assert_eq!(control.polls.get(), 2);
        assert_eq!(control.drops.get(), 0);
        control.result.set(Some(Err(WorkerSupervisorError)));
        assert_eq!(
            poll_once(held.as_mut()),
            Poll::Ready(Err(WorkerSupervisorError))
        );
        assert_eq!(control.polls.get(), 3);
        assert_eq!(control.drops.get(), 1);
    }
}

#[test]
fn presending_release_cannot_skip_real_work_or_manufacture_pending_evidence() {
    for waiting in [false, true] {
        let (probe, control) = Probe::new();
        control.waiting.set(waiting);
        let (reached, mut observed) = oneshot::channel();
        let (resume, release) = oneshot::channel();
        resume.send(()).unwrap();
        let mut held = Box::pin(hold_readiness(
            probe,
            || control.is_waiting(),
            reached,
            release,
        ));

        assert!(poll_once(held.as_mut()).is_pending());
        assert_eq!(control.polls.get(), if waiting { 2 } else { 1 });
        assert_eq!(control.phase_checks.get(), 1);
        assert_eq!(control.drops.get(), 0);
        if waiting {
            assert_eq!(observed.try_recv(), Ok(()));
        } else {
            assert_eq!(
                observed.try_recv(),
                Err(oneshot::error::TryRecvError::Empty)
            );
        }
        control.result.set(Some(Err(WorkerSupervisorError)));
        assert_eq!(
            poll_once(held.as_mut()),
            Poll::Ready(Err(WorkerSupervisorError))
        );
        assert_eq!(control.polls.get(), if waiting { 3 } else { 2 });
        assert_eq!(control.drops.get(), 1);
        assert_eq!(
            observed.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        );
    }
}
