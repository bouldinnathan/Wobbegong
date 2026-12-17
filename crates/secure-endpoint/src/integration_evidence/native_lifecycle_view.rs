//! Content-free internal native view notifications, not a shell wire protocol.
use super::{
    FirstDeviceUnlockStateV1, NativeLifecycleControllerV1, NativeLifecycleObservationV1,
    Observation, Status,
};
use std::fmt::{Debug, Display, Formatter};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};
use tokio::sync::watch;

/// Maximum live read-only view subscriptions owned by one native controller.
pub const MAX_NATIVE_LIFECYCLE_SUBSCRIPTIONS_V1: usize = 8;

/// Content-free subscription admission failures; no input or backend error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeLifecycleSubscriptionErrorV1 {
    /// Drop an owned subscription before allocating another slot.
    Capacity,
    /// The controller or its trusted observation source has stopped.
    Stopped,
}

impl Display for NativeLifecycleSubscriptionErrorV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Capacity => "native lifecycle subscription: capacity",
            Self::Stopped => "native lifecycle subscription: stopped",
        })
    }
}

impl std::error::Error for NativeLifecycleSubscriptionErrorV1 {}

/// An owned, content-free invalidation notification and last state projection.
///
/// Every notification requires clearing older shell-owned plaintext views,
/// including when state is still `Unlocked`: intermediate transitions can
/// coalesce. State and sequence are never authorization or a custody receipt.
/// This Rust type is not an FFI layout, serialized record or GUI integration.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct NativeLifecycleViewV1 {
    state: FirstDeviceUnlockStateV1,
    sequence: u64,
    terminal: bool,
}

impl NativeLifecycleViewV1 {
    /// Last conservative projection; it may become stale immediately.
    #[must_use]
    pub const fn state(self) -> FirstDeviceUnlockStateV1 {
        self.state
    }

    /// Starts at one, scoped to this subscription only, and never wraps.
    /// This is neither an event count nor comparable across subscriptions.
    #[must_use]
    pub const fn sequence(self) -> u64 {
        self.sequence
    }

    /// A final notification: clear retained views and detach the subscription.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        self.terminal
    }
}

impl Debug for NativeLifecycleViewV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeLifecycleViewV1([redacted])")
    }
}

pub(super) struct Subscriptions {
    count: Arc<AtomicUsize>,
    // Only the controller owns this sender. An idle LocalSet may delay task
    // abort/drop, but it must not delay notifying views that their owner left.
    lifetime: watch::Sender<()>,
}

impl Subscriptions {
    pub(super) fn new() -> Self {
        Self {
            count: Arc::new(AtomicUsize::new(0)),
            lifetime: watch::channel(()).0,
        }
    }

    fn subscribe(
        &self,
        observations: &watch::Receiver<Observation>,
        status: &watch::Receiver<Status>,
    ) -> Result<NativeLifecycleSubscriptionV1, NativeLifecycleSubscriptionErrorV1> {
        let mut previous = self.count.load(Ordering::Acquire);
        loop {
            if previous >= MAX_NATIVE_LIFECYCLE_SUBSCRIPTIONS_V1 {
                return Err(NativeLifecycleSubscriptionErrorV1::Capacity);
            }
            match self.count.compare_exchange_weak(
                previous,
                previous + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(value) => previous = value,
            }
        }
        let permit = Permit(Arc::clone(&self.count));
        Ok(NativeLifecycleSubscriptionV1 {
            observations: observations.clone(),
            status: status.clone(),
            lifetime: self.lifetime.subscribe(),
            permit: Some(permit),
            sequence: 0,
            terminal: false,
        })
    }
}

struct Permit(Arc<AtomicUsize>);

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Non-cloneable latest-state subscription; at most eight per controller.
///
/// Holds no command sender, controller, observation writer, role, key or view
/// content. Slow readers retain only the latest watched values, never a queue.
/// Drop/terminal completion releases its slot. A subscriber cannot keep the
/// controller alive, unlock it or count as trusted user activity.
pub struct NativeLifecycleSubscriptionV1 {
    observations: watch::Receiver<Observation>,
    status: watch::Receiver<Status>,
    lifetime: watch::Receiver<()>,
    permit: Option<Permit>,
    sequence: u64,
    terminal: bool,
}

impl Debug for NativeLifecycleSubscriptionV1 {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeLifecycleSubscriptionV1([redacted])")
    }
}

pub(super) fn project_state(
    observation: Observation,
    status: Status,
    closed: bool,
) -> FirstDeviceUnlockStateV1 {
    if status.state == FirstDeviceUnlockStateV1::Fenced {
        FirstDeviceUnlockStateV1::Fenced
    } else if closed || observation.value == NativeLifecycleObservationV1::SourceLost {
        FirstDeviceUnlockStateV1::Unavailable
    } else if status.revision != observation.revision {
        FirstDeviceUnlockStateV1::Locked
    } else {
        status.state
    }
}

impl NativeLifecycleControllerV1 {
    /// Subscribes to read-only state invalidations, with no background task or I/O.
    /// The first `next()` returns immediately. It is not a product GUI capability.
    ///
    /// # Errors
    /// Refuses a stopped source/owner or eight occupied subscription slots.
    pub fn subscribe_state(
        &self,
    ) -> Result<NativeLifecycleSubscriptionV1, NativeLifecycleSubscriptionErrorV1> {
        if self.status.has_changed().is_err()
            || self.observations.has_changed().is_err()
            || self.observations.borrow().value == NativeLifecycleObservationV1::SourceLost
        {
            return Err(NativeLifecycleSubscriptionErrorV1::Stopped);
        }
        self.views.subscribe(&self.observations, &self.status)
    }
}

impl NativeLifecycleSubscriptionV1 {
    // Only the concrete selected-profile wrapper may shorten this stream on
    // lost scope. No caller state or sequence enters either operation.
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    pub(super) fn end_scoped(&mut self) -> Option<NativeLifecycleViewV1> {
        if self.terminal {
            return None;
        }
        self.sequence = self.sequence.saturating_add(1);
        Some(self.terminal_projection())
    }

    // A native value was just obtained but its enclosing selection failed the
    // final publication check. Retire using that same sequence, not a gap/wrap.
    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    pub(super) fn retire_scoped_delivery(&mut self) -> NativeLifecycleViewV1 {
        self.terminal_projection()
    }

    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    fn terminal_projection(&mut self) -> NativeLifecycleViewV1 {
        self.terminal = true;
        self.permit.take();
        NativeLifecycleViewV1 {
            state: project_state(*self.observations.borrow(), *self.status.borrow(), true),
            sequence: self.sequence,
            terminal: true,
        }
    }

    fn closed(&self) -> bool {
        self.status.has_changed().is_err()
            || self.observations.has_changed().is_err()
            || self.lifetime.has_changed().is_err()
    }

    /// Receives the initial snapshot, then coalesced invalidations, then exactly
    /// one terminal view followed by `None`. No polling interval is imposed.
    ///
    /// Cancelling a pending wait consumes no notification or sequence. Watch
    /// borrows are copied and released before any await. Every delivered view
    /// invalidates older rendered content, even an unchanged `Unlocked` state.
    /// Consumers must also clear on their own disconnect/error; this cannot
    /// erase copies held by a blocked or hostile UI. Current core authorization
    /// is still mandatory for every secret-bearing operation.
    pub async fn next(&mut self) -> Option<NativeLifecycleViewV1> {
        if self.terminal {
            return None;
        }
        if self.sequence != 0 && !self.closed() {
            tokio::select! {
                biased;
                _ = self.lifetime.changed() => {},
                _ = self.observations.changed() => {},
                _ = self.status.changed() => {},
            }
        }
        let observation = *self.observations.borrow_and_update();
        let status = *self.status.borrow_and_update();
        let exhausted = self.sequence >= u64::MAX - 1;
        self.sequence = self.sequence.saturating_add(1);
        self.terminal = exhausted
            || self.closed()
            || observation.value == NativeLifecycleObservationV1::SourceLost;
        if self.terminal {
            self.permit.take();
        }
        Some(NativeLifecycleViewV1 {
            state: project_state(observation, status, self.terminal),
            sequence: self.sequence,
            terminal: self.terminal,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Command, tests::seeded};
    use super::*;
    use std::sync::Barrier;
    use std::task::{Context, Poll, Waker};
    use std::time::Duration;
    use tokio::task::LocalSet;

    struct Fixture {
        owner: Subscriptions,
        observations: watch::Sender<Observation>,
        status: watch::Sender<Status>,
    }

    fn fixture(state: FirstDeviceUnlockStateV1) -> (Fixture, NativeLifecycleSubscriptionV1) {
        let owner = Subscriptions::new();
        let (observations, observation_rx) = watch::channel(Observation {
            revision: 0,
            value: NativeLifecycleObservationV1::Active,
        });
        let (status, status_rx) = watch::channel(Status {
            revision: 0,
            epoch: 0,
            state,
            idle_deadline: None,
        });
        let subscription = owner.subscribe(&observation_rx, &status_rx).unwrap();
        (
            Fixture {
                owner,
                observations,
                status,
            },
            subscription,
        )
    }

    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    #[tokio::test]
    async fn profile_scope_terminal_preserves_fence_sequence_and_both_retirement_orders() {
        for state in [
            FirstDeviceUnlockStateV1::Unlocked,
            FirstDeviceUnlockStateV1::Fenced,
        ] {
            for delivered in [false, true] {
                let (fixture, mut subscription) = fixture(state);
                let terminal = if delivered {
                    assert_eq!(subscription.next().await.unwrap().sequence(), 1);
                    subscription.retire_scoped_delivery()
                } else {
                    subscription.end_scoped().unwrap()
                };
                assert_eq!(terminal.sequence(), 1);
                assert!(terminal.is_terminal());
                assert_eq!(
                    terminal.state(),
                    if state == FirstDeviceUnlockStateV1::Fenced {
                        FirstDeviceUnlockStateV1::Fenced
                    } else {
                        FirstDeviceUnlockStateV1::Unavailable
                    }
                );
                assert_eq!(fixture.owner.count.load(Ordering::Acquire), 0);
                assert_eq!(subscription.end_scoped(), None);
                assert_eq!(subscription.next().await, None);
            }
        }
    }

    #[cfg(feature = "native-linux-profile-lifecycle-evidence")]
    #[tokio::test]
    async fn profile_scope_terminal_at_last_sequence_never_wraps_or_releases_twice() {
        let (fixture, mut subscription) = fixture(FirstDeviceUnlockStateV1::Unlocked);
        subscription.sequence = u64::MAX - 1;
        let terminal = subscription.end_scoped().unwrap();
        assert_eq!(terminal.sequence(), u64::MAX);
        assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Unavailable);
        assert!(terminal.is_terminal());
        assert_eq!(subscription.end_scoped(), None);
        assert_eq!(subscription.next().await, None);
        assert_eq!(fixture.owner.count.load(Ordering::Acquire), 0);
        drop(subscription);
        assert_eq!(fixture.owner.count.load(Ordering::Acquire), 0);
    }

    fn ready(subscription: &mut NativeLifecycleSubscriptionV1) -> NativeLifecycleViewV1 {
        let mut future = std::pin::pin!(subscription.next());
        let Poll::Ready(Some(view)) = future
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("expected immediate content-free view");
        };
        view
    }

    #[test]
    fn state_projection_preserves_existing_fence_and_revision_rules() {
        for state in [
            FirstDeviceUnlockStateV1::Locked,
            FirstDeviceUnlockStateV1::Unlocking,
            FirstDeviceUnlockStateV1::Unlocked,
            FirstDeviceUnlockStateV1::Unavailable,
            FirstDeviceUnlockStateV1::Fenced,
        ] {
            for source in [
                NativeLifecycleObservationV1::Unknown,
                NativeLifecycleObservationV1::Active,
                NativeLifecycleObservationV1::SourceLost,
            ] {
                for revision in [0, 1] {
                    for closed in [false, true] {
                        let observation = Observation {
                            revision,
                            value: source,
                        };
                        let status = Status {
                            revision: 0,
                            epoch: 17,
                            state,
                            idle_deadline: None,
                        };
                        let expected = if state == FirstDeviceUnlockStateV1::Fenced {
                            state
                        } else if closed || source == NativeLifecycleObservationV1::SourceLost {
                            FirstDeviceUnlockStateV1::Unavailable
                        } else if revision != 0 {
                            FirstDeviceUnlockStateV1::Locked
                        } else {
                            state
                        };
                        assert_eq!(project_state(observation, status, closed), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn slow_reader_coalesces_same_state_updates_without_losing_invalidation() {
        let (fixture, mut subscriber) = fixture(FirstDeviceUnlockStateV1::Unlocked);
        let first = ready(&mut subscriber);
        assert_eq!(first.sequence(), 1);
        assert_eq!(first.state(), FirstDeviceUnlockStateV1::Unlocked);
        for epoch in 1..=10_000 {
            fixture.status.send_modify(|status| status.epoch = epoch);
        }
        let second = ready(&mut subscriber);
        assert_eq!(
            second.sequence(),
            2,
            "hidden events are not retained or counted"
        );
        assert_eq!(second.state(), first.state());
        assert!(!second.is_terminal());
        let mut pending = std::pin::pin!(subscriber.next());
        assert!(
            pending
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
    }

    #[test]
    fn sequence_exhaustion_emits_one_non_unlocked_terminal_and_releases_slot() {
        for state in [
            FirstDeviceUnlockStateV1::Unlocked,
            FirstDeviceUnlockStateV1::Fenced,
        ] {
            let (fixture, mut subscriber) = fixture(state);
            ready(&mut subscriber);
            subscriber.sequence = u64::MAX - 1;
            fixture.status.send_modify(|status| status.epoch += 1);
            let terminal = ready(&mut subscriber);
            assert!(terminal.is_terminal());
            assert_eq!(terminal.sequence(), u64::MAX);
            assert_eq!(
                terminal.state(),
                if state == FirstDeviceUnlockStateV1::Fenced {
                    state
                } else {
                    FirstDeviceUnlockStateV1::Unavailable
                }
            );
            assert_eq!(fixture.owner.count.load(Ordering::Acquire), 0);
            let mut finished = std::pin::pin!(subscriber.next());
            assert!(matches!(
                finished
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(None)
            ));
        }
    }

    #[test]
    fn closed_source_preserves_fenced_state_without_retaining_a_permit() {
        let (fixture, mut subscriber) = fixture(FirstDeviceUnlockStateV1::Fenced);
        ready(&mut subscriber);
        drop(fixture.observations);
        let terminal = ready(&mut subscriber);
        assert!(terminal.is_terminal());
        assert_eq!(terminal.state(), FirstDeviceUnlockStateV1::Fenced);
        assert_eq!(fixture.owner.count.load(Ordering::Acquire), 0);
    }

    #[test]
    fn concurrent_admission_never_exceeds_exact_eight_slots() {
        let owner = Arc::new(Subscriptions::new());
        let (_observations, observation_rx) = watch::channel(Observation {
            revision: 0,
            value: NativeLifecycleObservationV1::Unknown,
        });
        let (_status, status_rx) = watch::channel(Status {
            revision: 0,
            epoch: 0,
            state: FirstDeviceUnlockStateV1::Locked,
            idle_deadline: None,
        });
        let barrier = Arc::new(Barrier::new(17));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let owner = Arc::clone(&owner);
                let barrier = Arc::clone(&barrier);
                let observations = observation_rx.clone();
                let status = status_rx.clone();
                std::thread::spawn(move || {
                    barrier.wait();
                    let subscription = owner.subscribe(&observations, &status);
                    let admitted = subscription.is_ok();
                    barrier.wait();
                    drop(subscription);
                    admitted
                })
            })
            .collect();
        barrier.wait();
        barrier.wait();
        let admitted: usize = threads
            .into_iter()
            .map(|thread| usize::from(thread.join().unwrap()))
            .sum();
        assert_eq!(admitted, MAX_NATIVE_LIFECYCLE_SUBSCRIPTIONS_V1);
        assert_eq!(owner.count.load(Ordering::Acquire), 0);
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn real_role_owner_revocation_reaches_subscriber_before_owner_is_polled() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, observer) = seeded(&local, Duration::from_secs(10));
                let mut subscriber = controller.subscribe_state().unwrap();
                assert_eq!(
                    ready(&mut subscriber).state(),
                    FirstDeviceUnlockStateV1::Unlocked
                );
                observer.lock();
                observer.observe(NativeLifecycleObservationV1::SessionLocked);
                observer.observe(NativeLifecycleObservationV1::Active);
                let changed = ready(&mut subscriber);
                assert_eq!(changed.state(), FirstDeviceUnlockStateV1::Locked);
                assert_eq!(changed.sequence(), 2);
                tokio::task::yield_now().await;
                assert!(controller.request(Command::AssertCleared).await.is_ok());
                controller.shutdown().await;
            })
            .await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn subscriptions_never_renew_real_role_owner_idle_deadline() {
        let local = LocalSet::new();
        local
            .run_until(async {
                let (controller, observer) = seeded(&local, Duration::from_secs(10));
                let mut subscriber = controller.subscribe_state().unwrap();
                assert_eq!(
                    subscriber.next().await.unwrap().state(),
                    FirstDeviceUnlockStateV1::Unlocked
                );
                controller.user_activity().await.unwrap();
                tokio::time::advance(Duration::from_secs(9)).await;
                for _ in 0..100 {
                    let mut temporary = controller.subscribe_state().unwrap();
                    assert_eq!(
                        temporary.next().await.unwrap().state(),
                        FirstDeviceUnlockStateV1::Unlocked
                    );
                }
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
                tokio::time::advance(Duration::from_secs(1)).await;
                tokio::task::yield_now().await;
                assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
                assert_eq!(
                    subscriber.next().await.unwrap().state(),
                    FirstDeviceUnlockStateV1::Locked
                );
                assert!(controller.request(Command::AssertCleared).await.is_ok());
                drop(observer);
                controller.shutdown().await;
            })
            .await;
    }
}
