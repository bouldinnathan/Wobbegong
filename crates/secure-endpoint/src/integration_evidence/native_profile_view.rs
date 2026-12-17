//! Passive state observations scoped to one exact selected-profile facade.
use super::super::{
    FirstDeviceUnlockStateV1, NativeLifecycleControllerV1, NativeLifecycleSubscriptionErrorV1,
    NativeLifecycleSubscriptionV1, NativeLifecycleViewV1,
};
use super::{Binding, NativeProfileLifecycleV1};
use std::{
    cell::Cell,
    fmt,
    future::{Future, poll_fn},
    pin::pin,
    rc::{Rc, Weak},
    task::Poll,
};
use tokio::{sync::watch, task::AbortHandle};

/// Maximum passive observers of one selected facade, also charged against the
/// existing eight-subscription native-controller limit. Not a wire capability.
pub const MAX_PROFILE_LIFECYCLE_SUBSCRIPTIONS_V1: usize = 2;

pub(super) struct ProfileViews {
    lifetime: watch::Sender<()>,
    count: Rc<Cell<usize>>,
}
impl ProfileViews {
    pub(super) fn new() -> Self {
        Self {
            lifetime: watch::channel(()).0,
            count: Rc::new(Cell::new(0)),
        }
    }

    pub(super) fn observe_lifetime(&self) -> watch::Receiver<()> {
        self.lifetime.subscribe()
    }

    fn subscribe(
        &self,
        controller: &NativeLifecycleControllerV1,
        binding: &Rc<Binding>,
        source: AbortHandle,
    ) -> Result<NativeProfileLifecycleSubscriptionV1, NativeLifecycleSubscriptionErrorV1> {
        if self.count.get() >= MAX_PROFILE_LIFECYCLE_SUBSCRIPTIONS_V1 {
            return Err(NativeLifecycleSubscriptionErrorV1::Capacity);
        }
        let task = controller
            .task
            .as_ref()
            .ok_or(NativeLifecycleSubscriptionErrorV1::Stopped)?
            .abort_handle();
        if source.is_finished() || task.is_finished() || binding.check().is_err() {
            return Err(NativeLifecycleSubscriptionErrorV1::Stopped);
        }
        let native = controller.subscribe_state()?;
        self.count.set(self.count.get() + 1);
        Ok(NativeProfileLifecycleSubscriptionV1 {
            native: Some(native),
            binding: Rc::downgrade(binding),
            source,
            task,
            lifetime: self.lifetime.subscribe(),
            permit: Some(ProfilePermit(Rc::clone(&self.count))),
        })
    }
}

struct ProfilePermit(Rc<Cell<usize>>);
impl Drop for ProfilePermit {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

/// Non-cloneable content-free stream belonging to one exact selected facade.
///
/// Holds no controller, command sender, source writer, configuration owner or
/// selected lease. Task handles are private liveness witnesses only. It cannot
/// unlock, renew idle time, keep a profile selected, or certify cleanup. A later
/// selection of the same slot never retargets this stream. Drop is local stop.
/// This is trusted Rust bookkeeping, not the encrypted `ObserveLifecycle` wire
/// implementation or permission to expose private content to a GUI.
///
/// ```compile_fail,E0599
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileLifecycleSubscriptionV1;
/// fn no_clone(view: NativeProfileLifecycleSubscriptionV1) {
///     let _ = view.clone();
/// }
/// ```
///
/// ```compile_fail,E0616
/// use wobbegong_secure_endpoint::integration_evidence::NativeProfileLifecycleSubscriptionV1;
/// fn no_task_control(view: NativeProfileLifecycleSubscriptionV1) {
///     view.task.abort();
/// }
/// ```
pub struct NativeProfileLifecycleSubscriptionV1 {
    native: Option<NativeLifecycleSubscriptionV1>,
    binding: Weak<Binding>,
    source: AbortHandle,
    task: AbortHandle,
    lifetime: watch::Receiver<()>,
    permit: Option<ProfilePermit>,
}
impl fmt::Debug for NativeProfileLifecycleSubscriptionV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("NativeProfileLifecycleSubscriptionV1([redacted])")
    }
}

// The temporary upgrade is always dropped before an await or publication.
fn current(binding: &Weak<Binding>, source: &AbortHandle, task: &AbortHandle) -> bool {
    !source.is_finished()
        && !task.is_finished()
        && binding
            .upgrade()
            .is_some_and(|binding| binding.check().is_ok())
}

impl NativeProfileLifecycleV1 {
    /// Install a passive observer of this exact, fully source-bound selection.
    /// Refuses prepared-only, stopped, fenced or cleaning-up owners. The initial
    /// view is rechecked at delivery, and can therefore already be terminal.
    ///
    /// # Errors
    /// `Stopped` on unavailable registry/source/owner or `Capacity` when either
    /// the two-facade or eight-controller subscription bound is occupied.
    pub fn subscribe_state(
        &self,
    ) -> Result<NativeProfileLifecycleSubscriptionV1, NativeLifecycleSubscriptionErrorV1> {
        self.check()
            .map_err(|_| NativeLifecycleSubscriptionErrorV1::Stopped)?;
        if self.state() == FirstDeviceUnlockStateV1::Fenced {
            return Err(NativeLifecycleSubscriptionErrorV1::Stopped);
        }
        let source = self
            .source
            .as_ref()
            .and_then(super::super::NativeLogindGuardV1::view_task)
            .ok_or(NativeLifecycleSubscriptionErrorV1::Stopped)?;
        self.views
            .as_ref()
            .ok_or(NativeLifecycleSubscriptionErrorV1::Stopped)?
            .subscribe(
                self.controller
                    .as_ref()
                    .ok_or(NativeLifecycleSubscriptionErrorV1::Stopped)?,
                self.binding
                    .as_ref()
                    .ok_or(NativeLifecycleSubscriptionErrorV1::Stopped)?,
                source,
            )
    }
}

impl NativeProfileLifecycleSubscriptionV1 {
    /// Receive initial state, latest-only invalidations, then one terminal view.
    /// Sequences start at one, never wrap and count deliveries, not OS events.
    /// Every update requires clearing older views, even when state is unchanged.
    ///
    /// Cancelling a pending wait consumes nothing and retains no lease. Exact
    /// binding/task checks run on each poll and again before publication; no weak
    /// upgrade survives a wait. Facade close wakes immediately even when native
    /// cleanup is retained or the `LocalSet` is undriven. Registry changes alone
    /// do not supply a wakeup: this is not a filesystem watcher or authorization
    /// monitor. The enclosing owner must continue its existing checks/cleanup.
    /// Observation failure never acknowledges or waits for native cleanup.
    pub async fn next(&mut self) -> Option<NativeLifecycleViewV1> {
        let native = self.native.as_mut()?;
        let result = {
            let mut next = pin!(native.next());
            let mut closed = pin!(self.lifetime.changed());
            poll_fn(|cx| {
                if !current(&self.binding, &self.source, &self.task)
                    || closed.as_mut().poll(cx).is_ready()
                {
                    return Poll::Ready(None);
                }
                next.as_mut().poll(cx).map(Some)
            })
            .await
        };
        let view = match result {
            None => native.end_scoped(),
            Some(Some(view)) => Some(
                if self.lifetime.has_changed().is_err()
                    || !current(&self.binding, &self.source, &self.task)
                    || view.state() == FirstDeviceUnlockStateV1::Fenced
                {
                    native.retire_scoped_delivery()
                } else {
                    view
                },
            ),
            Some(None) => None,
        };
        if view.is_none_or(NativeLifecycleViewV1::is_terminal) {
            self.native.take();
            self.permit.take();
        }
        view
    }
}

#[cfg(test)]
#[path = "native_profile_view_tests.rs"]
mod tests;
