//! Retain the actual preselection source/controller before readiness can wait.

use super::{
    NativeLifecycleControllerV1, NativeLogindErrorV1, NativeLogindGuardV1,
    NativeProfileSupervisorV1, STARTUP_LIMIT, Session,
};
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{sync::oneshot, task::LocalSet, time::Instant};
use wobbegong_secure_client_session::LinuxClientAttachmentV1;

type Result<T> = std::result::Result<T, NativeLogindErrorV1>;
const CLEANUP_LIMIT: Duration = Duration::from_secs(5);

/// Local worker-join observations, never GUI, native-operation or release rights.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeLogindStartupCleanupV1 {
    /// Stop requested; at least one owned worker has not been joined.
    Pending,
    /// Both expected workers joined successfully before the original stop bound.
    Joined,
    /// Both joined successfully, but observation was after the original bound.
    JoinedAfterDeadline,
    /// Failure is sticky and at least one worker remains unjoined.
    FailedPending,
    /// All worker handles were joined, but cleanup failed or required forced abort.
    FailedRetired,
}

impl NativeLogindStartupCleanupV1 {
    /// Whether every expected worker handle was joined; not successful cleanup.
    #[must_use]
    pub const fn is_retired(self) -> bool {
        matches!(
            self,
            Self::Joined | Self::JoinedAfterDeadline | Self::FailedRetired
        )
    }
}

struct Cleanup {
    deadline: Instant,
    controller: Option<bool>,
    source: Option<bool>,
    forced: bool,
    complete: Option<NativeLogindStartupCleanupV1>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Created,
    Waiting,
    Ready,
    Stopping,
    Transferred,
}

/// One-shot fixed-system login1 startup with retained cancellation ownership.
///
/// Construct before awaiting readiness, keep this owner outside its borrowed
/// futures, and continue driving the same `LocalSet` during cleanup. Startup
/// remains locked and uses the existing twenty-second source deadline. A caller
/// must independently authorize the executable and desktop before spawning its
/// child; this owner does not open a keyring/store or authenticate a human.
///
/// Dropping a readiness future synchronously starts stopping, including when
/// unpolled. Successful readiness does not surrender worker ownership: the sole
/// transfer is into the existing exact-attachment profile supervisor. On spawn
/// failure, retain this owner and observe cleanup instead. Drop fences/aborts
/// but cannot synchronously acknowledge joins.
#[must_use]
pub struct NativeLogindStartupV1 {
    controller: Option<NativeLifecycleControllerV1>,
    guard: Option<NativeLogindGuardV1>,
    started: Option<oneshot::Receiver<Result<()>>>,
    deadline: Instant,
    initial_error: Option<NativeLogindErrorV1>,
    source_created: bool,
    phase: Phase,
    cleanup: Option<Cleanup>,
}

impl std::fmt::Debug for NativeLogindStartupV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("NativeLogindStartupV1([redacted])")
    }
}

struct ReadyBorrow<'a> {
    owner: &'a mut NativeLogindStartupV1,
    armed: bool,
}

impl Drop for ReadyBorrow<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.begin_cleanup();
        }
    }
}

impl NativeLogindStartupV1 {
    /// Own both actual workers synchronously, before the first readiness await.
    /// Uses only the existing fixed system bus/current local graphical session.
    /// # Errors
    /// Invalid idle configuration is rejected before creating a worker. Later
    /// binding failures stay in this returned owner for observed cleanup.
    pub fn begin(local: &LocalSet, idle_timeout: Duration) -> Result<Self> {
        let deadline = Instant::now() + STARTUP_LIMIT;
        let (controller, observer) =
            NativeLifecycleControllerV1::start_with_session(local, idle_timeout, Session::first())
                .map_err(|_| NativeLogindErrorV1::Configuration)?;
        let binding = NativeLifecycleControllerV1::begin_logind_binding(
            local,
            &controller,
            observer,
            deadline,
            None,
        );
        let mut owner = Self::from_binding(controller, binding, deadline);
        if owner.initial_error.is_some() {
            owner.begin_cleanup();
        }
        Ok(owner)
    }

    pub(super) fn from_binding(
        controller: NativeLifecycleControllerV1,
        binding: Result<(NativeLogindGuardV1, oneshot::Receiver<Result<()>>)>,
        deadline: Instant,
    ) -> Self {
        let (guard, started, initial_error) = match binding {
            Ok((guard, started)) => (Some(guard), Some(started), None),
            Err(error) => (None, None, Some(error)),
        };
        Self {
            controller: Some(controller),
            source_created: guard.is_some(),
            guard,
            started,
            deadline,
            initial_error,
            phase: Phase::Created,
            cleanup: None,
        }
    }

    fn check_live(&self) -> Result<()> {
        let controller = self
            .controller
            .as_ref()
            .ok_or(NativeLogindErrorV1::SourceLost)?;
        let guard = self.guard.as_ref().ok_or(NativeLogindErrorV1::SourceLost)?;
        if self.cleanup.is_some()
            || self.phase == Phase::Transferred
            || Instant::now() >= self.deadline
            || controller
                .task
                .as_ref()
                .is_none_or(tokio::task::JoinHandle::is_finished)
            || !guard.task_is_live()
            || !guard
                .owner
                .upgrade()
                .is_some_and(|owner| owner.same_channel(&controller.requests))
            || controller.state() != super::FirstDeviceUnlockStateV1::Locked
        {
            return Err(NativeLogindErrorV1::SourceLost);
        }
        Ok(())
    }

    /// Wait once on this exact source's readiness under its original deadline.
    /// Cancellation/refusal fences synchronously but retains both join handles.
    /// # Errors
    /// Refuses reuse, missing/failed/late readiness or a dead/mismatched owner.
    pub fn wait_ready(&mut self) -> impl Future<Output = Result<()>> + '_ {
        let admitted = self.phase == Phase::Created && self.cleanup.is_none();
        if admitted {
            self.phase = Phase::Waiting;
        }
        let mut pending = ReadyBorrow {
            owner: self,
            armed: true,
        };
        async move {
            if !admitted {
                return Err(NativeLogindErrorV1::SourceLost);
            }
            if let Some(error) = pending.owner.initial_error {
                return Err(error);
            }
            let started = pending
                .owner
                .started
                .as_mut()
                .ok_or(NativeLogindErrorV1::SourceLost)?;
            tokio::time::timeout_at(pending.owner.deadline, started)
                .await
                .map_err(|_| NativeLogindErrorV1::SourceUnavailable)?
                .map_err(|_| NativeLogindErrorV1::SourceLost)??;
            pending.owner.started = None;
            pending.owner.check_live()?;
            pending.owner.phase = Phase::Ready;
            pending.armed = false;
            // Capture the whole Drop guard, not disjoint fields of an async
            // closure; an unpolled or cancelled future must run its destructor.
            drop(pending);
            Ok(())
        }
    }

    /// Transfer once, synchronously, into the existing retained child supervisor.
    /// Readiness is rechecked; no raw guard/controller or synthetic permit escapes.
    /// The supervisor repeats exact source/child checks before application work.
    /// # Errors
    /// Refusal retains these workers and starts their cleanup. The caller must
    /// also stop/observe its still-owned attachment; no child is consumed here.
    pub fn take_profile_supervisor<'a>(
        &mut self,
        attachment: &'a mut LinuxClientAttachmentV1,
    ) -> Result<NativeProfileSupervisorV1<'a>> {
        if self.phase != Phase::Ready || self.check_live().is_err() {
            attachment.request_stop();
            self.begin_cleanup();
            return Err(NativeLogindErrorV1::SourceLost);
        }
        let (controller, guard) = match (self.controller.take(), self.guard.take()) {
            (Some(controller), Some(guard)) => (controller, guard),
            (controller, guard) => {
                self.controller = controller;
                self.guard = guard;
                attachment.request_stop();
                self.begin_cleanup();
                return Err(NativeLogindErrorV1::SourceLost);
            }
        };
        self.phase = Phase::Transferred;
        Ok(guard.retain_profile_supervisor(controller, attachment))
    }

    fn begin_cleanup(&mut self) {
        if self.phase == Phase::Transferred {
            return;
        }
        self.cleanup.get_or_insert_with(|| Cleanup {
            deadline: Instant::now() + CLEANUP_LIMIT,
            controller: None,
            source: None,
            forced: false,
            complete: None,
        });
        self.phase = Phase::Stopping;
        // No child/core is owned before transfer; revoke the locked controller
        // before releasing the source's delay inhibitor or other source state.
        if let Some(task) = self
            .controller
            .as_ref()
            .and_then(|owner| owner.task.as_ref())
        {
            task.abort();
        }
        if let Some(guard) = &mut self.guard {
            guard.revoke_and_stop();
        }
    }

    fn poll_cleanup(&mut self, cx: &mut Context<'_>) -> NativeLogindStartupCleanupV1 {
        use NativeLogindStartupCleanupV1 as State;
        let cleanup = self
            .cleanup
            .as_mut()
            .expect("cleanup begins before polling");
        if let Some(state) = cleanup.complete {
            return state;
        }
        if Instant::now() >= cleanup.deadline
            && let Some(task) = self.guard.as_ref().and_then(|guard| guard.task.as_ref())
            && !task.is_finished()
        {
            cleanup.forced = true;
            task.abort();
        }
        if cleanup.controller.is_none() {
            let task = self
                .controller
                .as_mut()
                .and_then(|controller| controller.task.as_mut());
            let result = task.map_or(Poll::Ready(false), |task| {
                Pin::new(task)
                    .poll(cx)
                    .map(|result| result.is_ok() || result.is_err_and(|e| e.is_cancelled()))
            });
            if let Poll::Ready(ok) = result {
                cleanup.controller = Some(ok);
                if let Some(controller) = &mut self.controller {
                    controller.task = None;
                }
            }
        }
        // Observe the other worker even when one failed, preserving partial joins.
        if cleanup.source.is_none() {
            let task = self.guard.as_mut().and_then(|guard| guard.task.as_mut());
            let result = task.map_or(Poll::Ready(!self.source_created), |task| {
                Pin::new(task)
                    .poll(cx)
                    .map(|result| matches!(result, Ok(Ok(()))))
            });
            if let Poll::Ready(ok) = result {
                cleanup.source = Some(ok);
                if let Some(guard) = &mut self.guard {
                    guard.task = None;
                }
            }
        }
        let failed =
            cleanup.forced || cleanup.controller == Some(false) || cleanup.source == Some(false);
        let retired = cleanup.controller.is_some() && cleanup.source.is_some();
        let state = match (failed, retired) {
            (true, true) => State::FailedRetired,
            (true, false) => State::FailedPending,
            (false, false) => State::Pending,
            (false, true) if Instant::now() >= cleanup.deadline => State::JoinedAfterDeadline,
            (false, true) => State::Joined,
        };
        if retired {
            cleanup.complete = Some(state);
        }
        state
    }

    /// Fence now, then observe both exact workers for a bounded interval.
    ///
    /// Nonzero budgets up to sixty seconds observe rather than renew the original
    /// five-second stop deadline. A still-running source is aborted at that bound;
    /// this is sticky failure, even if its later join succeeds. Continue observing
    /// a pending result while driving the same `LocalSet`. Cancelling this future
    /// retains independently cached results. This never acknowledges a GUI close.
    /// # Errors
    /// Invalid budget or already-transferred ownership; invalid budgets still stop.
    pub fn wait_cleanup(
        &mut self,
        observation_budget: Duration,
    ) -> impl Future<Output = Result<NativeLogindStartupCleanupV1>> + '_ {
        self.begin_cleanup();
        let now = Instant::now();
        async move {
            if self.phase == Phase::Transferred
                || observation_budget.is_zero()
                || observation_budget > Duration::from_secs(60)
            {
                return Err(NativeLogindErrorV1::CleanupUnconfirmed);
            }
            let deadline = now + observation_budget;
            loop {
                let state = std::future::poll_fn(|cx| Poll::Ready(self.poll_cleanup(cx))).await;
                if state.is_retired() || Instant::now() >= deadline {
                    return Ok(state);
                }
                tokio::time::sleep_until(deadline.min(Instant::now() + Duration::from_millis(5)))
                    .await;
            }
        }
    }
}

impl Drop for NativeLogindStartupV1 {
    fn drop(&mut self) {
        self.begin_cleanup();
        if let Some(task) = self.guard.as_ref().and_then(|guard| guard.task.as_ref()) {
            task.abort();
        }
    }
}

#[cfg(test)]
#[path = "startup_tests.rs"]
mod tests;
