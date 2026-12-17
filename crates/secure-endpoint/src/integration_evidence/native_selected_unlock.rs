//! Fixed selected-storage joins for separately owned roles; no human-auth authority.
use super::{
    Command, FirstDeviceUnlockStateV1, NativeFirstDeviceSessionV1, NativeLifecycleControllerV1,
    NativeLifecycleErrorV1, NativeLifecycleObservationV1, OPERATION_TIMEOUT, Observation, Request,
    Response, Status, before_deadlines, check_response_state,
};
use crate::integration_evidence::{
    FirstDeviceError, NativeFirstDeviceError, NativeRecoveredDeviceError,
    NativeRecoveredDeviceSessionV1, NativeRecoveredLifecycleControllerV1, RecoveredDeviceError,
};
use std::{
    future::{Future, poll_fn},
    pin::{Pin, pin},
    rc::Rc,
    task::Poll,
};
use tokio::{
    sync::{mpsc, watch},
    time::{Instant, timeout_at},
};
use wobbegong_secure_repository_linux::{
    LinuxEncryptedRepository, NativeProfileAttachmentV1, NativeProfileAttachmentWatchV1,
    ProfileRegistryErrorV1, ProfileSelectionV1, ProfileSlotIntentV1,
};

type OpenFuture =
    Pin<Box<dyn Future<Output = Result<LinuxEncryptedRepository, ProfileRegistryErrorV1>>>>;

#[derive(Clone)]
struct Selection {
    watch: Rc<NativeProfileAttachmentWatchV1>,
    selected: ProfileSelectionV1,
}
impl Selection {
    fn check(&self) -> Result<(), NativeLifecycleErrorV1> {
        if self
            .watch
            .observe()
            .map_err(|_| NativeLifecycleErrorV1::Interrupted)?
            .selection()
            != Some(self.selected)
        {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        Ok(())
    }

    fn completed(&self, request: &SelectedRequest) -> Result<(), NativeLifecycleErrorV1> {
        self.check()?;
        // The exact filesystem/process observation may itself take time.
        request.check_response()
    }
}

// A weak sender cannot retain the controller, its queue or native custody.
// The concrete operation can therefore be polled while its original controller
// is mutably checked or explicitly shut down by the enclosing supervisor.
struct SelectedRequest {
    requests: mpsc::WeakSender<Request>,
    reply_budget: super::reply_admission::Budget,
    observations: watch::Receiver<Observation>,
    status: watch::Receiver<Status>,
    revision: u64,
    epoch: u64,
    deadline: Instant,
}
impl SelectedRequest {
    fn new(controller: &NativeLifecycleControllerV1, deadline: Instant) -> Self {
        Self {
            requests: controller.requests.downgrade(),
            reply_budget: controller.reply_budget.clone(),
            observations: controller.observations.clone(),
            status: controller.status.clone(),
            revision: controller.observations.borrow().revision,
            epoch: controller.status.borrow().epoch,
            deadline,
        }
    }

    fn check_owner(&self) -> Result<(), NativeLifecycleErrorV1> {
        if self
            .requests
            .upgrade()
            .is_none_or(|owner| owner.is_closed())
        {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        Ok(())
    }

    fn check_pending(&self, selection: &Selection) -> Result<(), NativeLifecycleErrorV1> {
        selection.check()?;
        self.check_owner()?;
        let observed = self.observations.borrow();
        let status = self.status.borrow();
        // Active may precede the owner's acknowledgement at admission, as in
        // request_bound. Completion still requires its exact acknowledgement.
        if observed.revision != self.revision
            || observed.value != NativeLifecycleObservationV1::Active
            || status.epoch != self.epoch
            || status.revision > self.revision
            || self.observations.has_changed().is_err()
            || self.status.has_changed().is_err()
            || !before_deadlines(Instant::now(), self.deadline, status.idle_deadline)
        {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        Ok(())
    }

    fn check_response(&self) -> Result<(), NativeLifecycleErrorV1> {
        self.check_owner()?;
        check_response_state(
            &self.observations,
            &self.status,
            self.revision,
            self.epoch,
            self.deadline,
        )
    }

    async fn execute(
        &self,
        opening: Opening,
        selection: &Selection,
    ) -> Result<(), NativeLifecycleErrorV1> {
        self.check_pending(selection)?;
        if self.status.borrow().state != FirstDeviceUnlockStateV1::Locked {
            return Err(NativeLifecycleErrorV1::Interrupted);
        }
        // No strong queue sender survives this synchronous admission. Dropping
        // the original controller must remain visible even on an undriven set.
        let requests = self
            .requests
            .upgrade()
            .ok_or(NativeLifecycleErrorV1::Interrupted)?;
        let (reply, receive) = super::reply_channel(&requests, &self.reply_budget)?;
        requests
            .try_send(Request {
                revision: self.revision,
                epoch: self.epoch,
                deadline: self.deadline,
                command: Command::UnlockSelected(opening),
                reply,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => NativeLifecycleErrorV1::Busy,
                mpsc::error::TrySendError::Closed(_) => NativeLifecycleErrorV1::Stopped,
            })?;
        drop(requests);
        let mut receive = pin!(timeout_at(self.deadline, receive));
        let response = poll_fn(|cx| {
            self.check_pending(selection)?;
            let result = match receive.as_mut().poll(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(result) => Poll::Ready(
                    result
                        .map_err(|_| NativeLifecycleErrorV1::Interrupted)
                        .and_then(|value| value.map_err(|_| NativeLifecycleErrorV1::Stopped))
                        .and_then(|value| value),
                ),
            };
            self.check_pending(selection)?;
            result
        })
        .await?;
        selection.completed(self)?;
        match response {
            Response::Done => Ok(()),
            _ => Err(NativeLifecycleErrorV1::Stopped),
        }
    }
}

// The only constructor installs the fixed repository operation. Neither callers
// nor other lifecycle commands can supply a future, repository or result here.
// The watcher is non-owning: dropping the actual attachment must still revoke.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Role {
    FirstDevice,
    RecoveredDevice,
}

pub(super) struct Opening {
    repository: OpenFuture,
    selection: Selection,
    deadline: Instant,
    role: Role,
}
impl Opening {
    fn new(
        owner: &NativeProfileAttachmentV1,
        deadline: Instant,
    ) -> Result<(Self, Selection), NativeLifecycleErrorV1> {
        let selected = owner
            .selection()
            .map_err(|_| NativeLifecycleErrorV1::NotReady)?
            .ok_or(NativeLifecycleErrorV1::NotReady)?;
        if selected.intent() != ProfileSlotIntentV1::OpenExisting || Instant::now() >= deadline {
            return Err(NativeLifecycleErrorV1::NotReady);
        }
        let selection = Selection {
            watch: Rc::new(
                owner
                    .observe_lifetime()
                    .map_err(|_| NativeLifecycleErrorV1::NotReady)?,
            ),
            selected,
        };
        selection.check()?;
        let repository = Box::pin(owner.open_selected_repository(deadline.into_std()));
        selection.check()?;
        Ok((
            Self {
                repository,
                selection: selection.clone(),
                deadline,
                role: Role::FirstDevice,
            },
            selection,
        ))
    }

    pub(super) async fn restore(
        self,
        session: &mut NativeFirstDeviceSessionV1,
    ) -> Result<(), NativeLifecycleErrorV1> {
        if self.role != Role::FirstDevice {
            return Err(NativeLifecycleErrorV1::RoleDenied);
        }
        session.begin().map_err(NativeLifecycleErrorV1::Session)?;
        let result = async {
            self.selection.check().map_err(|_| refused())?;
            if Instant::now() >= self.deadline {
                return Err(refused());
            }
            let mut repository = self.repository.await.map_err(|_| refused())?;
            self.selection.check().map_err(|_| refused())?;
            if Instant::now() >= self.deadline {
                return Err(refused());
            }
            // The ordinary cryptographic role/history validation is mandatory;
            // decrypting the database alone never manufactures endpoint identity.
            let roles = super::super::restore_custodied(&mut repository).await?;
            self.selection.check().map_err(|_| refused())?;
            if Instant::now() >= self.deadline {
                return Err(refused());
            }
            Ok((repository, roles))
        }
        .await;
        match result {
            Ok((repository, roles)) => {
                session.install(repository, roles);
                Ok(())
            }
            Err(error) => Err(session.reject(error)),
        }
        .map_err(NativeLifecycleErrorV1::Session)
    }

    pub(super) async fn restore_recovered(
        self,
        session: &mut NativeRecoveredDeviceSessionV1,
    ) -> Result<(), NativeLifecycleErrorV1> {
        if self.role != Role::RecoveredDevice {
            return Err(NativeLifecycleErrorV1::RoleDenied);
        }
        let mut attempt = session
            .begin_selected()
            .map_err(NativeLifecycleErrorV1::RecoveredSession)?;
        let result = async {
            #[cfg(test)]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::RecoveredUnlockBegun,
            )
            .await;
            self.check_recovered()?;
            let repository = self.repository.await.map_err(|_| recovered_refused())?;
            #[cfg(test)]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::RecoveredUnlockOpened,
            )
            .await;
            self.selection.check().map_err(|_| recovered_refused())?;
            if Instant::now() >= self.deadline {
                return Err(recovered_refused());
            }
            // Use the ordinary recovered-role decoder only. A format mismatch
            // cannot retry as a first-device owner or recover account authority.
            attempt.restore(repository).await?;
            #[cfg(test)]
            crate::integration_evidence::recovery_faults::checkpoint(
                crate::integration_evidence::recovery_faults::Point::RecoveredUnlockChecked,
            )
            .await;
            self.selection.check().map_err(|_| recovered_refused())?;
            if Instant::now() >= self.deadline {
                return Err(recovered_refused());
            }
            Ok(())
        }
        .await;
        // The same guard as ordinary recovered unlock clears authority and
        // latches a fence if this operation is dropped at any await above.
        match result {
            Ok(()) => attempt.complete(),
            Err(error) => attempt.refuse(error),
        }
        .map_err(NativeLifecycleErrorV1::RecoveredSession)
    }

    fn check_recovered(&self) -> Result<(), NativeRecoveredDeviceError> {
        self.selection.check().map_err(|_| recovered_refused())?;
        if Instant::now() >= self.deadline {
            return Err(recovered_refused());
        }
        Ok(())
    }
}

fn refused() -> NativeFirstDeviceError {
    NativeFirstDeviceError::Endpoint(FirstDeviceError::Fenced)
}

fn recovered_refused() -> NativeRecoveredDeviceError {
    NativeRecoveredDeviceError::Endpoint(RecoveredDeviceError::Fenced)
}

impl NativeLifecycleControllerV1 {
    /// Restore existing first-device identity from an actual selected profile.
    ///
    /// Separate evidence-only API for trusted in-process endpoint code, like the
    /// existing explicit `unlock(config)`, not GUI or plugin ingress. Selection
    /// is reserved at invocation, without accepting a path, configuration, handle,
    /// repository, password result or provider. The caller must retain the real
    /// attachment/registry; this future's watcher does not keep that owner alive.
    /// The returned future borrows neither owner: it retains only a weak queue
    /// sender and read-only status/source observations. The actual controller can
    /// be checked or shut down while this fixed operation is pending. Each poll
    /// checks selected ownership, source/epoch and original operation/idle limits.
    /// This is cooperative polling, not a filesystem watcher or real-time erasure.
    /// Rejecting an already-buffered success is not rollback: the enclosing
    /// supervisor must fence the actual controller on failed final admission.
    /// Dropping a completed receiver alone does not revoke that controller.
    /// No fresh human authentication or private-output admission is established.
    /// The normal launcher and locked selected-profile facade do not call this.
    ///
    /// Invocation pins the current observation revision/epoch and a deadline capped
    /// at 30 seconds, including queueing, restoration and response consumption.
    /// Native ownership/custody checks continue on subsequent operations. Existing
    /// source/idle/cancellation checks own revocation. `state()` remains a last
    /// projection, not continuous filesystem/keyring polling or proof of erasure.
    /// Drop/lock is not an acknowledged asynchronous native cleanup receipt.
    /// # Errors
    /// Inactive source, wrong/missing selection, concurrent opening, uncertain
    /// custody/identity, ownership loss, cancellation or original expiry refuses.
    pub fn unlock_selected(
        &self,
        owner: &NativeProfileAttachmentV1,
        deadline: std::time::Instant,
    ) -> impl Future<Output = Result<(), NativeLifecycleErrorV1>> + use<> {
        prepare_unlock(self, owner, deadline, Role::FirstDevice)
    }

    pub(super) fn unlock_selected_recovered(
        &self,
        owner: &NativeProfileAttachmentV1,
        deadline: std::time::Instant,
    ) -> impl Future<Output = Result<(), NativeLifecycleErrorV1>> + use<> {
        prepare_unlock(self, owner, deadline, Role::RecoveredDevice)
    }
}

impl NativeRecoveredLifecycleControllerV1 {
    /// Restore ordinary recovered roles from this exact selected existing store.
    ///
    /// Uses the same invocation-time selection reservation, weak controller,
    /// original operation/idle deadlines and source/epoch checks as first-device
    /// selected unlock. The concrete owner remains recovered-only; no database
    /// format probing, fallback, first-device role or account authority is added.
    /// Polled cancellation clears private authority and fences the recovered owner.
    /// Retain the original registry/attachment and drive the controller's `LocalSet`.
    /// Buffered refusal is not rollback; the enclosing supervisor must still close
    /// failed ownership and observe cleanup before allowing replacement work.
    /// This evidence API supplies no human authentication or GUI/output permission.
    /// # Errors
    /// Wrong/missing selection, lost owner/source, expiry, unavailable custody,
    /// invalid recovered roles or any crossed first-device request refuses.
    pub fn unlock_selected(
        &self,
        owner: &NativeProfileAttachmentV1,
        deadline: std::time::Instant,
    ) -> impl Future<Output = Result<(), NativeLifecycleErrorV1>> + use<> {
        self.inner.unlock_selected_recovered(owner, deadline)
    }
}

fn prepare_unlock(
    controller: &NativeLifecycleControllerV1,
    owner: &NativeProfileAttachmentV1,
    deadline: std::time::Instant,
    role: Role,
) -> impl Future<Output = Result<(), NativeLifecycleErrorV1>> + use<> {
    let deadline = Instant::from_std(deadline).min(Instant::now() + OPERATION_TIMEOUT);
    let request = SelectedRequest::new(controller, deadline);
    let prepared = if controller.observations.borrow().value == NativeLifecycleObservationV1::Active
        && controller.state() == FirstDeviceUnlockStateV1::Locked
        && controller.observations.has_changed().is_ok()
        && controller.status.has_changed().is_ok()
        && Instant::now() < deadline
    {
        Opening::new(owner, deadline).map(|(mut opening, selection)| {
            opening.role = role;
            (opening, selection)
        })
    } else {
        Err(NativeLifecycleErrorV1::NotReady)
    };
    async move {
        let (opening, selection) = prepared?;
        request.execute(opening, &selection).await
    }
}

#[cfg(all(test, feature = "native-linux-profile-lifecycle-evidence"))]
mod tests {
    #![allow(clippy::await_holding_lock)] // Serialize the real process-global registry fixture.
    use super::super::{
        NativeLifecycleObserverV1,
        profiles::tests::{Files, PROFILE_TEST, registry},
    };
    use super::*;
    use std::{
        task::{Context, Waker},
        time::Duration,
    };
    use tokio::task::LocalSet;
    use wobbegong_secure_repository_linux::ProfileSlotV1;

    async fn settle() {
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }
    }
    async fn active(local: &LocalSet) -> (NativeLifecycleControllerV1, NativeLifecycleObserverV1) {
        let (controller, observer) =
            NativeLifecycleControllerV1::start_in(local, Duration::from_secs(60)).unwrap();
        observer.observe(NativeLifecycleObservationV1::Active);
        local.run_until(settle()).await;
        (controller, observer)
    }
    fn end() -> std::time::Instant {
        (Instant::now() + OPERATION_TIMEOUT).into_std()
    }

    #[tokio::test(flavor = "current_thread")]
    async fn invocation_reserves_exact_selection_and_unpolled_drop_releases_it() {
        let _lock = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
        let mut owner = registry.attach().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        let local = LocalSet::new();
        let (controller, _observer) = active(&local).await;
        let opening = controller.unlock_selected(&owner, end());
        assert!(matches!(
            owner.open_selected_repository(end()).await,
            Err(ProfileRegistryErrorV1::Busy)
        ));
        drop(opening);
        owner.deselect().unwrap();
        assert_eq!(
            std::fs::read(files.path("one")).unwrap(),
            b"synthetic profile registry bytes"
        );
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
        local.run_until(controller.shutdown()).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn original_short_deadline_and_invocation_cap_survive_unpolled_delay() {
        let _lock = PROFILE_TEST.lock().unwrap();
        for (requested, elapsed) in [(10, 10), (100, 30)] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
            let mut owner = registry.attach().unwrap();
            owner.select(ProfileSlotV1::One).unwrap();
            let local = LocalSet::new();
            let (controller, _observer) = active(&local).await;
            let opening = controller.unlock_selected(
                &owner,
                (Instant::now() + Duration::from_secs(requested)).into_std(),
            );
            tokio::time::advance(Duration::from_secs(elapsed)).await;
            assert!(matches!(
                opening.await,
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            owner.deselect().unwrap();
            local.run_until(controller.shutdown()).await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn lock_cycle_before_first_poll_cannot_capture_a_new_revision() {
        let _lock = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
        let mut owner = registry.attach().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        let local = LocalSet::new();
        let (controller, observer) = active(&local).await;
        let opening = controller.unlock_selected(&owner, end());
        observer.observe(NativeLifecycleObservationV1::SessionLocked);
        observer.observe(NativeLifecycleObservationV1::Active);
        assert!(matches!(
            opening.await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
        owner.deselect().unwrap();
        local.run_until(controller.shutdown()).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn actual_owner_drop_is_not_prevented_by_the_returned_future() {
        let _lock = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
        let mut owner = registry.attach().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        let local = LocalSet::new();
        let (controller, _observer) = active(&local).await;
        let opening = controller.unlock_selected(&owner, end());
        drop(owner);
        assert!(opening.await.is_err());
        assert!(registry.is_closed());
        assert!(registry.attach().is_err());
        local.run_until(controller.shutdown()).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn controller_drop_is_observed_without_driving_its_task_before_or_after_enqueue() {
        let _lock = PROFILE_TEST.lock().unwrap();
        for queued in [false, true] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
            let mut owner = registry.attach().unwrap();
            owner.select(ProfileSlotV1::One).unwrap();
            let local = LocalSet::new();
            let (controller, _observer) = active(&local).await;
            let queue = controller.requests.downgrade();
            let stopped = controller.task.as_ref().unwrap().abort_handle();
            let mut opening = Box::pin(controller.unlock_selected(&owner, end()));
            if queued {
                assert!(
                    opening
                        .as_mut()
                        .poll(&mut Context::from_waker(Waker::noop()))
                        .is_pending()
                );
                assert_eq!(controller.requests.capacity(), 0);
            }
            // This move/drop did not compile with the old borrowed future. No
            // LocalSet polling occurs before the returned operation sees loss.
            drop(controller);
            assert!(queue.upgrade().is_none());
            assert!(matches!(
                opening
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
            drop(opening);
            local.run_until(settle()).await;
            assert!(stopped.is_finished());
            owner.deselect().unwrap();
            assert_eq!(
                std::fs::read(files.path("one")).unwrap(),
                b"synthetic profile registry bytes"
            );
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn pending_poll_observes_lost_selection_without_native_owner_progress() {
        let _lock = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
        let mut owner = registry.attach().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        let local = LocalSet::new();
        let (controller, _observer) = active(&local).await;
        let mut opening = Box::pin(controller.unlock_selected(&owner, end()));
        assert!(
            opening
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        owner.close();
        assert!(matches!(
            opening
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop())),
            Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
        ));
        drop(opening);
        // Never-started work still needs actual owner progress for retirement.
        local.run_until(settle()).await;
        assert_eq!(controller.requests.capacity(), 1);
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Locked);
        local.run_until(controller.shutdown()).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn shutdown_can_finish_while_the_selected_operation_remains_retained() {
        let _lock = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
        let mut owner = registry.attach().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        let local = LocalSet::new();
        let (controller, _observer) = active(&local).await;
        let queue = controller.requests.downgrade();
        let opening = controller.unlock_selected(&owner, end());
        local.run_until(controller.shutdown()).await;
        assert!(queue.upgrade().is_none());
        assert!(matches!(
            opening.await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
        owner.deselect().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn prior_controller_failure_invalidates_unpolled_request_epoch() {
        let _lock = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
        let mut owner = registry.attach().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        let local = LocalSet::new();
        let (controller, _observer) = active(&local).await;
        let epoch = controller.status.borrow().epoch;
        let opening = controller.unlock_selected(&owner, end());
        assert!(local.run_until(controller.manifest()).await.is_err());
        assert_ne!(controller.status.borrow().epoch, epoch);
        assert!(matches!(
            opening.await,
            Err(NativeLifecycleErrorV1::Interrupted)
        ));
        owner.deselect().unwrap();
        local.run_until(controller.shutdown()).await;
    }

    #[tokio::test(flavor = "current_thread")]
    async fn queue_admission_never_recaptures_revision_or_epoch_after_selection_observation() {
        let _lock = PROFILE_TEST.lock().unwrap();
        for changed_epoch in [false, true] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
            let mut owner = registry.attach().unwrap();
            owner.select(ProfileSlotV1::One).unwrap();
            let local = LocalSet::new();
            let (controller, observer) = active(&local).await;
            let revision = controller.observations.borrow().revision;
            let epoch = controller.status.borrow().epoch;
            let deadline = end().into();
            let request = SelectedRequest::new(&controller, deadline);
            let (opening, selection) = Opening::new(&owner, deadline).unwrap();
            selection.check().unwrap();
            // Model the source changing after the synchronous selected-file
            // observation, before the queue admission future is first polled.
            if changed_epoch {
                assert!(local.run_until(controller.manifest()).await.is_err());
                assert_ne!(controller.status.borrow().epoch, epoch);
            } else {
                observer.observe(NativeLifecycleObservationV1::SessionLocked);
                observer.observe(NativeLifecycleObservationV1::Active);
                assert_ne!(controller.observations.borrow().revision, revision);
            }
            let mut request = Box::pin(request.execute(opening, &selection));
            assert!(matches!(
                request
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop())),
                std::task::Poll::Ready(Err(NativeLifecycleErrorV1::Interrupted))
            ));
            drop(request);
            assert_eq!(controller.requests.capacity(), 1);
            owner.deselect().unwrap();
            assert_eq!(
                std::fs::read(files.path("one")).unwrap(),
                b"synthetic profile registry bytes"
            );
            local.run_until(controller.shutdown()).await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn recovered_role_cannot_consume_first_device_selected_opening() {
        let _lock = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
        let mut owner = registry.attach().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        let (opening, _) = Opening::new(&owner, end().into()).unwrap();
        let mut recovered = super::super::Session::recovered();
        assert!(matches!(
            recovered.execute(Command::UnlockSelected(opening)).await,
            Err(NativeLifecycleErrorV1::RoleDenied)
        ));
        owner.deselect().unwrap();
    }

    #[tokio::test(flavor = "current_thread")]
    async fn queued_selected_opening_never_replaces_an_existing_unlocked_scope() {
        let _lock = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
        let mut owner = registry.attach().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        let (opening, _) = Opening::new(&owner, end().into()).unwrap();
        let local = LocalSet::new();
        let (controller, _observer) = super::super::tests::seeded(&local, Duration::from_secs(60));
        assert!(matches!(
            local
                .run_until(controller.request(Command::UnlockSelected(opening)))
                .await,
            Err(NativeLifecycleErrorV1::NotReady)
        ));
        assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
        local.run_until(controller.user_activity()).await.unwrap();
        owner.deselect().unwrap();
        local.run_until(controller.shutdown()).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn final_selection_observation_cannot_renew_reply_or_idle_deadline() {
        let _lock = PROFILE_TEST.lock().unwrap();
        for idle in [false, true] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
            let mut owner = registry.attach().unwrap();
            let selected = owner.select(ProfileSlotV1::One).unwrap();
            let selection = Selection {
                watch: Rc::new(owner.observe_lifetime().unwrap()),
                selected,
            };
            let local = LocalSet::new();
            let (controller, _observer) =
                super::super::tests::seeded(&local, Duration::from_secs(if idle { 2 } else { 60 }));
            local.run_until(controller.user_activity()).await.unwrap();
            let deadline = Instant::now() + Duration::from_secs(10);
            let request = SelectedRequest::new(&controller, deadline);
            selection.completed(&request).unwrap();
            tokio::time::advance(Duration::from_secs(if idle { 2 } else { 10 })).await;
            // Undriven owner, still-current selected files and cached Unlocked
            // state do not override either original response fence.
            selection.check().unwrap();
            assert_eq!(controller.state(), FirstDeviceUnlockStateV1::Unlocked);
            assert!(matches!(
                selection.completed(&request),
                Err(NativeLifecycleErrorV1::Interrupted)
            ));
            local.run_until(controller.shutdown()).await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn missing_selection_wrong_intent_and_inactive_source_never_open_storage() {
        let _lock = PROFILE_TEST.lock().unwrap();
        for intent in [
            ProfileSlotIntentV1::OpenExisting,
            ProfileSlotIntentV1::CreateNew,
            ProfileSlotIntentV1::ResumeInitialization,
        ] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one", intent)]);
            let mut owner = registry.attach().unwrap();
            let local = LocalSet::new();
            let (controller, observer) = active(&local).await;
            assert!(controller.unlock_selected(&owner, end()).await.is_err());
            owner.select(ProfileSlotV1::One).unwrap();
            if intent == ProfileSlotIntentV1::OpenExisting {
                observer.observe(NativeLifecycleObservationV1::SessionInactive);
            }
            assert!(controller.unlock_selected(&owner, end()).await.is_err());
            owner.deselect().unwrap();
            if intent != ProfileSlotIntentV1::OpenExisting {
                assert!(!files.path("one").exists());
            }
            local.run_until(controller.shutdown()).await;
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn cancelled_queued_request_retires_without_polling_the_native_opening() {
        let _lock = PROFILE_TEST.lock().unwrap();
        let files = Files::new();
        let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
        let mut owner = registry.attach().unwrap();
        owner.select(ProfileSlotV1::One).unwrap();
        let local = LocalSet::new();
        let (controller, _observer) = active(&local).await;
        let mut opening = Box::pin(controller.unlock_selected(&owner, end()));
        assert!(
            opening
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        drop(opening);
        local.run_until(settle()).await;
        owner.deselect().unwrap();
        assert_eq!(
            std::fs::read(files.path("one")).unwrap(),
            b"synthetic profile registry bytes"
        );
        local.run_until(controller.shutdown()).await;
    }

    #[tokio::test(flavor = "current_thread", start_paused = true)]
    async fn queued_expiry_and_source_loss_refuse_before_native_execution() {
        let _lock = PROFILE_TEST.lock().unwrap();
        for expired in [true, false] {
            let files = Files::new();
            let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
            let mut owner = registry.attach().unwrap();
            owner.select(ProfileSlotV1::One).unwrap();
            let local = LocalSet::new();
            let (controller, observer) = active(&local).await;
            let mut opening = Box::pin(controller.unlock_selected(&owner, end()));
            assert!(
                opening
                    .as_mut()
                    .poll(&mut Context::from_waker(Waker::noop()))
                    .is_pending()
            );
            if expired {
                tokio::time::advance(OPERATION_TIMEOUT).await;
            } else {
                observer.observe(NativeLifecycleObservationV1::SourceLost);
            }
            assert!(local.run_until(opening).await.is_err());
            local.run_until(settle()).await;
            owner.deselect().unwrap();
            local.run_until(controller.shutdown()).await;
        }
    }

    mod recovered {
        use super::*;
        use crate::integration_evidence::{
            RecoveredDeviceUnlockStateV1,
            recovery_faults::{Point, arm},
        };

        #[test]
        fn selected_attempt_clears_genuine_recovered_roles_on_each_unfinished_exit() {
            use crate::integration_evidence::first_device::recovery_tests::recovered_unlock_fixture;
            for exit in 0..3 {
                let mut owner =
                    NativeRecoveredDeviceSessionV1::test_with_roles(recovered_unlock_fixture());
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Unlocked);
                assert!(!owner.test_has_no_held_state());
                let attempt = owner.begin_selected().unwrap();
                match exit {
                    0 => drop(attempt),
                    1 => assert!(attempt.complete().is_err()),
                    _ => assert!(attempt.refuse(recovered_refused()).is_err()),
                }
                assert_eq!(owner.state(), RecoveredDeviceUnlockStateV1::Fenced);
                assert!(owner.test_has_no_held_state());
                owner.lock();
                assert!(owner.begin_selected().is_err());
            }
        }

        async fn active_recovered(
            local: &LocalSet,
        ) -> (
            NativeRecoveredLifecycleControllerV1,
            NativeLifecycleObserverV1,
        ) {
            let (controller, observer) =
                NativeRecoveredLifecycleControllerV1::start_in(local, Duration::from_secs(60))
                    .unwrap();
            observer.observe(NativeLifecycleObservationV1::Active);
            local.run_until(settle()).await;
            (controller, observer)
        }

        #[tokio::test(flavor = "current_thread")]
        async fn recovered_selected_role_mismatch_never_opens_or_changes_either_owner() {
            let _lock = PROFILE_TEST.lock().unwrap();
            for role in [Role::FirstDevice, Role::RecoveredDevice] {
                let files = Files::new();
                let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
                let mut attachment = registry.attach().unwrap();
                attachment.select(ProfileSlotV1::One).unwrap();
                let (mut opening, _) = Opening::new(&attachment, end().into()).unwrap();
                opening.role = role;
                let mut session = match role {
                    Role::FirstDevice => super::super::super::Session::recovered(),
                    Role::RecoveredDevice => super::super::super::Session::first(),
                };
                assert!(matches!(
                    session.execute(Command::UnlockSelected(opening)).await,
                    Err(NativeLifecycleErrorV1::RoleDenied)
                ));
                assert_eq!(session.state(), FirstDeviceUnlockStateV1::Locked);
                session.assert_cleared();
                attachment.deselect().unwrap();
                assert_eq!(
                    std::fs::read(files.path("one")).unwrap(),
                    b"synthetic profile registry bytes"
                );
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn recovered_selected_invocation_reserves_once_and_unpolled_drop_is_inert() {
            let _lock = PROFILE_TEST.lock().unwrap();
            let files = Files::new();
            let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
            let mut attachment = registry.attach().unwrap();
            attachment.select(ProfileSlotV1::One).unwrap();
            let local = LocalSet::new();
            let (controller, _observer) = active_recovered(&local).await;
            let opening = controller.unlock_selected(&attachment, end());
            assert!(matches!(
                attachment.open_selected_repository(end()).await,
                Err(ProfileRegistryErrorV1::Busy)
            ));
            assert_eq!(controller.inner.requests.capacity(), 1);
            assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Locked);
            drop(opening);
            attachment.deselect().unwrap();
            assert_eq!(
                std::fs::read(files.path("one")).unwrap(),
                b"synthetic profile registry bytes"
            );
            local.run_until(controller.shutdown()).await;
        }

        #[tokio::test(flavor = "current_thread")]
        async fn recovered_selected_future_does_not_retain_controller_or_queue() {
            let _lock = PROFILE_TEST.lock().unwrap();
            for queued in [false, true] {
                let files = Files::new();
                let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
                let mut attachment = registry.attach().unwrap();
                attachment.select(ProfileSlotV1::One).unwrap();
                let local = LocalSet::new();
                let (controller, _observer) = active_recovered(&local).await;
                let queue = controller.inner.requests.downgrade();
                let stopped = controller.inner.task.as_ref().unwrap().abort_handle();
                let mut opening = Box::pin(controller.unlock_selected(&attachment, end()));
                if queued {
                    assert!(
                        opening
                            .as_mut()
                            .poll(&mut Context::from_waker(Waker::noop()))
                            .is_pending()
                    );
                    assert_eq!(controller.inner.requests.capacity(), 0);
                }
                drop(controller);
                assert!(queue.upgrade().is_none());
                assert!(matches!(
                    opening.await,
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                local.run_until(settle()).await;
                assert!(stopped.is_finished());
                attachment.deselect().unwrap();
                assert_eq!(
                    std::fs::read(files.path("one")).unwrap(),
                    b"synthetic profile registry bytes"
                );
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn recovered_selected_original_short_deadline_and_cap_survive_unpolled_delay() {
            let _lock = PROFILE_TEST.lock().unwrap();
            for duration in [Duration::from_secs(1), Duration::from_secs(300)] {
                let files = Files::new();
                let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
                let mut attachment = registry.attach().unwrap();
                attachment.select(ProfileSlotV1::One).unwrap();
                let local = LocalSet::new();
                let (controller, _observer) = active_recovered(&local).await;
                let opening =
                    controller.unlock_selected(&attachment, (Instant::now() + duration).into_std());
                tokio::time::advance(duration.min(OPERATION_TIMEOUT)).await;
                assert!(matches!(
                    opening.await,
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert_eq!(controller.inner.requests.capacity(), 1);
                assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Locked);
                attachment.deselect().unwrap();
                local.run_until(controller.shutdown()).await;
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn recovered_selected_source_epoch_and_attachment_loss_prevent_enqueue() {
            let _lock = PROFILE_TEST.lock().unwrap();
            for loss in 0..3 {
                let files = Files::new();
                let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
                let mut attachment = registry.attach().unwrap();
                attachment.select(ProfileSlotV1::One).unwrap();
                let local = LocalSet::new();
                let (controller, observer) = active_recovered(&local).await;
                let opening = controller.unlock_selected(&attachment, end());
                match loss {
                    0 => {
                        observer.observe(NativeLifecycleObservationV1::SessionLocked);
                        observer.observe(NativeLifecycleObservationV1::Active);
                    }
                    1 => {
                        assert!(local.run_until(controller.manifest()).await.is_err());
                    }
                    _ => drop(attachment),
                }
                assert!(matches!(
                    opening.await,
                    Err(NativeLifecycleErrorV1::Interrupted)
                ));
                assert_eq!(controller.inner.requests.capacity(), 1);
                assert_eq!(
                    std::fs::read(files.path("one")).unwrap(),
                    b"synthetic profile registry bytes"
                );
                local.run_until(controller.shutdown()).await;
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn recovered_selected_wrong_intents_missing_selection_and_inactive_source_are_inert()
        {
            let _lock = PROFILE_TEST.lock().unwrap();
            for intent in [
                ProfileSlotIntentV1::CreateNew,
                ProfileSlotIntentV1::ResumeInitialization,
                ProfileSlotIntentV1::OpenExisting,
            ] {
                let files = Files::new();
                let registry = registry(&files, &[(0, "one", intent)]);
                let mut attachment = registry.attach().unwrap();
                let local = LocalSet::new();
                let (controller, observer) = active_recovered(&local).await;
                assert!(
                    controller
                        .unlock_selected(&attachment, end())
                        .await
                        .is_err()
                );
                attachment.select(ProfileSlotV1::One).unwrap();
                if intent == ProfileSlotIntentV1::OpenExisting {
                    observer.observe(NativeLifecycleObservationV1::SessionInactive);
                }
                assert!(
                    controller
                        .unlock_selected(&attachment, end())
                        .await
                        .is_err()
                );
                assert_eq!(controller.inner.requests.capacity(), 1);
                attachment.deselect().unwrap();
                if intent != ProfileSlotIntentV1::OpenExisting {
                    assert!(!files.path("one").exists());
                }
                local.run_until(controller.shutdown()).await;
            }
        }

        #[tokio::test(flavor = "current_thread", start_paused = true)]
        async fn recovered_selected_started_cancellation_source_loss_and_expiry_clear_authority() {
            let _lock = PROFILE_TEST.lock().unwrap();
            for loss in 0..3 {
                let files = Files::new();
                let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
                let mut attachment = registry.attach().unwrap();
                attachment.select(ProfileSlotV1::One).unwrap();
                let local = LocalSet::new();
                let (controller, observer) = active_recovered(&local).await;
                let (_cut, reached) = arm(Point::RecoveredUnlockBegun);
                let mut opening = Box::pin(controller.unlock_selected(&attachment, end()));
                local.run_until(async {
                    tokio::select! {
                        result = &mut opening => panic!("selected recovery ended before test cut: {result:?}"),
                        result = reached => result.unwrap(),
                    }
                }).await;
                match loss {
                    0 => drop(opening),
                    1 => {
                        observer.observe(NativeLifecycleObservationV1::SourceLost);
                        assert!(local.run_until(opening).await.is_err());
                    }
                    _ => {
                        tokio::time::advance(OPERATION_TIMEOUT).await;
                        assert!(local.run_until(opening).await.is_err());
                    }
                }
                local.run_until(settle()).await;
                assert_eq!(controller.state(), RecoveredDeviceUnlockStateV1::Fenced);
                attachment.deselect().unwrap();
                assert_eq!(
                    std::fs::read(files.path("one")).unwrap(),
                    b"synthetic profile registry bytes"
                );
                local.run_until(controller.shutdown()).await;
            }
        }

        #[tokio::test(flavor = "current_thread")]
        async fn recovered_selected_direct_cancellation_stays_fenced_after_lock() {
            let _lock = PROFILE_TEST.lock().unwrap();
            let files = Files::new();
            let registry = registry(&files, &[(0, "one", ProfileSlotIntentV1::OpenExisting)]);
            let mut attachment = registry.attach().unwrap();
            attachment.select(ProfileSlotV1::One).unwrap();
            let (mut opening, _) = Opening::new(&attachment, end().into()).unwrap();
            opening.role = Role::RecoveredDevice;
            let mut session = NativeRecoveredDeviceSessionV1::locked();
            let (_cut, reached) = arm(Point::RecoveredUnlockBegun);
            let mut restoring = Box::pin(opening.restore_recovered(&mut session));
            tokio::select! {
                result = &mut restoring => panic!("selected recovery ended before test cut: {result:?}"),
                result = reached => result.unwrap(),
            }
            drop(restoring);
            assert_eq!(session.state(), RecoveredDeviceUnlockStateV1::Fenced);
            assert!(session.test_has_no_held_state());
            session.lock();
            assert_eq!(session.state(), RecoveredDeviceUnlockStateV1::Fenced);
            assert!(session.begin_selected().is_err());
            attachment.deselect().unwrap();
        }
    }
}
