//! Exact drained consent through one native abandonment and guarded retained outcome.
use super::{
    Confirmation, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileAbandonmentConfirmationV1, NativeProfileLifecycleV1, Result,
    TrustedDesktopWaylandV1, retirement::Phase,
};
use crate::integration_evidence::first_device::native_custody::lifecycle;
use crate::{
    EndpointError,
    integration_evidence::{
        ContactJournalEntryV1, EvidenceStorageKeys, FirstDeviceUnlockStateV1,
        NativeLifecycleErrorV1, RepositoryContractModel, StoreAnchor,
        contact_confirmation_intent::recovery::{Abandon, prepare_abandon},
    },
};
use lifecycle::contact_recovery::{
    CommittedAbandonment, NATIVE_JOURNAL_OPERATION_BYTES, abandonment_backing,
};
use rustix::fd::OwnedFd;
use std::{
    cell::{Cell, RefCell},
    future::Future,
    mem,
    pin::Pin,
    rc::{Rc, Weak},
    task::{Context, Poll},
};
#[path = "native_profile_abandonment_outcome.rs"]
mod outcome;

// Only this fixed adapter constructs it from the original typed consent. Queued
// command, native future and reply share the same charged data until actual drop.
pub(in crate::integration_evidence) struct ConfirmedAbandonment {
    renderer: OwnedFd,
    mutation: Rc<lifecycle::snapshot::Mutation>,
    cancelled: Cell<bool>,
    adapter_bytes: Cell<usize>,
    original: RefCell<Confirmation>,
}
impl ConfirmedAbandonment {
    pub(in crate::integration_evidence) fn check(&self) -> Result<()> {
        let result = (|| {
            if self.cancelled.get() {
                return Err(LOST);
            }
            let original = self.original.try_borrow().map_err(|_| LOST)?;
            original.work.check_retired_output().map_err(|_| LOST)?;
            self.mutation.check().map_err(|_| LOST)?;
            original.retained.scope.native.check(true)?;
            original.retained.scope.native.check_state()?;
            original
                .fresh
                .as_ref()
                .ok_or(LOST)?
                .check_work(&original.work)
                .map_err(|_| LOST)?;
            let mut events = [rustix::event::PollFd::new(
                &self.renderer,
                rustix::event::PollFlags::IN,
            )];
            if rustix::event::poll(
                &mut events,
                Some(&rustix::time::Timespec {
                    tv_sec: 0,
                    tv_nsec: 0,
                }),
            )
            .map_err(|_| LOST)?
                != 0
                || !events[0].revents().is_empty()
            {
                return Err(LOST);
            }
            self.mutation.check().map_err(|_| LOST)?;
            original.retained.scope.native.check(true)?;
            original.work.check_retired_output().map_err(|_| LOST)
        })();
        if result.is_err() {
            self.cancel();
        }
        result
    }
    fn check_native(
        &self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.check()?;
        let original = self.original.try_borrow().map_err(|_| LOST)?;
        if !Weak::ptr_eq(
            &original.retained.scope.native.native,
            &Rc::downgrade(native.binding.as_ref().ok_or(LOST)?),
        ) || native.state() != FirstDeviceUnlockStateV1::Unlocked
        {
            return Err(LOST);
        }
        intent
            .check_profile_owner(&native.check()?.attachment)
            .map_err(|_| LOST)?;
        original
            .work
            .check_completed_unlock(intent)
            .map_err(|_| LOST)?;
        self.check()
    }
    fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_native(native, intent)?;
        let original = self.original.try_borrow().map_err(|_| LOST)?;
        native.check_unlock_intent(child, intent, Some(&original.retained.scope.native.native))?;
        child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
        self.check_native(native, intent)
    }
    pub(in super::super::super::super::super) fn begin_snapshot(
        &self,
        owner: &lifecycle::snapshot::Owner,
    ) -> Result<()> {
        self.check()?;
        {
            let original = self.original.try_borrow().map_err(|_| LOST)?;
            original
                .fresh
                .as_ref()
                .ok_or(LOST)?
                .check_dispatch(&original.work)
                .map_err(|_| LOST)?;
        }
        owner.enter(&self.mutation).map_err(|_| LOST)?;
        self.check()
    }
    pub(in crate::integration_evidence) fn check_entered(&self) -> Result<()> {
        self.check()?;
        self.mutation.check_entered().map_err(|_| LOST)?;
        self.check()
    }
    fn cancel(&self) {
        self.cancelled.set(true);
        if let Ok(mut original) = self.original.try_borrow_mut() {
            let _ = original.work.refuse_unavailable();
        }
    }
    pub(in crate::integration_evidence) fn check_operation_backing(
        &self,
        native_bytes: usize,
    ) -> Result<()> {
        self.check()?;
        let original = self.original.try_borrow().map_err(|_| LOST)?;
        if self.adapter_bytes.get() == 0
            || native_bytes > NATIVE_JOURNAL_OPERATION_BYTES
            || abandonment_backing()
                .checked_add(self.adapter_bytes.get())
                .and_then(|n| n.checked_add(native_bytes))
                .is_none_or(|n| n > original.retained.charge.backing_limit())
            || mem::size_of::<Self>()
                + mem::size_of::<NativeProfileAbandonmentConfirmationV1>()
                + mem::size_of::<lifecycle::snapshot::Mutation>()
                + 1024
                > original.work.backing_limit()
        {
            return Err(LOST);
        }
        self.check()
    }
    pub(in crate::integration_evidence) fn prepare(
        &self,
        model: &RepositoryContractModel,
        anchor: StoreAnchor,
        keys: &EvidenceStorageKeys<'_>,
    ) -> std::result::Result<Abandon, EndpointError> {
        self.check_entered()
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        let plan = prepare_abandon(
            model,
            anchor,
            self.original
                .try_borrow()
                .map_err(|_| EndpointError::AuthorizationRejected)?
                .retained
                .data
                .entry(),
            keys,
        )?;
        self.check_entered()
            .map_err(|_| EndpointError::AuthorizationRejected)?;
        Ok(plan)
    }
    pub(in super::super::super::super::super) fn check_outcome(
        &self,
        outcome: &ContactJournalEntryV1,
    ) -> Result<()> {
        self.check_entered()?;
        if !self
            .original
            .try_borrow()
            .map_err(|_| LOST)?
            .retained
            .data
            .entry()
            .matches_abandoned(outcome)
        {
            return Err(LOST);
        }
        self.check_entered()
    }
}

type Operation = Pin<
    Box<dyn Future<Output = std::result::Result<CommittedAbandonment, NativeLifecycleErrorV1>>>,
>;
pub(super) struct Commit {
    operation: Option<Operation>,
    outcome: Option<CommittedAbandonment>,
    delivery: Option<Rc<outcome::Retained>>,
    shared: Rc<ConfirmedAbandonment>,
}
impl Commit {
    pub(super) fn is_core_current(&self) -> Result<bool> {
        if let Some(delivery) = &self.delivery {
            return delivery.is_core_current();
        }
        // Original-preview retirement only, never commit completion or permission.
        self.shared
            .original
            .try_borrow()
            .map_err(|_| LOST)?
            .retained
            .scope
            .core
            .is_core_current()
            .map_err(|_| LOST)
    }
    pub(super) fn check_child(
        &self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.shared.check_child(child, native, intent, desktop)
    }
    pub(super) fn cancel(&mut self) {
        self.shared.cancel();
        self.operation = None;
        self.outcome = None;
        self.delivery = None;
    }
    pub(super) fn refuse(&mut self) -> Result<()> {
        let result = self
            .shared
            .original
            .try_borrow_mut()
            .map_err(|_| LOST)?
            .work
            .refuse_unavailable()
            .map_err(|_| LOST);
        self.cancel();
        result
    }
    fn advance(&mut self, cx: &mut Context<'_>) -> Poll<Result<()>> {
        if let Some(delivery) = &self.delivery {
            // The retained check includes this exact shared owner and all its
            // live fences. Do not repeat it before entering the same check.
            return Poll::Ready(delivery.check());
        }
        self.shared.check()?;
        if let Some(outcome) = &self.outcome {
            let original = self.shared.original.try_borrow().map_err(|_| LOST)?;
            original
                .fresh
                .as_ref()
                .ok_or(LOST)?
                .check_result_observation(&original.work)
                .map_err(|_| LOST)?;
            self.shared.check_outcome(&outcome.entry)?;
            return Poll::Ready(Ok(()));
        }
        match self.operation.as_mut().ok_or(LOST)?.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(outcome)) => {
                if !Rc::ptr_eq(&outcome.original, &self.shared) {
                    return Poll::Ready(Err(LOST));
                }
                self.shared.check_outcome(&outcome.entry)?;
                self.operation = None;
                self.outcome = Some(outcome);
                let original = self.shared.original.try_borrow().map_err(|_| LOST)?;
                original
                    .fresh
                    .as_ref()
                    .ok_or(LOST)?
                    .begin_result_observation(&original.work)
                    .map_err(|_| LOST)?;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(_)) => Poll::Ready(Err(LOST)),
        }
    }
}
impl Drop for Commit {
    fn drop(&mut self) {
        self.cancel();
    }
}

struct Guard<'a> {
    owner: &'a mut NativeProfileAbandonmentConfirmationV1,
    armed: bool,
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.owner.cancel();
        }
    }
}

impl NativeProfileAbandonmentConfirmationV1 {
    #[cfg(test)]
    pub(in super::super::super::super) fn fixture_begin_commit(
        &mut self,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        renderer: OwnedFd,
    ) -> Result<()> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.prepare_commit(renderer, native, intent)?;
        guard.armed = false;
        Ok(())
    }
    /// Consume the same drained, freshly authenticated abandonment consent once
    /// into its fixed native operation. The actual renderer pidfd and every
    /// original native/account/request clock remain effective through persistence.
    /// No successful terminal or replacement GUI reference is published. Loss
    /// after dispatch is Indeterminate; a started write cannot be rolled back.
    /// ```compile_fail
    /// use wobbegong_secure_endpoint::integration_evidence::ConfirmedAbandonment;
    /// ```
    /// # Errors
    /// Missing/repeated consent, undrained output, capacity or original owner loss.
    pub fn begin_commit(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check_child(child, native, intent, desktop)?;
        let (_, renderer) = child.process_observation().map_err(|_| LOST)?;
        guard.owner.check_child(child, native, intent, desktop)?;
        guard.owner.prepare_commit(renderer, native, intent)?;
        guard.owner.check_child(child, native, intent, desktop)?;
        guard.armed = false;
        Ok(())
    }
    fn prepare_commit(
        &mut self,
        renderer: OwnedFd,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        if self.commit.is_some() {
            return Err(LOST);
        }
        let mut original = self.confirmation.take().ok_or(LOST)?;
        original.check(native, intent)?;
        if original.output_retirement != Some(Phase::Drained) {
            return Err(LOST);
        }
        let mutation = Rc::new(
            original
                .retained
                .scope
                .snapshot
                .arm_mutation()
                .map_err(|_| LOST)?,
        );
        // This exact retained receipt owns the backing used to mark uncertainty.
        // Mark before the first possible enqueue; no caller Boolean is consumed.
        original
            .fresh
            .as_ref()
            .ok_or(LOST)?
            .begin_dispatch(&mut original.work, &mutation)
            .map_err(|_| LOST)?;
        let shared = Rc::new(ConfirmedAbandonment {
            renderer,
            mutation,
            cancelled: Cell::new(false),
            adapter_bytes: Cell::new(0),
            original: RefCell::new(original),
        });
        self.commit = Some(Commit {
            operation: None,
            outcome: None,
            delivery: None,
            shared: Rc::clone(&shared),
        });
        let read = shared
            .original
            .try_borrow()
            .map_err(|_| LOST)?
            .retained
            .scope
            .native
            .read
            .clone();
        let operation = read.execute_confirmed_abandonment(Rc::clone(&shared));
        shared.adapter_bytes.set(
            mem::size_of_val(&operation)
                + mem::size_of::<Commit>()
                + mem::size_of::<CommittedAbandonment>()
                + 2048,
        );
        shared.check_operation_backing(NATIVE_JOURNAL_OPERATION_BYTES)?;
        shared.check_native(native, intent)?;
        self.commit.as_mut().ok_or(LOST)?.operation = Some(Box::pin(operation));
        shared.check_native(native, intent)
    }
    /// Drive the original account/source checks and fixed native transaction.
    /// `Ready(Ok(()))` retains its exact native result; it grants no core success
    /// or GUI publication. All original restrictions remain after completion.
    /// # Errors
    /// Not begun, original loss/expiry, native refusal or unknown persistent result.
    pub fn poll_commit_checked(
        &mut self,
        cx: &mut Context<'_>,
        child: &mut LinuxClientAttachmentV1,
        native: &mut NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Poll<Result<()>> {
        let mut guard = Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check_child(child, native, intent, desktop)?;
        let commit = guard.owner.commit.as_mut().ok_or(LOST)?;
        let ready = {
            let original = commit.shared.original.try_borrow().map_err(|_| LOST)?;
            native
                .authentication_host
                .clone()
                .advance(
                    child,
                    native,
                    original.fresh.as_ref().ok_or(LOST)?,
                    &original.work,
                )
                .map_err(|_| LOST)?
        };
        // Host advancement checks its actual child/source/account and original
        // work before returning. advance() independently checks the retained
        // result or the original native operation at its actual entry. Keep the
        // outer child/native/desktop checks before and after this whole poll;
        // repeating them here recursively rechecks the same core guards and
        // can exhaust the original deadline without adding an operation fence.
        let result = if ready {
            commit.advance(cx)
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        };
        commit.check_child(child, native, intent, desktop)?;
        if !matches!(result, Poll::Ready(Err(_))) {
            guard.armed = false;
        }
        result
    }
}
