//! Actual retained pin result to guarded core delivery and consuming disposal.
use super::{
    Commit, ConfirmedContact, CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1,
    NativeProfileContactPromptV1, NativeProfileLifecycleV1, OwnedContactPinOutcomeV1, Rc, Result,
    TrustedDesktopWaylandV1, mem,
};
use std::{cell::Cell, rc::Weak};
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_contract::response::{ApplicationDispositionV1, UntrustedViewV1};
use wobbegong_secure_client_session::{
    CoreContactOutcomeOutputFenceV1, CoreContactOutcomeResourcesV1,
};

#[path = "native_profile_conversation.rs"]
mod selection;
pub use selection::{
    NativeProfileConversationReadV1, NativeProfileConversationV1, NativeProfileSelectedDraftReadV1,
    NativeProfileSelectedDraftV1, NativeProfileSelectedMessagePageV1,
    NativeProfileSelectedMessageReadV1,
};

// Weak output callbacks retain only this small allocation. The actual data and
// original confirmation stay owned by Commit until checked collection/disposal.
pub(super) struct Retained {
    data: Box<Data>,
}
struct Data {
    outcome: OwnedContactPinOutcomeV1,
    original: Rc<ConfirmedContact>,
    recorded: Cell<bool>,
    resources: CoreContactOutcomeResourcesV1,
}
impl Retained {
    // Only Commit's already-completed poll uses this inside prompt.run's full
    // original-confirmation brackets. Output callbacks still use check below.
    pub(super) fn check_resources_between_confirmation_checks(&self) -> Result<()> {
        self.data.resources.check_current().map_err(|_| LOST)?;
        self.data.resources.check_current().map_err(|_| LOST)
    }
    pub(super) fn check(&self) -> Result<()> {
        self.data.resources.check_current().map_err(|_| LOST)?;
        // retain_outcome already matched this immutable actual result to the
        // original journal identity. Recheck all live receipt/native/time fences.
        self.data.original.check()?;
        self.data.resources.check_current().map_err(|_| LOST)
    }
    fn constraint(this: &Rc<Self>) -> Result<TlsOutputConstraintV1> {
        this.check()?;
        let core = this
            .data
            .resources
            .reserve_output_fence()
            .map_err(|_| LOST)?;
        let limit = core.backing_limit();
        let output = Output {
            retained: Rc::downgrade(this),
            core,
            failed: Cell::new(false),
        };
        let check = move || output.check().map_err(|_| TlsChannelErrorV1);
        if mem::size_of_val(&check)
            + mem::size_of::<TlsOutputConstraintV1>()
            + mem::size_of::<Retained>()
            + 512
            > limit
        {
            return Err(LOST);
        }
        let constraint = TlsOutputConstraintV1::new(check);
        this.check()?;
        Ok(constraint)
    }
}
struct Output {
    retained: Weak<Retained>,
    core: CoreContactOutcomeOutputFenceV1,
    failed: Cell<bool>,
}
impl Output {
    fn check(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            self.core.check_current().map_err(|_| LOST)?;
            self.retained.upgrade().ok_or(LOST)?.check()?;
            self.core.check_current().map_err(|_| LOST)
        })();
        self.failed.set(result.is_err());
        result
    }
}

impl Commit {
    fn retain_outcome(&mut self) -> Result<()> {
        self.shared.check()?;
        if self.delivery.is_some() || self.operation.is_some() {
            return Err(LOST);
        }
        let outcome = self.outcome.take().ok_or(LOST)?;
        self.shared.check_outcome(&outcome)?;
        let resources = self
            .shared
            .work
            .try_borrow()
            .map_err(|_| LOST)?
            .reserve_outcome_resources()
            .map_err(|_| LOST)?;
        if mem::size_of::<Retained>() + mem::size_of::<Data>() + 512 > resources.backing_limit() {
            return Err(LOST);
        }
        let retained = Rc::new(Retained {
            data: Box::new(Data {
                outcome,
                original: Rc::clone(&self.shared),
                recorded: Cell::new(false),
                resources,
            }),
        });
        retained.check()?;
        self.delivery = Some(retained);
        Ok(())
    }
    fn record_with(
        &mut self,
        record: impl FnOnce(
            &CoreContactOutcomeResourcesV1,
            &UntrustedViewV1<'_>,
            [TlsOutputConstraintV1; 4],
        ) -> Result<()>,
    ) -> Result<()> {
        self.retain_outcome()?;
        let retained = self.delivery.as_ref().ok_or(LOST)?;
        if retained.data.recorded.get() {
            return Err(LOST);
        }
        let constraints = [
            Retained::constraint(retained)?,
            Retained::constraint(retained)?,
            Retained::constraint(retained)?,
            Retained::constraint(retained)?,
        ];
        let application = if retained.data.outcome.confirmation_applied().ok_or(LOST)? {
            ApplicationDispositionV1::Applied
        } else {
            ApplicationDispositionV1::AlreadyApplied
        };
        retained
            .data
            .resources
            .with_outcome_reference(|contact| {
                record(
                    &retained.data.resources,
                    &UntrustedViewV1::Contact {
                        contact,
                        application,
                    },
                    constraints,
                )
            })
            .map_err(|_| LOST)??;
        retained.data.recorded.set(true);
        retained.check()
    }
}

impl NativeProfileContactPromptV1 {
    /// Publish this owner's actual retained pin result under four charged fences.
    /// The same fresh prompt receipt, native snapshot, renderer and original
    /// clocks remain live through terminal, ready, delivery and reference use.
    /// No caller result, application status or contact name can be substituted.
    /// Keep this owner until exact core collection and consuming retirement.
    /// # Errors
    /// Missing/repeated result, original loss, guard or capacity failure cancels
    /// this owner. An already committed native effect cannot be rolled back.
    pub fn record_completion(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let mut guard = super::super::Guard {
            owner: self,
            armed: true,
        };
        guard.owner.check_child(child, native, intent, desktop)?;
        guard
            .owner
            .commit
            .as_mut()
            .ok_or(LOST)?
            .record_with(|resources, view, constraints| {
                child
                    .record_owned_contact_outcome(resources, view, constraints, desktop)
                    .map_err(|_| LOST)
            })?;
        guard.owner.check_child(child, native, intent, desktop)?;
        guard.armed = false;
        Ok(())
    }

    /// Observe exact outcome collection, not merely the earlier preview drain.
    /// False allows checking consuming disposal; it grants no payload/native use.
    /// # Errors
    /// No recorded outcome, abandoned core or original active lifetime loss.
    pub fn is_outcome_current(&self) -> Result<bool> {
        let retained = self
            .commit
            .as_ref()
            .ok_or(LOST)?
            .delivery
            .as_ref()
            .ok_or(LOST)?;
        if !retained.data.recorded.get() {
            return Err(LOST);
        }
        retained.data.resources.is_core_current().map_err(|_| LOST)
    }

    fn disposal(&self) -> Result<&Retained> {
        let commit = self.commit.as_ref().ok_or(LOST)?;
        let retained = commit.delivery.as_ref().ok_or(LOST)?;
        if self.failed
            || self.process.is_some()
            || commit.operation.is_some()
            || commit.outcome.is_some()
            || !retained.data.recorded.get()
            || !Rc::ptr_eq(&retained.data.original, &commit.shared)
            || Rc::strong_count(&commit.shared) != 2
            || Rc::weak_count(&commit.shared) != 0
            || Rc::strong_count(retained) != 1
        {
            return Err(LOST);
        }
        // A refused native-use check after collection marks the shared adapter
        // cancelled too. That marker must still deny all native use, but cannot
        // veto destruction of an already collected result. Both callers below
        // require the core's exact collected/drained state before finishing;
        // active refusal cannot satisfy it. Explicit owner cancellation remains
        // rejected by self.failed above, and no disposal path returns the data.
        Ok(retained)
    }

    /// Consume the exact collected contact result after native job ownership ends.
    /// Only disposal metadata is inspected after collection; retired consent and
    /// data cannot be reused. The actual prompt was reaped before native dispatch,
    /// and no queued/in-progress native command may retain the original owner.
    /// Later operations require new input, prompt, time checks and original drain.
    /// # Errors
    /// Premature/foreign/repeated disposal, surviving native aliases or lost
    /// completed unlock/child/desktop stops the actual child. Consumes on error.
    pub fn retire_completed(
        self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        let result = (|| {
            let retained = self.disposal()?;
            let expected = retained.data.original.retained.scope.native.clone();
            native.check_unlock_intent(child, intent, Some(&expected))?;
            if native.state() != crate::integration_evidence::FirstDeviceUnlockStateV1::Unlocked {
                return Err(LOST);
            }
            child.check_unlock_desktop(desktop).map_err(|_| LOST)?;
            child
                .finish_owned_contact_outcome(&retained.data.resources, desktop)
                .map_err(|_| LOST)?;
            retained.data.resources.check_finished().map_err(|_| LOST)?;
            native.check_unlock_intent(child, intent, Some(&expected))?;
            child.check_unlock_desktop(desktop).map_err(|_| LOST)
        })();
        drop(self);
        if result.is_err() {
            child.request_stop();
        }
        result
    }

    #[cfg(test)]
    pub(in super::super::super::super) fn record_core_completion(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.run(
            |owner| owner.check_native(native, intent),
            |owner| {
                owner
                    .commit
                    .as_mut()
                    .ok_or(LOST)?
                    .record_with(|resources, view, constraints| {
                        core.record_owned_contact_outcome(resources, view, constraints)
                            .map_err(|_| LOST)
                    })
            },
        )
    }

    #[cfg(test)]
    pub(in super::super::super::super) fn retire_completed_component(
        self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        let retained = self.disposal()?;
        let scope = &retained.data.original.retained.scope;
        scope.check_native_owner(native, intent)?;
        core.finish_owned_contact_outcome(&retained.data.resources)
            .map_err(|_| LOST)?;
        retained.data.resources.check_finished().map_err(|_| LOST)?;
        scope.check_native_owner(native, intent)
    }
}
