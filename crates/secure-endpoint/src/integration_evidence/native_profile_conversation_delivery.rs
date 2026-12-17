//! Actual retained native conversation to exact guarded encrypted publication.
use super::{
    CoreUnlockIntentV1, LOST, LinuxClientAttachmentV1, NativeProfileConversationV1,
    NativeProfileLifecycleV1, Resolved, Result, TrustedDesktopWaylandV1,
};
use std::{
    cell::Cell,
    mem,
    rc::{Rc, Weak},
};
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_contract::response::UntrustedViewV1;
use wobbegong_secure_client_session::{CoreConversationOutputFenceV1, CoreConversationResourcesV1};

impl Resolved {
    pub(super) fn check(&self) -> Result<()> {
        // The sole constructor validates this descriptor before moving it into
        // immutable retained storage. Recheck live ownership, source and clocks
        // on every use; the descriptor's binding cannot change after construction.
        self.data.selection.check(true)
    }
    fn constraint(this: &Rc<Self>) -> Result<TlsOutputConstraintV1> {
        this.check()?;
        let core = this
            .data
            .selection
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
            + mem::size_of::<Resolved>()
            + 512
            > limit
        {
            return Err(LOST);
        }
        let constraint = TlsOutputConstraintV1::new(check);
        this.check()?;
        Ok(constraint)
    }
    fn record_with(
        this: &Rc<Self>,
        record: impl FnOnce(
            &CoreConversationResourcesV1,
            &UntrustedViewV1<'_>,
            [TlsOutputConstraintV1; 4],
        ) -> Result<()>,
    ) -> Result<()> {
        struct Guard<'a>(&'a Resolved, bool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                if self.1 {
                    self.0.data.selection.failed.set(true);
                }
            }
        }
        let mut guard = Guard(this, true);
        this.check()?;
        if this.data.recorded.get() {
            return Err(LOST);
        }
        let constraints = [
            Self::constraint(this)?,
            Self::constraint(this)?,
            Self::constraint(this)?,
            Self::constraint(this)?,
        ];
        this.data
            .selection
            .resources
            .with_references(|conversation, contact| {
                record(
                    &this.data.selection.resources,
                    &UntrustedViewV1::Conversation {
                        conversation,
                        contact,
                    },
                    constraints,
                )
            })
            .map_err(|_| LOST)??;
        this.data.recorded.set(true);
        this.check()?;
        guard.1 = false;
        Ok(())
    }
}
struct Output {
    retained: Weak<Resolved>,
    core: CoreConversationOutputFenceV1,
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
impl NativeProfileConversationV1 {
    /// Record only this owner's actual resolved descriptor under four charged
    /// original-contact/core/native restrictions. No supplied result or name.
    /// Keep the owner through actual core collection and published-reference use.
    /// # Errors
    /// Repeated/foreign/lost result, original expiry or output/budget failure.
    pub fn record_completion(
        &mut self,
        child: &mut LinuxClientAttachmentV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
        desktop: &TrustedDesktopWaylandV1,
    ) -> Result<()> {
        self.check_current(child, native, intent, desktop)?;
        Resolved::record_with(&self.retained, |resources, view, constraints| {
            child
                .record_owned_conversation_completion(resources, view, constraints, desktop)
                .map_err(|_| LOST)
        })?;
        self.check_current(child, native, intent, desktop)
    }
    /// Observe exact core collection or source retirement for disposal only.
    /// False grants no final native/data use; it permits destroying this owner.
    /// # Errors
    /// No recorded result, abandonment or original live core loss/expiry.
    pub fn is_core_current(&self) -> Result<bool> {
        if !self.retained.data.recorded.get() {
            return Err(LOST);
        }
        self.retained
            .data
            .selection
            .resources
            .is_core_current()
            .map_err(|_| LOST)
    }
    #[cfg(test)]
    pub(in crate::integration_evidence) fn record_core_completion(
        &mut self,
        core: &mut wobbegong_secure_client_session::LinuxCoreSessionV1,
        native: &NativeProfileLifecycleV1,
        intent: &CoreUnlockIntentV1,
    ) -> Result<()> {
        self.check_component(native, intent)?;
        Resolved::record_with(&self.retained, |resources, view, constraints| {
            core.record_owned_conversation_completion(resources, view, constraints)
                .map_err(|_| LOST)
        })?;
        self.check_component(native, intent)
    }
}
