//! Exact selection names and output restrictions, never native provenance.
use super::{CoreConversationSelectionWorkV1, Pending, Shared, Status};
use crate::{
    CoreContactOutcomeResourcesV1, CoreSessionErrorV1, CoreUnlockIntentV1, core_session::Result,
    retained::MetadataCharge,
};
use contract::command::{ReferenceKindV1, UntrustedReferenceV1};
use std::{cell::Cell, fmt, mem, rc::Rc, time::Duration};

pub(super) const FENCES: usize = 4;
const FENCE_BACKING: usize = 1024;

/// Exact original selection, fresh unpublished conversation and original contact.
/// No caller supplies names, native identity, result or completion. The fixed
/// endpoint must retain its actual descriptor and original native restrictions.
/// Drop before refusal/collection abandons the original intake. Every callback
/// checks original ownership before and after use; copies cannot be retracted.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreConversationResourcesV1;
/// fn duplicate(v: &CoreConversationResourcesV1) -> CoreConversationResourcesV1 { v.clone() }
/// ```
pub struct CoreConversationResourcesV1 {
    pub(super) work: CoreConversationSelectionWorkV1,
    pub(super) fences_issued: Cell<usize>,
    _memory: MetadataCharge,
}
impl CoreConversationSelectionWorkV1 {
    /// Move the exact accepted work into charged once-only resources.
    /// This issues no publication, native operation or successful result.
    /// # Errors
    /// Original loss, repeated reservation or ordinary budget exhaustion.
    pub fn reserve_conversation_resources(self) -> Result<CoreConversationResourcesV1> {
        self.check_current()?;
        if self.pending.reserved.get() {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(mem::size_of::<CoreConversationResourcesV1>() + 512)
            .map_err(|_| CoreSessionErrorV1)?;
        self.check_current()?;
        self.pending.reserved.set(true);
        Ok(CoreConversationResourcesV1 {
            work: self,
            fences_issued: Cell::new(0),
            _memory: memory,
        })
    }
}
impl CoreConversationResourcesV1 {
    /// Check original contact publication, request/input/unlock and clocks.
    /// Own-name release is separate from disposal of already queued restrictions.
    /// # Errors
    /// Refused/collected/cancelled selection or original loss/expiry.
    pub fn check_current(&self) -> Result<()> {
        self.work.check_current()?;
        self.check_reserved()
    }
    fn check_reserved(&self) -> Result<()> {
        if !self.work.pending.reserved.get() {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
    /// Match the exact retained native contact's core resources, never copied IDs.
    /// # Errors
    /// Either original owner is no longer current.
    pub fn matches_outcome(&self, source: &CoreContactOutcomeResourcesV1) -> Result<bool> {
        // The delegated method performs the complete opening work check.
        // Reservation is local, immutable after construction, and adds no clock.
        self.check_reserved()?;
        self.work.matches_outcome(source)
    }
    /// Require the same completed unlock without renewing it.
    /// # Errors
    /// Foreign unlock or original lifetime loss.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check_reserved()?;
        self.work.check_completed_unlock(intent)
    }
    /// Observe exact collection or normal source retirement for disposal only.
    /// False never permits one last native/data use.
    /// # Errors
    /// Abandoned work or original live-owner loss/expiry.
    pub fn is_core_current(&self) -> Result<bool> {
        if self.work.pending.collected.get() || !self.work.shared.current()? {
            return Ok(false);
        }
        self.work
            .shared
            .check_pending_after_current(&self.work.pending)?;
        self.check_reserved()?;
        Ok(true)
    }
    /// Minimum original request/contact time; this call does not renew either.
    /// # Errors
    /// Original loss or expiry.
    pub fn remaining(&self) -> Result<Duration> {
        self.check_reserved()?;
        self.work.remaining()
    }
    /// Existing fixed native wrapper/future allowance, not new authority.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        self.work.backing_limit()
    }
    /// Observe the exact published, unreleased name; matching is not native trust.
    /// # Errors
    /// Original loss or expiry.
    pub fn is_published_conversation(&self, reference: &UntrustedReferenceV1<'_>) -> Result<bool> {
        self.check_current()?;
        let found = self.work.pending.completed.get()
            && self.work.pending.published.get() == Some(true)
            && reference.kind() == ReferenceKindV1::Conversation
            && reference.opaque() == &*self.work.pending.name;
        self.check_current()?;
        Ok(found)
    }
    /// Borrow only this selection's fresh conversation and original contact names.
    /// This cannot publish either name. Release prevents later view preparation.
    /// Unwind abandons the exact selection; callback copies cannot be retracted.
    /// ```compile_fail
    /// use wobbegong_secure_client_session::CoreConversationResourcesV1;
    /// fn escape(r: &CoreConversationResourcesV1) -> &[u8; 16] {
    ///     r.with_references(|conversation, _| conversation.opaque()).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Source loss, own-name release, original expiry or failure after callback.
    pub fn with_references<R>(
        &self,
        prepare: impl for<'a> FnOnce(UntrustedReferenceV1<'a>, UntrustedReferenceV1<'a>) -> R,
    ) -> Result<R> {
        struct Guard<'a>(&'a CoreConversationResourcesV1, bool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                if self.1
                    && self.0.work.shared.status.get() == Status::Active
                    && !self.0.work.pending.collected.get()
                {
                    self.0.work.shared.status.set(Status::Abandoned);
                }
            }
        }
        let mut guard = Guard(self, true);
        self.check_current()?;
        if self.work.pending.published.get() == Some(false) {
            return Err(CoreSessionErrorV1);
        }
        let conversation =
            UntrustedReferenceV1::new(ReferenceKindV1::Conversation, &self.work.pending.name)
                .map_err(|_| CoreSessionErrorV1)?;
        let contact = UntrustedReferenceV1::new(
            ReferenceKindV1::Contact,
            &self.work.shared.contact.outcome_name,
        )
        .map_err(|_| CoreSessionErrorV1)?;
        let value = prepare(conversation, contact);
        self.check_current()?;
        if self.work.pending.published.get() == Some(false) {
            return Err(CoreSessionErrorV1);
        }
        guard.1 = false;
        Ok(value)
    }
    /// Reserve each separately charged output restriction once, before allocation.
    /// Dropping a fence does not restore a slot or discard surviving metadata.
    /// # Errors
    /// Original loss, all four slots consumed or ordinary budget exhaustion.
    pub fn reserve_output_fence(&self) -> Result<CoreConversationOutputFenceV1> {
        self.check_current()?;
        let used = self.fences_issued.get();
        if used >= FENCES {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .work
            .pending
            .original
            .charge_core_work_metadata(
                FENCE_BACKING + mem::size_of::<CoreConversationOutputFenceV1>(),
            )
            .map_err(|_| CoreSessionErrorV1)?;
        self.fences_issued.set(used + 1);
        let fence = CoreConversationOutputFenceV1 {
            shared: Rc::clone(&self.work.shared),
            pending: Rc::clone(&self.work.pending),
            failed: Cell::new(false),
            _memory: memory,
        };
        fence.check_current()?;
        Ok(fence)
    }
    /// Consume only a fixed refusal before any successful core recording.
    /// # Errors
    /// Original loss or an already recorded result.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.work.refuse_unavailable()
    }
}

/// Charged original-selection restriction, never native or output authority.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreConversationOutputFenceV1;
/// fn duplicate(v: &CoreConversationOutputFenceV1) -> CoreConversationOutputFenceV1 { v.clone() }
/// ```
pub struct CoreConversationOutputFenceV1 {
    shared: Rc<Shared>,
    pending: Rc<Pending>,
    failed: Cell<bool>,
    _memory: MetadataCharge,
}
impl CoreConversationOutputFenceV1 {
    /// Fixed complete native callback allowance, not a budget increase.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        FENCE_BACKING
    }
    /// Check original owners and clocks irreversibly through queued retirement.
    /// # Errors
    /// Previous failure, original loss, source release or selection collection.
    pub fn check_current(&self) -> Result<()> {
        if self.failed.get() {
            return Err(CoreSessionErrorV1);
        }
        let result = self.shared.check_pending(&self.pending).and_then(|()| {
            self.pending
                .reserved
                .get()
                .then_some(())
                .ok_or(CoreSessionErrorV1)
        });
        self.failed.set(result.is_err());
        result
    }
}
impl fmt::Debug for CoreConversationResourcesV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreConversationResourcesV1([redacted])")
    }
}
impl fmt::Debug for CoreConversationOutputFenceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreConversationOutputFenceV1([redacted])")
    }
}
