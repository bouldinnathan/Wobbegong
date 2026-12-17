//! Once-issued draft names and weak, independently charged narrowing guards.
use super::{CoreMessageDraftWorkV1, Pending, Shared, Status};
use crate::{CoreSessionErrorV1, core_session::Result, retained::MetadataCharge};
use contract::command::{ReferenceKindV1, UntrustedReferenceV1};
use std::{
    cell::Cell,
    fmt, mem,
    rc::{Rc, Weak},
};
const FENCES: usize = 4;
const FENCE_BACKING: usize = 4096;

/// Unique companion to the original live draft work; neither owner can replace
/// the other. Names are untrusted syntax until guarded delivery publishes them.
/// Dropping unfinished resources abandons intake. Native provenance is separate.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageDraftResourcesV1;
/// fn copy(v:&CoreMessageDraftResourcesV1)->CoreMessageDraftResourcesV1 { v.clone() }
/// ```
pub struct CoreMessageDraftResourcesV1 {
    pub(super) shared: Rc<Shared>,
    pub(super) pending: Rc<Pending>,
    pub(super) fences_issued: Cell<usize>,
    _memory: MetadataCharge,
}
impl CoreMessageDraftWorkV1 {
    /// Reserve the once-issued draft name under this exact retained work.
    /// The original work must remain held; this creates no successful result.
    /// # Errors
    /// Repeated reservation, lost/expired work or ordinary budget exhaustion.
    pub fn reserve_draft_resources(&self) -> Result<CoreMessageDraftResourcesV1> {
        self.check_current()?;
        if self.pending.reserved.get() || self.pending.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(mem::size_of::<CoreMessageDraftResourcesV1>() + 512)
            .map_err(|_| CoreSessionErrorV1)?;
        self.check_current()?;
        self.pending.reserved.set(true);
        self.pending.resources_held.set(true);
        Ok(CoreMessageDraftResourcesV1 {
            shared: Rc::clone(&self.shared),
            pending: Rc::clone(&self.pending),
            fences_issued: Cell::new(0),
            _memory: memory,
        })
    }
}
impl CoreMessageDraftResourcesV1 {
    /// Check original work, live parent publication, storage and deadlines.
    /// Own-name release is separate from draining already queued restrictions.
    /// # Errors
    /// Lost, cancelled, collected, expired or abandoned original ownership.
    pub fn check_current(&self) -> Result<()> {
        self.shared.check_pending(&self.pending)?;
        if !self.pending.reserved.get() || !self.pending.resources_held.get() {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
    /// Require this companion's exact original work, never equal copied names.
    /// # Errors
    /// Foreign work, original loss or retirement.
    pub fn check_work(&self, work: &CoreMessageDraftWorkV1) -> Result<()> {
        self.check_current()?;
        work.check_current()?;
        if !Rc::ptr_eq(&self.shared, &work.shared) || !Rc::ptr_eq(&self.pending, &work.pending) {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }
    /// Observe checked ACK/release/output-drain collection for disposal only.
    /// False grants no last data use and cannot admit another native operation.
    /// # Errors
    /// Unrecorded work, abandoned scope, original loss or inconsistent retirement.
    pub fn is_core_current(&self) -> Result<bool> {
        self.shared.check()?;
        if !self.pending.held.get()
            || !self.pending.resources_held.get()
            || !self.pending.completed.get()
        {
            return Err(CoreSessionErrorV1);
        }
        if self.pending.retired_normally.get() {
            return if self.pending.retired.get() && self.pending.published.get().is_none() {
                Ok(false)
            } else {
                Err(CoreSessionErrorV1)
            };
        }
        self.check_current()?;
        Ok(true)
    }
    /// Borrow only this request's unpublished draft and original conversation.
    /// Does not grant publication. Panic/postcheck loss abandons this intake;
    /// callback copies/effects cannot be retracted.
    /// ```compile_fail
    /// use wobbegong_secure_client_session::CoreMessageDraftResourcesV1;
    /// fn escape(v:&CoreMessageDraftResourcesV1)->&[u8;16] { v.with_references(|d,_|d.opaque()).unwrap() }
    /// ```
    /// # Errors
    /// Original loss/expiry, own-name release or reentrant invalidation.
    pub fn with_references<R>(
        &self,
        prepare: impl for<'a> FnOnce(UntrustedReferenceV1<'a>, UntrustedReferenceV1<'a>) -> R,
    ) -> Result<R> {
        struct Guard<'a>(&'a CoreMessageDraftResourcesV1, bool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                if self.1 && self.0.shared.status.get() == Status::Active {
                    self.0.shared.status.set(Status::Abandoned);
                }
            }
        }
        self.check_current()?;
        if self.pending.published.get() == Some(false) {
            return Err(CoreSessionErrorV1);
        }
        let mut guard = Guard(self, true);
        let draft = UntrustedReferenceV1::new(ReferenceKindV1::Draft, &self.pending.draft)
            .map_err(|_| CoreSessionErrorV1)?;
        let conversation = UntrustedReferenceV1::new(
            ReferenceKindV1::Conversation,
            &self.pending.input.conversation,
        )
        .map_err(|_| CoreSessionErrorV1)?;
        let value = prepare(draft, conversation);
        self.check_current()?;
        if self.pending.published.get() == Some(false) {
            return Err(CoreSessionErrorV1);
        }
        guard.1 = false;
        Ok(value)
    }
    /// Observe this exact draft's actual publication and unreleased state.
    /// Matching a name is not native or sending permission.
    /// # Errors
    /// Original loss, expiry or retirement.
    pub fn is_published_draft(&self, reference: &UntrustedReferenceV1<'_>) -> Result<bool> {
        self.check_current()?;
        let found = self.pending.completed.get()
            && self.pending.published.get() == Some(true)
            && reference.kind() == ReferenceKindV1::Draft
            && reference.opaque() == &*self.pending.draft;
        self.check_current()?;
        Ok(found)
    }
    /// Precharge each of four weak narrowing guards once. No text/native owner
    /// is kept alive; dropping a guard cannot restore its reservation slot.
    /// # Errors
    /// Exhausted slots/budget or original ownership loss.
    pub fn reserve_output_fence(&self) -> Result<CoreMessageDraftOutputFenceV1> {
        self.check_current()?;
        let used = self.fences_issued.get();
        if used >= FENCES {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(
                FENCE_BACKING
                    + mem::size_of::<CoreMessageDraftOutputFenceV1>()
                    + mem::size_of::<Shared>()
                    + mem::size_of::<Pending>(),
            )
            .map_err(|_| CoreSessionErrorV1)?;
        self.fences_issued.set(used + 1);
        let fence = CoreMessageDraftOutputFenceV1 {
            shared: Rc::downgrade(&self.shared),
            pending: Rc::downgrade(&self.pending),
            failed: Cell::new(false),
            _memory: memory,
        };
        fence.check_current()?;
        Ok(fence)
    }
}
impl Drop for CoreMessageDraftResourcesV1 {
    fn drop(&mut self) {
        if self.shared.status.get() == Status::Active
            && !self.pending.retired.get()
            && !self.pending.refused.get()
        {
            self.shared.status.set(Status::Abandoned);
        }
        self.pending.resources_held.set(false);
    }
}
/// Weak exact-request restriction with its own charge, never output authority.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageDraftOutputFenceV1;
/// fn copy(v:&CoreMessageDraftOutputFenceV1)->CoreMessageDraftOutputFenceV1 { v.clone() }
/// ```
pub struct CoreMessageDraftOutputFenceV1 {
    shared: Weak<Shared>,
    pending: Weak<Pending>,
    failed: Cell<bool>,
    _memory: MetadataCharge,
}
impl CoreMessageDraftOutputFenceV1 {
    /// Check original live work/resources and permanently remember any failure.
    /// # Errors
    /// Original loss, source release, scope/storage/clock failure or collection.
    pub fn check_current(&self) -> Result<()> {
        if self.failed.get() {
            return Err(CoreSessionErrorV1);
        }
        let result = (|| {
            let shared = self.shared.upgrade().ok_or(CoreSessionErrorV1)?;
            let pending = self.pending.upgrade().ok_or(CoreSessionErrorV1)?;
            shared.check_pending(&pending)?;
            if !pending.reserved.get() || !pending.resources_held.get() {
                return Err(CoreSessionErrorV1);
            }
            Ok(())
        })();
        self.failed.set(result.is_err());
        result
    }
    /// Fixed enclosing native callback/queue allowance; does not grant data use.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        FENCE_BACKING
    }
}
macro_rules! redacted {($($t:ty),+) => {$(impl fmt::Debug for $t {
    fn fmt(&self,f:&mut fmt::Formatter<'_>)->fmt::Result {f.write_str(concat!(stringify!($t),"([redacted])"))}
})+};}
redacted!(CoreMessageDraftResourcesV1, CoreMessageDraftOutputFenceV1);
