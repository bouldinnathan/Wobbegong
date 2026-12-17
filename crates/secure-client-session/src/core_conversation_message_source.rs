//! Exact selected-conversation ancestry for accepted message work, never native trust.
use super::{CoreConversationResourcesV1, Pending, Shared};
use crate::{
    CoreSessionErrorV1,
    core_session::{Result, catalogue_request::Shared as Catalogue},
};
use std::rc::Rc;

// Stored inline in the already charged message slot. Strong references retain
// original bookkeeping/backing only; they cannot keep native custody alive.
pub(in crate::core_session) struct Source {
    shared: Rc<Shared>,
    pending: Rc<Pending>,
}
impl Source {
    pub(super) fn capture(shared: &Rc<Shared>, pending: &Rc<Pending>) -> Result<Self> {
        let source = Self {
            shared: Rc::clone(shared),
            pending: Rc::clone(pending),
        };
        if !source.current()? {
            return Err(CoreSessionErrorV1);
        }
        Ok(source)
    }
    fn current(&self) -> Result<bool> {
        if !self.shared.current()?
            || self.pending.collected.get()
            || self.pending.published.get() != Some(true)
            || self.shared.contact.outcome_published.get() != Some(true)
        {
            return Ok(false);
        }
        // The exact Shared was just checked. Only local Cell reads intervene;
        // no callback, suspension or state mutation can invalidate that check.
        self.shared.check_pending_after_current(&self.pending)?;
        if !self.pending.completed.get() || !self.pending.reserved.get() {
            return Err(CoreSessionErrorV1);
        }
        Ok(true)
    }
    pub(in crate::core_session) fn check_for(
        &self,
        catalogue: &Rc<Catalogue>,
        name: &[u8; 16],
    ) -> Result<bool> {
        if !Rc::ptr_eq(catalogue, &self.shared.source.comparison.catalogue)
            || name != &*self.pending.name
        {
            return Err(CoreSessionErrorV1);
        }
        self.current()
    }
    pub(in crate::core_session) fn deadline(&self) -> u64 {
        self.pending.deadline
    }
    pub(in crate::core_session) fn same(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.shared, &other.shared) && Rc::ptr_eq(&self.pending, &other.pending)
    }
    pub(in crate::core_session) fn matches(
        &self,
        resources: &CoreConversationResourcesV1,
    ) -> Result<bool> {
        self.current()?.then_some(()).ok_or(CoreSessionErrorV1)?;
        resources.check_current()?;
        let matched = Rc::ptr_eq(&self.shared, &resources.work.shared)
            && Rc::ptr_eq(&self.pending, &resources.work.pending);
        resources.check_current()?;
        self.current()?.then_some(()).ok_or(CoreSessionErrorV1)?;
        Ok(matched)
    }
}
