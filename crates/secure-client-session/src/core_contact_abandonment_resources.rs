//! Fixed backing for one original preparation; no native or completion authority.
use super::{CoreContactAbandonmentPreviewWorkV1, CoreSessionErrorV1, Result};
use crate::{CoreContactJournalReservationV1, CoreUnlockIntentV1, retained::MetadataCharge};
use contract::command::UntrustedReferenceV1;
use std::{cell::Cell, fmt, mem, rc::Rc, time::Duration};

#[path = "core_contact_abandonment_delivery.rs"]
pub(super) mod delivery;

const BACKING: usize = 32 * 1024;

#[path = "core_contact_abandonment_confirmation.rs"]
pub(in crate::core_session) mod confirmation;

/// Original preparation and fixed native backing, with exact unpublished intent syntax.
/// Reserve before copying a selected entry, constructing a future or queueing work.
/// The fixed endpoint adapter must check its complete concrete backing fits this bound.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactAbandonmentResourcesV1;
/// fn duplicate(value: &CoreContactAbandonmentResourcesV1) { let _: CoreContactAbandonmentResourcesV1 = value.clone(); }
/// ```
pub struct CoreContactAbandonmentResourcesV1 {
    work: CoreContactAbandonmentPreviewWorkV1,
    memory: Rc<MetadataCharge>,
    issued: bool,
    fences_issued: Cell<usize>,
}

/// Non-cloneable accounting retained until actual native job/reply destruction.
/// This conveys no request, native, output or mutation authority.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactAbandonmentDataChargeV1;
/// fn duplicate(value: &CoreContactAbandonmentDataChargeV1) { let _: CoreContactAbandonmentDataChargeV1 = value.clone(); }
/// ```
pub struct CoreContactAbandonmentDataChargeV1 {
    memory: Rc<MetadataCharge>,
}
impl CoreContactAbandonmentPreviewWorkV1 {
    /// Consume this exact work once and reserve fixed native backing before allocation.
    /// # Errors
    /// Lost original request/source/publication, expired clocks or exhausted storage.
    pub fn reserve_native_resources(self) -> Result<CoreContactAbandonmentResourcesV1> {
        self.check_current()?;
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(
                BACKING + mem::size_of::<CoreContactAbandonmentResourcesV1>() + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        self.check_current()?;
        Ok(CoreContactAbandonmentResourcesV1 {
            work: self,
            memory: Rc::new(memory),
            issued: false,
            fences_issued: Cell::new(0),
        })
    }
}
impl CoreContactAbandonmentDataChargeV1 {
    /// Fixed memory ceiling only, never authorization or a renewed lifetime.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }
}
impl CoreContactAbandonmentResourcesV1 {
    /// Check the original source publication and preparation clocks/scope.
    /// # Errors
    /// Lost, released, expired or abandoned original ownership.
    pub fn check_current(&self) -> Result<()> {
        self.work.check_current()
    }
    /// Require the original completed unlock; cannot substitute another owner.
    /// # Errors
    /// Foreign or lost original scope.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.work.check_completed_unlock(intent)
    }
    /// Non-consuming exact journal routing, never native provenance.
    /// # Errors
    /// Original source/request loss.
    pub fn matches_journal(&self, source: &CoreContactJournalReservationV1) -> Result<bool> {
        self.work.matches_journal(source)
    }
    /// Borrow original reference syntax, checking both sides of the callback.
    /// # Errors
    /// Source/reference/request loss or callback unwind permanently retires work.
    pub fn with_operation_reference<R>(
        &self,
        use_reference: impl for<'a> FnOnce(UntrustedReferenceV1<'a>) -> R,
    ) -> Result<R> {
        self.work.with_operation_reference(use_reference)
    }
    /// Earlier original request/source allowance, never clock renewal.
    /// # Errors
    /// Lost original scope, storage or clock.
    pub fn remaining(&self) -> Result<Duration> {
        self.work.remaining()
    }
    /// Fixed native accounting ceiling.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }
    /// Issue one separately retained native job/reply charge before enqueue.
    /// # Errors
    /// Already issued or original request/source loss.
    pub fn take_data_charge(&mut self) -> Result<CoreContactAbandonmentDataChargeV1> {
        self.check_current()?;
        if self.issued {
            return Err(CoreSessionErrorV1);
        }
        self.issued = true;
        Ok(CoreContactAbandonmentDataChargeV1 {
            memory: Rc::clone(&self.memory),
        })
    }
    /// Match the exact separately issued backing; does not authenticate native data.
    /// # Errors
    /// Foreign/unissued backing or lost original request.
    pub fn check_data_charge(&self, data: &CoreContactAbandonmentDataChargeV1) -> Result<()> {
        self.check_current()?;
        if !self.issued || !Rc::ptr_eq(&self.memory, &data.memory) {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }
    /// Finish only the original Unavailable refusal, never a successful preview.
    /// # Errors
    /// Original ownership/reference/clock loss.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.work.refuse_unavailable()
    }
}
impl fmt::Debug for CoreContactAbandonmentResourcesV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactAbandonmentResourcesV1([redacted])")
    }
}
impl fmt::Debug for CoreContactAbandonmentDataChargeV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactAbandonmentDataChargeV1([redacted])")
    }
}
