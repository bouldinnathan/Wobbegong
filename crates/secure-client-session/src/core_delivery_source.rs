//! Separate charged original-source lifetime; never a receipt or output grant.
use super::{CoreDeliveryObservationWorkV1, CoreSessionErrorV1, Pending, Rc, Result, Shared};
use crate::{CoreMessageSendWorkV1, retained::MetadataCharge};
use std::{cell::Cell, fmt, mem};

const BACKING: usize = 4096;

pub(super) struct Slot {
    _memory: MetadataCharge,
}

/// One original observation's independently charged native-source restriction.
/// It does not consume the receipt-read slot or establish native provenance.
/// All aliases retain their accounting and occupied slot until final disposal.
pub struct CoreDeliverySourceBackingV1 {
    shared: Rc<Shared>,
    pending: Rc<Pending>,
    failed: Cell<bool>,
    _slot: Rc<Slot>,
}

impl CoreDeliveryObservationWorkV1 {
    /// Reserve the original-native-source wrapper for this exact original send.
    /// Only one wrapper may remain live; receipt scans have a separate reservation.
    /// # Errors
    /// Foreign/uncompleted work, original loss, occupied slot or exhausted backing.
    pub fn reserve_native_source(
        &self,
        send: &CoreMessageSendWorkV1,
    ) -> Result<CoreDeliverySourceBackingV1> {
        self.remaining()?;
        send.check_current()?;
        if !self.pending.completed.get()
            || !Rc::ptr_eq(&self.shared.binding.pending, &send.pending)
            || !Rc::ptr_eq(&self.shared.binding.shared, &send.shared)
        {
            return Err(CoreSessionErrorV1);
        }
        let mut slot = self
            .pending
            .source_slot
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        if slot.upgrade().is_some() {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(
                BACKING
                    + mem::size_of::<CoreDeliverySourceBackingV1>()
                    + mem::size_of::<Slot>()
                    + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        self.remaining()?;
        send.check_current()?;
        let held = Rc::new(Slot { _memory: memory });
        let backing = CoreDeliverySourceBackingV1 {
            shared: Rc::clone(&self.shared),
            pending: Rc::clone(&self.pending),
            failed: Cell::new(false),
            _slot: Rc::clone(&held),
        };
        backing.check_current()?;
        *slot = Rc::downgrade(&held);
        Ok(backing)
    }
}

impl CoreDeliverySourceBackingV1 {
    /// Maximum aggregate native wrapper/constraint backing reserved by this owner.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }

    /// Check this original completed observation and send without extending time.
    /// # Errors
    /// Original request/send loss, retirement, expiry or earlier refusal is sticky.
    pub fn check_current(&self) -> Result<()> {
        let result = (|| {
            if self.failed.get() || !self.pending.held.get() || !self.pending.completed.get() {
                return Err(CoreSessionErrorV1);
            }
            self.shared.remaining(&self.pending).map(|_| ())
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
}
impl fmt::Debug for CoreDeliverySourceBackingV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreDeliverySourceBackingV1([redacted])")
    }
}
