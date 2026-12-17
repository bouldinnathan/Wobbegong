//! Bounded original-operation binding; no receipt, subscription or output authority.
use super::{
    Cell, CoreMessageSendOutcomeResourcesV1, CoreSessionErrorV1, MetadataCharge, OutputPhase,
    Pending, Rc, Result, Shared, WorkStatus, fmt, mem,
};
use contract::command::{ReferenceKindV1, UntrustedCommandV1, UntrustedReferenceV1};
use std::time::Duration;

const BACKING: usize = 4096;

#[path = "core_delivery_request.rs"]
pub(in crate::core_session) mod request;

pub(super) struct Slot {
    _memory: MetadataCharge,
}

/// One charged binding to a published original send operation. This does not
/// admit an `ObserveDelivery` request, authenticate receipts or publish a view.
/// Receipt reads retain their separate original-send reservation and budget.
/// Retirement refuses further use but does not refund surviving worker storage.
pub struct CoreDeliveryObservationBindingV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
    failed: Cell<bool>,
    bytes: usize,
    // Last: preserve accounting until all retained original owners are dropped.
    _slot: Rc<Slot>,
}

impl CoreMessageSendOutcomeResourcesV1 {
    /// Reserve one binding for this exact published operation, without a new clock.
    /// The fixed core producer must separately admit and correlate its request.
    /// # Errors
    /// Wrong command/reference, unpublished/lost original, occupied binding or
    /// exhausted original data backing.
    pub fn reserve_delivery_binding(
        &self,
        command: &UntrustedCommandV1<'_>,
    ) -> Result<CoreDeliveryObservationBindingV1> {
        self.check_current()?;
        let UntrustedCommandV1::ObserveDelivery { operation } = command else {
            return Err(CoreSessionErrorV1);
        };
        if operation.kind() != ReferenceKindV1::Operation
            || operation.opaque() != &*self.pending.outcome_name
            || self.pending.outcome_published.get() != Some(true)
        {
            return Err(CoreSessionErrorV1);
        }
        let mut slot = self
            .delivery_slot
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
                    + mem::size_of::<CoreDeliveryObservationBindingV1>()
                    + mem::size_of::<Slot>()
                    + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        self.check_current()?;
        let held = Rc::new(Slot { _memory: memory });
        let binding = CoreDeliveryObservationBindingV1 {
            pending: Rc::clone(&self.pending),
            shared: Rc::clone(&self.shared),
            failed: Cell::new(false),
            bytes: BACKING,
            _slot: Rc::clone(&held),
        };
        binding.remaining()?;
        *slot = Rc::downgrade(&held);
        Ok(binding)
    }
}

impl CoreDeliveryObservationBindingV1 {
    /// Aggregate allowance for the future core producer, excluding receipt reads.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        self.bytes
    }

    /// Check original publication, ownership and clocks, irreversibly on failure.
    /// # Errors
    /// Retired binding, collected/unpublished operation or original lifetime loss.
    pub fn remaining(&self) -> Result<Duration> {
        let result = (|| {
            if self.failed.get()
                || self.pending.status.get() != WorkStatus::Held
                || self.pending.output.get() != OutputPhase::Drained
                || !self.pending.outcome_reserved.get()
                || !self.pending.outcome_completed.get()
                || !self.pending.effect.committed()
                || self.pending.outcome_published.get() != Some(true)
            {
                return Err(CoreSessionErrorV1);
            }
            self.shared.remaining(&self.pending)
        })();
        self.failed.set(result.is_err());
        result
    }

    /// Borrow the exact operation syntax between original-lifetime checks.
    /// No reference or callback result establishes native delivery authority.
    /// # Errors
    /// Original loss before/during the callback; a panic permanently retires use.
    pub fn with_operation<R>(
        &self,
        prepare: impl for<'a> FnOnce(UntrustedReferenceV1<'a>) -> R,
    ) -> Result<R> {
        struct Guard<'a>(&'a Cell<bool>, bool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                if self.1 {
                    self.0.set(true);
                }
            }
        }
        self.remaining()?;
        let mut guard = Guard(&self.failed, true);
        let operation =
            UntrustedReferenceV1::new(ReferenceKindV1::Operation, &self.pending.outcome_name)
                .map_err(|_| CoreSessionErrorV1)?;
        let value = prepare(operation);
        self.remaining()?;
        guard.1 = false;
        Ok(value)
    }

    /// Stop use immediately. Storage and the occupied slot remain until final drop.
    pub fn retire(&self) {
        self.failed.set(true);
    }
}

impl fmt::Debug for CoreDeliveryObservationBindingV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreDeliveryObservationBindingV1([redacted])")
    }
}
