//! Original retained-send read accounting, never receipt or output authority.
use super::{
    Cell, CoreMessageSendOutcomeResourcesV1, CoreSessionErrorV1, MetadataCharge, OutputPhase,
    Pending, Rc, Result, Shared, WorkStatus, fmt, mem,
};
use std::time::Duration;

const BACKING: usize = 32 * 1024;

pub(super) struct Slot {
    _memory: MetadataCharge,
}

/// One noncloneable read reservation under the original recorded send outcome.
/// The fixed endpoint must retain this charge until all queued, executing and
/// buffered read storage is destroyed, and check its actual bound before allocation.
/// No native custody, authenticated receipt, publication or new deadline is granted.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageSendOutcomeResourcesV1;
/// fn copy(resources: &CoreMessageSendOutcomeResourcesV1) {
///     let read = resources.reserve_receipt_read().unwrap();
///     let duplicate = read.clone();
/// }
/// ```
pub struct CoreMessageSendReceiptReadV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
    failed: Cell<bool>,
    bytes: usize,
    require_published: bool,
    // Last: release the slot and backing only after other retained owners drop.
    _slot: Rc<Slot>,
}

impl CoreMessageSendOutcomeResourcesV1 {
    /// Reserve a read for `ObserveDelivery` naming this exact published operation.
    /// The untrusted command supplies no native result or output authority. Its
    /// operation must remain published for the entire read; no new clock starts.
    /// # Errors
    /// Wrong command/reference, unpublished/released original, concurrent read,
    /// original loss or exhausted backing.
    pub fn reserve_delivery_observation(
        &self,
        command: &contract::command::UntrustedCommandV1<'_>,
    ) -> Result<CoreMessageSendReceiptReadV1> {
        use contract::command::{ReferenceKindV1, UntrustedCommandV1};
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
        let mut read = self.reserve_receipt_read()?;
        read.require_published = true;
        read.remaining()?;
        Ok(read)
    }

    /// Charge one receipt read to the original data pool after outcome recording.
    /// Concurrent reservations refuse; cancellation does not refund a surviving
    /// worker's slot. A later read requires actual drop and the same live original.
    /// # Errors
    /// Unrecorded/collected/lost original, occupied slot or exhausted data backing.
    pub fn reserve_receipt_read(&self) -> Result<CoreMessageSendReceiptReadV1> {
        self.check_current()?;
        if !self.pending.outcome_completed.get() || !self.pending.effect.committed() {
            return Err(CoreSessionErrorV1);
        }
        let mut slot = self
            .receipt_slot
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
                    + mem::size_of::<CoreMessageSendReceiptReadV1>()
                    + mem::size_of::<Slot>()
                    + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        self.check_current()?;
        let held = Rc::new(Slot { _memory: memory });
        let read = CoreMessageSendReceiptReadV1 {
            pending: Rc::clone(&self.pending),
            shared: Rc::clone(&self.shared),
            failed: Cell::new(false),
            bytes: BACKING,
            require_published: false,
            _slot: Rc::clone(&held),
        };
        read.remaining()?;
        *slot = Rc::downgrade(&held);
        Ok(read)
    }
}

impl CoreMessageSendReceiptReadV1 {
    /// Fixed aggregate adapter allowance, separate from native restoration work.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        self.bytes
    }

    /// Original remaining lifetime, checked irreversibly. A native adapter must
    /// narrow its existing deadline and check before/after every asynchronous poll.
    /// # Errors
    /// Previous refusal, original owner/input/scope loss, collection or expiry.
    pub fn remaining(&self) -> Result<Duration> {
        let result = (|| {
            if self.failed.get()
                || self.pending.status.get() != WorkStatus::Held
                || self.pending.output.get() != OutputPhase::Drained
                || !self.pending.outcome_completed.get()
                || !self.pending.effect.committed()
                || (self.require_published && self.pending.outcome_published.get() != Some(true))
            {
                return Err(CoreSessionErrorV1);
            }
            self.shared.remaining(&self.pending)
        })();
        self.failed.set(result.is_err());
        result
    }
}

impl fmt::Debug for CoreMessageSendReceiptReadV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreMessageSendReceiptReadV1([redacted])")
    }
}
