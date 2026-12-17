//! Independent original-send restriction across sequential authenticated reads.
use super::{Cell, LOST, NativeProfileMessageSendV1, Phase, PreparedSend, Rc, Result, mem};
use std::rc::Weak;
use wobbegong_secure_client_channel::{TlsChannelErrorV1, TlsOutputConstraintV1};
use wobbegong_secure_client_session::{CoreDeliveryObservationWorkV1, CoreDeliverySourceBackingV1};

struct Source {
    original: Weak<PreparedSend>,
    failed: Cell<bool>,
    core: CoreDeliverySourceBackingV1,
}
impl Source {
    fn check(&self) -> Result<()> {
        if self.failed.get() {
            return Err(LOST);
        }
        let result = (|| {
            self.core.check_current().map_err(|_| LOST)?;
            let original = self.original.upgrade().ok_or(LOST)?;
            if original.phase.get() != Phase::Outcome {
                return Err(LOST);
            }
            original.check_outcome_context()?;
            self.core.check_current().map_err(|_| LOST)?;
            original.check_outcome_context()
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
}

impl NativeProfileMessageSendV1 {
    /// Restrict refresh to this exact completed native send without holding a scan.
    ///
    /// The separate core reservation charges this wrapper through final disposal.
    /// Weak original ownership, native context/expiry and exact core identity remain
    /// mandatory on every use. This grants no receipt state or update authority;
    /// the next scan must still use `observe_delivery_receipt_v1` and its output guard.
    /// # Errors
    /// Unrecorded/foreign send, occupied source slot, native/core loss or excess backing.
    pub fn delivery_source_restriction_v1(
        &self,
        work: &CoreDeliveryObservationWorkV1,
    ) -> Result<TlsOutputConstraintV1> {
        if !self.is_outcome_current()? {
            return Err(LOST);
        }
        let original = self.shared.as_ref().ok_or(LOST)?;
        if original.phase.get() != Phase::Outcome {
            return Err(LOST);
        }
        original.check_outcome_context()?;
        let core = {
            let send = original.work.try_borrow().map_err(|_| LOST)?;
            work.reserve_native_source(&send).map_err(|_| LOST)?
        };
        let limit = core.backing_limit();
        let source = Source {
            original: Rc::downgrade(original),
            failed: Cell::new(false),
            core,
        };
        source.check()?;
        let check = move || source.check().map_err(|_| TlsChannelErrorV1);
        if mem::size_of_val(&check) + mem::size_of::<TlsOutputConstraintV1>() + 512 > limit {
            return Err(LOST);
        }
        let mut constraint = TlsOutputConstraintV1::new(check);
        constraint.check_current().map_err(|_| LOST)?;
        Ok(constraint)
    }
}
