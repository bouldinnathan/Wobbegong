//! Retire a drained receipt snapshot while preserving original native authority.
use super::{CoreDeliveryObservationWorkV1, CoreSessionErrorV1, LinuxCoreSessionV1, Rc, Result};

impl LinuxCoreSessionV1 {
    /// Replace a fully drained installation scan with its independent source guard.
    ///
    /// The fixed endpoint must supply a restriction for this same original native
    /// send, independently of the previous receipt scan. It must retain and charge
    /// that restriction through the next read. This transition neither reads receipts
    /// nor grants output or a new deadline. The caller still owns the original work.
    /// Returns false while data output or a prior output-guard alias remains; the
    /// supplied restriction is consumed on every call, including false.
    /// # Errors
    /// Foreign/premature/repeated work, lost source, retirement or original expiry
    /// closes the core. No caller state or clock can establish native provenance.
    pub fn try_begin_owned_delivery_refresh(
        &mut self,
        work: &CoreDeliveryObservationWorkV1,
        mut source: channel::TlsOutputConstraintV1,
    ) -> Result<bool> {
        self.run(|state| {
            work.remaining()?;
            let completion = state
                .delivery_completion
                .as_mut()
                .ok_or(CoreSessionErrorV1)?;
            if !Rc::ptr_eq(&completion.guard.shared, &work.shared)
                || !Rc::ptr_eq(&completion.guard.pending, &work.pending)
                || !completion.published
                || completion.update.is_some()
                || !completion.update_settled
                || completion.refreshing
                || completion.ended.is_some()
            {
                return Err(CoreSessionErrorV1);
            }
            completion.guard.check()?;
            source.check_current().map_err(|_| CoreSessionErrorV1)?;
            if !state
                .protocol
                .data_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
                || Rc::strong_count(&completion.guard) != 1
            {
                completion.guard.check()?;
                source.check_current().map_err(|_| CoreSessionErrorV1)?;
                return Ok(false);
            }
            // No async/callback boundary follows the final old-source check other
            // than the new restriction itself; recheck both sides before replacement.
            source.check_current().map_err(|_| CoreSessionErrorV1)?;
            completion.guard.check()?;
            let previous = completion.guard.native.replace(source);
            completion.refreshing = true;
            completion.issued = 7;
            completion.guard.check()?;
            drop(previous);
            completion.guard.check()?;
            Ok(true)
        })
    }
}
