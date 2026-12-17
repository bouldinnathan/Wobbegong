//! Original-request preparation accounting, not a memory bound or send authority.
use super::{
    CoreMessageDraftResourcesV1, CoreMessageSendDataChargeV1, CoreMessageSendWorkV1,
    CoreSessionErrorV1, MetadataCharge, Rc, Result, RetainedBytesV1, WorkStatus, fmt, mem,
};

/// One noncloneable preparation charge from the send request's original data
/// pool. The adapter must compute a conservative aggregate bound BEFORE allocating
/// and retain this value until all charged request/worker/reply scratch is gone.
/// Its size is separate from the existing 32-KiB wrapper charge; neither capacity
/// is duplicated. Control/invalidation reserves are never eligible sources.
///
/// No draft, native owner, provider, event, clock or payload is retained. This
/// accounting does not prove an allocation bound or grant permission to prepare,
/// commit, transmit, publish an outcome or resume cancelled work. Native adapters
/// must recheck original owners/context and compare their bound before any use.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageSendPreparationBackingV1;
/// fn copy(v: &CoreMessageSendPreparationBackingV1) -> CoreMessageSendPreparationBackingV1 {
///     v.clone()
/// }
/// ```
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageSendPreparationBackingV1;
/// let forged = CoreMessageSendPreparationBackingV1 { bytes: 1024 };
/// ```
pub struct CoreMessageSendPreparationBackingV1 {
    // Typed data owners must drop their data first. This private charge releases
    // only when this backing is dropped, even after core cancellation/closure.
    _memory: MetadataCharge,
    request: Rc<MetadataCharge>,
    bytes: usize,
}
impl CoreMessageSendPreparationBackingV1 {
    fn new(original: &RetainedBytesV1, request: &Rc<MetadataCharge>, bytes: usize) -> Result<Self> {
        let charged = fixture_guard!(
            bytes
                .checked_add(mem::size_of::<Self>())
                .and_then(|n| n.checked_add(512))
                .filter(|_| bytes != 0)
                .ok_or(CoreSessionErrorV1),
            "native-send-preparation-refusal=size"
        )?;
        let memory = fixture_guard!(
            original
                .charge_core_work_metadata(charged)
                .inspect_err(|error| {
                    #[cfg(not(feature = "linux-process-tests"))]
                    let _ = error;
                    #[cfg(feature = "linux-process-tests")]
                    match error {
                        crate::StorageErrorV1::Capacity => {
                            std::eprintln!("native-send-preparation-charge-refusal=capacity");
                            if let Some([
                                requested,
                                local_used,
                                local_limit,
                                global_used,
                                global_limit,
                                data_used,
                                data_limit,
                                mask,
                            ]) = original.core_work_capacity_diagnostic(charged)
                            {
                                std::eprintln!(
                                    "native-send-preparation-capacity=[{requested}, {local_used}, {local_limit}, {global_used}, {global_limit}, {data_used}, {data_limit}, {mask}]"
                                );
                            }
                        }
                        crate::StorageErrorV1::InvalidHandle => {
                            std::eprintln!("native-send-preparation-charge-refusal=invalid-handle");
                        }
                        crate::StorageErrorV1::Unavailable => {
                            std::eprintln!("native-send-preparation-charge-refusal=unavailable");
                        }
                    }
                })
                .map_err(|_| CoreSessionErrorV1),
            "native-send-preparation-refusal=charge"
        )?;
        Ok(Self {
            _memory: memory,
            request: Rc::clone(request),
            bytes,
        })
    }
    /// The once-charged scratch capacity, excluding separately charged overhead.
    /// Reading it cannot establish that the original request is still current.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        self.bytes
    }
}
impl fmt::Debug for CoreMessageSendPreparationBackingV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreMessageSendPreparationBackingV1([redacted])")
    }
}

impl CoreMessageSendWorkV1 {
    /// Precharge a fixed adapter's aggregate preparation bound from this exact
    /// request after both original output lanes drain and before dispatch starts.
    /// Reserve once, before allocating the scratch. All existing data-pool limits
    /// still apply; size arithmetic and exhaustion refuse without partial charge.
    /// The backing survives cancellation until actual cleanup and cannot be
    /// replenished, resized, transferred to another request or reserved again.
    /// No original deadline, event, native lease or dispatch state is renewed.
    ///
    /// # Errors
    /// Foreign draft/charge, incomplete retirement or original loss. After valid
    /// original checks, repeated/late, zero/overflow or exhausted reservations
    /// irreversibly refuse work, preserving any existing dispatch uncertainty.
    pub fn reserve_preparation_backing(
        &mut self,
        draft: &CoreMessageDraftResourcesV1,
        data: &CoreMessageSendDataChargeV1,
        bytes: usize,
    ) -> Result<CoreMessageSendPreparationBackingV1> {
        fixture_guard!(
            self.check_draft_resources(draft),
            "native-send-preparation-refusal=draft"
        )?;
        fixture_guard!(
            self.check_native_data(data),
            "native-send-preparation-refusal=data"
        )?;
        fixture_guard!(
            self.check_retired_output(),
            "native-send-preparation-refusal=drain"
        )?;
        let result = (|| {
            if self.preparation_issued || self.pending.effect.attempted() {
                return fixture_guard!(
                    Err(CoreSessionErrorV1),
                    "native-send-preparation-refusal=state"
                );
            }
            self.preparation_issued = true;
            let backing = CoreMessageSendPreparationBackingV1::new(
                &self.pending.original,
                &self.memory,
                bytes,
            )?;
            fixture_guard!(
                self.check_preparation_backing(draft, data, &backing),
                "native-send-preparation-refusal=closing"
            )?;
            Ok(backing)
        })();
        if result.is_err() {
            self.pending.status.set(WorkStatus::Refused);
        }
        result
    }

    /// Require this request's exact charged preparation backing and original
    /// drained draft/native charge. This remains valid bookkeeping after dispatch
    /// but never attests native ownership, a memory bound or successful effects.
    /// # Errors
    /// Foreign/unissued backing, missing original owners, retirement or clock loss.
    pub fn check_preparation_backing(
        &self,
        draft: &CoreMessageDraftResourcesV1,
        data: &CoreMessageSendDataChargeV1,
        backing: &CoreMessageSendPreparationBackingV1,
    ) -> Result<()> {
        self.check_draft_resources(draft)?;
        self.check_native_data(data)?;
        self.check_retired_output()?;
        if !self.preparation_issued || !Rc::ptr_eq(&self.memory, &backing.request) {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        BufferClassV1,
        core_session::tests::{close_and_check, fixture},
    };
    use std::{format, vec::Vec};

    #[test]
    fn preparation_charge_retains_original_data_budget_until_actual_drop() {
        let (pool, mut core, mut client) = fixture();
        let state = core.state.as_mut().unwrap();
        let original = state
            .storage
            .copy_from(BufferClassV1::Data, b"accounting fixture")
            .unwrap();
        let base = pool.test_usage().0;
        let request = Rc::new(original.charge_core_work_metadata(32 * 1024).unwrap());
        let backing =
            CoreMessageSendPreparationBackingV1::new(&original, &request, 64 * 1024).unwrap();
        assert_eq!(backing.backing_limit(), 64 * 1024);
        assert_eq!(
            pool.test_usage().0 - base,
            96 * 1024 + mem::size_of::<CoreMessageSendPreparationBackingV1>() + 512
        );
        drop(request);
        assert_eq!(
            pool.test_usage().0 - base,
            96 * 1024 + mem::size_of::<CoreMessageSendPreparationBackingV1>() + 512
        );
        assert_eq!(
            format!("{backing:?}"),
            "CoreMessageSendPreparationBackingV1([redacted])"
        );
        core.close();
        assert!(pool.test_usage().0 >= 96 * 1024);
        let held = pool.test_usage().0;
        drop(backing);
        assert_eq!(
            held - pool.test_usage().0,
            96 * 1024 + mem::size_of::<CoreMessageSendPreparationBackingV1>() + 512
        );
        drop(original);
        close_and_check(&pool, &mut core, &mut client);
    }

    #[test]
    fn preparation_exhaustion_overflow_and_zero_never_borrow_control_or_partially_charge() {
        let (pool, mut core, mut client) = fixture();
        let state = core.state.as_mut().unwrap();
        let original = state
            .storage
            .copy_from(BufferClassV1::Data, b"budget fixture")
            .unwrap();
        let request = Rc::new(original.charge_core_work_metadata(32 * 1024).unwrap());
        for bytes in [0, usize::MAX, usize::MAX - 512, 1_048_576] {
            let before = pool.test_usage();
            assert!(CoreMessageSendPreparationBackingV1::new(&original, &request, bytes).is_err());
            assert_eq!(pool.test_usage(), before);
        }
        let mut fill = Vec::new();
        while let Ok(charge) = original.charge_core_work_metadata(1024) {
            fill.push(charge);
        }
        let before = pool.test_usage();
        assert!(CoreMessageSendPreparationBackingV1::new(&original, &request, 4096).is_err());
        assert_eq!(pool.test_usage(), before);
        let control = state
            .storage
            .copy_from(BufferClassV1::Control, b"control remains reserved")
            .unwrap();
        drop((control, fill));
        let backing = CoreMessageSendPreparationBackingV1::new(&original, &request, 4096).unwrap();
        drop((backing, request, original));
        close_and_check(&pool, &mut core, &mut client);
    }
}
