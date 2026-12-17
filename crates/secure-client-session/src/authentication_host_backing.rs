//! Fixed original-attachment host accounting; never authentication authority.
use super::{
    AttachmentState, AttachmentStorageV1, BufferClassV1, Cell, Charge, MetadataCharge, Rc, Slot,
    StorageErrorV1, Weak, fmt, mem,
};

const HOST_BACKING: usize = 256 * 1024;
const HOST_CHARGE: usize = HOST_BACKING + mem::size_of::<CoreAuthenticationHostBackingV1>() + 512;

/// One precharged credential-host allowance on the original attachment.
///
/// Issued only before that actual attachment starts protocol work. This holds
/// fixed application accounting across transfer of storage into the core and
/// through closure, but never keeps the attachment alive or authorizes a prompt.
/// Native supervision must bind the actual child, source, desktop, account and
/// original operation, and keep this charge through actual host destruction.
/// Returned request/receipt ownership needs its own retained accounting.
/// This is not a TLS allocator, kernel, executable-staging or process-RSS limit.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreAuthenticationHostBackingV1;
/// fn duplicate(v: CoreAuthenticationHostBackingV1) { let _ = v.clone(); }
/// ```
pub struct CoreAuthenticationHostBackingV1 {
    owner: Weak<AttachmentState>,
    failed: Cell<bool>,
    _memory: MetadataCharge,
}
impl CoreAuthenticationHostBackingV1 {
    /// Fixed application allowance, not a new runtime budget or native permit.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        HOST_BACKING
    }

    /// Observe original storage liveness without exporting its owner or data.
    /// Every observed failure is irreversible; the charge persists until Drop.
    /// # Errors
    /// Original attachment/pool/process loss, retired backing or inconsistent state.
    pub fn check_current(&self) -> Result<(), StorageErrorV1> {
        let result = (|| {
            if self.failed.get() {
                return Err(StorageErrorV1::Unavailable);
            }
            let state = self.owner.upgrade().ok_or(StorageErrorV1::Unavailable)?;
            if state.authentication_host_charge.get() != Some(HOST_CHARGE) {
                return Err(StorageErrorV1::Unavailable);
            }
            state.check()
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }

    pub(crate) fn check_storage(
        &self,
        storage: &AttachmentStorageV1,
    ) -> Result<(), StorageErrorV1> {
        if !Weak::ptr_eq(&self.owner, &Rc::downgrade(&storage.state)) {
            self.failed.set(true);
        }
        self.check_current()
    }
}
impl fmt::Debug for CoreAuthenticationHostBackingV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreAuthenticationHostBackingV1([redacted])")
    }
}
impl Drop for CoreAuthenticationHostBackingV1 {
    fn drop(&mut self) {
        if let Some(state) = self.owner.upgrade() {
            state.authentication_host_charge.set(Some(0));
        }
    }
}

impl AttachmentStorageV1 {
    // The actual attachment is the only public issuer; no arbitrary allocation
    // size or replacement owner enters. Failure burns the original opportunity.
    pub(crate) fn reserve_authentication_host_backing(
        &mut self,
    ) -> Result<CoreAuthenticationHostBackingV1, StorageErrorV1> {
        let result = self.run(|state| {
            if state.authentication_host_charge.replace(Some(0)).is_some()
                || state.next.get() != Some(1)
                || state
                    .records
                    .try_borrow()
                    .map_err(|_| StorageErrorV1::Unavailable)?
                    .iter()
                    .any(|slot| !matches!(slot, Slot::Empty))
                || state.local.data.get() != state.metadata.amount
                || state.local.control.get() != 0
                || state.local.invalidation.get() != 0
            {
                return Err(StorageErrorV1::Unavailable);
            }
            let memory = Charge::new(
                &state.global,
                &state.local,
                BufferClassV1::Data,
                HOST_CHARGE,
            )?;
            state.authentication_host_charge.set(Some(HOST_CHARGE));
            let backing = CoreAuthenticationHostBackingV1 {
                owner: Rc::downgrade(state),
                failed: Cell::new(false),
                _memory: MetadataCharge(memory),
            };
            backing.check_current()?;
            Ok(backing)
        });
        // This is one startup reservation, not a recoverable buffer capture.
        // Refusal retires the owner as well as burning its opportunity.
        if result.is_err() {
            self.close();
        }
        result
    }
}

#[cfg(test)]
#[path = "authentication_host_backing_tests.rs"]
mod tests;
