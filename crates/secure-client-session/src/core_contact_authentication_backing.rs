//! Fixed original-confirmation backing; no account, debit or prompt authority.
use super::{
    Cell, CoreContactAbandonmentConfirmationWorkV1, CoreSessionErrorV1, MetadataCharge, Pending,
    Rc, Result, Shared, WorkStatus, fmt, mem,
};
use crate::{CoreAuthenticationWorkerLeaseV1, retained::WorkerCharge};
use std::rc::Weak;

const PARENT_BACKING: usize = 16 * 1024;
const WORKER_BACKING: usize = 192 * 1024;

/// Once-reserved application backing tied to one original confirmation request.
///
/// This grants no account check, persistent debit, prompt, consent or mutation.
/// It retains weak original fences, not a renewed request or native lease. The
/// native adapter owes actual child/source/account/desktop checks before every
/// operation and must retain this through its data and receipt destruction.
/// Kernel, allocator/crypto internals and OS thread stacks are not charged here.
/// Dropping with a live issued worker lease closes the entire original pool and
/// conservatively preserves its reservation; a new pool is unavailable until all
/// original owners and that actual worker lease have been destroyed.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactAuthenticationBackingV1;
/// fn duplicate(v: CoreContactAuthenticationBackingV1) { let _ = v.clone(); }
/// ```
pub struct CoreContactAuthenticationBackingV1 {
    request: Weak<Pending>,
    owner: Weak<Shared>,
    failed: Cell<bool>,
    worker: WorkerCharge,
    _parent: MetadataCharge,
}
impl CoreContactAbandonmentConfirmationWorkV1 {
    /// Reserve fixed request/receipt and worker backing exactly once, before work.
    /// A failed reservation burns this request's opportunity; no clock is renewed.
    /// # Errors
    /// Refused/lost/expired original work, repetition or exhausted actual budgets.
    pub fn reserve_authentication_backing(&self) -> Result<CoreContactAuthenticationBackingV1> {
        let result = (|| {
            self.check_current()?;
            if self.pending.authentication_reserved.replace(true) {
                return Err(CoreSessionErrorV1);
            }
            let parent = self
                .pending
                .original
                .charge_core_work_metadata(
                    PARENT_BACKING + mem::size_of::<CoreContactAuthenticationBackingV1>() + 512,
                )
                .map_err(|_| CoreSessionErrorV1)?;
            let worker = self
                .pending
                .original
                .charge_core_work_metadata(WORKER_BACKING + mem::size_of::<WorkerCharge>() + 512)
                .map_err(|_| CoreSessionErrorV1)?;
            let value = CoreContactAuthenticationBackingV1 {
                request: Rc::downgrade(&self.pending),
                owner: Rc::downgrade(&self.shared),
                failed: Cell::new(false),
                worker: WorkerCharge::new(worker),
                _parent: parent,
            };
            value.check_work(self)?;
            Ok(value)
        })();
        if result.is_err() && self.pending.status.get() == WorkStatus::Held {
            self.pending.status.set(WorkStatus::Retired);
        }
        result
    }
}
impl CoreContactAuthenticationBackingV1 {
    /// Observe only the original committed outcome's completed disposal.
    /// True permits scheduling cleanup, never credential/native work, receipt
    /// reuse, another debit or a replacement request. Live checks still refuse
    /// collected work. The actual host and child must be checked separately.
    /// # Errors
    /// Previously failed backing, lost original ownership or inconsistent disposal.
    pub fn completed_outcome_collected(&self) -> Result<bool> {
        let result = (|| {
            if self.failed.get() {
                return Err(CoreSessionErrorV1);
            }
            let request = self.request.upgrade().ok_or(CoreSessionErrorV1)?;
            let owner = self.owner.upgrade().ok_or(CoreSessionErrorV1)?;
            super::outcome::collected(&request, &owner)
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }

    /// Original request/preview/publication/storage/BOOTTIME fences; never auth.
    /// Every observed failure is permanent, including while the core is undriven.
    /// # Errors
    /// Original owner/request/scope loss or refusal, changed input or expiry.
    pub fn check_current(&self) -> Result<()> {
        let result = (|| {
            if self.failed.get() {
                return Err(CoreSessionErrorV1);
            }
            let request = self.request.upgrade().ok_or(CoreSessionErrorV1)?;
            let owner = self.owner.upgrade().ok_or(CoreSessionErrorV1)?;
            if request.status.get() != WorkStatus::Held || !request.authentication_reserved.get() {
                return Err(CoreSessionErrorV1);
            }
            owner.remaining(&request).map(|_| ())
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
    /// Match the actual original request, never copied names or equal numbers.
    /// # Errors
    /// Foreign or lost work permanently retires this backing's future use.
    pub fn check_work(&self, work: &CoreContactAbandonmentConfirmationWorkV1) -> Result<()> {
        let result = (|| {
            self.check_current()?;
            work.check_current()?;
            if !Weak::ptr_eq(&self.request, &Rc::downgrade(&work.pending))
                || !Weak::ptr_eq(&self.owner, &Rc::downgrade(&work.shared))
            {
                return Err(CoreSessionErrorV1);
            }
            self.check_current()
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
    /// Fixed parent-side application ceiling, not credential/result authority.
    #[must_use]
    pub const fn application_backing_limit(&self) -> usize {
        PARENT_BACKING
    }
    /// Fixed concrete debit worker ceiling, not TLS allocator or thread-stack RSS.
    #[must_use]
    pub const fn worker_backing_limit(&self) -> usize {
        WORKER_BACKING
    }
    /// Issue one Send lifetime lease immediately before the fixed worker dispatch.
    /// Keep this owner until the actual worker and returned data are destroyed.
    /// # Errors
    /// Already issued or original request/source/input/clock/storage loss.
    pub fn take_worker_lease(&mut self) -> Result<CoreAuthenticationWorkerLeaseV1> {
        let result = (|| {
            self.check_current()?;
            let lease = self.worker.take_lease().map_err(|_| CoreSessionErrorV1)?;
            self.check_current()?;
            Ok(lease)
        })();
        if result.is_err() {
            self.failed.set(true);
        }
        result
    }
}
impl fmt::Debug for CoreContactAuthenticationBackingV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactAuthenticationBackingV1([redacted])")
    }
}
