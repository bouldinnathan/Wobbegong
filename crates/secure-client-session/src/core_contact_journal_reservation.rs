//! Fixed unpublished journal names and backing, never native/output authority.
use super::{CoreContactJournalWorkV1, CoreSessionErrorV1, ITEMS, Result, WorkStatus};
use crate::{CoreUnlockIntentV1, core_session::tokens::Tokens, retained::MetadataCharge};
use contract::command::{ReferenceKindV1, UntrustedReferenceV1};
use std::{cell::Cell, fmt, mem, rc::Rc, time::Duration, vec::Vec};
use zeroize::Zeroizing;

const BACKING: usize = 64 * 1024;
const OUTPUT_BACKING: usize = 1024;

#[path = "core_contact_journal_delivery.rs"]
pub(super) mod delivery;

pub(super) struct Names {
    operations: [Option<Zeroizing<[u8; 16]>>; ITEMS],
    cursor: Zeroizing<[u8; 16]>,
}
impl Names {
    pub(super) fn issue(issuer: &mut Tokens) -> Result<Self> {
        let mut operations = std::array::from_fn(|_| None);
        for name in &mut operations {
            *name = Some(issuer.issue()?);
        }
        Ok(Self {
            operations,
            cursor: issuer.issue()?,
        })
    }
}

/// Exact core-issued unpublished names and fixed backing for one journal request.
///
/// Reserve before native dispatch. The fixed endpoint must check its concrete
/// queue/future, bounded page and view scratch fit this allowance. It grants no
/// native read, successful terminal, reference resolution or private output.
/// Dropping unfinished current work abandons its intake. Memory stays charged
/// through the separately owned native data even if this reservation disappears.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactJournalReservationV1;
/// fn duplicate(value: &CoreContactJournalReservationV1) -> CoreContactJournalReservationV1 { value.clone() }
/// ```
pub struct CoreContactJournalReservationV1 {
    pub(super) work: CoreContactJournalWorkV1,
    names: Names,
    memory: Rc<MetadataCharge>,
    data_issued: bool,
    preparing: Cell<bool>,
}

impl CoreContactJournalWorkV1 {
    /// Reserve fixed native backing and move the exact original issuer's names once.
    /// No caller supplies a name, byte allowance, replacement input or result.
    /// # Errors
    /// Original request loss, prior reservation, reentrancy or exhausted storage.
    pub fn reserve_journal_resources(self) -> Result<CoreContactJournalReservationV1> {
        self.check_current()?;
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(
                BACKING + mem::size_of::<CoreContactJournalReservationV1>() + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let names = self
            .pending
            .names
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .take()
            .ok_or(CoreSessionErrorV1)?;
        self.check_current()?;
        Ok(CoreContactJournalReservationV1 {
            work: self,
            names,
            memory: Rc::new(memory),
            data_issued: false,
            preparing: Cell::new(false),
        })
    }
}

/// Non-cloneable memory accounting through actual queued/returned data destruction.
/// No request, native, output, lifetime-renewal or cleanup authority is exposed.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactJournalDataChargeV1;
/// fn duplicate(value: &CoreContactJournalDataChargeV1) -> CoreContactJournalDataChargeV1 { value.clone() }
/// ```
pub struct CoreContactJournalDataChargeV1 {
    memory: Rc<MetadataCharge>,
}
impl CoreContactJournalDataChargeV1 {
    /// Fixed accounting bound only; cannot establish current request authority.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }
}

impl CoreContactJournalReservationV1 {
    /// Observe orderly core disposal without renewing any authority.
    /// # Errors
    /// Original work/scope/storage loss, abandonment or active expiry.
    pub fn is_core_current(&self) -> Result<bool> {
        self.work.is_core_current()
    }
    /// Precharge one original-request restriction, never output authority.
    /// The fixed enclosing native guard must fit this allowance. Output bytes
    /// and queued copies have separate charges. No original deadline is renewed.
    /// # Errors
    /// Lost request, exhausted backing or original expiry.
    pub fn reserve_output_fence(&self) -> Result<CoreContactJournalOutputFenceV1> {
        self.check_current()?;
        let memory = self
            .work
            .pending
            .original
            .charge_core_work_metadata(
                OUTPUT_BACKING + mem::size_of::<CoreContactJournalOutputFenceV1>(),
            )
            .map_err(|_| CoreSessionErrorV1)?;
        let fence = CoreContactJournalOutputFenceV1 {
            shared: Rc::clone(&self.work.shared),
            pending: Rc::clone(&self.work.pending),
            failed: Cell::new(false),
            _memory: memory,
        };
        fence.check_current()?;
        Ok(fence)
    }

    /// Check the exact core publication mirror, including synchronous release.
    /// This is name bookkeeping, not native provenance or mutation authority.
    /// # Errors
    /// Lost original request/scope, expiry or retirement.
    pub fn is_published_reference(&self, reference: &UntrustedReferenceV1<'_>) -> Result<bool> {
        self.check_current()?;
        let bit = match reference.kind() {
            ReferenceKindV1::ContactOperation => self
                .names
                .operations
                .iter()
                .position(|name| name.as_deref() == Some(reference.opaque()))
                .map(|index| 1_u64 << index),
            ReferenceKindV1::Cursor if reference.opaque() == &*self.names.cursor => {
                Some(1_u64 << ITEMS)
            }
            _ => None,
        };
        let found = bit.is_some_and(|bit| {
            self.work
                .pending
                .published
                .get()
                .is_some_and(|mask| mask & bit != 0)
        });
        self.check_current()?;
        Ok(found)
    }
    /// Check original request/scope/storage and unrenewed deadline.
    /// # Errors
    /// Lost, cancelled, expired, refused or abandoned ownership.
    pub fn check_current(&self) -> Result<()> {
        self.work.check_current()
    }
    /// Require the same actual completed unlock before and after use.
    /// # Errors
    /// Foreign, incomplete or retired original unlock/request.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.work.check_completed_unlock(intent)
    }
    /// Original remaining allowance, never a new deadline.
    /// # Errors
    /// Lost request, unlock, storage or clock.
    pub fn remaining(&self) -> Result<Duration> {
        self.work.remaining()
    }
    /// Fixed native accounting ceiling, not a caller-selected budget.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }
    /// Move one separate memory lease into the fixed native request before enqueue.
    /// # Errors
    /// Already issued or original ownership/clock loss.
    pub fn take_data_charge(&mut self) -> Result<CoreContactJournalDataChargeV1> {
        self.check_current()?;
        if self.data_issued {
            return Err(CoreSessionErrorV1);
        }
        self.data_issued = true;
        Ok(CoreContactJournalDataChargeV1 {
            memory: Rc::clone(&self.memory),
        })
    }
    /// Require this reservation's exact issued data charge; not native authentication.
    /// # Errors
    /// Foreign/missing data charge or original ownership/clock loss.
    pub fn check_data_charge(&self, charge: &CoreContactJournalDataChargeV1) -> Result<()> {
        self.check_current()?;
        if !self.data_issued || !Rc::ptr_eq(&self.memory, &charge.memory) {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }
    /// Borrow the exact 32 reserved names and cursor for bounded literal projection.
    ///
    /// This does not publish or resolve any name. Reentrant use or callback unwind
    /// irreversibly retires this request; copied bytes/effects cannot be retracted.
    /// ```compile_fail
    /// use wobbegong_secure_client_session::CoreContactJournalReservationV1;
    /// fn escape(value: &CoreContactJournalReservationV1) -> &[u8; 16] {
    ///     value.with_reserved_references(|names, _| names[0].opaque()).unwrap()
    /// }
    /// ```
    ///
    /// # Errors
    /// Original request loss, expiry, reentrant preparation or invalid reserved name.
    pub fn with_reserved_references<R>(
        &self,
        prepare: impl for<'a> FnOnce(&'a [UntrustedReferenceV1<'a>], UntrustedReferenceV1<'a>) -> R,
    ) -> Result<R> {
        self.check_current()?;
        if self.preparing.replace(true) {
            self.work.pending.status.set(WorkStatus::Retired);
            return Err(CoreSessionErrorV1);
        }
        let mut guard = Preparation {
            reservation: self,
            armed: true,
        };
        let mut names = Vec::with_capacity(ITEMS);
        for name in &self.names.operations {
            names.push(
                UntrustedReferenceV1::new(
                    ReferenceKindV1::ContactOperation,
                    name.as_deref().ok_or(CoreSessionErrorV1)?,
                )
                .map_err(|_| CoreSessionErrorV1)?,
            );
        }
        let cursor = UntrustedReferenceV1::new(ReferenceKindV1::Cursor, &self.names.cursor)
            .map_err(|_| CoreSessionErrorV1)?;
        let value = prepare(&names, cursor);
        self.check_current()?;
        guard.armed = false;
        Ok(value)
    }
    /// Request only an Unavailable refusal, never a successful journal result.
    /// # Errors
    /// Original request/scope/storage or clock loss.
    pub fn refuse_unavailable(self) -> Result<()> {
        self.work.refuse_unavailable()
    }
}

struct Preparation<'a> {
    reservation: &'a CoreContactJournalReservationV1,
    armed: bool,
}
impl Drop for Preparation<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.reservation
                .work
                .pending
                .status
                .set(WorkStatus::Retired);
        }
        self.reservation.preparing.set(false);
    }
}
impl fmt::Debug for CoreContactJournalReservationV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactJournalReservationV1([redacted])")
    }
}
impl fmt::Debug for CoreContactJournalDataChargeV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactJournalDataChargeV1([redacted])")
    }
}

/// Charged data-free restriction on the original journal request and completed unlock.
/// Dropping/refusing the reservation or collecting its resources invalidates it;
/// retaining the fence cannot preserve native custody or grant private output.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactJournalOutputFenceV1;
/// fn duplicate(value: &CoreContactJournalOutputFenceV1) -> CoreContactJournalOutputFenceV1 { value.clone() }
/// ```
pub struct CoreContactJournalOutputFenceV1 {
    shared: Rc<super::Shared>,
    pending: Rc<super::Pending>,
    failed: Cell<bool>,
    _memory: MetadataCharge,
}
impl CoreContactJournalOutputFenceV1 {
    /// Fixed enclosing native-guard allowance, excluding encoded output.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        OUTPUT_BACKING
    }
    /// Check original ownership/storage and BOOTTIME; failure is permanent.
    /// # Errors
    /// Lost, refused, collected, expired or abandoned original work.
    pub fn check_current(&self) -> Result<()> {
        if self.failed.get() {
            return Err(CoreSessionErrorV1);
        }
        let result = (|| {
            if self.pending.status.get() != WorkStatus::Held {
                return Err(CoreSessionErrorV1);
            }
            self.shared.remaining(&self.pending).map(|_| ())
        })();
        self.failed.set(result.is_err());
        result
    }
}
impl fmt::Debug for CoreContactJournalOutputFenceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactJournalOutputFenceV1([redacted])")
    }
}
