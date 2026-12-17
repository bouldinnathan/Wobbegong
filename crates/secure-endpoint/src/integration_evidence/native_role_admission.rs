//! Fixed process-wide native restore/retention leases. No caller-selected pool.
use super::restored_roles::{RETAINED_BYTES, WORKING_BYTES};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

// Four repository handles may each retain prior continuity and freshly restored
// roles. Additional overlap refuses; this does not enlarge core attachment credit.
const RETAINED_SLOTS: usize = 8;
static RETAINED: Budget = Budget::new(RETAINED_SLOTS * RETAINED_BYTES);
static WORKING: Budget = Budget::new(WORKING_BYTES);

struct Budget {
    limit: usize,
    used: AtomicUsize,
    process: AtomicU32,
    poisoned: AtomicBool,
}

impl Budget {
    const fn new(limit: usize) -> Self {
        Self {
            limit,
            used: AtomicUsize::new(0),
            process: AtomicU32::new(0),
            poisoned: AtomicBool::new(false),
        }
    }
    fn check(&self) -> Result<(), ()> {
        let process = std::process::id();
        let owner =
            match self
                .process
                .compare_exchange(0, process, Ordering::AcqRel, Ordering::Acquire)
            {
                Ok(_) => process,
                Err(owner) => owner,
            };
        if owner != process || self.poisoned.load(Ordering::Acquire) {
            return Err(());
        }
        Ok(())
    }
    // Keep the original AcqRel/Acquire conditional-update semantics on the MSRV.
    fn update_used(&self, mut update: impl FnMut(usize) -> Option<usize>) -> Result<usize, usize> {
        let mut previous = self.used.load(Ordering::Acquire);
        loop {
            let next = update(previous).ok_or(previous)?;
            match self.used.compare_exchange_weak(
                previous,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(value) => return Ok(value),
                Err(value) => previous = value,
            }
        }
    }

    fn reserve(&self, bytes: usize) -> Result<Reservation<'_>, ()> {
        self.check()?;
        if bytes == 0 {
            return Err(());
        }
        self.update_used(|used| used.checked_add(bytes).filter(|next| *next <= self.limit))
            .map_err(|_| ())?;
        let reservation = Reservation {
            budget: self,
            bytes,
        };
        self.check()?;
        Ok(reservation)
    }
}

pub(super) struct Reservation<'a> {
    budget: &'a Budget,
    bytes: usize,
}

impl Reservation<'_> {
    pub(super) fn check_working(&self) -> Result<(), ()> {
        self.budget.check()?;
        if self.bytes != WORKING_BYTES {
            return Err(());
        }
        Ok(())
    }

    pub(super) fn check_retained(&self) -> Result<(), ()> {
        self.budget.check()?;
        if self.bytes != RETAINED_BYTES {
            return Err(());
        }
        Ok(())
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.budget.process.load(Ordering::Acquire) != std::process::id()
            || self
                .budget
                .update_used(|used| used.checked_sub(self.bytes))
                .is_err()
        {
            self.budget.poisoned.store(true, Ordering::Release);
        }
    }
}

pub(super) struct Opening<'a> {
    pub(super) retained: Reservation<'a>,
    _working: Reservation<'a>,
}

fn opening_on<'a>(retained: &'a Budget, working: &'a Budget) -> Result<Opening<'a>, ()> {
    let work = working.reserve(WORKING_BYTES)?;
    let retained = retained.reserve(RETAINED_BYTES)?;
    Ok(Opening {
        retained,
        _working: work,
    })
}

pub(super) fn opening() -> Result<Opening<'static>, ()> {
    opening_on(&RETAINED, &WORKING)
}

// Preparation owners retain this workspace through their fixed native awaits.
pub(super) fn working() -> Result<Reservation<'static>, ()> {
    WORKING.reserve(WORKING_BYTES)
}

// Borrow the actual held workspace without acquiring or copying another lease.
// The caller keeps it alive; this acquires only the independent retained role.
pub(super) fn retained_under_work(working: &Reservation<'_>) -> Result<Reservation<'static>, ()> {
    working.check_working()?;
    if !std::ptr::eq(working.budget, &raw const WORKING) {
        return Err(());
    }
    let retained = RETAINED.reserve(RETAINED_BYTES)?;
    working.check_working()?;
    Ok(retained)
}

#[cfg(test)]
#[path = "native_role_admission_tests.rs"]
mod tests;
