//! Process-wide reservations for repository models and their bounded work.
//! SQL/custody library heaps, caller inputs and endpoint roles are separate scopes.
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};

use super::{
    ErrorKind, ErrorStage, HistoryMode, LinuxStorageError, MAX_NATIVE_MODEL_CLONE_BYTES,
    MAX_NATIVE_SNAPSHOT_WORKING_BYTES, MAX_NATIVE_STAGING_BACKING_BYTES, error, sql_input,
};
use wobbegong_secure_repository::MAX_SNAPSHOT_DECODE_BACKING_BYTES;

const RETAINED_BYTES: usize = MAX_NATIVE_MODEL_CLONE_BYTES;
const RETAINED_SLOTS: usize = 4;
// Snapshot commit validation overlaps the original/candidate/encoded phase
// with a full decoder. Staging and opening use no larger owned-model peak.
const WORKING_BYTES: usize = MAX_NATIVE_SNAPSHOT_WORKING_BYTES + MAX_SNAPSHOT_DECODE_BACKING_BYTES;
const _: () = assert!(MAX_NATIVE_STAGING_BACKING_BYTES <= WORKING_BYTES);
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

    fn check(&self, stage: ErrorStage) -> Result<(), LinuxStorageError> {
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
            return Err(error(ErrorKind::RepositoryFenced, stage));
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

    fn reserve(
        &self,
        bytes: usize,
        stage: ErrorStage,
    ) -> Result<Reservation<'_>, LinuxStorageError> {
        self.check(stage)?;
        if bytes == 0 {
            return Err(error(ErrorKind::StorageCapacityExceeded, stage));
        }
        self.update_used(|used| used.checked_add(bytes).filter(|next| *next <= self.limit))
            .map_err(|_| error(ErrorKind::StorageCapacityExceeded, stage))?;
        let reservation = Reservation {
            budget: self,
            bytes,
        };
        // A detected accounting fault on another thread cannot mint a new lease.
        self.check(stage)?;
        Ok(reservation)
    }
}

pub(super) struct Reservation<'a> {
    budget: &'a Budget,
    bytes: usize,
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if self.budget.process.load(Ordering::Acquire) != std::process::id()
            || self
                .budget
                .update_used(|used| used.checked_sub(self.bytes))
                .is_err()
        {
            // Never wrap or reset accounting after an impossible underflow/fork.
            self.budget.poisoned.store(true, Ordering::Release);
        }
    }
}

pub(super) struct Opening<'a> {
    pub(super) retained: Reservation<'a>,
    _working: Reservation<'a>,
}

fn opening_on<'a>(
    retained: &'a Budget,
    working: &'a Budget,
    stage: ErrorStage,
) -> Result<Opening<'a>, LinuxStorageError> {
    let work = working.reserve(WORKING_BYTES, stage)?;
    let retained = retained.reserve(RETAINED_BYTES, stage)?;
    Ok(Opening {
        retained,
        _working: work,
    })
}

pub(super) fn opening(stage: ErrorStage) -> Result<Opening<'static>, LinuxStorageError> {
    opening_on(&RETAINED, &WORKING, stage)
}

pub(super) fn working(stage: ErrorStage) -> Result<Reservation<'static>, LinuxStorageError> {
    WORKING.reserve(WORKING_BYTES, stage)
}

pub(super) fn check_history(
    history: &HistoryMode,
    stage: ErrorStage,
) -> Result<(), LinuxStorageError> {
    if let HistoryMode::Empty(model) | HistoryMode::Structured(model) = history {
        let bytes = model
            .clone_backing_bound_v1()
            .map_err(|value| sql_input::repository_error(value, stage))?;
        if bytes > RETAINED_BYTES {
            return Err(error(ErrorKind::StorageCapacityExceeded, stage));
        }
    }
    Ok(())
}

// Field order is intentional: model storage dies before its reservation. Keep
// this pair together through Backend moves, explicit close and cancellation.
pub(super) struct RetainedHistory<'a> {
    pub(super) value: HistoryMode,
    reservation: Reservation<'a>,
}

impl<'a> RetainedHistory<'a> {
    pub(super) fn new(
        reservation: Reservation<'a>,
        value: HistoryMode,
    ) -> Result<Self, LinuxStorageError> {
        if reservation.bytes != RETAINED_BYTES {
            return Err(error(
                ErrorKind::StorageCapacityExceeded,
                ErrorStage::DatabaseValidate,
            ));
        }
        reservation.budget.check(ErrorStage::DatabaseValidate)?;
        check_history(&value, ErrorStage::DatabaseValidate)?;
        Ok(Self { value, reservation })
    }

    pub(super) fn check(&self, stage: ErrorStage) -> Result<(), LinuxStorageError> {
        self.reservation.budget.check(stage)
    }
}

#[cfg(test)]
#[path = "model_admission_tests.rs"]
mod tests;
