//! Request-owned event identity and OS freshness, never send authorization.
use super::{
    CoreMessageDraftResourcesV1, CoreMessageSendDataChargeV1, CoreMessageSendWorkV1,
    CoreSessionErrorV1, ProtocolClock, Result, WorkStatus, Zeroizing,
};
use crate::clock::RealtimeObservation;

const MILLIS: u64 = 1_000_000;

struct Event(Zeroizing<[u8; 32]>);
impl Event {
    fn new() -> Result<Self> {
        Self::from_entropy(|bytes| getrandom::fill(bytes).map_err(|_| CoreSessionErrorV1))
    }
    // Private failure-injection seam, never a caller-supplied runtime source.
    fn from_entropy(fill: impl FnOnce(&mut [u8; 32]) -> Result<()>) -> Result<Self> {
        let mut bytes = Zeroizing::new([0; 32]);
        fill(&mut bytes)?;
        if *bytes == [0; 32] {
            return Err(CoreSessionErrorV1);
        }
        Ok(Self(bytes))
    }
}

struct Freshness {
    raw_wall: u64,
    boot: u64,
    effective_wall: u64,
    lost: bool,
}
impl Freshness {
    fn new(value: RealtimeObservation) -> Result<Self> {
        let effective_wall = observed_upper_bound(&value)?;
        ceil_millis(effective_wall)?;
        Ok(Self {
            raw_wall: value.unix_nanos,
            boot: value.after,
            effective_wall,
            lost: false,
        })
    }
    fn advance(&mut self, value: RealtimeObservation) -> Result<u64> {
        let result = (|| {
            if self.lost || value.before < self.boot || value.unix_nanos < self.raw_wall {
                return Err(CoreSessionErrorV1);
            }
            // Suspend counts. A stalled/slow wall clock cannot extend validity;
            // a forward step counts immediately. Bracketing latency rounds in
            // the conservative direction and may expire a route early.
            let elapsed = value
                .after
                .checked_sub(self.boot)
                .ok_or(CoreSessionErrorV1)?;
            let projected = self
                .effective_wall
                .checked_add(elapsed)
                .ok_or(CoreSessionErrorV1)?;
            let effective = projected.max(observed_upper_bound(&value)?);
            let millis = ceil_millis(effective)?;
            self.raw_wall = value.unix_nanos;
            self.boot = value.after;
            self.effective_wall = effective;
            Ok(millis)
        })();
        if result.is_err() {
            self.lost = true;
        }
        result
    }
    fn observe(&mut self, clock: &mut ProtocolClock) -> Result<u64> {
        let result = clock
            .realtime_observation()
            .map_err(|_| CoreSessionErrorV1)
            .and_then(|value| self.advance(value));
        if result.is_err() {
            self.lost = true;
        }
        result
    }
}
fn observed_upper_bound(value: &RealtimeObservation) -> Result<u64> {
    if value.unix_nanos == 0 {
        return Err(CoreSessionErrorV1);
    }
    value
        .after
        .checked_sub(value.before)
        .and_then(|elapsed| value.unix_nanos.checked_add(elapsed))
        .ok_or(CoreSessionErrorV1)
}
fn ceil_millis(nanos: u64) -> Result<u64> {
    nanos
        .checked_add(MILLIS - 1)
        .map(|n| n / MILLIS)
        .filter(|n| *n > 0)
        .ok_or(CoreSessionErrorV1)
}

pub(super) struct SendContext {
    event: Event,
    freshness: Freshness,
}
impl SendContext {
    pub(super) fn new(clock: &mut ProtocolClock) -> Result<Self> {
        let event = Event::new()?;
        let freshness = Freshness::new(
            clock
                .realtime_observation()
                .map_err(|_| CoreSessionErrorV1)?,
        )?;
        Ok(Self { event, freshness })
    }
}

struct ReadGuard<'a> {
    status: &'a std::cell::Cell<WorkStatus>,
    armed: bool,
}
impl Drop for ReadGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.status.set(WorkStatus::Retired);
        }
    }
}

impl CoreMessageSendWorkV1 {
    #[cfg(test)]
    pub(crate) fn invalidate_context_clock_for_test(&self) {
        self.pending
            .clock
            .borrow_mut()
            .invalidate_process_for_test();
    }

    /// Read the original OS-generated event ID and a fresh conservative Unix-ms
    /// observation with this exact draft and native charge. The callback supplies
    /// no entropy, time or authorization. The event is fixed at request capture;
    /// polling never generates another event or renews any original deadline.
    ///
    /// This is input for a fixed adapter, not output retirement, consent, native
    /// custody, permission to mutate/transmit or successful completion. Copies
    /// cannot be revoked and establish no authority; a later/async use must repeat
    /// original-owner checks and obtain a new observation at its effect boundary.
    /// OS wall time is a local trust assumption, not authenticated network time.
    /// ```compile_fail
    /// use wobbegong_secure_client_session::{CoreMessageSendWorkV1,
    ///     CoreMessageDraftResourcesV1, CoreMessageSendDataChargeV1};
    /// fn escape<'a>(work: &'a CoreMessageSendWorkV1, draft: &CoreMessageDraftResourcesV1,
    ///     charge: &CoreMessageSendDataChargeV1) -> &'a [u8; 32] {
    ///     work.with_context(draft, charge, |event, _| Ok(event)).unwrap()
    /// }
    /// ```
    ///
    /// # Errors
    /// Foreign draft/charge or original lifetime loss. Sampling, callback and
    /// reentrant failures (including unwinding) irreversibly retire the work;
    /// a later refusal preserves
    /// any existing dispatch uncertainty. Backwards wall time, process/namespace
    /// changes and arithmetic overflow refuse without fallback or a fresh clock.
    pub fn with_context<T>(
        &self,
        draft: &CoreMessageDraftResourcesV1,
        data: &CoreMessageSendDataChargeV1,
        read: impl FnOnce(&[u8; 32], u64) -> Result<T>,
    ) -> Result<T> {
        self.check_draft_resources(draft)?;
        self.check_native_data(data)?;
        let mut guard = ReadGuard {
            status: &self.pending.status,
            armed: true,
        };
        let result = (|| {
            let mut context = self
                .pending
                .context
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?;
            let now = context.freshness.observe(
                &mut *self
                    .pending
                    .clock
                    .try_borrow_mut()
                    .map_err(|_| CoreSessionErrorV1)?,
            )?;
            self.check_current()?;
            let value = read(&context.event.0, now)?;
            context.freshness.observe(
                &mut *self
                    .pending
                    .clock
                    .try_borrow_mut()
                    .map_err(|_| CoreSessionErrorV1)?,
            )?;
            self.check_draft_resources(draft)?;
            self.check_native_data(data)?;
            Ok(value)
        })();
        if result.is_ok() {
            guard.armed = false;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reading(before: u64, wall: u64, after: u64) -> RealtimeObservation {
        RealtimeObservation {
            before,
            unix_nanos: wall,
            after,
        }
    }

    #[test]
    fn event_draw_is_once_nonzero_and_has_no_failure_fallback() {
        let mut draws = 0;
        let event = Event::from_entropy(|bytes| {
            draws += 1;
            bytes.fill(9);
            Ok(())
        })
        .unwrap();
        assert_eq!(draws, 1);
        assert_eq!(*event.0, [9; 32]);
        assert!(Event::from_entropy(|_| Ok(())).is_err());
        assert!(
            Event::from_entropy(|bytes| {
                bytes.fill(9);
                Err(CoreSessionErrorV1)
            })
            .is_err()
        );
        assert_ne!(*Event::new().unwrap().0, [0; 32]);
    }

    #[test]
    fn conservative_rounding_and_elapsed_suspend_never_extend_expiry() {
        let mut time = Freshness::new(reading(10, 2 * MILLIS, 20)).unwrap();
        assert_eq!(time.advance(reading(20, 2 * MILLIS, 20)).unwrap(), 3);
        // Deliberately synthetic slow/stalled wall time, including suspend.
        assert_eq!(
            time.advance(reading(20 + 60 * MILLIS, 3 * MILLIS, 20 + 60 * MILLIS))
                .unwrap(),
            63
        );
        // A forward wall step takes precedence over elapsed boot time.
        assert_eq!(
            time.advance(reading(20 + 60 * MILLIS, 100 * MILLIS, 20 + 60 * MILLIS))
                .unwrap(),
            100
        );
        assert_eq!(ceil_millis(MILLIS).unwrap(), 1);
        assert_eq!(ceil_millis(MILLIS + 1).unwrap(), 2);
    }

    #[test]
    fn rollback_invalid_bracket_and_overflow_are_sticky() {
        for bad in [
            reading(100, 9 * MILLIS, 100),
            reading(99, 10 * MILLIS, 100),
            reading(100, 10 * MILLIS, 99),
            reading(100, 0, 100),
            reading(100, u64::MAX, 101),
            reading(100, 10 * MILLIS, u64::MAX),
        ] {
            let mut time = Freshness::new(reading(100, 10 * MILLIS, 100)).unwrap();
            assert!(time.advance(bad).is_err());
            assert!(time.advance(reading(100, 11 * MILLIS, 100)).is_err());
            assert_eq!(
                (time.raw_wall, time.boot, time.effective_wall),
                (10 * MILLIS, 100, 10 * MILLIS)
            );
        }
        for bad in [
            reading(2, MILLIS, 1),
            reading(1, 0, 1),
            reading(1, u64::MAX, 1),
        ] {
            assert!(Freshness::new(bad).is_err());
        }
    }

    #[test]
    fn actual_pinned_observations_retain_the_original_event() {
        let mut clock = ProtocolClock::new().unwrap();
        clock.completed().unwrap();
        let mut context = SendContext::new(&mut clock).unwrap();
        let event = *context.event.0;
        let a = context.freshness.observe(&mut clock).unwrap();
        let b = context.freshness.observe(&mut clock).unwrap();
        assert!(a > 0 && b >= a);
        assert_eq!(*context.event.0, event);
        context.freshness.boot = u64::MAX;
        assert!(context.freshness.observe(&mut clock).is_err());
        context.freshness.boot = 0;
        assert!(context.freshness.observe(&mut clock).is_err());
        assert_eq!(*context.event.0, event);
    }

    #[test]
    fn caught_unwind_cannot_leave_context_work_held() {
        let status = std::cell::Cell::new(WorkStatus::Held);
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = ReadGuard {
                status: &status,
                armed: true,
            };
            panic!("controlled callback unwind");
        }));
        assert!(caught.is_err());
        assert!(status.get() == WorkStatus::Retired);
    }
}
