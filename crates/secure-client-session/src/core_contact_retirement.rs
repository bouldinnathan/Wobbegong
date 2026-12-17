//! Exact comparison-output drain, retaining original inputs and clocks only.
use super::{
    CoreContactConfirmationWorkV1, CoreContactPromptBackingV1, CoreSessionErrorV1, OutputPhase,
    Pending, Rc, Result, Shared, Status, WorkStatus,
};
use crate::{
    BufferClassV1,
    core_session::{After, CONTROL_NS, CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, State},
};
use contract::response::UntrustedResponseV1;
use std::time::Duration;

// Original Pending/Shared charges cover these inline references until both the
// core and native work owner are gone. No consent or native result is stored.
pub(in crate::core_session) struct Retirement {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
}
impl Retirement {
    fn check_work(&self, work: &CoreContactConfirmationWorkV1) -> Result<()> {
        if !Rc::ptr_eq(&self.pending, &work.pending) || !Rc::ptr_eq(&self.shared, &work.shared) {
            return Err(CoreSessionErrorV1);
        }
        work.check_current()
    }
}

impl Shared {
    pub(super) fn retired_source_remaining_after_shared_check(
        &self,
        pending: &Pending,
    ) -> Result<Duration> {
        let source = &pending.source;
        if self.comparison.status.get() != Status::Retired
            || source.status.get() != WorkStatus::Collected
            || source.published.get().is_some()
            || !source.completed.get()
        {
            return fixture_guard!(Err(CoreSessionErrorV1), "native-cf-retired-state");
        }
        // The old published comparison is unusable. Its original immutable input,
        // completed unlock and earlier BOOTTIME deadline remain mandatory.
        // The sole caller has just checked Shared, including this catalogue.
        // Only private state predicates separate that check from this helper;
        // retain the original input, parent/history and clock checks below.
        fixture_guard!(
            source
                .original
                .check_current()
                .map_err(|_| CoreSessionErrorV1),
            "native-cf-retained-input"
        )?;
        let history = fixture_guard!(
            self.comparison.history.upgrade().ok_or(CoreSessionErrorV1),
            "native-cf-history-owner"
        )?;
        let original = fixture_guard!(
            fixture_guard!(
                history.ready_deadline_after_parent_check(
                    &self.comparison.catalogue,
                    &source.input.history
                ),
                "native-cf-history-check"
            )?
            .ok_or(CoreSessionErrorV1),
            "native-cf-history-missing"
        )?;
        if source.deadline > original || pending.deadline > source.deadline {
            return fixture_guard!(Err(CoreSessionErrorV1), "native-cf-deadline-order");
        }
        let now = fixture_guard!(
            fixture_guard!(
                source
                    .clock
                    .try_borrow_mut()
                    .map_err(|_| CoreSessionErrorV1),
                "native-cf-retained-clock-borrow"
            )?
            .current_time()
            .map_err(|_| CoreSessionErrorV1),
            "native-cf-retained-clock-loss"
        )?;
        fixture_guard!(
            source
                .deadline
                .checked_sub(now)
                .filter(|n| *n > 0)
                .map(Duration::from_nanos)
                .ok_or(CoreSessionErrorV1),
            "native-cf-source-expired"
        )
    }
}

impl CoreContactConfirmationWorkV1 {
    /// Require this exact request's completed original-output drain.
    /// This is bookkeeping only, never human consent, native permission or a pin.
    /// Original input ownership, completed unlock, backing and deadlines remain.
    /// # Errors
    /// Not drained, foreign/retired/cancelled work, lost input or original expiry.
    pub fn check_retired_output(&self) -> Result<()> {
        self.check_current()?;
        if self.pending.output.get() != OutputPhase::Drained {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }
}

impl LinuxCoreSessionV1 {
    /// Withdraw old projections for this exact held confirmation and begin drain.
    /// The fixed endpoint must independently retain and check its actual fresh
    /// prompt receipt. This API cannot authorize dispatch or record a successful pin.
    /// Original restrictions survive until both encrypted output lanes are idle.
    /// # Errors
    /// Foreign/repeated work, missing backing, prior dispatch, another pending
    /// operation or original lifetime/output failure closes the core.
    pub fn begin_contact_output_retirement(
        &mut self,
        work: &CoreContactConfirmationWorkV1,
        backing: &CoreContactPromptBackingV1,
    ) -> Result<()> {
        self.run(|state| {
            backing.check_request(work)?;
            state.begin_contact_retirement(work)?;
            backing.check_request(work)
        })
    }

    /// Drive one bounded core turn and observe only this exact output drain.
    /// This does not prove GUI consumption, fresh consent or any persistent effect.
    /// # Errors
    /// Not started, foreign work, failed original guards, closure or expiry.
    pub fn poll_contact_output_retirement(
        &mut self,
        work: &CoreContactConfirmationWorkV1,
        backing: &CoreContactPromptBackingV1,
    ) -> Result<bool> {
        self.run(|state| {
            backing.check_request(work)?;
            state
                .contact_output_retirement
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .check_work(work)?;
            state.drive()?;
            state.finish_contact_retirement(work)?;
            state
                .contact_output_retirement
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .check_work(work)?;
            backing.check_request(work)?;
            Ok(work.pending.output.get() == OutputPhase::Drained)
        })
    }
}

impl State {
    fn begin_contact_retirement(&mut self, work: &CoreContactConfirmationWorkV1) -> Result<()> {
        work.check_current()?;
        let shared = self
            .contact_confirmation_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        if !Rc::ptr_eq(shared, &work.shared)
            || !shared
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| Rc::ptr_eq(p, &work.pending))
            || self.contact_output_retirement.is_some()
            || self.abandonment_output_retirement.is_some()
            || self.send_output_retirement.is_some()
            || self.unlock_retiring
            || self.pending() != 1
            || work.pending.output.get() != OutputPhase::Active
            || !work.pending.prompt_claimed.get()
            || work.pending.effect.attempted()
        {
            return Err(CoreSessionErrorV1);
        }
        let index = self.index(work.pending.number)?;
        let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::ConfirmContact || request.phase != Phase::NativePending
        {
            return Err(CoreSessionErrorV1);
        }
        self.stage_contact_invalidation(work.pending.number, work.pending.deadline)?;
        self.requests[index]
            .as_mut()
            .ok_or(CoreSessionErrorV1)?
            .generation = self.generation;
        work.check_current()?;
        work.pending.output.set(OutputPhase::Draining);
        self.contact_output_retirement = Some(Retirement {
            pending: Rc::clone(&work.pending),
            shared: Rc::clone(&work.shared),
        });
        work.check_current()
    }

    fn stage_contact_invalidation(&mut self, original: u64, original_deadline: u64) -> Result<()> {
        let now = self.check()?;
        let generation = self.generation.checked_add(1).ok_or(CoreSessionErrorV1)?;
        let deadline = now
            .checked_add(CONTROL_NS)
            .ok_or(CoreSessionErrorV1)?
            .min(original_deadline);
        let deadline = self
            .invalidation
            .take()
            .map_or(deadline, |old| old.deadline.min(deadline));
        let control = self.data.as_ref().and_then(|data| match data.after {
            After::Delivery(_, control) | After::ObservationDelivery(_, control) => Some(control),
            _ => None,
        });
        if let Some(control) = control {
            self.unavailable(control, RefusalV1::Stale, now)?;
        }
        let invalidation = self.encode(
            UntrustedResponseV1::Invalidation {
                projection_generation: generation,
                state: self.completed_lifecycle(),
                terminal: false,
            },
            BufferClassV1::Invalidation,
            deadline,
            After::None,
        )?;
        if self.data.as_ref().is_some_and(|data| {
            matches!(
                data.after,
                After::Terminal(_, true)
                    | After::Ready(_)
                    | After::Delivery(..)
                    | After::ObservationReady(_)
                    | After::ObservationDelivery(..)
            )
        }) {
            self.data = None;
        }
        self.clock.invalidate().map_err(|_| CoreSessionErrorV1)?;
        self.generation = generation;
        self.invalidation = Some(invalidation);
        for request in self.requests.iter_mut().flatten() {
            request.snapshot = None;
            if request.number != original {
                request.view_attempted = true;
            }
            if request.phase == Phase::Ready {
                request.phase = Phase::Complete;
            }
        }
        self.invalidate_observation_records(now)
    }

    fn finish_contact_retirement(&mut self, work: &CoreContactConfirmationWorkV1) -> Result<()> {
        work.check_current()?;
        if work.pending.output.get() == OutputPhase::Drained {
            return work.check_retired_output();
        }
        if work.pending.output.get() != OutputPhase::Draining {
            return Err(CoreSessionErrorV1);
        }
        if self.data.is_some()
            || self.invalidation.is_some()
            || self.controls.iter().any(Option::is_some)
            || !self
                .protocol
                .data_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
            || !self
                .protocol
                .control_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
        {
            return Ok(());
        }
        self.check()?;
        work.check_current()?;
        let shared = self.contact_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        if !Rc::ptr_eq(shared, &work.shared.comparison)
            || !shared
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| Rc::ptr_eq(p, &work.pending.source))
        {
            return Err(CoreSessionErrorV1);
        }
        self.retire_contact_comparison_output(work.pending.source.number)?;
        let shared = self.contact_handoff.take().ok_or(CoreSessionErrorV1)?;
        let source = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .take()
            .ok_or(CoreSessionErrorV1)?;
        source.published.set(None);
        source.status.set(WorkStatus::Collected);
        shared.status.set(Status::Retired);
        work.pending.output.set(OutputPhase::Drained);
        work.check_retired_output()
    }
}
