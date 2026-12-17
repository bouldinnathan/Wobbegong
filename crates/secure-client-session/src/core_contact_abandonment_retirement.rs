//! Exact output drain and one-way private lifetime transfer; never write authority.
use super::{
    CoreContactAbandonmentConfirmationWorkV1, CoreSessionErrorV1, OutputPhase, Pending, Rc, Result,
    Shared, Status, WorkStatus,
};
use crate::{
    BufferClassV1,
    core_session::{After, CONTROL_NS, CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, State},
};
use contract::response::UntrustedResponseV1;
use std::time::Duration;

// Inline State bookkeeping; original Pending/Shared charges outlive both holders.
// This cannot manufacture a native consent, snapshot successor or committed result.
pub(in crate::core_session) struct Retirement {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
}
impl Retirement {
    fn check_work(&self, work: &CoreContactAbandonmentConfirmationWorkV1) -> Result<()> {
        if !Rc::ptr_eq(&self.pending, &work.pending) || !Rc::ptr_eq(&self.shared, &work.shared) {
            return Err(CoreSessionErrorV1);
        }
        work.check_current()
    }
}

impl Shared {
    pub(super) fn retired_source_remaining(&self, pending: &Pending) -> Result<Duration> {
        let preview = &pending.source;
        let journal = &preview.source;
        if self.preview.status.get() != Status::Retired
            || self.preview.journal.status.get() != Status::Retired
            || preview.status.get() != WorkStatus::Collected
            || journal.status.get() != WorkStatus::Collected
            || preview.published.get().is_some()
            || journal.published.get().is_some()
            || !journal.completed.get()
            || preview.deadline > journal.deadline
        {
            return Err(CoreSessionErrorV1);
        }
        // Keep the actual original input and BOOTTIME ceilings even after all
        // publication is retired. No new clock, native lease or payload is made.
        let source = journal.remaining()?;
        Ok(preview.remaining_input()?.min(source))
    }
}

impl CoreContactAbandonmentConfirmationWorkV1 {
    /// Require this original request's actual completed core output drain.
    /// This is a narrowing prerequisite only: no consent, native snapshot/write
    /// authority, successful outcome or replacement data is accepted or granted.
    /// All original inputs, clocks, backing and completed unlock remain checked.
    /// # Errors
    /// Not drained, lost original ownership, cancelled/refused work or expiry.
    pub fn check_retired_output(&self) -> Result<()> {
        self.check_current()?;
        if self.pending.output.get() != OutputPhase::Drained {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }
}

impl LinuxCoreSessionV1 {
    /// Begin one-way retirement for this core's exact held abandonment request.
    ///
    /// The fixed endpoint must independently require the original typed consent.
    /// This method withdraws old GUI views/references, then preserves all original
    /// guards until actual queued output drains. It never grants native dispatch.
    /// Other new commands remain busy except lock, selection and detach, which
    /// can revoke this work. Refusal or expiry cannot restore the old projection.
    /// # Errors
    /// Foreign/repeated work, another pending request, missing original backing,
    /// a prior attempt, owner/clock loss or exhausted output closes this core.
    pub fn begin_abandonment_output_retirement(
        &mut self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        self.run(|state| state.begin_abandonment_retirement(work))
    }

    /// Drive one bounded core turn and observe the exact original output drain.
    /// `true` describes retirement only; the fixed native endpoint still owes
    /// consent, original account/source/desktop and exact persistent-state checks.
    /// Bytes previously written cannot be retracted or prove the GUI consumed them.
    /// # Errors
    /// Foreign/not-started/retired work, failed original guards, closure or expiry.
    pub fn poll_abandonment_output_retirement(
        &mut self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<bool> {
        self.run(|state| {
            state
                .abandonment_output_retirement
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .check_work(work)?;
            state.drive()?;
            state.finish_abandonment_retirement(work)?;
            state
                .abandonment_output_retirement
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .check_work(work)?;
            Ok(work.pending.output.get() == OutputPhase::Drained)
        })
    }
}

impl State {
    fn begin_abandonment_retirement(
        &mut self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
        work.check_current()?;
        let shared = self
            .abandonment_confirmation_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        if !Rc::ptr_eq(shared, &work.shared)
            || !shared
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| Rc::ptr_eq(p, &work.pending))
            || self.abandonment_output_retirement.is_some()
            || self.send_output_retirement.is_some()
            || self.unlock_retiring
            || self.pending() != 1
            || work.pending.output.get() != OutputPhase::Active
            || !work.pending.authentication_reserved.get()
            || work.pending.effect.attempted()
        {
            return Err(CoreSessionErrorV1);
        }
        let index = self.index(work.pending.number)?;
        let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::AbandonContactOperation
            || request.phase != Phase::NativePending
        {
            return Err(CoreSessionErrorV1);
        }
        self.stage_abandonment_invalidation(work.pending.number, work.pending.deadline)?;
        self.requests[index]
            .as_mut()
            .ok_or(CoreSessionErrorV1)?
            .generation = self.generation;
        self.begin_abandonment_preview_output_retirement(work.pending.source.number)?;
        self.begin_journal_output_retirement()?;
        work.check_current()?;
        work.pending.output.set(OutputPhase::Draining);
        self.abandonment_output_retirement = Some(Retirement {
            pending: Rc::clone(&work.pending),
            shared: Rc::clone(&work.shared),
        });
        work.check_current()
    }

    fn stage_abandonment_invalidation(
        &mut self,
        original: u64,
        original_deadline: u64,
    ) -> Result<()> {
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

    fn finish_abandonment_retirement(
        &mut self,
        work: &CoreContactAbandonmentConfirmationWorkV1,
    ) -> Result<()> {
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
        // Last complete check before dropping any original output restriction.
        self.check()?;
        work.check_current()?;
        let preview = self
            .contact_abandonment_handoff
            .take()
            .ok_or(CoreSessionErrorV1)?;
        let journal = self
            .contact_journal_handoff
            .take()
            .ok_or(CoreSessionErrorV1)?;
        if !Rc::ptr_eq(&preview, &work.shared.preview) || !Rc::ptr_eq(&journal, &preview.journal) {
            return Err(CoreSessionErrorV1);
        }
        let original = preview
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .take()
            .ok_or(CoreSessionErrorV1)?;
        if !Rc::ptr_eq(&original, &work.pending.source) {
            return Err(CoreSessionErrorV1);
        }
        original.status.set(WorkStatus::Collected);
        original.published.set(None);
        for slot in journal
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?
            .iter_mut()
        {
            if let Some(pending) = slot.take() {
                pending.status.set(WorkStatus::Collected);
                pending.published.set(None);
            }
        }
        preview.status.set(Status::Retired);
        journal.status.set(Status::Retired);
        self.abandonment_completion = None;
        self.journal_completions = std::array::from_fn(|_| None);
        work.pending.output.set(OutputPhase::Drained);
        work.check_retired_output()
    }
}
