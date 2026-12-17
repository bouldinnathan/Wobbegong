//! Exact send output drain; original private draft ownership survives, no send grant.
use super::{
    CoreMessageDraftResourcesV1, CoreMessageSendDataChargeV1, CoreMessageSendWorkV1,
    CoreSessionErrorV1, OutputPhase, Pending, Rc, Result, Shared,
};
use crate::{
    BufferClassV1,
    core_session::{After, CONTROL_NS, CommandKindV1, LinuxCoreSessionV1, Phase, RefusalV1, State},
};
use contract::response::UntrustedResponseV1;
use std::time::Duration;

// Inline core bookkeeping. The original pending/shared charges outlive both
// holders. No new clock, draft copy, native result or permission is retained.
pub(in crate::core_session) struct Retirement {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
}
impl Retirement {
    fn check_work(&self, work: &CoreMessageSendWorkV1) -> Result<()> {
        if !Rc::ptr_eq(&self.pending, &work.pending) || !Rc::ptr_eq(&self.shared, &work.shared) {
            return Err(CoreSessionErrorV1);
        }
        work.check_current()
    }
}

impl Shared {
    pub(super) fn retired_source_remaining(&self, pending: &Pending) -> Result<Duration> {
        self.drafts.check()?;
        let source = &pending.source;
        if pending.output.get() != OutputPhase::Drained
            || !self
                .drafts
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| Rc::ptr_eq(p, source))
            || !source.taken.get()
            || !source.held.get()
            || !source.resources_held.get()
            || !source.reserved.get()
            || !source.completed.get()
            || !source.send_claimed.get()
            || source.refused.get()
            || source.collected.get()
            || !source.retired.get()
            || !source.retired_normally.get()
            || source.published.get().is_some()
            || pending.deadline > source.deadline
            || !source
                .parent
                .current(&self.drafts.catalogue, &source.input.conversation)?
        {
            return Err(CoreSessionErrorV1);
        }
        source.remaining()
    }
}

impl CoreMessageSendWorkV1 {
    /// Require this request's actual completed output drain. The exact original
    /// draft work/resources, parent, unlock, event/time and clocks must remain.
    /// This narrows later use; it grants no consent, native mutation, transmission
    /// or successful result. Copied names or a caller-supplied flag cannot replace it.
    /// # Errors
    /// Not drained, foreign/cancelled work, original owner loss or expiry.
    pub fn check_retired_output(&self) -> Result<()> {
        self.check_current()?;
        if self.pending.output.get() != OutputPhase::Drained {
            return Err(CoreSessionErrorV1);
        }
        self.check_current()
    }
}

impl LinuxCoreSessionV1 {
    /// Withdraw this admitted send's original draft preview/name and drain old
    /// output under the exact retained draft and native charge. All old output
    /// restrictions remain until both encrypted lanes are idle. Other new commands
    /// stay busy except lock, selection and detach, which can cancel the work.
    /// This does not authenticate routes, consent or a native dispatch/result.
    /// # Errors
    /// Foreign/repeated work, missing backing, earlier attempt, another pending
    /// operation or original owner/clock/output loss closes the core.
    pub fn begin_message_send_output_retirement(
        &mut self,
        work: &CoreMessageSendWorkV1,
        draft: &CoreMessageDraftResourcesV1,
        data: &CoreMessageSendDataChargeV1,
    ) -> Result<()> {
        self.run(|state| {
            work.check_draft_resources(draft)?;
            work.check_native_data(data)?;
            state.begin_message_send_retirement(work)?;
            work.check_draft_resources(draft)?;
            work.check_native_data(data)
        })
    }

    /// Drive one bounded core turn and observe this exact two-lane output drain.
    /// Previously written bytes cannot be retracted; this proves no GUI receipt,
    /// consent, native operation or successful sending. Original clocks persist.
    /// # Errors
    /// Not started, foreign work/draft/charge, loss of original guards or expiry.
    pub fn poll_message_send_output_retirement(
        &mut self,
        work: &CoreMessageSendWorkV1,
        draft: &CoreMessageDraftResourcesV1,
        data: &CoreMessageSendDataChargeV1,
    ) -> Result<bool> {
        self.run(|state| {
            work.check_draft_resources(draft)?;
            work.check_native_data(data)?;
            state
                .send_output_retirement
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .check_work(work)?;
            state.drive()?;
            state.finish_message_send_retirement(work)?;
            state
                .send_output_retirement
                .as_ref()
                .ok_or(CoreSessionErrorV1)?
                .check_work(work)?;
            work.check_draft_resources(draft)?;
            work.check_native_data(data)?;
            Ok(work.pending.output.get() == OutputPhase::Drained)
        })
    }
}

impl State {
    fn begin_message_send_retirement(&mut self, work: &CoreMessageSendWorkV1) -> Result<()> {
        work.check_current()?;
        let shared = self.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        if !Rc::ptr_eq(shared, &work.shared)
            || !Rc::ptr_eq(
                self.draft_handoff.as_ref().ok_or(CoreSessionErrorV1)?,
                &shared.drafts,
            )
            || !shared
                .pending
                .try_borrow()
                .map_err(|_| CoreSessionErrorV1)?
                .as_ref()
                .is_some_and(|p| Rc::ptr_eq(p, &work.pending))
            || self.content_projection_retiring()
            || self.unlock_retiring
            || self.pending() != 1
            || work.pending.output.get() != OutputPhase::Active
            || !work.data_issued
            || work.pending.effect.attempted()
        {
            return Err(CoreSessionErrorV1);
        }
        let index = self.index(work.pending.number)?;
        let request = self.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
        if request.command != CommandKindV1::SendDm || request.phase != Phase::NativePending {
            return Err(CoreSessionErrorV1);
        }
        self.stage_message_send_invalidation(work.pending.number, work.pending.deadline)?;
        self.requests[index]
            .as_mut()
            .ok_or(CoreSessionErrorV1)?
            .generation = self.generation;
        self.begin_draft_send_retirement(work.pending.source.number)?;
        work.pending.output.set(OutputPhase::Draining);
        self.send_output_retirement = Some(Retirement {
            pending: Rc::clone(&work.pending),
            shared: Rc::clone(&work.shared),
        });
        work.check_current()
    }

    fn stage_message_send_invalidation(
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

    fn finish_message_send_retirement(&mut self, work: &CoreMessageSendWorkV1) -> Result<()> {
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
        self.finish_draft_send_retirement(work.pending.source.number)?;
        work.pending.output.set(OutputPhase::Drained);
        work.check_retired_output()
    }
}
