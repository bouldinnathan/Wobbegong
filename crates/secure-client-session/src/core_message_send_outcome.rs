//! Original-operation outcome bookkeeping; actual native provenance stays in the endpoint.
use super::{
    CoreMessageSendWorkV1, CoreSessionErrorV1, OutputPhase, Pending, Rc, Result, Shared, Status,
    WorkStatus,
};
use crate::{
    BufferClassV1, CoreUnlockIntentV1,
    core_session::{After, CommandKindV1, LinuxCoreSessionV1, Outgoing, Phase, State},
    retained::MetadataCharge,
};
use contract::{
    command::{ReferenceKindV1, UntrustedReferenceV1},
    response::{ApplicationDispositionV1, DeliveryStateV1, UntrustedResponseV1, UntrustedViewV1},
};
use std::{cell::Cell, fmt, mem};
use zeroize::Zeroizing;

const BACKING: usize = 2048;
const FENCES: usize = 4;
const FENCE_BACKING: usize = 1024;

#[path = "core_message_send_receipt.rs"]
mod receipt;

#[path = "core_delivery_observation.rs"]
pub(in crate::core_session) mod delivery;

// Historical disposal fact only. It neither checks nor renews live authority.
// Only collect_message_send_outcome sets this exact pending owner to Collected.
fn collected(pending: &Pending) -> Result<bool> {
    if pending.status.get() != WorkStatus::Collected {
        return Ok(false);
    }
    if !pending.collected.get()
        || !pending.outcome_reserved.get()
        || !pending.outcome_completed.get()
        || !pending.effect.committed()
        || pending.output.get() != OutputPhase::Drained
        || pending.outcome_published.get().is_some()
    {
        return Err(CoreSessionErrorV1);
    }
    Ok(true)
}

/// Exact original request and fresh unpublished outcome syntax, never native proof.
/// Keep this owner through guarded output and published-reference use. Active drop
/// abandons the core. No replacement input, deadline or result is accepted.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageSendOutcomeResourcesV1;
/// fn duplicate(v: &CoreMessageSendOutcomeResourcesV1) -> CoreMessageSendOutcomeResourcesV1 { v.clone() }
/// ```
pub struct CoreMessageSendOutcomeResourcesV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
    fences_issued: Cell<usize>,
    finished: Cell<bool>,
    receipt_slot: std::cell::RefCell<std::rc::Weak<receipt::Slot>>,
    delivery_slot: std::cell::RefCell<std::rc::Weak<delivery::Slot>>,
    _memory: MetadataCharge,
}

impl CoreMessageSendWorkV1 {
    /// Reserve once under the same drained, possibly dispatched original request.
    /// The marker and this allocation prove no commit. Only the fixed endpoint
    /// joins its actual retained result, original draft and native restrictions.
    /// # Errors
    /// Undrained/unattempted/repeated work, original loss or exhausted backing.
    pub fn reserve_outcome_resources(&self) -> Result<CoreMessageSendOutcomeResourcesV1> {
        self.check_retired_output()?;
        if !self.pending.effect.attempted() || self.pending.outcome_reserved.get() {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(
                BACKING + mem::size_of::<CoreMessageSendOutcomeResourcesV1>() + 512,
            )
            .map_err(|_| CoreSessionErrorV1)?;
        self.check_retired_output()?;
        self.pending.outcome_reserved.set(true);
        let resources = CoreMessageSendOutcomeResourcesV1 {
            pending: Rc::clone(&self.pending),
            shared: Rc::clone(&self.shared),
            fences_issued: Cell::new(0),
            finished: Cell::new(false),
            receipt_slot: std::cell::RefCell::new(std::rc::Weak::new()),
            delivery_slot: std::cell::RefCell::new(std::rc::Weak::new()),
            _memory: memory,
        };
        resources.check_current()?;
        Ok(resources)
    }
}

impl CoreMessageSendOutcomeResourcesV1 {
    /// Check that this exact core completed the one-way disposal handoff.
    /// This historical fact permits destroying the original native
    /// owner only. It grants no data, next request or renewed lifetime.
    /// # Errors
    /// The exact outcome was not collected and explicitly finished by its core.
    pub fn check_finished(&self) -> Result<()> {
        if !self.finished.get() || !collected(&self.pending)? {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    /// Require the original held request, completed drain, input and clocks.
    /// # Errors
    /// Original owner/scope/storage loss, refusal, collection or expiry.
    pub fn check_current(&self) -> Result<()> {
        if self.pending.status.get() != WorkStatus::Held
            || self.pending.output.get() != OutputPhase::Drained
            || !self.pending.outcome_reserved.get()
            || !self.pending.effect.attempted()
        {
            return Err(CoreSessionErrorV1);
        }
        self.shared.remaining(&self.pending).map(|_| ())
    }
    /// Match the same actual completed unlock without changing its lifetime.
    /// # Errors
    /// Foreign unlock, original loss or expiry.
    pub fn check_completed_unlock(&self, intent: &CoreUnlockIntentV1) -> Result<()> {
        self.check_current()?;
        self.shared.drafts.catalogue.scope.check_intent(intent)?;
        self.check_current()
    }
    /// Observe orderly disposal only. False grants no further payload use.
    /// # Errors
    /// Abandoned ownership or original active input/clock loss.
    pub fn is_core_current(&self) -> Result<bool> {
        if self.pending.status.get() == WorkStatus::Collected || !self.shared.current()? {
            return Ok(false);
        }
        self.check_current()?;
        Ok(true)
    }
    /// Fixed allowance for the enclosing retained native outcome wrapper.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        BACKING
    }
    /// Borrow only the fresh outcome name; this does not publish or prove a commit.
    /// Unwind abandons this exact work. Callback copies cannot be retracted.
    /// ```compile_fail
    /// use wobbegong_secure_client_session::CoreMessageSendOutcomeResourcesV1;
    /// fn escape(r: &CoreMessageSendOutcomeResourcesV1) -> &[u8; 16] {
    ///     r.with_outcome_reference(|reference| reference.opaque()).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Original loss before or after the borrowed preparation.
    pub fn with_outcome_reference<R>(
        &self,
        prepare: impl for<'a> FnOnce(UntrustedReferenceV1<'a>) -> R,
    ) -> Result<R> {
        struct Guard<'a>(&'a CoreMessageSendOutcomeResourcesV1, bool);
        impl Drop for Guard<'_> {
            fn drop(&mut self) {
                if self.1 {
                    self.0.abandon();
                }
            }
        }
        let mut guard = Guard(self, true);
        self.check_current()?;
        let reference =
            UntrustedReferenceV1::new(ReferenceKindV1::Operation, &self.pending.outcome_name)
                .map_err(|_| CoreSessionErrorV1)?;
        let result = prepare(reference);
        self.check_current()?;
        guard.1 = false;
        Ok(result)
    }
    /// Reserve one of four separately charged narrowing callbacks before allocation.
    /// Dropping a fence never restores a slot or releases its surviving metadata.
    /// # Errors
    /// Lost original work, exhausted storage or all four slots already issued.
    pub fn reserve_output_fence(&self) -> Result<CoreMessageSendOutcomeOutputFenceV1> {
        self.check_current()?;
        let used = self.fences_issued.get();
        if used >= FENCES {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .pending
            .original
            .charge_core_work_metadata(
                FENCE_BACKING + mem::size_of::<CoreMessageSendOutcomeOutputFenceV1>(),
            )
            .map_err(|_| CoreSessionErrorV1)?;
        self.fences_issued.set(used + 1);
        let fence = CoreMessageSendOutcomeOutputFenceV1 {
            pending: Rc::clone(&self.pending),
            shared: Rc::clone(&self.shared),
            failed: Cell::new(false),
            _memory: memory,
        };
        fence.check_current()?;
        Ok(fence)
    }
    fn abandon(&self) {
        if self.shared.status.get() == Status::Active
            && (self.pending.status.get() == WorkStatus::Held
                || (self.pending.status.get() == WorkStatus::Collected && !self.finished.get()))
        {
            self.pending.status.set(WorkStatus::Abandoned);
            self.shared.status.set(Status::Abandoned);
        }
    }
}
impl Drop for CoreMessageSendOutcomeResourcesV1 {
    fn drop(&mut self) {
        self.abandon();
    }
}

/// Charged restriction for the exact original outcome, never native/output authority.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreMessageSendOutcomeOutputFenceV1;
/// fn duplicate(v: &CoreMessageSendOutcomeOutputFenceV1) -> CoreMessageSendOutcomeOutputFenceV1 { v.clone() }
/// ```
pub struct CoreMessageSendOutcomeOutputFenceV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
    failed: Cell<bool>,
    _memory: MetadataCharge,
}
impl CoreMessageSendOutcomeOutputFenceV1 {
    /// Fixed enclosing callback allowance, not a permission or lifetime extension.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        FENCE_BACKING
    }
    /// Check all original request/scope/input clocks, irreversibly.
    /// # Errors
    /// Previous failure, cancelled/collected work or original loss/expiry.
    pub fn check_current(&self) -> Result<()> {
        let result = (|| {
            if self.failed.get()
                || self.pending.status.get() != WorkStatus::Held
                || self.pending.output.get() != OutputPhase::Drained
                || !self.pending.outcome_reserved.get()
                || !self.pending.effect.attempted()
            {
                return Err(CoreSessionErrorV1);
            }
            self.shared.remaining(&self.pending).map(|_| ())
        })();
        self.failed.set(result.is_err());
        result
    }
}
impl fmt::Debug for CoreMessageSendOutcomeResourcesV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreMessageSendOutcomeResourcesV1([redacted])")
    }
}
impl fmt::Debug for CoreMessageSendOutcomeOutputFenceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreMessageSendOutcomeOutputFenceV1([redacted])")
    }
}

pub(in crate::core_session) struct Completion {
    number: u64,
    name: Zeroizing<[u8; 16]>,
    application: ApplicationDispositionV1,
    constraints: [Option<channel::TlsOutputConstraintV1>; 3],
    retained: channel::TlsOutputConstraintV1,
    published: Option<bool>,
    retiring: bool,
    _memory: MetadataCharge,
}

impl LinuxCoreSessionV1 {
    /// Finish disposal once after this exact result's ACK/release and both-lane
    /// drain. The native owner separately proves its worker is gone before
    /// dropping original data. The draft intake remains available for new input.
    /// # Errors
    /// Foreign, premature, repeated or lost disposal closes this core.
    pub fn finish_owned_message_send_outcome(
        &mut self,
        resources: &CoreMessageSendOutcomeResourcesV1,
    ) -> Result<()> {
        self.run(|state| {
            if resources.finished.get()
                || !collected(&resources.pending)?
                || state.unlock_retiring
                || state.message_send_outcome_completion.is_some()
                || state.send_output_retirement.is_some()
                || state.draft_completion.is_some()
                || state.data.is_some()
                || !Rc::ptr_eq(
                    state.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?,
                    &resources.shared,
                )
                || !Rc::ptr_eq(
                    state.draft_handoff.as_ref().ok_or(CoreSessionErrorV1)?,
                    &resources.shared.drafts,
                )
                || !state
                    .protocol
                    .data_output_idle()
                    .map_err(|_| CoreSessionErrorV1)?
                || !state
                    .protocol
                    .control_output_idle()
                    .map_err(|_| CoreSessionErrorV1)?
            {
                return Err(CoreSessionErrorV1);
            }
            resources.shared.check()?;
            let mut slot = resources
                .shared
                .pending
                .try_borrow_mut()
                .map_err(|_| CoreSessionErrorV1)?;
            if !slot
                .as_ref()
                .is_some_and(|p| Rc::ptr_eq(p, &resources.pending))
            {
                return Err(CoreSessionErrorV1);
            }
            *slot = None;
            resources.finished.set(true);
            resources.check_finished()
        })
    }

    /// Record the original retained outcome with four charged restrictions.
    /// Trusted-local bookkeeping: the fixed endpoint must supply its actual
    /// committed result and retain original draft/native/account restrictions.
    /// Names publish only at checked queue acceptance. This never permits retry.
    /// # Errors
    /// Foreign/repeated/stale completion, mismatched name or guard/budget failure
    /// closes the core. No ordinary consumer is installed by this method.
    pub fn record_owned_message_send_outcome(
        &mut self,
        resources: &CoreMessageSendOutcomeResourcesV1,
        view: &UntrustedViewV1<'_>,
        mut constraints: [channel::TlsOutputConstraintV1; 4],
    ) -> Result<()> {
        self.run(|state| {
            resources.check_current()?;
            let shared = state.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
            let pending = &resources.pending;
            if !Rc::ptr_eq(shared, &resources.shared)
                || !shared
                    .pending
                    .try_borrow()
                    .map_err(|_| CoreSessionErrorV1)?
                    .as_ref()
                    .is_some_and(|p| Rc::ptr_eq(p, pending))
                || state.message_send_outcome_completion.is_some()
                || state.send_output_retirement.is_none()
                || state.unlock_retiring
                || pending.outcome_completed.get()
                || resources.fences_issued.get() != FENCES
            {
                return Err(CoreSessionErrorV1);
            }
            let index = state.index(pending.number)?;
            let request = state.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::SendDm
                || request.phase != Phase::NativePending
                || request.refusal.is_some()
                || request.generation != state.generation
                || !request
                    .send_dispatch_effect
                    .as_ref()
                    .is_some_and(|effect| Rc::ptr_eq(effect, &pending.effect))
            {
                return Err(CoreSessionErrorV1);
            }
            let UntrustedViewV1::Operation {
                operation,
                application,
                delivery: DeliveryStateV1::LocalQueued,
            } = view
            else {
                return Err(CoreSessionErrorV1);
            };
            if operation.kind() != ReferenceKindV1::Operation
                || operation.opaque() != &*pending.outcome_name
            {
                return Err(CoreSessionErrorV1);
            }
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            let memory = pending
                .original
                .charge_core_work_metadata(mem::size_of::<Completion>() + 512)
                .map_err(|_| CoreSessionErrorV1)?;
            resources.check_current()?;
            state.capture_snapshot(index)?;
            let snapshot = state.requests[index]
                .as_mut()
                .ok_or(CoreSessionErrorV1)?
                .snapshot
                .as_mut()
                .ok_or(CoreSessionErrorV1)?;
            snapshot.deadline = snapshot.deadline.min(pending.deadline);
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            resources.check_current()?;
            let [terminal, ready, delivery, retained] = constraints;
            state.message_send_outcome_completion = Some(Completion {
                number: pending.number,
                name: Zeroizing::new(*pending.outcome_name),
                application: *application,
                constraints: [Some(terminal), Some(ready), Some(delivery)],
                retained,
                published: None,
                retiring: false,
                _memory: memory,
            });
            pending.effect.committed.set(true);
            pending.outcome_completed.set(true);
            // The original projection drain is complete and the fixed result is
            // now retained. Resume ordinary bounded admission/observations while
            // its independently guarded operation reference remains in use.
            state.send_output_retirement = None;
            Ok(())
        })
    }
}

impl State {
    pub(in crate::core_session) fn check_message_send_outcome(&mut self) -> Result<()> {
        let Some(c) = &mut self.message_send_outcome_completion else {
            return Ok(());
        };
        c.retained.check_current().map_err(|_| CoreSessionErrorV1)?;
        let shared = self.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        let pending = pending.as_ref().ok_or(CoreSessionErrorV1)?;
        if pending.number != c.number
            || !pending.outcome_completed.get()
            || !pending.effect.committed()
            || pending.outcome_name != c.name
            || pending.outcome_published.get() != c.published
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }
    pub(in crate::core_session) fn message_send_outcome_constraint(
        &mut self,
        after: After,
    ) -> Result<Option<channel::TlsOutputConstraintV1>> {
        let Some(c) = self
            .message_send_outcome_completion
            .as_mut()
            .filter(|c| after.request() == Some(c.number))
        else {
            return Ok(None);
        };
        let index = match after {
            After::Terminal(_, true) => 0,
            After::Ready(_) => 1,
            After::Delivery(_, _) => 2,
            _ => return Ok(None),
        };
        c.constraints[index]
            .take()
            .map(Some)
            .ok_or(CoreSessionErrorV1)
    }
    pub(in crate::core_session) fn message_send_outcome_delivery(
        &mut self,
        request: u64,
        control: u64,
        view: &[u8; 16],
        generation: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let c = self
            .message_send_outcome_completion
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        if c.number != request || c.published.is_some() || c.retiring {
            return Err(CoreSessionErrorV1);
        }
        let mut output = Self::encode_parts(
            &mut self.storage,
            &self.attachment,
            UntrustedResponseV1::ViewDelivery {
                control_number: control,
                view_token: view,
                projection_generation: generation,
                remaining_age_ms: remaining.try_into().map_err(|_| CoreSessionErrorV1)?,
                payload: UntrustedViewV1::Operation {
                    application: c.application,
                    delivery: DeliveryStateV1::LocalQueued,
                    operation: UntrustedReferenceV1::new(ReferenceKindV1::Operation, &c.name)
                        .map_err(|_| CoreSessionErrorV1)?,
                },
            },
            BufferClassV1::Data,
            deadline,
            After::Delivery(request, control),
        )?;
        output.constraint = self.message_send_outcome_constraint(output.after)?;
        if output.constraint.is_none() {
            return Err(CoreSessionErrorV1);
        }
        Ok(output)
    }
    pub(in crate::core_session) fn publish_message_send_outcome(
        &mut self,
        number: u64,
    ) -> Result<()> {
        self.check_message_send_outcome()?;
        let c = self
            .message_send_outcome_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?;
        if c.number != number || c.published.is_some() || c.retiring {
            return Err(CoreSessionErrorV1);
        }
        let shared = self.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        pending
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .outcome_published
            .set(Some(true));
        c.published = Some(true);
        Ok(())
    }
    pub(in crate::core_session) fn message_send_outcome_reference(
        &self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> bool {
        self.message_send_outcome_completion
            .as_ref()
            .is_some_and(|c| {
                !c.retiring
                    && c.published == Some(true)
                    && kind == ReferenceKindV1::Operation
                    && token == &*c.name
            })
    }
    pub(in crate::core_session) fn message_send_outcome_reference_count(&self) -> u16 {
        u16::from(
            self.message_send_outcome_completion
                .as_ref()
                .is_some_and(|c| !c.retiring && c.published == Some(true)),
        )
    }
    pub(in crate::core_session) fn release_message_send_outcome_reference(
        &mut self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<()> {
        if !self.message_send_outcome_reference(kind, token) {
            return Err(CoreSessionErrorV1);
        }
        self.check_message_send_outcome()?;
        let shared = self.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        pending
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .outcome_published
            .set(Some(false));
        self.message_send_outcome_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?
            .published = Some(false);
        Ok(())
    }
    pub(in crate::core_session) fn collect_message_send_outcome(&mut self) -> Result<bool> {
        let Some(c) = &mut self.message_send_outcome_completion else {
            return Ok(false);
        };
        let request = self
            .requests
            .iter()
            .flatten()
            .find(|r| r.number == c.number);
        let delivering = self
            .data
            .as_ref()
            .is_some_and(|d| matches!(d.after, After::Delivery(n, _) if n == c.number));
        if (c.published.is_none() && !delivering && request.is_none_or(|r| r.snapshot.is_none()))
            || (c.published == Some(false) && request.is_none())
        {
            c.retiring = true;
        }
        if !c.retiring
            || self
                .data
                .as_ref()
                .is_some_and(|d| d.after.request() == Some(c.number))
            || !self
                .protocol
                .data_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
            || !self
                .protocol
                .control_output_idle()
                .map_err(|_| CoreSessionErrorV1)?
        {
            return Ok(false);
        }
        let number = c.number;
        let shared = self.send_handoff.as_ref().ok_or(CoreSessionErrorV1)?;
        let slot = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let pending = slot.as_ref().ok_or(CoreSessionErrorV1)?;
        if pending.number != number || !pending.outcome_completed.get() {
            return Err(CoreSessionErrorV1);
        }
        pending.outcome_published.set(None);
        pending.status.set(WorkStatus::Collected);
        pending.collected.set(true);
        drop(slot);
        self.message_send_outcome_completion = None;
        self.send_output_retirement = None;
        Ok(true)
    }
}
