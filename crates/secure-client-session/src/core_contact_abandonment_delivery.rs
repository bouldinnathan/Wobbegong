//! Exact immutable preview bookkeeping; fresh authentication and mutation are separate.
use super::super::{Pending, Shared, WorkStatus};
use super::CoreContactAbandonmentResourcesV1;
use crate::{
    BufferClassV1, CoreSessionErrorV1,
    core_session::{After, LinuxCoreSessionV1, Outgoing, Phase, Result, State},
    retained::MetadataCharge,
};
use contract::{
    command::{CommandKindV1, ReferenceKindV1, UntrustedReferenceV1},
    response::{UntrustedResponseV1, UntrustedViewV1},
};
use std::{cell::Cell, fmt, mem, rc::Rc};
use zeroize::Zeroizing;

const FENCES: usize = 4;
const FENCE_BACKING: usize = 1024;

impl CoreContactAbandonmentResourcesV1 {
    /// Observe orderly disposal only; false allows dropping, never continued data use.
    /// # Errors
    /// Active original source/request/clock loss or abandoned ownership.
    pub fn is_core_current(&self) -> Result<bool> {
        if !self.work.shared.current()? || self.work.pending.status.get() == WorkStatus::Collected {
            return Ok(false);
        }
        self.check_current()?;
        Ok(true)
    }
    /// Precharge one of four original-request restrictions before callback allocation.
    /// Slots are never restored by dropping a fence. Encoded and queued copies are
    /// separately charged; neither backing nor a callback grants output authority.
    /// # Errors
    /// Original loss/expiry, exhausted backing or all four slots already issued.
    pub fn reserve_output_fence(&self) -> Result<CoreContactAbandonmentOutputFenceV1> {
        self.check_current()?;
        let used = self.fences_issued.get();
        if used >= FENCES {
            return Err(CoreSessionErrorV1);
        }
        let memory = self
            .work
            .pending
            .original
            .charge_core_work_metadata(
                FENCE_BACKING + mem::size_of::<CoreContactAbandonmentOutputFenceV1>(),
            )
            .map_err(|_| CoreSessionErrorV1)?;
        self.fences_issued.set(used + 1);
        let fence = CoreContactAbandonmentOutputFenceV1 {
            pending: Rc::clone(&self.work.pending),
            shared: Rc::clone(&self.work.shared),
            failed: Cell::new(false),
            _memory: memory,
        };
        fence.check_current()?;
        Ok(fence)
    }
    /// Borrow the core's unpublished intent and exact original operation syntax.
    /// Neither reference grants authentication, publication or mutation. Callback
    /// unwind retires work; before/after checks cannot retract copied data or effects.
    /// ```compile_fail
    /// use wobbegong_secure_client_session::CoreContactAbandonmentResourcesV1;
    /// fn escape(r: &CoreContactAbandonmentResourcesV1) -> &[u8; 16] {
    ///     r.with_preview_references(|intent, _| intent.opaque()).unwrap()
    /// }
    /// ```
    /// # Errors
    /// Original request, source publication or clocks lost before/after borrowing.
    pub fn with_preview_references<R>(
        &self,
        prepare: impl for<'a> FnOnce(UntrustedReferenceV1<'a>, UntrustedReferenceV1<'a>) -> R,
    ) -> Result<R> {
        self.work.with_operation_reference(|operation| {
            self.check_current()?;
            let intent =
                UntrustedReferenceV1::new(ReferenceKindV1::Intent, &self.work.pending.intent)
                    .map_err(|_| CoreSessionErrorV1)?;
            let result = prepare(intent, operation);
            self.check_current()?;
            Ok(result)
        })?
    }
    /// Observe exact published/released intent bookkeeping, never mutation authority.
    /// # Errors
    /// Original request/source/scope/storage or clock loss.
    pub fn is_published_intent(&self, reference: &UntrustedReferenceV1<'_>) -> Result<bool> {
        self.check_current()?;
        let result = self.work.pending.published.get() == Some(true)
            && reference.kind() == ReferenceKindV1::Intent
            && reference.opaque() == &*self.work.pending.intent;
        self.check_current()?;
        Ok(result)
    }
}

/// Fixed charged original-request restriction, retaining no native owner or data.
/// Work drop/refusal and exact source release revoke it without worker polling.
/// ```compile_fail
/// use wobbegong_secure_client_session::CoreContactAbandonmentOutputFenceV1;
/// fn duplicate(v: &CoreContactAbandonmentOutputFenceV1) { let _: CoreContactAbandonmentOutputFenceV1 = v.clone(); }
/// ```
pub struct CoreContactAbandonmentOutputFenceV1 {
    pending: Rc<Pending>,
    shared: Rc<Shared>,
    failed: Cell<bool>,
    _memory: MetadataCharge,
}
impl CoreContactAbandonmentOutputFenceV1 {
    /// Fixed allowance for the complete enclosing native restriction callback.
    #[must_use]
    pub const fn backing_limit(&self) -> usize {
        FENCE_BACKING
    }
    /// Check original source publication, completed unlock and clocks, irreversibly.
    /// # Errors
    /// Any previous refusal, original owner/reference/scope loss or expired clock.
    pub fn check_current(&self) -> Result<()> {
        if self.failed.get() || self.pending.status.get() != WorkStatus::Held {
            self.failed.set(true);
            return Err(CoreSessionErrorV1);
        }
        let result = self.shared.remaining(&self.pending).map(|_| ());
        self.failed.set(result.is_err());
        result
    }
}
impl fmt::Debug for CoreContactAbandonmentOutputFenceV1 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CoreContactAbandonmentOutputFenceV1([redacted])")
    }
}

// No cycle: State owns guards; each guard retains Shared, never State.
pub(in crate::core_session) struct Completion {
    number: u64,
    name: Zeroizing<[u8; 16]>,
    operation: Zeroizing<[u8; 16]>,
    peer: Zeroizing<[u8; 32]>,
    constraints: [Option<channel::TlsOutputConstraintV1>; 3],
    retained: channel::TlsOutputConstraintV1,
    published: Option<bool>,
    retiring: bool,
    _memory: MetadataCharge,
}

impl LinuxCoreSessionV1 {
    /// Record only this exact retained abandonment preview and four guards.
    ///
    /// Trusted-local bookkeeping, not native provenance, fresh authentication or
    /// authorization. The fixed endpoint supplies its actual retained snapshot,
    /// four narrowing guards and continuous child/desktop/native supervision.
    /// This grants no mutation and publishes no intent before checked queue acceptance.
    /// # Errors
    /// Foreign, repeated, stale or malformed completion; guard/budget failure.
    /// Failure closes this core. No ordinary abandonment consumer is installed.
    pub fn record_owned_abandonment_preview(
        &mut self,
        reservation: &CoreContactAbandonmentResourcesV1,
        view: &UntrustedViewV1<'_>,
        mut constraints: [channel::TlsOutputConstraintV1; 4],
    ) -> Result<()> {
        self.run(|state| {
            reservation.check_current()?;
            let shared = state
                .contact_abandonment_handoff
                .as_ref()
                .ok_or(CoreSessionErrorV1)?;
            let pending = &reservation.work.pending;
            if !Rc::ptr_eq(shared, &reservation.work.shared)
                || !shared
                    .pending
                    .try_borrow()
                    .map_err(|_| CoreSessionErrorV1)?
                    .as_ref()
                    .is_some_and(|p| Rc::ptr_eq(p, pending))
                || state.abandonment_completion.is_some()
                || state.unlock_retiring
                || pending.completed.get()
                || !reservation.issued
                || reservation.fences_issued.get() != FENCES
            {
                return Err(CoreSessionErrorV1);
            }
            let index = state.index(pending.number)?;
            let request = state.requests[index].as_ref().ok_or(CoreSessionErrorV1)?;
            if request.command != CommandKindV1::PrepareContactAbandonment
                || request.phase != Phase::NativePending
                || request.refusal.is_some()
                || request.generation != state.generation
            {
                return Err(CoreSessionErrorV1);
            }
            let UntrustedViewV1::ContactAbandonmentPreview {
                intent,
                operation,
                peer_identity,
            } = view
            else {
                return Err(CoreSessionErrorV1);
            };
            if intent.kind() != ReferenceKindV1::Intent
                || intent.opaque() != &*pending.intent
                || operation.kind() != ReferenceKindV1::ContactOperation
                || operation.opaque() != &*pending.operation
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
            reservation.check_current()?;
            state.capture_snapshot(index)?;
            let request = state.requests[index].as_mut().ok_or(CoreSessionErrorV1)?;
            let snapshot = request.snapshot.as_mut().ok_or(CoreSessionErrorV1)?;
            snapshot.deadline = snapshot.deadline.min(pending.deadline);
            for guard in &mut constraints {
                guard.check_current().map_err(|_| CoreSessionErrorV1)?;
            }
            reservation.check_current()?;
            let [terminal, ready, delivery, retained] = constraints;
            state.abandonment_completion = Some(Completion {
                number: pending.number,
                name: Zeroizing::new(*pending.intent),
                operation: Zeroizing::new(*pending.operation),
                peer: Zeroizing::new(**peer_identity),
                constraints: [Some(terminal), Some(ready), Some(delivery)],
                retained,
                published: None,
                retiring: false,
                _memory: memory,
            });
            pending.completed.set(true);
            Ok(())
        })
    }
}

impl State {
    pub(in crate::core_session) fn check_abandonment_completion(&mut self) -> Result<()> {
        let Some(c) = &mut self.abandonment_completion else {
            return Ok(());
        };
        c.retained.check_current().map_err(|_| CoreSessionErrorV1)?;
        let shared = self
            .contact_abandonment_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        let pending = pending.as_ref().ok_or(CoreSessionErrorV1)?;
        if pending.number != c.number
            || !pending.completed.get()
            || pending.published.get() != c.published
            || pending.intent != c.name
            || pending.operation != c.operation
        {
            return Err(CoreSessionErrorV1);
        }
        Ok(())
    }

    pub(in crate::core_session) fn abandonment_constraint(
        &mut self,
        after: After,
    ) -> Result<Option<channel::TlsOutputConstraintV1>> {
        let Some(c) = self
            .abandonment_completion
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

    pub(in crate::core_session) fn abandonment_delivery(
        &mut self,
        request: u64,
        control: u64,
        view: &[u8; 16],
        generation: u64,
        remaining: u64,
        deadline: u64,
    ) -> Result<Outgoing> {
        let c = self
            .abandonment_completion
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
                payload: UntrustedViewV1::ContactAbandonmentPreview {
                    intent: UntrustedReferenceV1::new(ReferenceKindV1::Intent, &c.name)
                        .map_err(|_| CoreSessionErrorV1)?,
                    operation: UntrustedReferenceV1::new(
                        ReferenceKindV1::ContactOperation,
                        &c.operation,
                    )
                    .map_err(|_| CoreSessionErrorV1)?,
                    peer_identity: &c.peer,
                },
            },
            BufferClassV1::Data,
            deadline,
            After::Delivery(request, control),
        )?;
        output.constraint = self.abandonment_constraint(output.after)?;
        if output.constraint.is_none() {
            return Err(CoreSessionErrorV1);
        }
        Ok(output)
    }

    pub(in crate::core_session) fn publish_abandonment(&mut self, number: u64) -> Result<()> {
        self.check_abandonment_completion()?;
        let c = self
            .abandonment_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?;
        if c.number != number || c.published.is_some() || c.retiring {
            return Err(CoreSessionErrorV1);
        }
        let shared = self
            .contact_abandonment_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        pending
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .published
            .set(Some(true));
        c.published = Some(true);
        Ok(())
    }

    pub(in crate::core_session) fn abandonment_reference(
        &self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> bool {
        self.abandonment_completion.as_ref().is_some_and(|c| {
            !c.retiring
                && c.published == Some(true)
                && kind == ReferenceKindV1::Intent
                && token == &*c.name
        })
    }

    pub(in crate::core_session) fn abandonment_reference_count(&self) -> u16 {
        u16::from(
            self.abandonment_completion
                .as_ref()
                .is_some_and(|c| !c.retiring && c.published == Some(true)),
        )
    }

    pub(in crate::core_session) fn release_abandonment_reference(
        &mut self,
        kind: ReferenceKindV1,
        token: &[u8; 16],
    ) -> Result<()> {
        if !self.abandonment_reference(kind, token) {
            return Err(CoreSessionErrorV1);
        }
        self.check_abandonment_completion()?;
        let shared = self
            .contact_abandonment_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        let pending = shared
            .pending
            .try_borrow()
            .map_err(|_| CoreSessionErrorV1)?;
        pending
            .as_ref()
            .ok_or(CoreSessionErrorV1)?
            .published
            .set(Some(false));
        self.abandonment_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?
            .published = Some(false);
        Ok(())
    }

    pub(in crate::core_session) fn collect_abandonment_completion(&mut self) -> Result<bool> {
        if self.abandonment_output_retirement.is_some() {
            return Ok(false);
        }
        let confirming = self.abandonment_confirmation_retains_source()?;
        let Some(c) = &mut self.abandonment_completion else {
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
            || (c.published == Some(false) && request.is_none() && !confirming)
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
        {
            return Ok(false);
        }
        let shared = self
            .contact_abandonment_handoff
            .as_ref()
            .ok_or(CoreSessionErrorV1)?;
        let mut slot = shared
            .pending
            .try_borrow_mut()
            .map_err(|_| CoreSessionErrorV1)?;
        let pending = slot.as_ref().ok_or(CoreSessionErrorV1)?;
        if pending.number != c.number || !pending.completed.get() {
            return Err(CoreSessionErrorV1);
        }
        pending.published.set(None);
        pending.status.set(WorkStatus::Collected);
        *slot = None;
        self.abandonment_completion = None;
        Ok(true)
    }

    pub(in crate::core_session) fn begin_abandonment_preview_output_retirement(
        &mut self,
        number: u64,
    ) -> Result<()> {
        self.check_abandonment_completion()?;
        let completion = self
            .abandonment_completion
            .as_mut()
            .ok_or(CoreSessionErrorV1)?;
        if completion.number != number || completion.published != Some(false) || completion.retiring
        {
            return Err(CoreSessionErrorV1);
        }
        completion.retiring = true;
        Ok(())
    }
}
